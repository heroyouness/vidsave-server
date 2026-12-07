"""Play-distributed clients authenticate with one-use Google Play Integrity proofs.
No shared application secret is distributed to phones. One uvicorn worker required.
"""
import base64
import collections
import hmac
import logging
import os
import re
import secrets
import threading
import time
from fastapi import HTTPException
from pydantic import BaseModel, Field
import httpx

PACKAGE = 'ma.vidsave.app'
_pending = {}
_lock = threading.Lock()
_attempts = collections.deque()
_decode_slots = threading.BoundedSemaphore(2)
_diagnostic_lock = threading.Lock()
_counts = collections.Counter()
_last_event = None
_last_rejection = None
_logger = logging.getLogger('uvicorn.error')

def record(reason, rejected=False):
    # Only fixed internal codes, never URLs, proofs, nonces or Google payloads.
    global _last_event, _last_rejection
    with _diagnostic_lock:
        event = {'code': reason, 'at': time.monotonic()}
        _counts[reason] += 1
        _last_event = event
        if rejected:
            _last_rejection = event
    _logger.info('VIDNARO_VERIFY %s', reason)

def diagnostics():
    with _diagnostic_lock:
        def safe(event):
            return None if event is None else {'code': event['code'], 'age_seconds': int(time.monotonic()-event['at'])}
        return {'counts': dict(_counts), 'last_event': safe(_last_event),
                'last_rejection': safe(_last_rejection),
                'credential_file_present': os.path.isfile(os.environ.get('GOOGLE_APPLICATION_CREDENTIALS', ''))}

def configured():
    return bool(os.environ.get('GOOGLE_APPLICATION_CREDENTIALS') and allowed_certs())

def allowed_certs():
    return {v.strip().replace(':', '').lower() for v in os.environ.get('PLAY_ALLOWED_CERT_SHA256', '').split(',') if len(v.strip().replace(':', '')) == 64}

def deny(code=403, reason='verification_failed'):
    record(reason, rejected=True)
    raise HTTPException(code, {'code': reason, 'message': 'Download verification unavailable' if code == 503 else 'Download verification failed'})

def nonce_bytes(value):
    """Strict 32-byte challenge, with equivalent Base64 transport accepted."""
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_+/\-]{43}=?', value):
        return None
    canonical = value.rstrip('=').replace('+', '-').replace('/', '_')
    try:
        decoded = base64.b64decode(canonical + '=', altchars=b'-_', validate=True)
    except ValueError:
        return None
    if len(decoded) != 32 or base64.urlsafe_b64encode(decoded).decode().rstrip('=') != canonical:
        return None
    return decoded

def matching_nonce(received, expected):
    actual, original = nonce_bytes(received), nonce_bytes(expected)
    return actual is not None and original is not None and hmac.compare_digest(actual, original)

def verify(payload, nonce):
    try:
        request = payload['requestDetails']
        app = payload['appIntegrity']
        age = time.time() * 1000 - int(request['timestampMillis'])
        certs = {base64.urlsafe_b64decode(c + '=' * (-len(c) % 4)).hex() for c in app.get('certificateSha256Digest', [])}
        if not matching_nonce(request['nonce'], nonce):
            record('nonce_value_differs' if nonce_bytes(request['nonce']) is not None else 'nonce_format_invalid')
        checks = [
            (request['requestPackageName'] == PACKAGE, 'request_package_mismatch'),
            (matching_nonce(request['nonce'], nonce), 'nonce_mismatch'),
            (-30000 <= age <= 120000, 'token_timestamp_invalid'),
            (app['appRecognitionVerdict'] == 'PLAY_RECOGNIZED', 'app_unrecognized'),
        ]
        # Unevaluated verdicts may omit app fields. Preserve the actual first
        # rejection rather than reporting those missing fields as malformed.
        for passed, reason in checks:
            if not passed:
                deny(reason=reason)
        checks = [
            (app['packageName'] == PACKAGE, 'app_package_mismatch'),
            (bool(certs & allowed_certs()), 'certificate_not_allowed'),
            (int(app['versionCode']) >= int(os.environ.get('PLAY_MIN_VERSION_CODE', '18')), 'app_version_too_old'),
            (payload['accountDetails']['appLicensingVerdict'] == 'LICENSED', 'app_unlicensed'),
            ('MEETS_DEVICE_INTEGRITY' in payload['deviceIntegrity'].get('deviceRecognitionVerdict', []), 'device_integrity_failed'),
        ]
        for passed, reason in checks:
            if not passed:
                deny(reason=reason)
    except (KeyError, ValueError, TypeError):
        deny(reason='invalid_verdict')
    if request['nonce'] != nonce:
        record('nonce_encoding_normalized')
    record('integrity_verified')

def decode(token):
    # Credentials exist only on the server; do not log tokens or Google's response.
    import google.auth
    from google.auth.transport.requests import Request
    record('google_decode_started')
    try:
        credentials, _ = google.auth.default(scopes=['https://www.googleapis.com/auth/playintegrity'])
        class BoundedRequest(Request):
            def __call__(self, *args, **kwargs):
                kwargs['timeout'] = 15
                return super().__call__(*args, **kwargs)
        credentials.refresh(BoundedRequest())
        with httpx.Client(timeout=20, follow_redirects=False) as client:
            response = client.post('https://playintegrity.googleapis.com/v1/' + PACKAGE + ':decodeIntegrityToken',
                                   headers={'Authorization': 'Bearer ' + credentials.token},
                                   json={'integrity_token': token})
            if response.status_code != 200:
                reasons = {400: 'google_decode_bad_request', 401: 'google_decode_unauthorized',
                           403: 'google_decode_forbidden', 429: 'google_decode_rate_limited'}
                deny(503, reasons.get(response.status_code, 'google_decode_unavailable'))
            return response.json()['tokenPayloadExternal']
    except HTTPException:
        raise
    except Exception:
        deny(503, 'google_credentials_or_network_failed')

class ChallengeBody(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    rights_confirmed: bool = False

class ProofBody(BaseModel):
    challenge_id: str = Field(pattern=r'^[A-Za-z0-9_-]{43}$')
    integrity_token: str = Field(min_length=1, max_length=16384)

def register(app, canonical_social, create_ticket):
    @app.post('/v2/challenge')
    def challenge(body: ChallengeBody):
        if not configured():
            deny(503, 'server_not_configured')
        if not body.rights_confirmed:
            deny(reason='rights_not_confirmed')
        canonical_social(body.url)
        now = time.monotonic()
        with _lock:
            while _attempts and _attempts[0] <= now - 60:
                _attempts.popleft()
            if len(_attempts) >= 30:
                deny(429, 'challenge_rate_limit')
            _attempts.append(now)
            for key in list(_pending):
                if _pending[key][2] <= now:
                    del _pending[key]
            if len(_pending) >= 64:
                deny(429, 'challenge_capacity')
            identifier, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            _pending[identifier] = (nonce, body.url, now + 120)
        record('challenge_issued')
        return {'challenge_id': identifier, 'nonce': nonce, 'expires_in': 120}

    @app.post('/v2/resolve')
    def resolve(body: ProofBody):
        record('proof_received')
        if not configured():
            deny(503, 'server_not_configured')
        if not _decode_slots.acquire(blocking=False):
            deny(429, 'verification_busy')
        try:
            with _lock:
                item = _pending.pop(body.challenge_id, None)
            if not item or item[2] < time.monotonic():
                deny(reason='challenge_expired_or_unknown')
            verify(decode(body.integrity_token), item[0])
            return create_ticket(item[1], True)
        finally:
            _decode_slots.release()

