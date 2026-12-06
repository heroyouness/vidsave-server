"""Play-distributed clients authenticate with one-use Google Play Integrity proofs.
No shared application secret is distributed to phones. One uvicorn worker required.
"""
import base64
import collections
import hmac
import os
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

def configured():
    return bool(os.environ.get('GOOGLE_APPLICATION_CREDENTIALS') and allowed_certs())

def allowed_certs():
    return {v.strip().replace(':', '').lower() for v in os.environ.get('PLAY_ALLOWED_CERT_SHA256', '').split(',') if len(v.strip().replace(':', '')) == 64}

def deny(code=403):
    raise HTTPException(code, 'Download verification unavailable' if code == 503 else 'Download verification failed')

def verify(payload, nonce):
    try:
        request = payload['requestDetails']
        app = payload['appIntegrity']
        age = time.time() * 1000 - int(request['timestampMillis'])
        certs = {base64.urlsafe_b64decode(c + '=' * (-len(c) % 4)).hex() for c in app.get('certificateSha256Digest', [])}
        valid = (request['requestPackageName'] == PACKAGE
                 and hmac.compare_digest(request['nonce'], nonce)
                 and -30000 <= age <= 120000
                 and app['appRecognitionVerdict'] == 'PLAY_RECOGNIZED'
                 and app['packageName'] == PACKAGE
                 and bool(certs & allowed_certs())
                 and int(app['versionCode']) >= int(os.environ.get('PLAY_MIN_VERSION_CODE', '18'))
                 and payload['accountDetails']['appLicensingVerdict'] == 'LICENSED'
                 and 'MEETS_DEVICE_INTEGRITY' in payload['deviceIntegrity'].get('deviceRecognitionVerdict', []))
    except (KeyError, ValueError, TypeError):
        valid = False
    if not valid:
        deny()

def decode(token):
    # Credentials exist only on the server; do not log tokens or Google's response.
    import google.auth
    from google.auth.transport.requests import Request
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
                deny(503)
            return response.json()['tokenPayloadExternal']
    except HTTPException:
        raise
    except Exception:
        deny(503)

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
            deny(503)
        if not body.rights_confirmed:
            deny()
        canonical_social(body.url)
        now = time.monotonic()
        with _lock:
            while _attempts and _attempts[0] <= now - 60:
                _attempts.popleft()
            if len(_attempts) >= 30:
                deny(429)
            _attempts.append(now)
            for key in list(_pending):
                if _pending[key][2] <= now:
                    del _pending[key]
            if len(_pending) >= 64:
                deny(429)
            identifier, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            _pending[identifier] = (nonce, body.url, now + 120)
        return {'challenge_id': identifier, 'nonce': nonce, 'expires_in': 120}

    @app.post('/v2/resolve')
    def resolve(body: ProofBody):
        if not configured():
            deny(503)
        if not _decode_slots.acquire(blocking=False):
            deny(429)
        try:
            with _lock:
                item = _pending.pop(body.challenge_id, None)
            if not item or item[2] < time.monotonic():
                deny()
            verify(decode(body.integrity_token), item[0])
            return create_ticket(item[1], True)
        finally:
            _decode_slots.release()
