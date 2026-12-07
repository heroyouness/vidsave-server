"""Small private, single-worker resolver/proxy. No YouTube, cookies or login support."""
import hmac
import importlib.util
import ipaddress
import unicodedata
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from urllib.parse import urlsplit, urlunsplit, parse_qs, urlencode, urljoin, unquote

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import StreamingResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.background import BackgroundTask

app = FastAPI(title="VidSave private server", docs_url=None, redoc_url=None, openapi_url=None)
MAX_BYTES = 200 * 1024 * 1024
TTL = 1800
MAX_TICKETS = 32
EXTRACTORS = "Instagram$,TikTok$,vm\\.tiktok$,facebook$,facebook:reel$,FacebookRedirectURL$,SnapchatSpotlight$,twitter$,dailymotion$"
CDNS = ("cdninstagram.com", "fbcdn.net", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokcdn-eu.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com", "muscdn.com", "snapcdn.com", "sc-cdn.net", "twimg.com", "dmcdn.net")
lock = threading.Lock()
resolve_slots = threading.BoundedSemaphore(2)
stream_slots = threading.BoundedSemaphore(2)
tickets = {}
attempts = deque()
last_failure = {}


@app.exception_handler(httpx.HTTPError)
async def upstream_error(request, exc):
    return JSONResponse(status_code=502, content={"detail": "Unable to reach the video server; retry later"})


def fail(code, text):
    raise HTTPException(code, detail=text)


def diagnose(stage, code, media_host=None):
    # Only fixed operational labels are recorded, never stderr, URLs or secrets.
    with lock:
        last_failure.clear()
        last_failure.update(stage=stage, code=code, at=time.monotonic())
        if media_host and re.fullmatch(r"[a-z0-9.-]{1,253}", media_host):
            last_failure["media_host"] = media_host
    print("VidSave diagnostic: " + stage + "/" + code, flush=True)


def classify_extractor_failure(stderr):
    text = stderr.lower()
    if "no suitable extractor" in text:
        return "EXTRACTOR_CONFIG"
    if "ip address is blocked" in text:
        return "PLATFORM_IP_BLOCKED"
    if "http error 403" in text or "403 forbidden" in text:
        return "UPSTREAM_403"
    if "429" in text or "too many requests" in text:
        return "UPSTREAM_RATE_LIMIT"
    if "requested format is not available" in text:
        return "NO_PROGRESSIVE_VIDEO"
    if "no video formats found" in text:
        return "NO_VIDEO_FORMATS"
    if "unable to extract next.js data" in text:
        return "PLATFORM_PAGE_LAYOUT_UNSUPPORTED"
    if "unable to extract" in text and ("rehydration" in text or "webpage video data" in text):
        return "WEBPAGE_VIDEO_DATA_MISSING"
    if "unexpected response from webpage" in text or "empty response" in text:
        return "UNEXPECTED_WEBPAGE"
    if "login" in text or "log in" in text or "fresh cookies" in text:
        return "LOGIN_OR_SESSION_REQUIRED"
    if "not available in your country" in text or "geo restricted" in text:
        return "REGION_UNAVAILABLE"
    if "certificate_verify_failed" in text:
        return "TLS_CERTIFICATE_ERROR"
    if "timed out" in text:
        return "NETWORK_TIMEOUT"
    return "PLATFORM_EXTRACTION_FAILED"


def domain(host, base):
    return host == base or host.endswith("." + base)


def public_https(url):
    try:
        p = urlsplit(url)
        if p.scheme != "https" or not p.hostname or p.username or p.password or p.port not in (None, 443):
            raise ValueError()
        addresses = socket.getaddrinfo(p.hostname, 443, type=socket.SOCK_STREAM)
        if not addresses or any(not ipaddress.ip_address(x[4][0]).is_global for x in addresses):
            raise ValueError()
    except (ValueError, OSError):
        fail(422, "Invalid or non-public HTTPS address")
    return p


def canonical_social(raw):
    try:
        p = urlsplit(raw)
        h = (p.hostname or "").lower()
        if p.scheme != "https" or p.username or p.password or p.port not in (None, 443):
            raise ValueError()
    except ValueError:
        fail(422, "Use a public HTTPS social video URL")
    path = unquote(p.path)
    if domain(h, "instagram.com") and re.fullmatch(r"/(?:reel|reels|p|tv)/[A-Za-z0-9_-]+/?", path):
        return "Instagram", urlunsplit(("https", "www.instagram.com", path, "", ""))
    if domain(h, "tiktok.com") and (re.fullmatch(r"/@[^/]+/video/\d+/?", path) or h in ("vm.tiktok.com", "vt.tiktok.com") and re.fullmatch(r"/[A-Za-z0-9]+/?", path)):
        return "TikTok", urlunsplit(("https", h, path, "", ""))
    if domain(h, "snapchat.com") and re.fullmatch(r"/(?:@[A-Za-z0-9_.-]+/)?spotlight/[A-Za-z0-9_-]+/?", path):
        return "Snapchat", "https://www.snapchat.com/spotlight/" + path.rstrip("/").split("/")[-1]
    if h in ("fb.watch", "www.fb.watch") and re.fullmatch(r"/[A-Za-z0-9_-]+/?", path):
        return "Facebook", urlunsplit(("https", "fb.watch", path, "", ""))
    if domain(h, "facebook.com"):
        q = parse_qs(p.query)
        if path.rstrip("/") in ("/watch", "/video.php") and re.fullmatch(r"\d+", q.get("v", [""])[0]):
            return "Facebook", urlunsplit(("https", "www.facebook.com", path, urlencode({"v": q["v"][0]}), ""))
        if re.fullmatch(r"/(?:reel/\d+|[^/]+/videos/\d+|share/[rv]/[A-Za-z0-9_-]+)/?", path):
            return "Facebook", urlunsplit(("https", "www.facebook.com", path, "", ""))
    if domain(h, "x.com") or domain(h, "twitter.com"):
        match = re.fullmatch(r"/(?:[A-Za-z0-9_]+|i/web)/status/(\d+)(/video/\d+)?/?", path)
        if match:
            return "Twitter/X", "https://x.com/i/status/" + match[1] + (match[2] or "")
    if domain(h, "dailymotion.com"):
        match = re.fullmatch(r"/video/([A-Za-z0-9]+)(?:_[^/]*)?/?", path)
        if match:
            return "Dailymotion", "https://www.dailymotion.com/video/" + match[1]
    if domain(h, "dai.ly") and re.fullmatch(r"/[A-Za-z0-9]+/?", path):
        return "Dailymotion", "https://www.dailymotion.com/video/" + path.strip("/")
    fail(422, "Unsupported public video link. YouTube and private/login-required content are not supported.")


def validate_media(url):
    p = urlsplit(url)
    h = (p.hostname or "").lower()
    if not (any(domain(h, d) for d in CDNS) or domain(h, "tiktok.com")):
        diagnose("media", "MEDIA_HOST_UNSUPPORTED", media_host=h)
        fail(422, "The video uses an unsupported media host")
    public_https(url)


def facebook_video_url(url):
    """Unshorten only Facebook's own share URLs, never a general redirect proxy."""
    p = urlsplit(url)
    if not ((domain(p.hostname or "", "facebook.com") and p.path.startswith("/share/"))
            or domain(p.hostname or "", "fb.watch")):
        return url
    with httpx.Client(timeout=httpx.Timeout(20, connect=12), follow_redirects=False) as client:
        current = url
        for _ in range(6):
            p = public_https(current)
            host = (p.hostname or "").lower()
            if not (domain(host, "facebook.com") or domain(host, "fb.watch")):
                diagnose("input", "FACEBOOK_REDIRECT_OUTSIDE_PLATFORM")
                fail(422, "Facebook share redirected outside Facebook")
            if domain(host, "facebook.com") and not p.path.startswith("/share/"):
                try:
                    platform, canonical = canonical_social(current)
                    if platform == "Facebook":
                        return canonical
                except HTTPException:
                    pass
                diagnose("input", "FACEBOOK_SHARE_LOGIN_OR_UNSUPPORTED")
                fail(422, "Facebook did not redirect to a supported public video; it may require login")
            with client.stream("GET", current, headers={"User-Agent": "Mozilla/5.0"}) as response:
                location = response.headers.get("location")
                if response.status_code in (301, 302, 303, 307, 308) and location:
                    current = urljoin(current, location)
                    continue
                diagnose("input", "FACEBOOK_SHARE_NOT_RESOLVED")
                fail(422, "The Facebook share link did not resolve to a public video")
    diagnose("input", "FACEBOOK_SHARE_REDIRECT_LIMIT")
    fail(422, "Too many Facebook share redirects")


def source_title(value):
    if not isinstance(value, str):
        return ""
    return " ".join("".join(c if unicodedata.category(c) not in {"Cc", "Cs"} and c not in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" else " " for c in value).split())[:180]


def extract(url):
    url = facebook_video_url(url)
    args = [sys.executable, "-m", "yt_dlp", "--ignore-config", "--compat-options", "no-certifi",
            "--use-extractors", EXTRACTORS, "--no-playlist", "--playlist-items", "1",
            "--skip-download", "--dump-single-json", "--format", "best[protocol=https]",
            "--socket-timeout", "12", "--retries", "0", "--extractor-retries", "0", "--no-warnings", "--", url]
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=55, check=False)
        if result.returncode != 0 or len(result.stdout) > 4_000_000:
            diagnose("extract", classify_extractor_failure(getattr(result, "stderr", "")) if result.returncode else "EXTRACTOR_OUTPUT_TOO_LARGE")
            fail(422, "The platform did not provide a downloadable public video. It may require login, be unavailable, or block this server.")
        info = json.loads(result.stdout)
    except subprocess.TimeoutExpired:
        diagnose("extract", "EXTRACTION_TIMEOUT")
        fail(504, "The platform took too long. Try again later.")
    except (json.JSONDecodeError, OSError):
        diagnose("extract", "INVALID_EXTRACTOR_RESPONSE")
        fail(502, "Unable to read the platform response")
    if info.get("_type", "video") != "video" or info.get("is_live") or info.get("has_drm"):
        diagnose("extract", "NONVIDEO_LIVE_OR_PROTECTED")
        fail(422, "Only individual, non-live, unprotected videos are supported")
    if info.get("extractor_key") not in {"Instagram", "TikTok", "Facebook", "FacebookReel", "SnapchatSpotlight", "Twitter", "Dailymotion"}:
        diagnose("extract", "UNSUPPORTED_EXTRACTOR")
        fail(422, "Unsupported video extractor")
    if info.get("duration") and info["duration"] > 600:
        diagnose("extract", "DURATION_LIMIT")
        fail(422, "Video exceeds the 10 minute limit")
    if info.get("filesize") and info["filesize"] > MAX_BYTES:
        diagnose("extract", "FILE_SIZE_LIMIT")
        fail(413, "Video exceeds the 200 MB limit")
    media = info.get("url", "")
    if info.get("ext") not in ("mp4", "webm", "mov") or info.get("vcodec") == "none" or info.get("acodec") == "none":
        diagnose("extract", "NO_PROGRESSIVE_VIDEO")
        fail(422, "No single video file with sound is available")
    validate_media(media)
    headers = {k: v for k, v in info.get("http_headers", {}).items() if k.lower() in ("user-agent", "referer", "accept")}
    return {"url": media, "headers": headers, "ext": info["ext"], "title": source_title(info.get("title"))}


class ResolveBody(BaseModel):
    url: str = Field(max_length=2048)
    rights_confirmed: bool = False


@app.get("/healthz")
def health():
    with lock:
        diagnostic = ({"stage": last_failure["stage"], "code": last_failure["code"],
                       "age_seconds": int(time.monotonic() - last_failure["at"])} if last_failure else None)
        if diagnostic and "media_host" in last_failure:
            diagnostic["media_host"] = last_failure["media_host"]
    return {"ok": True, "version": "1.2.1", "public_service_configured": public_api.configured(), "verification_diagnostics": public_api.diagnostics(), "configured": len(os.environ.get("API_KEY", "")) >= 32,
            "tls_client_available": importlib.util.find_spec("curl_cffi") is not None,
            "last_failure": diagnostic}


@app.post("/v1/resolve")
def resolve(body: ResolveBody, authorization: str = Header(default="")):
    key = os.environ.get("API_KEY", "")
    if len(key) < 32:
        fail(503, "Set API_KEY to a random secret of at least 32 characters in hosting settings")
    if not hmac.compare_digest(authorization.encode(), ("Bearer " + key).encode()):
        fail(401, "Invalid server access key")
    return create_ticket(body.url, body.rights_confirmed)


def create_ticket(raw, rights_confirmed):
    if not rights_confirmed:
        fail(422, "Confirm that you are authorized to download through this method")
    platform, url = canonical_social(raw)
    with lock:
        now = time.monotonic()
        while attempts and attempts[0] <= now - 60:
            attempts.popleft()
        if len(attempts) >= 6:
            fail(429, "Private server limit: 6 requests per minute. Try again later.")
        attempts.append(now)
        for token in list(tickets):
            if tickets[token]["expires"] <= now:
                del tickets[token]
        if len(tickets) >= MAX_TICKETS:
            fail(429, "Server is full; wait for previous links to expire")
    if not resolve_slots.acquire(blocking=False):
        fail(429, "Server is busy; try again shortly")
    try:
        media = extract(url)
    finally:
        resolve_slots.release()
    token = secrets.token_urlsafe(32)
    filename = "VidSave_" + str(int(time.time())) + "." + media["ext"]
    with lock:
        if len(tickets) >= MAX_TICKETS:
            fail(429, "Server is full")
        tickets[token] = dict(media, expires=time.monotonic() + TTL, filename=filename)
    return {"download_path": "/v1/media/" + token, "filename": filename,
            "mime": "video/webm" if media["ext"] == "webm" else "video/quicktime" if media["ext"] == "mov" else "video/mp4",
            "expires_in": TTL, "platform": platform, "title": source_title(media.get("title"))}


def open_upstream(client, url, headers):
    for _ in range(5):
        validate_media(url)
        response = client.send(client.build_request("GET", url, headers=headers), stream=True)
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("location")
            response.close()
            if not location:
                fail(502, "Invalid video redirect")
            url = urljoin(url, location)
            continue
        return response
    fail(502, "Too many video redirects")


@app.get("/v1/media/{token}")
def media(token: str, request: Request):
    with lock:
        ticket = tickets.get(token)
        if not ticket or ticket["expires"] <= time.monotonic():
            tickets.pop(token, None)
            fail(410, "Download link expired; paste the original link again")
        ticket = dict(ticket)
    if not stream_slots.acquire(blocking=False):
        fail(429, "Server is busy; retry shortly")
    client = httpx.Client(timeout=httpx.Timeout(30, connect=15), follow_redirects=False)
    try:
        headers = dict(ticket["headers"])
        headers["Accept-Encoding"] = "identity"
        requested_range = request.headers.get("range")
        if requested_range:
            if not re.fullmatch(r"bytes=\d+-\d*", requested_range):
                fail(416, "Unsupported byte range")
            headers["Range"] = requested_range
        response = open_upstream(client, ticket["url"], headers)
        if response.status_code not in (200, 206):
            diagnose("media", "MEDIA_HTTP_" + str(response.status_code))
            response.close()
            fail(502, "The platform refused the video; generate a new download link")
        mime = response.headers.get("content-type", "").split(";")[0].lower()
        if not (mime.startswith("video/") or mime == "application/octet-stream"):
            response.close()
            fail(502, "The platform returned something other than video")
        length = response.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > MAX_BYTES):
            response.close()
            fail(413, "Video exceeds the size limit")
        content_range = response.headers.get("content-range", "")
        total = content_range.rsplit("/", 1)[-1]
        if total.isdigit() and int(total) > MAX_BYTES:
            response.close()
            fail(413, "Video exceeds the size limit")
        outgoing = {"Cache-Control": "no-store", "Content-Disposition": 'attachment; filename="' + ticket["filename"] + '"', "X-Content-Type-Options": "nosniff"}
        for k in ("content-length", "content-range", "accept-ranges"):
            if k in response.headers:
                outgoing[k] = response.headers[k]
    except Exception:
        client.close()
        stream_slots.release()
        raise
    cleaned = threading.Event()
    cleanup_lock = threading.Lock()
    def cleanup():
        with cleanup_lock:
            if not cleaned.is_set():
                cleaned.set()
                response.close()
                client.close()
                stream_slots.release()
    def chunks():
        size = 0
        try:
            for chunk in response.iter_raw(64 * 1024):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise RuntimeError("Video exceeded size limit")
                yield chunk
        finally:
            cleanup()
    return StreamingResponse(chunks(), status_code=response.status_code, media_type=mime, headers=outgoing, background=BackgroundTask(cleanup))


import public_api
public_api.register(app, canonical_social, create_ticket)

