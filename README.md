# Vidnaro download service 1.2.0

Read PLAY-SETUP.md for deployment and Google Play activation.

The existing /v1/resolve remains authenticated by API_KEY for legacy private
clients. /v2/challenge and /v2/resolve authenticate new Play clients with one-use
Google Play Integrity proofs; they fail closed without server Google credentials
and the Play APP-SIGNING SHA-256 allowlist. No API secret is embedded in Android.

Docker: deploy Dockerfile with ONE uvicorn worker (temporary state is in-memory).
Keep API_KEY in hosting environment. Add service-account JSON as a Render Secret
File and set GOOGLE_APPLICATION_CREDENTIALS to its mounted path. Set
PLAY_ALLOWED_CERT_SHA256 and PLAY_MIN_VERSION_CODE=18. Never commit the JSON key.
Use the current Render hostname or rebuild the app for a changed endpoint.

The server does not bypass access controls, DRM, disabled TikTok downloads or
login-only content. Individual permitted progressive videos only. Public source
availability does not imply a licence. CDN and external DNS/redirect restrictions,
size/duration limits, ticket expiry and bounded concurrency remain enforced.

Health: GET /healthz (presence of configuration is not a successful integrity test).
Tests: install requirements and pytest, run `python -m pytest tests -q` from here.
Do not enable request body/token logging in middleware/proxies.
Current free-instance limits are documented in PLAY-SETUP.md; scale intentionally
before public rollout. No live deployment or Console setup is claimed by this source.
