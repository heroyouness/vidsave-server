# VidSave private resolver/proxy

FastAPI + yt-dlp, Python 3.12, one Uvicorn worker. Designed for your private VidSave 1.2 app, not a public multi-user service.

## Supported scope
Individual public Instagram posts/reels, TikTok videos/short links, Facebook videos/reels and Snapchat Spotlight. Support depends on the extractor, platform and hosting IP. Only a progressive HTTPS video file containing video and sound is accepted; no playlists, live streams, DRM, authentication, cookies, user profiles or YouTube. Instagram was tested with the user's supplied reel in the managed workspace, not on Render. TikTok, Facebook and Snapchat routes are implemented but not live-verified.

Only use for content you own or are authorized to download through a method allowed by the source. Technical availability is not permission. This server and APK are not a guarantee of Google Play acceptance.

## Deploy on Render
1. Extract VidSave-server.zip on your computer. In your GitHub private repository `vidsave-server`, choose Add file > Upload files (or the upload link on an empty repo).
2. Upload the contents of this ZIP so `Dockerfile`, `requirements.txt`, `app.py` and `render.yaml` are directly in the repository root. Commit the files. Do not upload the ZIP alone or put everything in another enclosing folder.
3. Open https://dashboard.render.com/ > New > Blueprint. Connect GitHub and allow access to this repository. Select `vidsave-server`.
4. Render reads `render.yaml`. Keep the Free service plan for this test and deploy. The blueprint generates a private API_KEY automatically. Do not enter payment or upgrade unless you intentionally choose a paid plan.
5. Wait for Live. Copy the HTTPS service URL. Open `<service URL>/healthz`; it should return `ok: true` and `configured: true`.
6. In Render > service > Environment, reveal API_KEY and copy it directly into the phone app's server settings. Never put it in GitHub, screenshots, chat or the website. The key stays in local app preferences with backups disabled. This is a private shared server key; do not distribute it or embed it in a public APK.
7. Install VidSave 1.2 over the previous version. Tap `ربط سيرفر التحميل`, enter the service's main HTTPS URL (without `/healthz`) and API_KEY, and save. Paste the original Instagram link and tap download again.

If Blueprint is unavailable, create New > Web Service, connect the same repo, select Docker and Free. Under Environment add API_KEY with a newly generated random value of at least 32 characters. Use Render's Generate control or generate locally; do not reuse your password. Add health check `/healthz`. No start-command override is needed.

Render documentation: https://render.com/docs/blueprint-spec and https://render.com/docs/docker

## Operational limits
- Free services can sleep; the first request can take longer. Retry after the service wakes. The Android client allows a 90-second resolve response.
- One instance, **one worker** only. Tokens and rate limits are in memory. Scaling/multiple workers require shared storage/rate limiting; do not increase worker count.
- 6 resolve attempts/minute globally, 2 parallel resolves, 2 parallel media streams; 32 live download capabilities. Each expires after 30 minutes. Restart/deploy/sleep can discard all capabilities; paste the original URL again.
- 10-minute known duration and 200 MB maximum file size. Streamed video is not stored on disk. If no Content-Length is provided, a stream exceeding the byte cap is aborted.
- API_KEY is required; missing/short keys disable resolution. Rotate it in Render and update the phone if disclosed. Anyone with the key can use this private server quota.
- URLs are canonicalized, tracking parameters removed, extractors restricted, media hosts allowlisted and public HTTPS addresses checked at each redirect. This is a small private service, not a fully hardened public proxy. Network-level outbound controls are recommended before any public multi-user deployment.
- No passwords or cookies are accepted. yt-dlp logs are captured rather than published; Uvicorn access logging is disabled to avoid logging capability URLs. The hosting provider may keep its own logs.
- If the platform refuses the server IP, requires login or changes its API, resolution may fail. There is no guarantee that a video working in this workspace will work on Render. Do not disable TLS or add cookies to work around it.

## Local development and testing
`python -m venv .venv` then install `requirements.txt` and `requirements-dev.txt`.
Set API_KEY locally to a randomly generated 32+ character value. Run `uvicorn app:app --host 127.0.0.1 --port 10000 --workers 1 --no-access-log`.
Run `python -m pytest -q`. Tests cover authentication, rights confirmation, URL/extractor boundaries, private destinations, expiry, quota, streaming/resume, redirect restrictions and upstream HTML. `29 passed` at delivery.
Docker image was built locally and its health endpoint smoke-tested. Full live Instagram resolution and proxy download completed (8,614,809-byte MP4, H.264 video + AAC audio, 60.14 seconds) from the managed workspace. APK build/Lint/signature checks passed; Android device testing and Render deployment verification remain separate.

## API
`GET /healthz`: public readiness probe, no secrets.
`POST /v1/resolve`: Bearer API_KEY, JSON `{ "url": "https://www.instagram.com/reel/SHORTCODE/", "rights_confirmed": true }`. Returns relative download path, MIME, filename and expiry.
`GET /v1/media/<capability>`: proxies the allowed media; supports a single `bytes=N-`/`bytes=N-M` Range. Capabilities are secrets valid for 30 minutes. No API key is added to the download URL.
