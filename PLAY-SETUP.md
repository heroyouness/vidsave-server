# Vidnaro 2.5.5 — Google Play internal-test candidate

Derived from the frozen, ad-free 2.5.4 backup. Package ma.vidsave.app;
versionCode 18, target/compile API 36, min API 29. No AdMob or advertising SDK.
This is a candidate for Internal testing, not a guarantee of store acceptance.
The renewed Play Protect finding associated with ad builds remains unresolved;
no Google malware appeal or independent scanner result is claimed here.

## Files and signing

Upload the signed .aab to Google Play Console. The .apk is a release test artifact,
not the format for a new Play app. AABs are not directly installable.
The upload certificate is supplied separately as a public PEM. A new legitimate
release upload key replaces the prior Android debug signing identity. It cannot
update the existing debug-signed 2.5.4 installation in place. Use a separate device
or Android profile for installation tests, and preserve existing files/settings.
Do not remove an existing installation without first preserving important data.

The encrypted private upload key and password are NOT in this source archive.
The owner must obtain and retain them securely before maintaining releases.
Play App Signing uses a separate Google-managed app-signing key by default.
The backend allowlist needs that APP-SIGNING certificate, not the upload PEM.
Never embed server secrets or service-account JSON in Android source or assets.

## Build from source

Java 17, Android SDK platform 36/build-tools 35, Gradle wrapper 8.11.1,
Android Gradle Plugin 8.10.1. Android Studio can install missing SDK packages.
Set ANDROID_HOME (or your own local.properties); do not reuse another machine's
local.properties. Use your own release PKCS12 key with alias vidnaro-upload.
Set environment VIDNARO_UPLOAD_KEYSTORE to its absolute path and
VIDNARO_UPLOAD_PASSWORD to its password, then run:

    ./gradlew testDebugUnitTest lintRelease assembleRelease bundleRelease
    ./tests/run.sh

Secrets belong in local environment/secret storage, never committed files.
Debug unit tests deliberately run on Robolectric API 35; API 36 device testing
and a real Google Play installation/integrity flow remain required.

## Required Console and server activation

1. Create Vidnaro in your existing Play Console account. Enroll in Play App
   Signing and create an Internal testing release with the supplied AAB. Complete
   the Play account's identity/device verification requirements when prompted.
2. In Play Console, open App integrity / Play Integrity API. Link your own
   Google Cloud project, enable Play Integrity API, and create a service account
   authorized to call token decoding for that linked project. Follow Google's
   current setup guide: https://developer.android.com/google/play/integrity/setup
   Never send its JSON private key through chat or include it in the APK.
3. Deploy the accompanying server update to your GitHub/Render service. Keep
   the existing API_KEY server-side for legacy private 2.5.4 clients. The new app
   never reads or transmits that key. Preserve the Render hostname used at build
   time, or change DOWNLOAD_SERVICE_URL and rebuild before distributing.
4. Add the Google service-account JSON through Render Secret Files; set
   GOOGLE_APPLICATION_CREDENTIALS=/etc/secrets/your-file-name.json (actual path).
   In Console > App signing, copy the APP-SIGNING certificate SHA-256 fingerprint.
   Set PLAY_ALLOWED_CERT_SHA256 to that fingerprint (hex; colons allowed).
   Set PLAY_MIN_VERSION_CODE=18. Server package is fixed to ma.vidsave.app.
   Retain a single uvicorn worker; challenge and ticket state are in memory.
5. Confirm /healthz returns public_service_configured:true. Configuration present
   does not prove IAM permissions or a real integrity verdict; next test is needed.
6. Add your Google account as an internal tester, accept the opt-in, and install
   FROM GOOGLE PLAY. Check permitted social downloads, expired/replayed tokens,
   notifications, browser, file selection, local player and RTL/languages on real
   API 36 devices. A sideloaded APK/debug installation is not expected to pass
   PLAY_RECOGNIZED + LICENSED verification. No bypass is provided.
7. Host the supplied privacy.html and terms.html on separate PUBLIC HTTPS pages.
   The current artifact-download site is owner-private and is NOT a valid public
   Play privacy-policy URL. Do not make source/key downloads public to fix this.
8. Complete listing screenshots, content rating, target audience, app access,
   Data safety and foreground-service declarations. Declare no advertising for
   this build. Review data flows: submitted video URLs, source metadata, IP/network
   data, Google app/device/licensing integrity data, support email, and any provider
   retention. Do not tick 'no data collected' without assessing these flows and
   Google's definitions. Explain user-started dataSync transfers and provide the
   required demonstration if Console asks. No social login/password is needed.
9. Internal testing does not authorize production automatically. Follow the
   testing/review prerequisites shown for YOUR account (new personal accounts may
   need a closed test before production access). Publish only after the real
   download flow and Console requirements pass.

## Security and operation

The Render URL is an endpoint, not a secret. It is absent from customer settings
but can be extracted from an APK or network traffic. Authentication uses random,
one-use, 120-second server challenges and Google Play Integrity proofs. The
server checks nonce, package, timestamp, Play recognition/licensing, signing
certificate, minimum version and device-integrity verdict. Proofs are consumed
once, even on failure. The original private /v1/resolve keeps API-key validation.
Opaque video tickets still expire in 30 minutes. URLs are never used as nonces.

Integrity is abuse prevention, not user identity, a malware verdict, or a promise
that protected/licensed devices cannot be abused. A single small Render instance
has strict shared limits (30 challenges/min, 6 extracts/min, 2 concurrent extracts
and streams); monitor capacity before opening to many customers. Requests can
still fail or be rate limited. Restart loses temporary challenges/tickets. There
is no persistent account system, purchase, ads, or analytics SDK in this build.

Source policies now describe the publisher-operated service and verification.
Keep them accurate if hosting, SDKs, logs, retention, or features change. Source
platform rules and creator authorization still apply; no YouTube downloading,
DRM bypass, or private/login-only extraction is added.
