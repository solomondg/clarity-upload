# If Dexcom changes the upload protocol: recapture procedure

When this breaks (Clarity stops showing new data, or `clarity-upload upload` gets
a new 4xx/5xx or a signature/timestamp/key-id error):

1. Check Juggluco first. Its `Common/src/main/cpp/net/clarity/` tree is the
   public reference this project follows. Look at recent commits, issues
   (#504 was the Clarity upload thread) and a newer Juggluco APK (11.5.6 was
   the source of `assets/liblibre_receiver_skb.so`; 12.x merged or moved the
   provider, check the APK's `lib/arm64-v8a/` for `jg_clarity_abi` or newer
   symbol names). If someone already updated it, port the changes.
2. If not, capture the current G7 app doing an upload.

## What is where

The documentation in xDrip+ / DiaBLE / Juggluco covers the G7 **BLE sensor**
protocol (J-PAKE, GATT opcodes, backfill) and the Dexcom Share **read** API
(ShareWebServices). It does not cover the G7 app's Clarity upload path:
SignedMessage envelopes, GCS discovery, mTLS certificate enrolment, session
keys, or `bulkData/v1/patient/postBulkData`. xDrip+ itself says it cannot
upload to Clarity. That cloud protocol is what we had to recapture from the app.

You do not need a sensor to learn most of the protocol. Login, OAuth,
`gcs/listOfUrls`, certificate enrolment and the session bootstrap happen
without readings. A live G7 sensor (or a receiver's data) is only the easy way
to make the app produce one real bulk upload whose payload you can copy. The
G7 APK's `assets/DataPost.json`, `GlucoseRecord.json` and
`BulkDataSensorSession.json`-style files already give the record templates.

## Capture setup

Use a spare Android phone if possible. G7 2.11.2 is minSdk 31 so even the
Pixel 3 can install it, but pairing it to the live sensor takes the BLE link
from xDrip. An Android emulator (API 33+, Google APIs image) is fine for
everything except the sensor upload; BLE pass-through on an emulator is a pain.

On the device:

- Install the current official G7 APK (APKMirror/APKPure xapk: base APK plus
  `config.arm64_v8a.apk`; install both).
- Point WiFi at a proxy (mitmproxy on firebar). Android 7+ ignores user CAs, so
  put the mitmproxy CA in the system store (rooted emulator or Magisk) or patch
  the APK's network security config (`apk-mitm`). If the app pins, use a Frida
  script to bypass pinning.
- Install `frida-server` (matching the device ABI) or run frida on a rooted
  emulator / debuggable APK.

In mitmproxy watch for:

- `global.dexcom.com/identity/connect/authorize`, `accounts-api.dexcom.com/connect/token`
- `gcs2.dexcom.com/gcs/listOfUrls`
- the `CLM_PROXY` host `.../Certificate/UserCert`
- `<gateway>/security/v1/patient/updateSessionKeys`
- `<gateway>/bulkData/v1/patient/postBulkData`

The SignedMessage header is clear base64url JSON in the body, so the endpoint
and header field names/values are visible even before decryption. Record the
headers too: `Authorization`, `X-Account-Id`, `X-Software-Id`, `X-Trace-Id`,
`X-Security-Schema`.

## Get keys and plaintext with Frida

The envelope bodies are AES-256-CBC with keys picked from a key table in the
app and session keys returned by `updateSessionKeys`. Rather than finding the
table statically, log what the app passes to crypto:

- Java: `javax.crypto.Cipher.doFinal` (key and IV via `Cipher.init` or the
  `SecretKeySpec`), `javax.crypto.Mac.doFinal`, `SecretKeySpec` constructors.
- Native (the app links BoringSSL): `EVP_EncryptInit_ex` / `EVP_DecryptInit_ex`,
  `EVP_CipherUpdate`, `EVP_CipherFinal_ex`, `HMAC_Init_ex`/`HMAC_Update`/`HMAC_Final`
  or `EVP_DigestSign*`. Log key bytes, IV and the input/output buffers.
- For session keys: log what comes out of the app's unwrap/decrypt routine and
  goes into the next AES/HMAC call. You do not need to understand the unwrap
  routine itself. If you want to redo our `provider.py`, hook the function that
  takes the response header's IV and the 32-byte `EncKey`/`SigKey` ciphertext.
- If you need the app's mTLS identity, dump the certificate and private key
  from app data/prefs, or capture and decrypt the `Certificate/UserCert`
  response.
- Endpoint paths are assembled at runtime by string decryptors in the
  `com.dexcom.sdkutils.ly` classes (`C0310`, `C0541`, `C0392`, …). Frida can
  call those methods directly, or just read the URLs off the wire.

Trigger one fresh login and one upload with a sensor (or receiver data). Save
the full request/response pairs for each step above, especially one
`postBulkData` request and its response.

## Updating the project

- `provider.py` reads the key table and decode table from
  `assets/liblibre_receiver_skb.so` (`jg_clarity_abi`). A new app version may
  use new key ids/keys. Easiest: get the new `QEK_*/REK_*/HSK_*` key bytes from
  Frida, replace the table (or rebuild the provider library), and put the
  unwrap output/table in if it changed. If only keys changed, the existing
  Unicorn unwrap routine still works.
- If the header schema, key ids, signing/encryption order, endpoint paths,
  certificate fields, OAuth client id/secret/scopes, or `AppVersion` /
  `AppNumber` (`SW12299`) change, update `clarity_upload.py` (see
  `APPROACH.md` §7 for each piece and the current values).
- If the DataPost/records change, compare the new captured payload with
  `make_post` in `clarity_upload.py` and the APK assets.

## Test without touching a real Clarity record

Make a throwaway Dexcom account. The recipe that worked on 2026-12-17:

- `mail.tm` API: get a domain, create an account, poll `/messages` for the
  6-digit code.
- Playwright + `/usr/bin/google-chrome-stable`, headful, launch with
  `ignore_default_args=['--enable-automation']` and
  `--disable-blink-features=AutomationControlled`. Headless got its reCAPTCHA
  token rejected (HTTP 400 from `accounts-api.dexcom.com/v1/verification/start`).
- Signup at `signup.dexcom.com`: create account → US / English → ZIP → email
  code → name/DOB → diagnosis (Type 1, year, insulin) → password → Continue.
- Login: Keycloak shows a "Create passkey" required action; click **Not now**
  (`#notNowButton`). The OAuth code/id_token fragment is in the
  `Location` header of the response that redirects to
  `dexcomg7://uam_redirect_uri`, not in the request URL.
- Point the CLI at it with `clarity-upload login` (`--paste` fallback), then
  `clarity-upload upload --batches 1`, then check clarity.dexcom.com (Overview
  should show data and a day count). Back up and wipe
  `~/.config/clarity-upload/` before returning to the real account.

Quick checks when only something small broke: `clarity-upload selftest`
(offline crypto and DataPost), `clarity-upload status` (endpoints, token
expiry, mTLS valid), and try `clarity-upload upload --batches 1`.
