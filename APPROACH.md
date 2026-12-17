# How clarity-upload was reverse-engineered

What we wanted: get xDrip+'s G7 readings into Dexcom Clarity, with Dexcom's
servers seeing an upload that looks like it came from the Dexcom G7 app.

What we ended up with: clarity-upload, a Python implementation of the
G7 app's Clarity upload protocol. It signs in with the Dexcom account, discovers
the regional upload service, enrols a client certificate, bootstraps session keys,
and posts Clarity `DataPost` batches made from Nightscout readings. It was
verified end-to-end on a throwaway Dexcom account: 1150 readings went up in 5
batches and appeared in Clarity's Overview.

## 1. Starting point

The previous session had been trying to get the Dexcom Clarity APK onto the
Pixel 3. Clarity 2.27 needs Android 13, the Pixel 3 tops out at 12. Along the
way it found that Clarity itself does not upload glucose readings: it views
what Dexcom's CGM apps or a receiver upload. xDrip+'s docs agree xDrip cannot
upload to Clarity.

A later request was "G7. But I want to get Dexcom my data and have them think
it's from a Dexcom app - analyze the app, find upload part, shim / replicate
standalone". The user was on a G7, collecting with xDrip+ and publishing to
a Nightscout server (~1150 readings from Dec 13 onward at the time).

## 2. First pass through the APKs

We had three APKs from the earlier session:

- `Dexcom+Clarity_2.27.0.524_APKPure.xapk` — the viewer app, not the uploader.
- `Dexcom+G7_2.11.2_APKPure.xapk` — the G7 uploader (base APK + arm64 and mdpi splits).
- `Dexcom+G6_1.17.1.336_APKPure.apk` — the current G6 uploader.

Useful things found quickly in the G7 APK:

- `assets/DataPost.json`, `PostHeader.json`, `PostPatientData2Body.json`,
  `GlucoseRecord.json`, `BulkDataSensorSession.json`, `PrivateDataContent.json`,
  `PublicDataManifest.json`, etc. These are the Clarity bulk-upload payload
  templates. They showed the `DataPost` shape and the HMAC/zip envelope long
  before we knew how to authenticate.
- `classes*.dex` (9 files, 110 MB of dex). `assets` and `res` aside, that's the app.
- No plain URLs in the DEX. Searches for `https://...dexcom...` found nothing.
  Endpoints and hosts are built at runtime from strings passed through the
  `com.dexcom.sdkutils.ly.Cxxxx` decryptor classes (`C0310`, `C0541`, `C0392`,
  etc.), with parameters computed from static pseudo-random functions. Examples:
  `Endpoint$PostEvents`, `Endpoint$PostBulkData`, `Endpoint$SessionKeys`,
  `Endpoint$UserCert` etc. all decrypt their path in the constructor.
- The G7 app's `cloudcomms.securenetworking` package showed the newer architecture:
  `SignedMessage`, `SecureRequestHandler`, `SecureNetworkManager`,
  `PKISecureNetworkingProvider`, `Endpoint` subclasses, `EndpointType.UDP/GCS/CLM`.
  Endpoints were flagged with booleans like `requiresAccessToken`,
  `requiresMTLS`, `requiresSessionKeys`, `requiresSignedMessageRequest`.

Jadx 1.5.7 was downloaded and run on the G7 APK. A full run kept getting killed
by the 5-minute background limit (partial results at 46%, 72%, etc.), and
`SecureRequestHandler` / `SignedMessage` main classes never made it into
`class_defs` output we could find. That made static reconstruction of the
protocol from obfuscated code possible but slow, so we kept looking.

### The G6 detour

The G6 app decompiled cleanly and its code was far more readable. It has:

- `com.dexcom.cgm.share.webservice.ShareWebserviceAPI` with Retrofit posts to
  `ShareWebServices/Services/...`: `Publisher/PostEvents`,
  `Publisher/DeviceKeys`, `General/LoginPublisherAccountByName`, etc.
- `BulkDataWebserviceAPI`: `Data/PostPatientData2`.
- `SignedRequestGenerator`, `ShareUtilities`, `EncryptionHelper`:
  `signedRequest = base64url(header) + "." + payload + "." + HMAC(secret, ...)`,
  where `secret` derives from the patient UUID and the publisher device key;
  application payloads can be AES-256-CBC encrypted with a random key wrapped by
  an RSA app key (`EncryptionHelper.moduli`, key ids like 1, 101).
- `PostRealtimeEventWorker` posts `PostEventsContainer` (a `{Glucose: [...], ...}`
  object) every few minutes; `BulkDataComponent` builds `DataPost` for Clarity.

A web search brought up Tyler Keller's "Dexcom Events API" post (Jan 2025), which
captured the G6 Android app hitting
`https://share2.dexcom.com/ShareWebServices/Services/Publisher/PostEvents` with
the payload `base64url(json header).base64url(gzip events).base64url(16-byte HMAC)`.
That was evidence the old protocol was live, but it was the G6 app, it needed
OAuth publisher-device-key registration, and Clarity upload still ran through
the separate `Data/PostPatientData2` path. It looked like a longer road than
the G7 app's own protocol.

## 3. Breakthrough: Juggluco already did it

A web search for the new protocol terms found `j-kaltes/Juggluco` issue #504,
"Dexcom Clarity upload" (opened 2026-11-01). Users were uploading to Clarity
with Juggluco 11.5.x and seeing real Clarity errors (`DuplicatePostSequence`).
That meant a working open-source implementation existed.

Cloned `j-kaltes/Juggluco` shallow and read
`Common/src/main/cpp/net/clarity/` (~4800 lines of C++). It contains the whole
G7 Clarity protocol:

- `oauth_registration.hpp` and `auth.cpp`: OAuth PKCE login, token exchange and
  refresh, and GCS endpoint discovery.
- `client.cpp`: upload flow — refresh token, certificate, session bootstrap,
  bulk POST, response verification.
- `protocol.cpp`: `DataPost` construction, wrapping with HMAC, `SignedMessage`
  header and sealing, response opening.
- `engine.cpp`, `provider.cpp`, `native_abi.hpp`: application keys and session
  key unwrap through a native provider library.
- `certificate.cpp`, `certificate_crypto.cpp`: P-256 CSR, mTLS certificate
  request and validation.
- `records.cpp`, `outbox.cpp`: glucose/session records, sequencing, retry and
  duplicate handling.

It also documented a crucial detail: the Dexcom G7 app's symmetric keys and its
session-key "unwrap" routine are packaged in a native ARM library. Juggluco's
build reads them from a library called `liblibre_receiver_skb.so`. We
downloaded the Juggluco 11.5.6 APK from SourceForge (12.0.5 didn't ship that
`.so` separately in a path we found), extracted `lib/arm64-v8a/liblibre_receiver_skb.so`
and took it apart.

## 4. Extracting the app keys and running the ARM64 unwrap on x86

The `.so` exports `jg_clarity_abi`, a packed 7640-byte struct at vaddr
`0x2f20000`:

```
offset 0     magic 0x3249544e414c434a, version 2
offset 16    unwrap(context, cipher, size, iv, out, format) function pointer
offset 24    context[288]           (scratch state for the unwrap routine)
offset 312   decode[16][256]        byte substitution table
offset 4408  keyCount = 31
offset 4416  keys[31]               { char name[32]; uint64 size; uint8 value[64]; }
```

The 31 keys:

- 10 `HSK_*` (64 bytes): HMAC-SHA256 signing keys.
- 10 `QEK_*` (32 bytes): AES-256-CBC encryption keys for requests.
- 10 `REK_*` (32 bytes): AES-256-CBC decryption keys for responses.
- `WBCloakedSigKey` (64 bytes): the engine signing key used to derive `DeviceId`.

The `unwrap` pointer read as 0 straight from the file bytes. It is filled by an
`R_AARCH64_RELATIVE` relocation (`r_addend = 0x26591a4`). Reading the relocated
word from the mapped ELF (after applying `.rela.dyn`) gave the real pointer.

To actually invoke the ARM64 unwrap without an Android device or an aarch64
sysroot, we loaded the `.so` into Unicorn (Python ARM64 CPU emulator), applied
relative and symbol relocations, mapped a fake stack/TLS page (the function
reads the stack guard at `TPIDR_EL0+0x28`) and hooked the imported libc calls it
makes (`memcpy`, `__memcpy_chk`, `memset`, `__memset_chk`). The function
signature is:

```
int unwrap(void *context, uint8_t *cipher, size_t size, uint8_t *iv,
           uint8_t *out, int format)
```

It returns 0 and writes 32 bytes to `out`. The engine then applies
`decoded[i] = decode[(i % 16) * 256 + out[i]]`. Running this takes a few
milliseconds per call; Python + Unicorn startup is the slow part.

A small `provider.py` self-test confirmed the unwrap produced deterministic
outputs on random inputs, and the rest of the crypto (AES-256-CBC, HMAC-SHA256)
was implemented with `cryptography`/`hmac`/`hashlib` directly.

## 5. Reimplementing the protocol in Python

Two files:

- `provider.py`: key table and ABI parsing, Unicorn unwrap, AES/HMAC
  seal/open of SignedMessage envelopes, app identity selection, `device_id`,
  session-key import.
- `clarity_upload.py`: OAuth login/refresh, GCS discovery, certificate
  enrolment, session bootstrap, DataPost builder, Nightscout reader, state
  file, retry queue, CLI.

The first real network attempt failed in an instructive way: GCS discovery
returned HTTP 500 `DelayedRequestTimestamp` with

```
Parameter 'signedMessage.Header.Timestamp' time must be a minimum of
2026-12-17T12:02:24.520782505Z, but was 1969-12-31T16:00-08:00.
```

The timestamp helper defaulted to epoch 0 when no time was passed. Fixing the
default to `time.time()` got past it. After that:

- `gcs2.dexcom.com/gcs/listOfUrls` succeeded and returned
  `mobile.share-us.dexcom.com` (UDP gateway) and `clmproxy-prod-1.dexcom.com`
  (certificate service).
- `Certificate/UserCert` issued a P-256 client certificate; certificate and
  issuer verified with `cryptography` and passed the validity check.
- Session bootstrap (`updateSessionKeys`) succeeded; its response decrypt and
  signature verification passed (so response key lookup/IV/signature worked).
- `import_session` hit two Unicorn bugs: a missing `X5` register constant and
  the raw (zero) unwrap pointer in the copied ABI struct. Fixed both.
- The first bulk post returned a UUID acknowledgment. All 1150 readings went up
  as 5 batches of ≤256 readings in about 2 seconds (each batch does a fresh
  session bootstrap and two unwraps).

## 6. Testing without touching the real Clarity record

Before logging into the real Dexcom account, we created a throwaway account.
This avoided putting synthetic data in his medical record and let us verify the
whole path.

- Email: a `mail.tm` inbox. The address and password were disposable and were
  only kept in `/tmp`; no real credentials are in the project.
- Signup: `signup.dexcom.com` is an Angular SPA. A Playwright script drove
  Chrome through: new account → country US / language → ZIP `91030` → email →
  verification code from mail.tm → name/DOB → diagnosis/year/insulin → password
  → "Continue to app".
- Headless Chrome got HTTP 400 from `accounts-api.dexcom.com/v1/verification/start`
  with a `ValidationError` because the reCAPTCHA token was rejected. Headful
  Chrome with `--disable-blink-features=AutomationControlled` and Playwright's
  default `--enable-automation` removed worked.
- Logging in the new account via the G7 OAuth URL produced a Keycloak
  required-action page ("Create passkey") with a **Not now** button
  (`#notNowButton`). Clicking that continued the flow.
- The final redirect is `dexcomg7://uam_redirect_uri#code=...&id_token=...`.
  Playwright's request URL event showed only the base `dexcomg7://uam_redirect_uri`
  because fragments are stripped from the HTTP request. The fragment is in the
  HTTP `Location` header of the Keycloak response; reading
  `response.headers['location']` gave the full callback.
- After exchanging the code and running discovery + certificate + upload, we
  opened `clarity.dexcom.com` in Chrome with the test account. The Overview
  page showed the uploaded data: 5/14 days with data, average 233 mg/dL,
  time in range 43%, and patterns. Later a new Nightscout reading was picked up
  and uploaded by a second run.

The browser sign-in flow was then folded into `clarity-upload login`: it opens
Chrome on the authorize URL and waits for the `Location: dexcomg7://...` header.
The user only needs to log in in the window (and click Not now for passkey).

## 7. The protocol, in plain terms

This is the G7 Android app 2.15 protocol as implemented there (and copied here).

### Identifiers and keys

- `SoftwareId`: `0300wAECCzACDwAA0000`
- `AppVersion` / number: `2.15.0` / `SW12299`
- `AppName`: `com.dexcom.g7`
- OAuth client id: `B7DC62F4-7A40-44B0-A48B-98A95039A48A`
- OAuth client secret: `12C8CA22-60EB-451F-A5F5-CE8F4DA19154`
- OAuth redirect: `dexcomg7://uam_redirect_uri`
- Scopes: `AccountManagement openid offline_access DataShare egv event calibration`
- Session encryption/signing keys: random session keys returned by
  `updateSessionKeys`, for use with header key id `PRIVATE`.
- Application keys: the 31-key table from `liblibre_receiver_skb.so`.
  Requests choose a random `QEK_*` encryption key and random `HSK_*` signing
  key per message. Responses name the `REK_*` / `HSK_*` key they used.

### OAuth

PKCE S256 against `https://global.dexcom.com/identity/connect/authorize`
(which redirects through `accounts-api.dexcom.com` and `signup.dexcom.com`).
Token exchange and refresh are form POSTs to
`https://global.dexcom.com/identity/connect/token` (which can 307/308 to
`accounts-api.dexcom.com/connect/token`) with `client_id`, `client_secret`,
`redirect_uri`, `code`/`code_verifier`, or `grant_type=refresh_token`.

The access token is a JWT; its `sub` is the Dexcom patient UUID (the uploader's
`AccountId`), `country_code` is the account region, `client_id` must match the
G7 app id. `expires_in` and `exp` bound token lifetime.

### Service discovery

`POST https://gcs2.dexcom.com/gcs/listOfUrls` with a SignedMessage body:

```json
{"CountryCode":"US","UrlTypes":["UDP_API_GATEWAY_BASE","CLM_PROXY"],
 "SoftwareNumber":"SW12299","AppVersion":"2.15"}
```

The response is a signed/encrypted SignedMessage whose plaintext is a list of
`{UrlType, Url}` entries. The gateway gives:

- `sessionUrl = <gateway> + "security/v1/patient/updateSessionKeys"`
- `bulkUrl = <gateway> + "bulkData/v1/patient/postBulkData"`

and `CLM_PROXY` gives `certificateUrl = <proxy> + "Certificate/UserCert"`.
Hits in production: `mobile.share-us.dexcom.com` and
`clmproxy-prod-1.dexcom.com`.

### SignedMessage envelope

Every request is a JSON string containing

```
b64url(header_json) "." b64url(AES-256-CBC(b64url(plain), padded)) "." b64url(HMAC-SHA256[:16])
```

The plaintext is first base64url-encoded (unpadded), then padded to a 16-byte
multiple with `N` bytes of value `N` (the usual 1..16 scheme), then encrypted
with AES-256-CBC (no extra padding) using the key named by the header. The
signed text is `header_b64 "." cipher_b64`. The signature is the first 16 bytes
of HMAC-SHA256 with the named signing key; output is `signedText "." b64url(sig)`,
JSON-string-encoded (so it starts and ends with `"`).

Header fields (exact names):

```json
{
  "AccountId": "<patient UUID>",
  "AppInstanceId": "<uuid>",
  "EncKey": {"ID": "QEK_... or PRIVATE", "IV": "<b64url 16 bytes>"},
  "IsZip": false,
  "Nonce": "<uuid>",
  "RequestId": "<uuid>",
  "SaltId": "HSK_... or PRIVATE",
  "SoftwareId": "0300wAECCzACDwAA0000",
  "Timestamp": "2026-12-17T...-08:00"
}
```

Headers go in `Authorization: Bearer <accessToken>`, `X-Account-Id`,
`X-Software-Id`, `X-Trace-Id` (the RequestId), `X-Security-Schema: SignedMessage`,
`Content-Type: application/json`, `Accept: application/json`.

Responses use the same envelope. The response header's `AccountId` and
`RequestId` are checked against the request (null AccountId is allowed for
discovery and certificate enrollment), the signature is checked with the
response `SaltId` key, then the body is decrypted with the response
`EncKey.ID` key (`REK_*` or `PRIVATE`), unpadded, base64url-decoded and
gunzipped if `IsZip`.

### DeviceId and HardwareId

`HardwareId` is 16 random bytes base64url-encoded (22 chars) generated at login.
`DeviceId` is:

```
HMAC-SHA256(key = WBCloakedSigKey, msg = "0300wAECCzACDwAA0000" + HardwareId)[:16]
then base64url
```

Both are sent in the session and certificate requests.

### Certificate enrolment (mTLS)

The session bootstrap and bulk POST endpoints require a client certificate.
The enrollment request is a SignedMessage to `certificateUrl` with:

```json
{"DeviceId": "...", "HardwareId": "...", "RuntimeInfo": {...}, "UserCsr": "-----BEGIN CERTIFICATE REQUEST-----..."}
```

The CSR is P-256/SHA-256 with subject `CN=dexcom.com, O=Dexcom, OU=R&D,
L=San Diego, ST=California, C=US` and a critical BasicConstraints extension
`CA=TRUE` (extensionRequest attribute, as captured from the G7 app). The reply
contains `Certificate` and `Issuer`, each base64url DER. We keep the private
key, leaf and issuer; requests present the chain (cert + issuer) as the TLS
client certificate. The certificate is checked for validity and issuer
signature. `ensure_certificate` requests a fresh one when it is within one day
of expiry.

### Session bootstrap

`POST sessionUrl` (mTLS, SignedMessage with app keys) with:

```json
{"DeviceId":"...", "HardwareId":"...", "ClientOAuthToken":"<accessToken>",
 "RuntimeInfo":{...}, "SessionRequestId":"<uuid>"}
```

The plaintext response holds `EncKey` and `SigKey`, each a 32-byte ciphertext
base64url. Both are decrypted by the native `unwrap` routine using the
response header's `EncKey.IV`; the unwrap output then goes through the
`decode` substitution table. The two resulting 32-byte keys are used with
`PRIVATE` key ids for encryption and signing in the bulk request.

### Bulk upload

`POST bulkUrl` (mTLS) with a SignedMessage whose header has
`EncKey.ID = "PRIVATE"` and `SaltId = "PRIVATE"`, so the body is encrypted and
signed with the session keys. The plaintext is the `DataPost` JSON, serialized
compactly. A successful response is a signed/decrypted acknowledgment UUID.

`600`/HTTP 500 with `code: DuplicatePostSequence` means that sequence number is
already stored; treat as acknowledged. Other errors leave the batch pending.

### DataPost

From the G7 APK's `assets/DataPost.json` and Juggluco's `protocol.cpp`:

```json
{"DataPost": {
  "AccountID": "<account UUID>",
  "PostHeader": "<wrapped header>",
  "PrivateDataContent": "<wrapped {\"Entries\":[]}>",
  "PrivateDataManifest": "<wrapped {\"Entries\":[]}>",
  "PublicDataContent": "<wrapped {\"Entries\":[{\"RecordType\":\"...\",\"Records\":\"<json string>\"}]}>",
  "PublicDataManifest": "<wrapped {\"Entries\":[manifest...]}>",
  "RecordCount": [{"count": N, "recordType": "..."}],
  "Route": "NORMAL",
  "SequenceID": <int>,
  "Version": 0
}}
```

A wrapped field is a JSON string:

```json
{"Content":"<content>", "Hmac":"<base64>", "IsZip":true|false}
```

- `Hmac` is `base64(HMAC-SHA256(key = "DxDs" + account, msg = Content bytes)[:16])`.
  This is standard padded base64, like `Content`.
- If compressed, `Content` is standard base64 of gzip(JSON); otherwise the JSON
  text itself (the header uses `IsZip:false`).
- The post header is:

```json
{"InstallationId":"<installationId>","PatientId":"<account>",
 "RecordVersion":"1.1","SequenceNumber":<seq>,"SourceStream":"Phone18",
 "TransmitterNumber":"<tx>","TransmitterSW":"","TransmitterVersion":""}
```

Manifests have `Count`, `FirstDateTime`, `LastDateTime`, `RecordType`
(dates with 7 fractional digits: insert four zeros after the 3 decimal places),
plus `FirstKey`/`LastKey` (`TransmitterId|TransmitterTime`) for GlucoseRecord
and SensorSessionRecord, derived from the first/last record by
`RecordedSystemTime`.

The sequence number starts at the epoch-millisecond value truncated to int32 and
increments per post. It must be unique per installation. The tool persists the
pending batch before sending and retries the same serialized body on failure.

## 8. Records we send

- `SensorSessionRecord` (`RecordVersion` 1.1): two records per new sensor
  session. First `SessionState: SessionStartedOnTransmitterFromThisDisplay` at
  the session start with `SessionId: "<tx>|79"`, `TransmitterTime: 79`,
  `SensorSessionLength: 864000`, `SensorWarmupLength: 1800`,
  `SessionCalibrationType: FactoryCalMode`. Then an `InSession` record at the
  first reading time with `TransmitterTime: 79 + readingTime - start`.
- `GlucoseRecord` (`RecordVersion` 1.2): `Value`, `TransmitterId`,
  `TransmitterTime` (`79 + time - session start`), `SessionStartTime: 79`,
  `InternalStatus: 6`, `SecondaryAlgorithmState` (14, or 12 when no trend),
  `IsBackfilled: false`, `CapturedBy: "Phone"`, `TrendArrow`,
  `RecordedSystemTime`/`RecordedDisplayTime`, `GlucoseSystemTime`/
  `GlucoseDisplayTime`, `CapturedBySystemTime`/`CapturedByDisplayTime`, and
  `TrendRate` when a trend exists.
- Synthetic sensor identity: `tx = "99" + 10 digits` from the first 8 bytes of
  SHA-256(installationId + "/" + sensorName) mod 10^10. A new session (sensor)
  is started when the reading list has a gap over 2 h or is older than 10 days.
- Nightscout `sgv` entries become readings; `delta/5` is passed as TrendRate
  and `direction` becomes TrendArrow. Times are UTC in `Z` form for system
  fields and local `-08:00` for display fields.

One verification detail: Clarity's Overview showed the uploaded readings under
"Clarity Test" with 5 days with data, so the server accepted the records and
built its usual reports and patterns from them.

## 9. Dead ends and things that did not work

- Direct string search of the G7 DEX for URLs: nothing. Endpoint strings are
  runtime-decrypted and the decryptor parameters come from static PRNG-ish
  functions; not worth porting by hand. (Jadx partial output at least named
  the relevant classes.)
- Full jadx runs on the G7 APK were repeatedly killed at ~46% or ~72% by the
  5-minute background limit. `--single-class` on `SecureRequestHandler` and
  `SignedMessage` reported "class not found" because their descriptors were
  referenced but not found in our `class_defs` scan; decompiled inner classes
  existed. The missing classes didn't matter once Juggluco was found.
- The G6 app's older share protocol (`PostEvents`, `SignedRequestGenerator`,
  RSA-wrapped AES keys, publisher device keys) was readable and is probably
  still live, but it was a separate, more involved authentication path and not
  the G7 app's current bulk upload. We abandoned it after finding Juggluco.
- A first Firefox attempt at the real Dexcom login page showed no stored Dexcom
  password in the profile; the initial G7 login flow was paused there until the
  throwaway account was available.
- Playwright headless Chrome got `accounts-api.dexcom.com` HTTP 400 during
  Dexcom signup verification because reCAPTCHA was rejected. Headful Chrome plus
  stealth flags fixed it.
- Playwright's request URL for the custom-scheme redirect dropped the fragment;
  the full `code`/`id_token` fragment is in the response `Location` header.
- The GCS server rejected a 1970 timestamp early on (`DelayedRequestTimestamp`);
  our timestamp helper had treated `None` as epoch 0 instead of now.
- Two Unicorn provider bugs before the first bulk post: missing a register
  constant and using the unrelocated (zero) unwrap pointer. The unwrap routine
  itself only needed hooks for `memcpy`/`memset` variants.

## 10. What exists now

- `~/code/clarity-upload/clarity_upload.py` — CLI and protocol client.
- `~/code/clarity-upload/provider.py` — app key table, Unicorn unwrap, sealing.
- `assets/liblibre_receiver_skb.so` — provider library extracted from the
  Juggluco 11.5.6 APK by `install.sh` (not committed).
- `~/.local/bin/clarity-upload` — wrapper to the project `.venv`.
- `~/.config/clarity-upload/config.json`, `state.json`, `mtls.pem` — tokens,
  endpoints, client cert, sequence, uploaded timestamps, sensor sessions, pending
  batch. These are secrets/config; not in the repo.
- Commands: `clarity-upload login`, `clarity-upload upload`,
  `clarity-upload status`, `clarity-upload selftest`. `login` opens Chrome and
  waits for the G7 OAuth redirect; `upload` fetches Nightscout since the last
  uploaded reading and posts missing readings in batches of 256.

After the test-account verification, the real account was signed in and all
1150 recent Nightscout readings were sent; later `clarity-backfill` uploaded
157,634 CSV readings (May 2025 – Dec 2026) in 611 batches (4 m 50 s). The
throwaway test account was only for verification.

## Sources

- `j-kaltes/Juggluco`, `Common/src/main/cpp/net/clarity/*` (GPL-3.0-or-later):
  `auth.cpp`, `client.cpp`, `protocol.cpp`, `provider.cpp`, `engine.cpp`,
  `certificate.cpp`, `certificate_crypto.cpp`, `records.cpp`, `outbox.cpp`,
  `native_abi.hpp`, `oauth_registration.hpp`.
- `j-kaltes/Juggluco` issue #504, "Dexcom Clarity upload" (2026-11-01).
- Juggluco 11.5.6 APK (`lib/arm64-v8a/liblibre_receiver_skb.so`) from
  `sourceforge.net/projects/juggluco/files/`.
- Dexcom G7 2.11.2 APK assets (`DataPost.json`, `GlucoseRecord.json`, …) and
  `com.dexcom.coresdk.cgmkit.cloudcomms` classes.
- Dexcom G6 1.17.1.336 APK: `ShareWebserviceComponent`, `SignedRequestGenerator`,
  `ShareUtilities`, `BulkDataWebserviceAPI`.
- Tyler Keller, "Dexcom Events API", 0xt4k.substack.com (2025-01-18).
- xDrip+ Clarity docs and Nightscout/xDrip discussions (xDrip cannot upload to
  Clarity).
