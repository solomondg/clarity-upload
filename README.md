# clarity-upload

Upload xDrip+ readings to Dexcom Clarity as if they came from the Dexcom G7 Android app.

It is a standalone Python implementation of the G7 app's Clarity upload protocol:
OAuth PKCE sign-in, service discovery, SignedMessage envelopes, an mTLS client
certificate, session-key exchange, and Clarity `DataPost` batches containing
`SensorSessionRecord` and `GlucoseRecord` entries.

- Works without the Dexcom app or a receiver (xDrip+ can collect the sensor,
  this tool gets the readings into Clarity).
- Backfills long histories: tested with 157,634 readings (May 2025 – Dec 2026)
  uploaded in 611 batches in about 5 minutes, all accepted by Clarity.
- Verified end-to-end against a throwaway Dexcom account and a real account.

Unofficial and reverse-engineered. Not affiliated with Dexcom. The upload
endpoints are Dexcom's private app API and may change when Dexcom updates the
G7 app.

## Requirements

- Python 3.10+ (Linux/macOS tested; Windows should work through WSL but is untested)
- Install needs `curl` and Python 3.10+. For `clarity-upload login`: Google Chrome or Chromium (the login window is
  driven with Playwright; `--paste` works without a browser if needed)
- Optional for `clarity-upload upload`: a Nightscout server
- For `clarity-backfill`: an xDrip+ CSV export

## Install

```bash
git clone <repo-url> clarity-upload
cd clarity-upload
./install.sh
```

`install.sh` creates `.venv/` in the repo, installs the dependencies from
`requirements.txt`, downloads the public Juggluco 11.5.6 APK (~34 MB) and extracts
its Clarity provider library into `assets/` (verified by SHA-256), and symlinks
`clarity-upload` and `clarity-backfill` into `~/.local/bin`. Make sure
`~/.local/bin` is on your `PATH`. Set `JUGGLUCO_APK=/path/to/Juggluco-11.5.6.apk`
to skip the download.

Manual install:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
# then run ./.venv/bin/python clarity_upload.py ...  or use the two wrapper scripts
```

## Quick start

```bash
clarity-upload login
```

Opens a Chrome window on Dexcom's sign-in page. Sign in with the Dexcom account
that owns the G7 data (the same one the Clarity website uses). If a "Create
passkey" prompt appears, click **Not now**. Finish any email/SMS code and leave
the window open; the script catches the `dexcomg7://uam_redirect_uri` redirect,
exchanges the code, discovers the regional Clarity service, enrols a P-256
mTLS client certificate, and saves everything to `~/.config/clarity-upload/`.

If Chrome cannot be launched automatically:

```bash
clarity-upload login --paste
```

That prints the authorize URL. Sign in in any browser, then paste the final URL
(it starts with `dexcomg7://uam_redirect_uri`).

Then choose one or both data sources:

### Backfill from an xDrip+ CSV

```bash
clarity-backfill /path/to/export.csv
```

It reads the CSV, skips readings already recorded in `state.json`, and uploads
the rest in batches of 256 with a progress bar (readings done, batches, speed,
ETA). Useful flags:

```bash
clarity-backfill file.csv --dry-run        # show counts, new sessions, batches
clarity-backfill file.csv --limit 500      # upload only the first 500 new readings
```

Expected CSV columns (extra columns are ignored):

| column | required | notes |
|---|---|---|
| `timestamp_ms` | yes | epoch milliseconds |
| `mgdl` | yes | sensor glucose in mg/dL |
| `direction` | optional | e.g. `Flat`, `FortyFiveUp`, `SingleDown`; computed from rate if missing |
| `rate_mgdl_per_min` | optional | used for `TrendRate` |
| `delta_mgdl` | optional | fallback for rate if `rate_mgdl_per_min` is absent |
| `sensor_start_utc` | recommended | ISO UTC time the sensor session started; if absent a session starts at the reading time |
| `source` | ignored | kept for reference only |

A minimal CSV works too:

```csv
timestamp_ms,mgdl,sensor_start_utc
1748285590669,208,2025-05-26T18:53:10Z
```

If the CSV has no `sensor_start_utc`, the tool creates one session per reading
unless there is a gap; providing real sensor starts gives cleaner Clarity
sensor-session records and a stable synthetic transmitter ID.

### New readings from Nightscout

```bash
clarity-upload upload --nightscout https://your-nightscout.example
```

or set `NIGHTSCOUT_URL` (or `CLARITY_NIGHTSCOUT_URL`) in the environment.
It fetches sgv entries newer than the newest entry in `state.json` (asking for
the last 10 minutes as overlap), skips timestamps already uploaded, and sends
new readings in batches of 256.

### Other commands

```bash
clarity-upload status      # account UUID, token expiry, endpoints, readings sent, pending batch
clarity-upload selftest    # offline crypto / envelope / DataPost checks
```

Nothing runs on a timer; `upload` and `clarity-backfill` are manual commands.
Cron/systemd can call `clarity-upload upload` if wanted.

## What gets uploaded

Each glucose reading becomes a Clarity `GlucoseRecord` (version 1.2) plus, for
each new sensor session, two `SensorSessionRecord` entries (start and
`InSession`). To match a phone upload the tool uses:

- a synthetic transmitter ID derived from installation ID and sensor name:
  `"99"` + 10 digits from `SHA-256(installationId + "/" + sensorName) mod 10^10`
- the sensor start from `sensor_start_utc` when available
- `SourceStream: "Phone18"`, route `NORMAL`, record version 1.1 post header
- your Nightscout direction/rate fields when present

It does not upload carbs, insulin, notes or other Dexcom events, only glucose
and sensor-session records.

## Where data lives

`~/.config/clarity-upload/`:

- `config.json` — Dexcom tokens, endpoints, installation IDs, runtime info,
  optional `nightscout` URL. Mode 600. Treat it as a secret.
- `mtls.pem` — private key + client certificate + issuer chain used for mTLS.
  Mode 600.
- `state.json` — sequence number, uploaded timestamps, sensor sessions, and the
  pending batch if the last upload was interrupted.

Back up or delete these to reset. Do not commit them to git.

Notes:

- `login` creates a new app installation (`appInstanceId`, `installationId`,
  `hardwareId`, device key) and **clears `state.json`**. After a re-login the
  next CSV/Nightscout upload will consider all readings new again. Clarity may
  accept another installation's records, but re-uploading everything creates
  duplicate entries. Usually you only log in once.
- Access tokens refresh automatically from the saved refresh token. If the
  refresh token is revoked or Dexcom forces re-authentication, run `login` again.
- A pending batch is written to `state.json` before sending. If an upload is
  interrupted, rerunning the same command retries that exact batch, then
  continues.

## Caveats

- Reverse-engineered private API, not a documented Dexcom API. Dexcom may change
  endpoints, keys, or client registration at any time. The application keys and
  session-key unwrap routine come from the G7 app (v2.15) as packaged by
  Juggluco's `liblibre_receiver_skb.so` (from the Juggluco 11.5.6 APK, GPL-3.0-or-later).
- Only tested in the US region (`mobile.share-us.dexcom.com` discovery). The
  discovery call chooses the regional gateway, so other regions should work in
  principle but are untested.
- Clarity displays what it wants in its date picker; old readings are accepted
  (a 19-month backfill succeeded) but some Clarity views/reports only let you
  select a limited range.
- The values uploaded are xDrip+'s readings. Trend arrows/rates are Nightscout's
  or the CSV's; if neither exists the tool computes an arrow from the rate.
- Clarity's sensor list will show synthetic sensor sessions/transmitters rather
  than the real G7 transmitter serial. Glucose values and times are the real
  readings.
- Reading timestamps are expected to be UTC epoch. Display times use the
  machine's local timezone (set `TZ=America/Los_Angeles` etc. if needed).
- Use at your own risk, especially with your own medical record. For a first
  test, use a spare Dexcom account (or `--limit`/`--dry-run`).

## How it works

See [APPROACH.md](APPROACH.md) for the full reverse-engineering story and a
protocol reference: OAuth PKCE, GCS discovery, SignedMessage headers and seal,
P-256 certificate enrollment, session-key unwrap, DataPost HMAC/zip wrapping,
record fields, and all the dead ends along the way.

## Files

- `clarity_upload.py` — CLI, OAuth, discovery, certificate, records, upload loop
- `provider.py` — app key table reader, ARM64 unwrap via Unicorn, AES/HMAC sealing
- `backfill_csv.py` — CSV importer/backfill with progress bar
- `assets/liblibre_receiver_skb.so` — provider library (not committed; fetched from the Juggluco 11.5.6 APK by `install.sh`)
- `install.sh`, `requirements.txt`, `LICENSE` — packaging and GPL license
- `APPROACH.md` — reverse-engineering write-up and protocol reference
- `RECAPTURE.md` — what to do if Dexcom changes the protocol (MITM/Frida capture, key extraction, test-account recipe)
- `THIRD_PARTY.md` — attribution and license notes

## Credits

- Protocol implementation and app key extraction was learned from
  [j-kaltes/Juggluco](https://github.com/j-kaltes/Juggluco), especially
  `Common/src/main/cpp/net/clarity/` and issue #504 ("Dexcom Clarity upload",
  2026-11-01). Juggluco is GPL-3.0-or-later; this project is too.
- `assets/liblibre_receiver_skb.so` is taken from the Juggluco 11.5.6 APK
  (SourceForge). It contains the Dexcom G7 application key table and session-key
  decoder used by the uploader.
- Dexcom G7/G6 APK assets and the community work by pydexcom, xDrip+, and
  Tyler Keller's "Dexcom Events API" write-up were used for analysis.

## License

GPL-3.0-or-later. See `LICENSE`.
