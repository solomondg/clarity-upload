# Third-party attribution and notes

## Juggluco

- Project: [j-kaltes/Juggluco](https://github.com/j-kaltes/Juggluco)
- File: `assets/liblibre_receiver_skb.so`, extracted at install time from the
  Juggluco 11.5.6 APK (SourceForge) by `install.sh`; not committed to this repo.
  SHA-256: `7b946a3012ad278a74c9cccfc7da615582a494ae963439e8c9f0b6931b7fa038`.
- License: GPL-3.0-or-later (Juggluco is GPL-3.0-or-later).
- What it provides: the ARM64 `jg_clarity_abi` table — the Dexcom G7 application
  key table (`HSK_*`, `QEK_*`, `REK_*`, `WBCloakedSigKey`), the byte substitution
  table, and the session-key unwrap function. `provider.py` reads it with
  `pyelftools` and emulates the unwrap routine with Unicorn.
- The Clarity upload protocol implemented here was derived from Juggluco's
  `Common/src/main/cpp/net/clarity/` C++ code and its issue #504
  ("Dexcom Clarity upload", 2026-11-01).
- The keys inside the library originate from Dexcom's G7 Android app (v2.15).

## References used for analysis

- Dexcom G7 2.11.2 APK assets (`DataPost.json`, `GlucoseRecord.json`, …)
- Dexcom G6 1.17.1.336 APK classes (`ShareWebserviceComponent`, etc.)
- [pydexcom](https://github.com/gagebenne/pydexcom) (Dexcom Share API background)
- [xDrip+ Clarity limitations](https://navid200.github.io/xDrip/docs/Dexcom/Clarity.html)
- Tyler Keller, "Dexcom Events API", 0xt4k.substack.com, 2025-01-18
