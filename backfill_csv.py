#!/usr/bin/env python3
"""Backfill Clarity from a CSV export (xDrip+ style) with a progress bar.

CSV columns expected (extra columns ignored):
  timestamp_ms, mgdl, direction, rate_mgdl_per_min, sensor_start_utc
(or at least timestamp_ms and mgdl).

The script reads the current Clarity account/installation from
~/.config/clarity-upload/config.json and uploads every CSV reading not
already present in state.json, in batches of 256.
"""
from __future__ import annotations

import argparse
import csv
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import clarity_upload as cu  # noqa: E402


class Progress:
    def __init__(self, total: int):
        self.total = max(int(total), 1)
        self.start = time.time()
        self.batches = 0
        self.done = 0
        self._last_line_len = 0

    def update(self, n: int, batches: int = 1):
        self.done += n
        self.batches += batches
        self.render()

    def render(self):
        elapsed = max(time.time() - self.start, 0.001)
        rate = self.done / elapsed
        frac = min(self.done / self.total, 1.0)
        eta = (self.total - self.done) / rate if rate > 0 else 0
        cols = shutil.get_terminal_size((110, 20)).columns
        width = max(10, min(36, cols - 78))
        filled = int(width * frac)
        bar = "#" * filled + "-" * (width - filled)
        eta_s = f"{int(eta // 60)}:{int(eta % 60):02d}"
        el_s = f"{int(elapsed // 60)}:{int(elapsed % 60):02d}"
        line = (f"\r[{bar}] {frac * 100:5.1f}%  {self.done:,}/{self.total:,} readings  "
                f"batch {self.batches}  {rate:5.0f} rdg/s  elapsed {el_s}  ETA {eta_s}  ")
        pad = max(0, self._last_line_len - len(line))
        self._last_line_len = len(line)
        sys.stdout.write(line + " " * pad)
        sys.stdout.flush()

    def close(self):
        self.render()
        sys.stdout.write("\n")
        sys.stdout.flush()


def parse_utc(s: str) -> int:
    s = s.strip()
    if not s:
        raise ValueError("empty UTC timestamp")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def load_csv(path: str) -> list[dict]:
    rows = []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        if "timestamp_ms" not in (reader.fieldnames or []):
            raise SystemExit(f"CSV missing timestamp_ms column: {reader.fieldnames}")
        for i, row in enumerate(reader, 2):
            try:
                ts = int(row["timestamp_ms"])
                mgdl = float(row["mgdl"])
                sensor_start = parse_utc(row.get("sensor_start_utc", "")) if row.get("sensor_start_utc") else (ts // 1000)
            except Exception as e:
                raise SystemExit(f"Bad CSV row {i}: {e}: {row}")
            rate = row.get("rate_mgdl_per_min", "").strip()
            direction = row.get("direction", "").strip() or None
            rows.append({
                "date": ts,
                "sgv": mgdl,
                "direction": direction,
                "rate": float(rate) if rate else None,
                "sensor_start": sensor_start,
                "source": row.get("source", ""),
            })
    rows.sort(key=lambda r: r["date"])
    return rows


def sensor_name(start: int) -> str:
    return "CSV-" + datetime.fromtimestamp(start, timezone.utc).strftime("%Y%m%dT%H%M%S")


def build_batch(cfg: dict, state: dict, chunk: list[dict]) -> dict:
    installation = cfg["installationId"]
    groups = {"SensorSessionRecord": [], "GlucoseRecord": []}
    times = []
    tx = None
    for r in chunk:
        start = r["sensor_start"]
        t = r["date"] // 1000
        name = sensor_name(start)
        if name not in state.setdefault("sessions", {}):
            state["sessions"][name] = start
            tx = cu.transmitter_id(installation, name)
            rec = cu.session_record(tx, start, t, "SessionStartedOnTransmitterFromThisDisplay")
            groups["SensorSessionRecord"].append(rec)
            rec2 = dict(rec)
            rec2["SessionState"] = "InSession"
            rec2["TransmitterTime"] = 79 + t - start
            rec2["RecordedSystemTime"] = cu.utc_timestamp(t)
            rec2["RecordedDisplayTime"] = cu.local_timestamp(t, seven=False)
            groups["SensorSessionRecord"].append(rec2)
        tx = cu.transmitter_id(installation, name)
        groups["GlucoseRecord"].append(cu.glucose_record(r, tx, start))
        times.append(int(r["date"]))
    seq = state.get("sequence")
    if seq is None:
        seq = int(time.time() * 1000) % (2 ** 31)
    seq = int(seq) + 1
    data_post = cu.make_post(cfg["account"], installation, seq, groups, tx)
    return {"sequence": seq, "data_post": data_post, "times": times}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("csv_path", help="xDrip+ CSV export")
    ap.add_argument("--batch-size", type=int, default=256)
    ap.add_argument("--limit", type=int, default=0, help="upload at most N readings (debug)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    cfg = cu.load_json(cu.CONFIG_PATH, None)
    if not cfg:
        raise SystemExit("Not logged in; run: clarity-upload login")
    if not cfg.get("sessionUrl"):
        cu.discover_endpoints(cfg, cu.Provider())
    state = cu.load_state()
    rows = load_csv(args.csv_path)

    uploaded = set(int(x) for x in state.get("uploaded_times", []))
    missing = [r for r in rows if int(r["date"]) not in uploaded]
    if args.limit:
        missing = missing[:args.limit]
    total = len(missing)
    print(f"CSV: {len(rows):,} readings  ({(rows[0]['date'] // 1000) if rows else 0} .. {(rows[-1]['date'] // 1000) if rows else 0})")
    if rows:
        print(f"Date range: {datetime.fromtimestamp(rows[0]['date']/1000, timezone.utc):%Y-%m-%d %H:%M} .. "
              f"{datetime.fromtimestamp(rows[-1]['date']/1000, timezone.utc):%Y-%m-%d %H:%M} UTC")
    present = sum(1 for r in rows if int(r["date"]) in uploaded)
    print(f"Already in state: {present:,}; to upload now: {total:,}")
    if not total:
        print("Nothing to do.")
        return
    if args.dry_run:
        # count sessions to be added
        sessions = {sensor_name(r["sensor_start"]) for r in missing}
        new_sessions = sessions - set(state.get("sessions", {}))
        print(f"Dry run: {len(missing):,} readings, {len(new_sessions)} new sensor sessions, "
              f"{(total + args.batch_size - 1) // args.batch_size} batches")
        return

    provider = cu.Provider()
    bar = Progress(total)
    idx = 0
    try:
        # finish any previous pending batch first
        if state.get("pending"):
            pend = state["pending"]
            print(f"\nResuming pending batch seq={pend['sequence']} ({len(pend.get('times', []))} readings)")
            try:
                ack = cu.upload_datapost(cfg, provider, pend["data_post"])
                print(f"ack={ack}")
            except cu.DuplicatePostSequenceError:
                pass
            state["sequence"] = pend["sequence"]
            state["uploaded_times"] = sorted(set(state.get("uploaded_times", [])) | {int(t) for t in pend.get("times", [])})
            state.pop("pending", None)
            cu.save_json(cu.STATE_PATH, state)
            # drop any resumed readings from the work list
            done_set = set(state["uploaded_times"])
            missing = [r for r in missing if int(r["date"]) not in done_set]
            total = len(missing)
            bar.total = max(total, 1)

        while idx < len(missing):
            chunk = missing[idx:idx + args.batch_size]
            batch = build_batch(cfg, state, chunk)
            state["pending"] = batch
            cu.save_json(cu.STATE_PATH, state)
            tries = 0
            while True:
                try:
                    cu.upload_datapost(cfg, provider, batch["data_post"])
                    break
                except cu.DuplicatePostSequenceError:
                    break
                except Exception as e:
                    tries += 1
                    if tries >= 4:
                        raise
                    sys.stdout.write(f"\n  upload error ({e}); retry {tries}/3\n")
                    time.sleep(2 * tries)
            state["sequence"] = batch["sequence"]
            state["uploaded_times"] = sorted(set(state.get("uploaded_times", [])) | {int(t) for t in batch["times"]})
            state.pop("pending", None)
            cu.save_json(cu.STATE_PATH, state)
            idx += len(chunk)
            bar.update(len(chunk))
        bar.close()
        print(f"Done: uploaded {total:,} readings in {bar.batches} batches. "
              f"State now has {len(state['uploaded_times']):,} readings.")
    except KeyboardInterrupt:
        bar.close()
        print("\nInterrupted. Pending batch kept; rerun the same command to continue.")
        raise SystemExit(130)
    except Exception:
        bar.close()
        print("\nUpload failed. Pending batch kept; rerun the same command to continue.")
        raise


if __name__ == "__main__":
    main()
