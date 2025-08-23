#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Builds a CVE quiz dataset from NVD JSONL.

- Downloads (or reuses) an NVD JSONL file (with a progress bar)
- Filters entries:
    * published on/after MIN_DATE
    * not rejected
    * has a short-enough description
    * has a valid CWE
    * has CVSS v3.x baseScore and vectorString
- Reservoir-samples SAMPLE_SIZE rows
- Writes cves.csv with columns:
    CVE, Description, CVSS3_BaseScore, CWE, VectorString
"""

import os
import sys
import csv
import json
import time
import random
import argparse
import requests
from pathlib import Path
from datetime import datetime, timezone

# ------------------------------- defaults -------------------------------

DEFAULT_URL = "http://nvd.handsonhacking.org/nvd.jsonl"
DEFAULT_LOCAL_JSONL = Path("nvd.jsonl")
DEFAULT_CSV_OUT = Path("cves.csv")
DEFAULT_SAMPLE_SIZE = 500
DEFAULT_MIN_DATE = datetime(2022, 1, 1, tzinfo=timezone.utc)
DEFAULT_MAX_AGE_SECONDS = 24 * 60 * 60  * 2 # 48h

# ------------------------------- utils -------------------------------

def print_progress(prefix: str, downloaded: int, total: int, width: int = 40):
    """Simple text progress bar (works when total may be 0)."""
    if total > 0:
        frac = downloaded / total
        filled = int(frac * width)
        bar = "█" * filled + " " * (width - filled)
        pct = int(frac * 100)
        size_mb = total / (1024 * 1024)
        done_mb = downloaded / (1024 * 1024)
        msg = f"\r{prefix} |{bar}| {pct:3d}%  {done_mb:,.1f}/{size_mb:,.1f} MB"
    else:
        done_mb = downloaded / (1024 * 1024)
        msg = f"\r{prefix}  {done_mb:,.1f} MB"
    sys.stdout.write(msg)
    sys.stdout.flush()


def refresh_dataset(url: str, path: Path, max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS):
    """
    Download dataset if missing or older than max_age_seconds, with a progress gauge.
    """
    need = True
    if path.exists():
        age = time.time() - path.stat().st_mtime
        if age < max_age_seconds:
            print("Using existing dataset (under max age).")
            need = False
        else:
            print("Dataset is older than max age. Downloading a new copy...")
    else:
        print("Downloading dataset...")

    if not need:
        return

    tmp_path = path.with_suffix(".part")
    try:
        with requests.get(url, stream=True, timeout=60) as resp:
            resp.raise_for_status()
            total = int(resp.headers.get("Content-Length", 0))
            chunk = 1024 * 1024  # 1 MiB
            downloaded = 0
            with tmp_path.open("wb") as f:
                print_progress("Downloading", 0, total)
                for part in resp.iter_content(chunk_size=chunk):
                    if not part:
                        continue
                    f.write(part)
                    downloaded += len(part)
                    print_progress("Downloading", downloaded, total)
        os.replace(tmp_path, path)
        sys.stdout.write("\nDownload complete.\n")
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass
        raise


def get_nested(d, keys, default=None):
    cur = d
    try:
        for k in keys:
            if isinstance(k, int):
                cur = cur[k]
            else:
                cur = cur.get(k)
        return default if cur is None else cur
    except (KeyError, IndexError, TypeError):
        return default


def parse_iso_dt(s: str):
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def clean_description(text: str) -> str:
    if not text:
        return ""
    text = (
        text.replace(",", "")
            .replace("\n", " ")
            .replace("\r", " ")
            .replace('"', "")
    )
    # Keep quiz-friendly descriptions (avoid massive blurbs)
    if len(text.split()) > 200:
        return ""
    return text


def iter_entries(path: Path):
    """
    Supports:
      - JSON Lines (each line a JSON object)
      - A single JSON array file
    """
    with path.open("r", encoding="utf-8") as f:
        first = f.read(1)
        if not first:
            return
        f.seek(0)
        if first == "[":
            data = json.load(f)
            for obj in data:
                yield obj
        else:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                yield json.loads(line)

# ------------------------------- filters / sampling -------------------------------

def cve_passes_filters(entry, min_date: datetime) -> tuple[bool, dict]:
    """
    Returns (True, row_dict) if the CVE should be included; otherwise (False, {}).
    row_dict fields: CVE, Description, CVSS3_BaseScore, CWE, VectorString
    """
    cve_id = get_nested(entry, ["cve", "id"], "")
    published_dt = parse_iso_dt(get_nested(entry, ["cve", "published"], ""))
    if not published_dt or published_dt < min_date:
        return False, {}

    status = (get_nested(entry, ["cve", "vulnStatus"], "") or "")
    if "Rejected" in status:
        return False, {}

    description = clean_description(get_nested(entry, ["cve", "descriptions", 0, "value"], ""))
    if not description:
        return False, {}

    cwe = (get_nested(entry, ["cve", "weaknesses", 0, "description", 0, "value"], "") or "")
    if not cwe or cwe == "Missing_Data" or cwe.startswith("NVD"):
        return False, {}

    # Prefer CVSS v3.1, fallback to v3.0
    cvss31 = get_nested(entry, ["cve", "metrics", "cvssMetricV31", 0, "cvssData"], {}) or {}
    cvss30 = get_nested(entry, ["cve", "metrics", "cvssMetricV30", 0, "cvssData"], {}) or {}
    cvss_data = cvss31 or cvss30

    cvss = cvss_data.get("baseScore")
    vector = cvss_data.get("vectorString")

    try:
        cvss_float = float(cvss) if cvss is not None else None
    except Exception:
        cvss_float = None

    if cvss_float is None or cvss_float < 1.0 or not vector:
        return False, {}

    return True, {
        "CVE": cve_id,
        "Description": description,
        "CVSS3_BaseScore": f"{cvss_float:.1f}",
        "CWE": cwe,
        "VectorString": vector,
    }


def sample_cves(path: Path, k: int, min_date: datetime, seed: int | None = None) -> list[dict]:
    """
    Reservoir-sample k CVEs after filtering.
    """
    reservoir, count = [], 0
    rng = random.Random(seed)
    for entry in iter_entries(path):
        ok, row = cve_passes_filters(entry, min_date)
        if not ok:
            continue
        count += 1
        if len(reservoir) < k:
            reservoir.append(row)
        else:
            j = rng.randint(1, count)
            if j <= k:
                reservoir[j - 1] = row

    if len(reservoir) < k:
        raise ValueError(f"Not enough CVEs to sample {k}. Only found {len(reservoir)} after filtering.")
    return reservoir


def write_csv(rows: list[dict], path: Path) -> None:
    fieldnames = ["CVE", "Description", "CVSS3_BaseScore", "CWE", "VectorString"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

# ------------------------------- main -------------------------------

def parse_args():
    p = argparse.ArgumentParser(
        description="Build a quiz-ready CVE CSV by filtering/sampling from NVD JSONL.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    p.add_argument("--url", default=DEFAULT_URL, help="NVD JSONL/JSON URL to download")
    p.add_argument("--json", default=str(DEFAULT_LOCAL_JSONL), help="Local JSONL/JSON path to use/save")
    p.add_argument("--out", default=str(DEFAULT_CSV_OUT), help="Output CSV file")
    p.add_argument("--sample-size", type=int, default=DEFAULT_SAMPLE_SIZE, help="Number of CVEs to sample")
    p.add_argument("--min-date", default=DEFAULT_MIN_DATE.date().isoformat(),
                   help="Minimum published date (YYYY-MM-DD, UTC)")
    p.add_argument("--max-age-seconds", type=int, default=DEFAULT_MAX_AGE_SECONDS,
                   help="Redownload if local JSON is older than this")
    p.add_argument("--no-refresh", action="store_true",
                   help="Do not attempt to download/refresh (use local file as-is)")
    p.add_argument("--seed", type=int, default=None, help="Random seed for deterministic sampling")
    return p.parse_args()


def main():
    args = parse_args()

    # Parse min date
    try:
        min_date = datetime.fromisoformat(args.min_date).replace(tzinfo=timezone.utc)
    except Exception:
        print(f"❌ Invalid --min-date: {args.min_date}. Use YYYY-MM-DD.", file=sys.stderr)
        sys.exit(1)

    json_path = Path(args.json)
    csv_out = Path(args.out)

    if not args.no_refresh:
        try:
            refresh_dataset(args.url, json_path, max_age_seconds=args.max_age_seconds)
        except Exception as e:
            print(f"❌ Download failed: {e}", file=sys.stderr)
            sys.exit(1)
    else:
        if not json_path.exists():
            print(f"❌ Local JSON file does not exist: {json_path}", file=sys.stderr)
            sys.exit(1)

    print("Filtering & sampling CVEs...")
    try:
        rows = sample_cves(json_path, args.sample_size, min_date=min_date, seed=args.seed)
    except ValueError as e:
        print(f"❌ {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Saving {len(rows)} CVEs to CSV...")
    try:
        write_csv(rows, csv_out)
    except Exception as e:
        print(f"❌ Failed to write CSV: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"✅ Done. CSV written to: {csv_out.resolve()}")


if __name__ == "__main__":
    main()
