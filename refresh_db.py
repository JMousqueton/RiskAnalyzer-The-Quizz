#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sqlite3
import csv
import sys
import os

DB_FILE = "riskanalyzer.db"
DEFAULT_CSV = "cves.csv"

def print_help():
    print(f"""
Usage: python {os.path.basename(__file__)} [OPTIONS]

Refresh the CVE database into '{DB_FILE}'.

Options:
  --csv FILE   Use a custom CSV file instead of '{DEFAULT_CSV}'.
  --init       Reset the scores table (all scores will be erased).
  -h, --help   Show this help message and exit.

Examples:
  python {os.path.basename(__file__)}
      Refresh CVEs from {DEFAULT_CSV} and keep existing scores.

  python {os.path.basename(__file__)} --init
      Refresh CVEs from {DEFAULT_CSV} and reset scores.

  python {os.path.basename(__file__)} --csv mydata.csv
      Refresh CVEs from 'mydata.csv' and keep existing scores.
""")

# --- Argument parsing ---
args = sys.argv[1:]
reset_scores = False
csv_file = DEFAULT_CSV

i = 0
while i < len(args):
    arg = args[i]
    if arg in ("-h", "--help"):
        print_help()
        sys.exit(0)
    elif arg == "--init":
        reset_scores = True
    elif arg == "--csv":
        if i + 1 < len(args):
            csv_file = args[i+1]
            i += 1
        else:
            print("❌ Error: --csv requires a file path")
            sys.exit(1)
    else:
        print(f"❌ Unknown option: {arg}")
        print_help()
        sys.exit(1)
    i += 1

if not os.path.exists(csv_file):
    print(f"❌ CSV file not found: {csv_file}")
    sys.exit(1)

# --- Database setup ---
conn = sqlite3.connect(DB_FILE)
cur = conn.cursor()

# Always drop & recreate CVEs table
cur.execute("DROP TABLE IF EXISTS cves")
cur.execute("""
CREATE TABLE cves (
    id TEXT PRIMARY KEY,
    description TEXT,
    cvss REAL,
    cwe TEXT,
    vector TEXT
)
""")

# Scores table: only reset if --init is passed
if reset_scores:
    cur.execute("DROP TABLE IF EXISTS scores")

cur.execute("""
CREATE TABLE IF NOT EXISTS scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    score INTEGER,
    mode TEXT,
    hints_used INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)
""")

# --- Load CVEs ---
with open(csv_file, newline='', encoding="utf-8") as f:
    reader = csv.DictReader(f)
    expected = {"CVE", "Description", "CVSS3_BaseScore", "CWE", "VectorString"}
    if not expected.issubset(reader.fieldnames):
        print(f"❌ CSV is missing required columns: {expected - set(reader.fieldnames)}")
        sys.exit(1)

    for row in reader:
        cur.execute(
            "INSERT INTO cves (id, description, cvss, cwe, vector) VALUES (?, ?, ?, ?, ?)",
            (row["CVE"], row["Description"], row["CVSS3_BaseScore"], row["CWE"], row["VectorString"])
        )

conn.commit()
conn.close()

if reset_scores:
    print(f"✅ CVE database refreshed from {csv_file} and scores table reset (--init used)")
else:
    print(f"✅ CVE database refreshed from {csv_file} (scores preserved)")
