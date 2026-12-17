#!/usr/bin/env python3
"""Hunt Loop board KPIs from metrics/hunt-tracker.csv (stdlib only).

    python metrics/hunt_metrics.py [tracker.csv] [--rate HOURLY_RATE] [--markdown]

Board measures (outcomes, not activity):
  time to detect           hours from hunt start to first confirmed finding (median, per playbook)
  analyst hours per finding total analyst hours / confirmed hunts
  detections promoted      hunts with promoted_utc set (rule passed detections/ promotion criteria)
  program cost             total hours x --rate, with cost per confirmed finding and per promotion

Exits 1 if the tracker has rows that contradict each other, so CI catches bad data.
"""
import argparse
import csv
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from statistics import median

TS = "%Y-%m-%dT%H:%MZ"


def ts(v):
    return datetime.strptime(v.strip(), TS) if v and v.strip() else None


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", type=Path, default=Path(__file__).with_name("hunt-tracker.csv"))
    ap.add_argument("--rate", type=float, help="analyst cost per hour, for program cost")
    ap.add_argument("--markdown", action="store_true", help="print the board table only")
    args = ap.parse_args()

    rows = list(csv.DictReader(args.path.open(newline="")))
    if not rows:
        sys.exit("No hunts recorded yet.")

    problems, ttd = [], defaultdict(list)
    for r in rows:
        start, done, found = ts(r["hunt_started_utc"]), ts(r["hunt_completed_utc"]), ts(r["first_finding_utc"])
        is_confirmed = r["outcome"].strip().lower() == "confirmed"
        if is_confirmed and found is None:
            problems.append(f"{r['hunt_id']}: confirmed but first_finding_utc is blank")
        if found and not is_confirmed:
            problems.append(f"{r['hunt_id']}: first_finding_utc set on a non-confirmed hunt")
        if found and start and (found < start or (done and found > done)):
            problems.append(f"{r['hunt_id']}: first_finding_utc is outside the hunt window")
        elif found and start:
            ttd[r["playbook"]].append((found - start).total_seconds() / 3600)
        if r["promoted_utc"].strip() and r["detection_created"].strip().lower() != "yes":
            problems.append(f"{r['hunt_id']}: promoted_utc set but detection_created is not yes")

    if problems:
        print("Tracker problems:", *problems, sep="\n  ")
        sys.exit(1)

    n = len(rows)
    c = sum(r["outcome"].strip().lower() == "confirmed" for r in rows)
    hours = sum(num(r["hours_spent"]) for r in rows)
    promoted = sum(bool(r["promoted_utc"].strip()) for r in rows)
    all_ttd = [h for v in ttd.values() for h in v]
    ttd_med = f"{median(all_ttd):.1f} h" if all_ttd else "n/a"
    per_finding = f"{hours / c:.1f} h" if c else "n/a"
    cost = hours * args.rate if args.rate is not None else None
    cost_txt = f"${cost:,.0f} at ${args.rate:,.0f}/h" if cost is not None else "not computed (pass --rate)"
    per_promo = f"${cost / promoted:,.0f}" if cost is not None and promoted else "n/a"

    table = [
        ("Time to detect (median)", ttd_med, f"{len(all_ttd)} confirmed hunts with a first finding"),
        ("Analyst hours per confirmed finding", per_finding, f"{hours:.1f} h over {c} confirmed of {n} hunts"),
        ("Detections promoted to production", f"{promoted} of {n} hunts", "promoted_utc set"),
        ("Program cost", cost_txt, f"{per_promo} per promoted detection" if cost is not None else ""),
    ]

    if args.markdown:
        print("| Measure | Result | Basis |\n|---|---|---|")
        for m, v, b in table:
            print(f"| {m} | {v} | {b} |")
        return

    print(f"Hunt Loop board metrics - {args.path.name} ({n} hunts)\n")
    for m, v, b in table:
        print(f"{m + ' ':.<40} {v}  ({b})" if b else f"{m + ' ':.<40} {v}")
    if ttd:
        print("\nTime to detect by playbook (hours, median):")
        for pb in sorted(ttd):
            print(f"  {pb:<10} {median(ttd[pb]):.2f}  (n={len(ttd[pb])})")


if __name__ == "__main__":
    main()
