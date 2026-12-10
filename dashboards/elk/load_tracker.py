#!/usr/bin/env python3
"""Load metrics/hunt-tracker.csv into Elasticsearch (stdlib only).

    python dashboards/elk/load_tracker.py --url https://es.example:9200 --user USER --dry-run
    ES_PASSWORD=... python dashboards/elk/load_tracker.py --target self-managed --url https://es.example:9200 --user USER

Targets (set --target to match your deployment; each has different auth and template rules):
  self-managed  Any Elasticsearch you run. API key or basic auth. Shard and replica settings apply.
  ech           Elastic Cloud Hosted deployment. Use an Elasticsearch API key, not an Elastic Cloud
                API key (Cloud keys do not grant Elasticsearch access on hosted deployments).
                Shard and replica settings apply.
  serverless    Elastic Cloud Serverless security or search project. Use a project API key.
                Basic auth is not supported. Shard and replica settings are removed because Elastic
                manages sharding; custom routing is not available either.

The same index template and bulk action work on all three. Only the endpoint, the auth and the
settings differ. Find the endpoint in the Elastic Cloud console (Connection details).

Reads the API key or password from the environment, never from the command line.
Creates the index template, then bulk-indexes every row into hunt-tracker-YYYY.MM.
Fields are strict in the template, so unknown CSV columns fail the load.
"""
import argparse
import base64
import csv
import json
import os
import ssl
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_CSV = HERE.parent.parent / "metrics" / "hunt-tracker.csv"
TEMPLATE = HERE / "hunt-tracker-index-template.json"
DATE_FIELDS = ("intel_received_utc", "hunt_started_utc", "hunt_completed_utc")
INT_FIELDS = ("malicious_clusters", "benign_clusters", "hosts_affected",
              "data_gaps_found", "data_gaps_closed", "intel_updates")

ap = argparse.ArgumentParser()
ap.add_argument("--csv", default=str(DEFAULT_CSV))
ap.add_argument("--target", choices=["self-managed", "ech", "serverless"], default="self-managed")
ap.add_argument("--url", default=os.environ.get("ES_URL", "https://localhost:9200"))
ap.add_argument("--user", default=os.environ.get("ES_USER", "elastic"))
ap.add_argument("--insecure", action="store_true", help="skip TLS verification (lab only)")
ap.add_argument("--dry-run", action="store_true", help="print the bulk body, send nothing")
args = ap.parse_args()


def clean(row):
    out = {}
    for k, v in row.items():
        v = (v or "").strip()
        if not v:
            continue
        if k in DATE_FIELDS:
            v = datetime.strptime(v, "%Y-%m-%dT%H:%MZ").strftime("%Y-%m-%dT%H:%M") + "Z"
        elif k in INT_FIELDS:
            v = int(float(v))
        elif k == "hours_spent":
            v = float(v)
        out[k] = v
    return out


rows = [clean(r) for r in csv.DictReader(Path(args.csv).open(newline=""))]
if not rows:
    sys.exit("No hunts in the tracker.")

lines = []
for r in rows:
    index = "hunt-tracker-" + (r.get("hunt_started_utc", "")[:7].replace("-", ".") or "unknown")
    lines.append(json.dumps({"index": {"_index": index, "_id": r["hunt_id"]}}))
    lines.append(json.dumps(r))
body = "\n".join(lines) + "\n"

if args.dry_run:
    sys.stdout.write(f"# target: {args.target}, endpoint: {args.url}\n")
    sys.stdout.write(body)
    sys.exit(0)

headers = {"Content-Type": "application/json"}
if os.environ.get("ES_API_KEY"):
    headers["Authorization"] = "ApiKey " + os.environ["ES_API_KEY"]
elif os.environ.get("ES_PASSWORD") and args.target != "serverless":
    token = base64.b64encode(f"{args.user}:{os.environ['ES_PASSWORD']}".encode()).decode()
    headers["Authorization"] = "Basic " + token
else:
    sys.exit("Set ES_API_KEY (any target) or ES_PASSWORD (self-managed and ech only).")

ctx = ssl._create_unverified_context() if args.insecure else ssl.create_default_context()


def send(path, data, method="PUT", content_type="application/json"):
    req = urllib.request.Request(args.url.rstrip("/") + path, data=data.encode(),
                                 method=method, headers={**headers, "Content-Type": content_type})
    with urllib.request.urlopen(req, context=ctx, timeout=30) as resp:
        return json.loads(resp.read() or b"{}")


template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
if args.target == "serverless":
    template["template"].pop("settings", None)  # Elastic manages shards and replicas
send("/_index_template/hunt-tracker", json.dumps(template))
result = send("/_bulk", body, method="POST", content_type="application/x-ndjson")
errors = [i for i in result.get("items", []) if list(i.values())[0].get("error")]
print(f"indexed {len(rows)} hunts; errors: {len(errors)}")
sys.exit(1 if errors or result.get("errors") else 0)
