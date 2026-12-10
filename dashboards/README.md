# Hunt program dashboards

Two front ends over the same source, `metrics/hunt-tracker.csv`. The CSV stays the system of record. Both dashboards show the same KPIs defined in [`metrics/README.md`](../metrics/README.md).

## Splunk (Simple XML)

File: [`splunk/hunt-program.xml`](splunk/hunt-program.xml). Nine panels: hunts completed, confirmed and inconclusive shares, detections created, outcome mix by PIR, data gaps found vs. closed, median intel-to-hunt hours by PIR, ATT&CK techniques hunted, and a table of inconclusive hunts that need gaps closed.

1. In Splunk Web, go to **Settings > Lookups > Lookup table files** and upload `metrics/hunt-tracker.csv` as `hunt_tracker.csv`.
2. Create a dashboard, switch to **Source**, and paste the XML.
3. Re-upload the CSV after each new hunt. The panels read the lookup live.

The searches use only `inputlookup`, `stats`, `eval` and `strptime`, so they run on Splunk Free and Enterprise.

## Elastic / Kibana

Files: [`elk/hunt-tracker-index-template.json`](elk/hunt-tracker-index-template.json) and [`elk/load_tracker.py`](elk/load_tracker.py).

1. Dry run, which prints the bulk body and sends nothing:
   `python dashboards/elk/load_tracker.py --dry-run`
2. Load into a test cluster. Put the credential in the environment, never on the command line:
   `ES_PASSWORD=... python dashboards/elk/load_tracker.py --url https://es.example:9200 --user USER`
3. In Kibana, create a data view on `hunt-tracker-*` with `hunt_started_utc` as the time field.
4. Build these Lens panels: hunts over time, outcome mix by PIR (stacked bar), median intel-to-hunt hours by PIR, detections created (metric), data gaps found vs. closed (bar by `intel_source`), and a saved search for `outcome: inconclusive`.

The index template uses strict mapping, so a new CSV column fails the load until it is added to the template. That is deliberate.

**Limits:** I have not run the loader against a live Elasticsearch cluster, and the Kibana dashboard is a Lens build sheet, not an exported saved-object file. Test the load before you rely on it.
