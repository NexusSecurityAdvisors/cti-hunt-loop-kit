# Hunt program dashboards

Two front ends over the same source, `metrics/hunt-tracker.csv`. The CSV stays the system of record. Both dashboards show the same KPIs defined in [`metrics/README.md`](../metrics/README.md).

## Sigma data-quality rules

[`../metrics/sigma/hunt-tracker-qc.yml`](../metrics/sigma/hunt-tracker-qc.yml) has three rules that flag rows breaking the methodology: refuted with open gaps, inconclusive with no gap recorded, and a detection marked created without a reference. Sigma matches single events and cannot compute shares, so the program KPIs stay in KQL and SPL. Run the rules against the tracker ingested as events.

## Splunk (Simple XML)

File: [`splunk/hunt-program.xml`](splunk/hunt-program.xml). Nine panels: hunts completed, confirmed and inconclusive shares, detections created, outcome mix by PIR, data gaps found vs. closed, median intel-to-hunt hours by PIR, ATT&CK techniques hunted, and a table of inconclusive hunts that need gaps closed.

1. In Splunk Web, go to **Settings > Lookups > Lookup table files** and upload `metrics/hunt-tracker.csv` as `hunt_tracker.csv`.
2. Create a dashboard, switch to **Source**, and paste the XML.
3. Re-upload the CSV after each new hunt. The panels read the lookup live.

The searches use only `inputlookup`, `stats`, `eval` and `strptime`, so they run on Splunk Free and Enterprise.

## Elastic deployment matrix

| | Self-managed | Elastic Cloud Hosted (ECH) | Elastic Cloud Serverless |
|---|---|---|---|
| `--target` | `self-managed` | `ech` | `serverless` |
| Auth | API key or basic auth | Elasticsearch API key (not an Elastic Cloud API key) | Project API key only |
| Endpoint | Your cluster URL | Connection details in the Cloud console | Project endpoint from project details |
| Shards and replicas | Set in template | Set in template | Removed by the loader; Elastic manages sharding |
| Index lifecycle | Your ILM policy if you add one | Hosted ILM available | Data stream lifecycle; no ILM |
| Kibana panels | Lens as listed below | Lens as listed below | Lens as listed below |

Serverless has a narrower API surface and no audit logging, so run the load from a service account with only index and bulk privileges. Use the same KQL filters on all three.

## Elastic / Kibana

Files: [`elk/hunt-tracker-index-template.json`](elk/hunt-tracker-index-template.json) and [`elk/load_tracker.py`](elk/load_tracker.py).

1. Dry run, which prints the bulk body and sends nothing:
   `python dashboards/elk/load_tracker.py --target serverless --dry-run`
2. Load. Put the credential in the environment, never on the command line:
   - Self-managed or ECH: `ES_API_KEY=... python dashboards/elk/load_tracker.py --target ech --url https://ECH-ENDPOINT`
   - Serverless: `ES_API_KEY=... python dashboards/elk/load_tracker.py --target serverless --url https://PROJECT-ENDPOINT`
3. In Kibana, create a data view on `hunt-tracker-*` with `hunt_started_utc` as the time field.
4. Build these Lens panels: hunts over time, outcome mix by PIR (stacked bar), median intel-to-hunt hours by PIR, detections created (metric), data gaps found vs. closed (bar by `intel_source`), and a saved search for `outcome: inconclusive`.

The index template uses strict mapping, so a new CSV column fails the load until it is added to the template. That is deliberate.

KPI filters in KQL are in [`../metrics/kql/kpi-filters.kql`](../metrics/kql/kpi-filters.kql). Use them as Lens or Discover filters on the data view.

**Limits:** I have not run the loader against a live Elasticsearch cluster, and the Kibana dashboard is a Lens build sheet, not an exported saved-object file. Test the load before you rely on it.
