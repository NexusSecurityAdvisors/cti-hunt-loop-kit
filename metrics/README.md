# Hunt program metrics

A simple, git-friendly tracker for measuring the Hunt Loop by **outcomes, not activity**. Add one row to [`hunt-tracker.csv`](hunt-tracker.csv) for each completed hunt, then run:

```bash
python metrics/hunt_metrics.py            # or pass a path to your own CSV
```

The four `LAB-*` rows are worked examples from the workshop. Delete them when you start tracking real hunts. Keep the tracker TLP:CLEAR, or store it privately if it names internal hosts.

## Fields

| Column | Meaning |
|---|---|
| `hunt_id` | Your unique ID for this run of a hunt |
| `playbook` | `HL-####` playbook used, or `ad-hoc` |
| `pir_id` | The priority intelligence requirement it answers |
| `attack_techniques` | ATT&CK IDs separated by `;` |
| `intel_source` | Report, advisory or internal finding that triggered the hunt |
| `intel_received_utc` / `hunt_started_utc` / `hunt_completed_utc` | `YYYY-MM-DDTHH:MMZ` |
| `platform` | KQL, SPL, Sigma backend, EDR console … |
| `outcome` | `confirmed`, `refuted` or `inconclusive` (use `inconclusive` for data gaps; never `refuted`) |
| `malicious_clusters` / `benign_clusters` | Result clusters triaged as malicious vs. benign |
| `hosts_affected` | Hosts with confirmed malicious activity |
| `data_gaps_found` / `data_gaps_closed` | Telemetry gaps identified by this hunt / closed since |
| `first_finding_utc` | When the first malicious cluster was confirmed. Required when `outcome` is `confirmed`, blank otherwise |
| `detection_created` | `yes` if a draft rule was written from this hunt |
| `detection_ref` | ID of that rule |
| `promoted_utc` | When the rule passed the [`detections/`](../detections/README.md) promotion criteria and went to production. Blank until then |
| `intel_updates` | Intel products (reports, PIRs, IOC sets) updated from this hunt |
| `hours_spent` | Analyst effort |

## KPIs and what they tell leadership

| KPI | Why it matters |
|---|---|
| Hunts per PIR | Shows the program is driven by intel priorities, not by whatever is interesting |
| Outcome mix (confirmed / refuted / inconclusive) | A high *inconclusive* share means visibility debt. Report it as risk |
| Intel-to-first-hunt time | How quickly new threat intel turns into defensive action |
| Detections created per hunt | The automation dividend: each one means the same hunt never has to be done by hand again |
| Data gaps found vs. closed | Shows whether hunting is actually improving telemetry |
| Intel products updated | Proves the loop closes back to CTI |
| ATT&CK techniques covered | Coverage breadth across the threat model (pair with an ATT&CK Navigator layer) |
| Triage ratio | High benign volume shows where tuning or asset context is missing |
| Effort per hunt | Capacity planning and the ROI denominator |

### Board measures

These answer what leadership asks. Run `python metrics/hunt_metrics.py --rate 150 --markdown` for a table ready to paste into a board brief. Use your own loaded hourly rate, and leave `--rate` off if you don't want a cost figure.

| Measure | Definition |
|---|---|
| Time to detect | Median hours from `hunt_started_utc` to `first_finding_utc`, for confirmed hunts. Reported per playbook as well |
| Analyst hours per confirmed finding | Total `hours_spent` divided by confirmed hunts. Includes effort on hunts that came back inconclusive, because that effort is part of the cost |
| Detections promoted | Hunts with `promoted_utc` set. A draft rule (`detection_created`) doesn't count until it's promoted |
| Program cost | Total `hours_spent` times `--rate`, with cost per confirmed finding and per promotion |

The script exits with status 1 when rows contradict each other: a confirmed hunt with no `first_finding_utc`, a finding time outside the hunt window, or a promotion without a draft rule. Fix the row before you trust the numbers.

Avoid "number of queries run" or "events reviewed". Those measure motion, not risk reduction.
