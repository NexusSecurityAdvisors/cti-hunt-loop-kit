# CTI Hunt Loop Kit: index

Start with the [README](../README.md). This page lists where each part of the kit lives.

## Hunt playbooks

- [HL-0001 Encoded PowerShell (T1059.001)](../playbooks/HL-0001-T1059.001-encoded-powershell.md)
- [HL-0002 LSASS credential dumping (T1003.001)](../playbooks/HL-0002-T1003.001-lsass-credential-dumping.md)
- [HL-0003 Scheduled task persistence (T1053.005)](../playbooks/HL-0003-T1053.005-scheduled-task-persistence.md)
- [HL-0004 Registry Run keys (T1547.001)](../playbooks/HL-0004-T1547.001-registry-run-keys.md)
- [HL-0005 WMI and PsExec lateral movement (T1047, T1021.002)](../playbooks/HL-0005-T1047-T1021.002-wmi-psexec-lateral-movement.md)
- [HL-0006 Kerberoasting (T1558.003)](../playbooks/HL-0006-T1558.003-kerberoasting.md)
- [HL-0007 Inhibit system recovery (T1490)](../playbooks/HL-0007-T1490-inhibit-system-recovery.md)
- [HL-0008 LOLBin proxy execution (T1218)](../playbooks/HL-0008-T1218-lolbin-proxy-execution.md)
- [HL-0009 RDP lateral movement (T1021.001)](../playbooks/HL-0009-T1021.001-rdp-lateral-movement.md)
- [HL-0010 Exfiltration to cloud storage (T1567.002)](../playbooks/HL-0010-T1567.002-exfiltration-to-cloud-storage.md)
- [HL-0011 OAuth consent abuse (T1528)](../playbooks/HL-0011-T1528-oauth-consent-abuse.md)
- [HL-0012 MFA fatigue (T1621)](../playbooks/HL-0012-T1621-mfa-fatigue.md)
- [HL-0013 Linux cron and systemd persistence (T1053.003, T1543.002)](../playbooks/HL-0013-T1053.003-T1543.002-linux-cron-systemd-persistence.md)
- [HL-0014 DNS C2 beaconing (T1071.004)](../playbooks/HL-0014-T1071.004-dns-c2-beaconing.md)

## Templates

- [Hypothesis card](../templates/hypothesis-card.md) and [lite version](../templates/hypothesis-card-lite.md)
- [PIR worksheet](../templates/pir-worksheet.md) and [PIR register](../templates/pir-register.csv)
- [Hunt report](../templates/hunt-report.md)
- [Collection plan](../templates/collection-plan.csv)
- [Board brief](../templates/board-brief.md)
- [Metrics scorecard](../templates/metrics-scorecard.csv)
- [Preflight checklist](../templates/preflight-checklist.md)

## Detection content and queries

- [Sigma detections](../detections/README.md)
- [Hunt queries](../queries/) (KQL, Sigma and SPL)
- [Synthetic lab data](../data/README.md)

## Reference

- [Admiralty scale](../reference/admiralty-scale.md)
- [ICD 203 likelihood terms](../reference/icd203-likelihood.md)
- [Tool map](../reference/tool-map.md)
- [AI review gates](../reference/ai-review-gates.md)
- [Free resources](../reference/free-resources.md)
- [Reference list](../reference/references.md) and the full [bibliography](REFERENCES.md)

## Workshops and slides

- [Workshop overview](../workshop/README.md) and [exercises](../workshop/exercises.md)
- [Talk and workshop slides](../slides/)
