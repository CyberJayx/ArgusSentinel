# ArgusSentinel - SOC alert triage queue

By **Cyberjay**. Ingests alert JSON (SIEM/IDS/EDR style), normalises and deduplicates it by fingerprint, scores priority (P1-P4 with SLA) from severity + asset criticality + signature, maps likely MITRE ATT&CK techniques, and emits a triage queue with recommended next actions. **No autonomous containment, no AI calls, no notification blasting** - decisions stay with the analyst; this makes the queue legible so the decision is fast and documented.

Stdlib-only Python 3.11+, fully offline, synthetic sample data only.
A single-file offline UI lives at `ui/index.html` - sample queue with priority filtering.

## Quick start

```bash
python3 argus_sentinel.py --demo
python3 argus_sentinel.py --alerts samples/alerts.json --config samples/config.json
python3 argus_sentinel.py --alerts alerts.json --json
```

## Demo (real output)

```text
$ python3 argus_sentinel.py --demo
ArgusSentinel triage queue: 5 unique alert(s) from 6 received (1 duplicate(s) collapsed)
Priorities: P1=2, P2=0, P3=2, P4=1

[P1] score 80/100 SLA 30m - Ransomware note dropped + shadow copy deletion
     severity=critical asset=file-server-01 (critical) src=203.0.113.44 fp=92dbf2e10853
     MITRE: T1486 Data Encrypted for Impact
     Next (human-approved): Isolate host (analyst-approved), preserve image, check backups

[P1] score 73/100 SLA 30m x2 - Brute force credential attack on VPN gateway
     severity=high asset=vpn-gateway (critical) src=198.51.100.23 fp=9405692daa2b
     MITRE: T1110 Brute Force
     Next (human-approved): Check lockouts/MFA, review successful logons from source

[P3] score 40/100 SLA 480m - Encoded PowerShell execution
     severity=high asset=ws-analyst-07 (standard) src=- fp=7ad416b6e2e5
     MITRE: T1059.001 PowerShell
     Next (human-approved): Capture full command line, check parent process and user

[P3] score 33/100 SLA 480m - Phishing email reported by user
     severity=medium asset=mail-gateway (standard) src=192.0.2.15 fp=75378a73d464
     MITRE: T1566 Phishing
     Next (human-approved): Pull message, search mailbox for other recipients, block sender domain

[P4] score 23/100 SLA 1440m - Port scan from internal lab range
     severity=low asset=lab-switch (standard) src=10.0.5.9 fp=6b388cd8fcd5
     MITRE: T1046 Network Service Discovery
     Next (human-approved): Confirm authorised scanning; otherwise hunt source host

No automated containment was performed. Actions above require analyst approval.
```

## MITRE ATT&CK mapping

| Technique | Where it applies |
|---|---|
| Data Encrypted for Impact (T1486) | Ransomware signatures |
| Brute Force (T1110) | Credential attacks |
| PowerShell (T1059.001) | Encoded execution |
| Phishing (T1566) | Reported phish |
| Network Service Discovery (T1046) | Scanning |
| Exploit Public-Facing Application (T1190) | Auth bypass, missing authentication, SQL/command injection, path traversal (KEV-style edge/app flaws) |
| Default Accounts (T1078.001) | Hard-coded/default credentials in appliances |

## Tests

```bash
pip install pytest
python -m pytest tests -q   # 14 tests
```

CI runs the suite on Python 3.11 and 3.12 (`.github/workflows/tests.yml`).

## Limitations

- Keyword signature mapping is a starting point, not ground truth - unmapped alerts say so.
- Scoring weights are transparent defaults; tune them to your environment and document changes.
- Deduplication is exact-fingerprint; near-duplicate correlation belongs in the SIEM/SOAR.

## Roadmap

- CSV/ECS alert ingestion alongside JSON.
- Analyst disposition feedback loop (true/false positive) to recalibrate weights.
- Shift-handover report export (Markdown).

## Safety

Defensive use on systems/data you own or are authorised to analyse.
No network calls, no active scanning, no automated containment.
See `SECURITY.md`.
