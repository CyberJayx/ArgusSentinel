#!/usr/bin/env python3
"""ArgusSentinel - SOC alert triage queue (Cyberjay).

Offline, stdlib-only. Ingests alert JSON (SIEM/IDS/EDR style), normalises
and deduplicates it, scores priority from severity + asset criticality +
signature, maps likely MITRE ATT&CK techniques, and produces a triage
queue with *recommended, human-approved* next actions.

Deliberately NOT included: autonomous blocking/isolation, AI calls, or
notification blasting. Containment decisions stay with an analyst; this
tool makes the queue legible so that decision is fast and documented.

Usage:
  python3 argus_sentinel.py --demo
  python3 argus_sentinel.py --alerts samples/alerts.json --config samples/config.json
  python3 argus_sentinel.py --alerts alerts.json --json
"""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass, field, asdict

SEVERITY_POINTS = {"critical": 40, "high": 30, "medium": 18, "low": 8, "info": 2}
# keyword -> (MITRE technique, analyst action)
SIGNATURE_MAP = [
    ("ransom", "T1486 Data Encrypted for Impact", "Isolate host (analyst-approved), preserve image, check backups"),
    ("shadow", "T1490 Inhibit System Recovery", "Treat as ransomware precursor; isolate and hunt for encryption"),
    ("mimikatz", "T1003.001 LSASS Memory", "Reset exposed credentials, hunt for lateral movement"),
    ("hard-coded credential", "T1078.001 Default Accounts", "Check vendor advisory/KEV listing, rotate or disable default account, hunt for logons"),
    ("hardcoded credential", "T1078.001 Default Accounts", "Check vendor advisory/KEV listing, rotate or disable default account, hunt for logons"),
    ("authentication bypass", "T1190 Exploit Public-Facing Application", "Check vendor advisory/KEV listing and patch state, hunt for sessions created without valid logon"),
    ("auth bypass", "T1190 Exploit Public-Facing Application", "Check vendor advisory/KEV listing and patch state, hunt for sessions created without valid logon"),
    ("missing authentication", "T1190 Exploit Public-Facing Application", "Check vendor advisory/KEV listing and patch state, hunt access logs for unauthenticated calls to the critical function"),
    ("sql injection", "T1190 Exploit Public-Facing Application", "Check vendor advisory/KEV listing and patch state, hunt web logs for injection payloads and unusual database errors/exports"),
    ("command injection", "T1190 Exploit Public-Facing Application", "Check vendor advisory/KEV listing and patch state, hunt for child processes spawned by the web service account"),
    ("path traversal", "T1190 Exploit Public-Facing Application", "Check vendor advisory/KEV listing and patch state, hunt web logs for ../ sequences and reads outside the web root"),
    ("credential", "T1110 Brute Force", "Check lockouts/MFA, review successful logons from source"),
    ("brute", "T1110 Brute Force", "Check lockouts/MFA, review successful logons from source"),
    ("powershell", "T1059.001 PowerShell", "Capture full command line, check parent process and user"),
    ("phish", "T1566 Phishing", "Pull message, search mailbox for other recipients, block sender domain"),
    ("beacon", "T1071.001 Web Protocols (C2)", "Capture destination, check proxy/DNS history for other hosts"),
    ("exfil", "T1048 Exfiltration Over Alternative Protocol", "Quantify data volume, identify owner, preserve NetFlow"),
    ("scan", "T1046 Network Service Discovery", "Confirm authorised scanning; otherwise hunt source host"),
    ("malware", "T1204 User Execution", "Quarantine sample hash, search fleet for same hash"),
]
DEFAULT_ACTION = "Validate alert, enrich indicators, decide escalate/close with note"


@dataclass
class TriagedAlert:
    fingerprint: str
    title: str
    severity: str
    source_ip: str = ""
    dest_host: str = ""
    asset_criticality: str = "standard"
    score: int = 0
    priority: str = "P4"
    sla_minutes: int = 1440
    mitre: str = "Unmapped"
    recommended_action: str = DEFAULT_ACTION
    duplicates: int = 0
    raw: dict = field(default_factory=dict)


def fingerprint(alert: dict) -> str:
    key = "|".join(str(alert.get(k, "")).lower() for k in
                   ("signature", "title", "src_ip", "source_ip", "dest_host", "target_host"))
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def normalise(alert: dict, critical_assets: list[str]) -> TriagedAlert:
    title = str(alert.get("signature") or alert.get("title") or alert.get("message") or "Untitled alert")
    severity = str(alert.get("severity", "medium")).lower()
    if severity not in SEVERITY_POINTS:
        severity = "medium"
    dest = str(alert.get("dest_host") or alert.get("target_host") or alert.get("host") or "")
    critical = any(a and a.lower() in dest.lower() for a in critical_assets)
    score = SEVERITY_POINTS[severity] + (25 if critical else 0)
    mitre, action = "Unmapped", DEFAULT_ACTION
    low = title.lower()
    for keyword, technique, act in SIGNATURE_MAP:
        if keyword in low:
            mitre, action = technique, act
            score += 10
            break
    if alert.get("src_ip") or alert.get("source_ip"):
        score += 5  # external indicator present = enrichable, slightly higher
    score = min(100, score)
    priority, sla = (("P1", 30) if score >= 70 else ("P2", 120) if score >= 50
                     else ("P3", 480) if score >= 30 else ("P4", 1440))
    return TriagedAlert(
        fingerprint=fingerprint(alert), title=title, severity=severity,
        source_ip=str(alert.get("src_ip") or alert.get("source_ip") or ""),
        dest_host=dest, asset_criticality="critical" if critical else "standard",
        score=score, priority=priority, sla_minutes=sla, mitre=mitre,
        recommended_action=action, raw=alert)


def triage(alerts: list[dict], critical_assets: list[str] | None = None) -> dict:
    critical_assets = critical_assets or []
    by_fp: dict[str, TriagedAlert] = {}
    for alert in alerts:
        item = normalise(alert, critical_assets)
        if item.fingerprint in by_fp:
            by_fp[item.fingerprint].duplicates += 1
            # repeated sightings raise urgency a little, capped
            by_fp[item.fingerprint].score = min(100, by_fp[item.fingerprint].score + 3)
        else:
            by_fp[item.fingerprint] = item
    queue = sorted(by_fp.values(), key=lambda a: (-a.score, a.title))
    counts = {p: sum(1 for a in queue if a.priority == p) for p in ("P1", "P2", "P3", "P4")}
    return {"alerts_in": len(alerts), "unique_alerts": len(queue),
            "duplicates_collapsed": len(alerts) - len(queue),
            "priority_counts": counts,
            "queue": [asdict(a) for a in queue]}


DEMO_ALERTS = [
    {"signature": "Ransomware note dropped + shadow copy deletion", "severity": "critical",
     "src_ip": "203.0.113.44", "dest_host": "file-server-01"},
    {"signature": "Brute force credential attack on VPN gateway", "severity": "high",
     "src_ip": "198.51.100.23", "dest_host": "vpn-gateway"},
    {"signature": "Brute force credential attack on VPN gateway", "severity": "high",
     "src_ip": "198.51.100.23", "dest_host": "vpn-gateway"},
    {"signature": "Encoded PowerShell execution", "severity": "high",
     "src_ip": "", "dest_host": "ws-analyst-07"},
    {"signature": "Phishing email reported by user", "severity": "medium",
     "src_ip": "192.0.2.15", "dest_host": "mail-gateway"},
    {"signature": "Port scan from internal lab range", "severity": "low",
     "src_ip": "10.0.5.9", "dest_host": "lab-switch"},
]
DEMO_CRITICAL = ["file-server", "vpn-gateway", "production-database"]


def render(result: dict) -> str:
    lines = [f"ArgusSentinel triage queue: {result['unique_alerts']} unique alert(s) "
             f"from {result['alerts_in']} received "
             f"({result['duplicates_collapsed']} duplicate(s) collapsed)",
             "Priorities: " + ", ".join(f"{k}={v}" for k, v in result["priority_counts"].items())]
    for a in result["queue"]:
        dup = f" x{a['duplicates'] + 1}" if a["duplicates"] else ""
        lines.append(f"\n[{a['priority']}] score {a['score']}/100 SLA {a['sla_minutes']}m{dup} - {a['title']}")
        lines.append(f"     severity={a['severity']} asset={a['dest_host'] or '-'} "
                     f"({a['asset_criticality']}) src={a['source_ip'] or '-'} fp={a['fingerprint']}")
        lines.append(f"     MITRE: {a['mitre']}")
        lines.append(f"     Next (human-approved): {a['recommended_action']}")
    lines.append("\nNo automated containment was performed. Actions above require analyst approval.")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="ArgusSentinel SOC alert triage (offline)")
    ap.add_argument("--alerts", help="JSON file: list of alert objects")
    ap.add_argument("--config", help='JSON config: {"critical_assets": [...]}')
    ap.add_argument("--demo", action="store_true", help="synthetic sample queue")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.demo:
        result = triage(DEMO_ALERTS, DEMO_CRITICAL)
    elif args.alerts:
        with open(args.alerts, encoding="utf-8") as fh:
            alerts = json.load(fh)
        critical = []
        if args.config:
            with open(args.config, encoding="utf-8") as fh:
                critical = json.load(fh).get("critical_assets", [])
        result = triage(alerts, critical)
    else:
        ap.print_help()
        return 2
    print(json.dumps(result, indent=2) if args.json else render(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
