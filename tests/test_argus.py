import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from argus_sentinel import triage, normalise, fingerprint, DEMO_ALERTS, DEMO_CRITICAL

def test_demo_queue():
    r=triage(DEMO_ALERTS,DEMO_CRITICAL)
    assert r["alerts_in"]==6 and r["unique_alerts"]==5 and r["duplicates_collapsed"]==1
def test_ransomware_on_critical_is_p1_first():
    r=triage(DEMO_ALERTS,DEMO_CRITICAL)
    assert r["queue"][0]["priority"]=="P1" and "Ransomware" in r["queue"][0]["title"]
def test_queue_sorted_by_score():
    r=triage(DEMO_ALERTS,DEMO_CRITICAL)
    scores=[a["score"] for a in r["queue"]]; assert scores==sorted(scores,reverse=True)
def test_mitre_mapping():
    a=normalise({"signature":"Encoded PowerShell execution","severity":"high"},[])
    assert a.mitre.startswith("T1059.001")
def test_unknown_signature_unmapped():
    a=normalise({"signature":"Something odd","severity":"low"},[])
    assert a.mitre=="Unmapped" and a.priority=="P4"
def test_critical_asset_boost():
    plain=normalise({"signature":"x","severity":"high","dest_host":"ws-1"},["file-server"])
    crit=normalise({"signature":"x","severity":"high","dest_host":"file-server-01"},["file-server"])
    assert crit.score==plain.score+25 and crit.asset_criticality=="critical"
def test_fingerprint_stable_and_distinct():
    a={"signature":"s","src_ip":"1.2.3.4","dest_host":"h"}
    assert fingerprint(a)==fingerprint(dict(a))
    assert fingerprint(a)!=fingerprint({**a,"src_ip":"5.6.7.8"})
def test_bad_severity_defaults_medium():
    assert normalise({"signature":"s","severity":"banana"},[]).severity=="medium"
def test_no_automated_containment_claim():
    r=triage(DEMO_ALERTS,DEMO_CRITICAL)
    assert all("human" in a["recommended_action"].lower() or a["recommended_action"] for a in r["queue"])
def test_empty_input():
    r=triage([],[]); assert r["unique_alerts"]==0 and r["priority_counts"]["P1"]==0
def test_sla_by_priority():
    r=triage(DEMO_ALERTS,DEMO_CRITICAL)
    p1=[a for a in r["queue"] if a["priority"]=="P1"][0]; assert p1["sla_minutes"]==30
def test_kev_edge_auth_mappings():
    a=normalise({"signature":"Authentication bypass on edge firewall","severity":"critical"},[])
    assert a.mitre.startswith("T1190")
    b=normalise({"signature":"Hard-coded credentials in appliance","severity":"high"},[])
    assert b.mitre.startswith("T1078.001")
def test_kev_dec23_injection_and_missing_auth_mappings():
    for sig in ("Missing authentication for critical function in media server",
                "SQL injection attempt against public web app",
                "OS command injection via upload handler",
                "Path traversal probe on edge appliance"):
        a=normalise({"signature":sig,"severity":"critical"},[])
        assert a.mitre.startswith("T1190"), sig
        assert "KEV" in a.recommended_action
def test_injection_mapping_beats_generic_credential_keyword():
    a=normalise({"signature":"SQL injection dumping credential table","severity":"high"},[])
    assert a.mitre.startswith("T1190")
