import urllib.request
import json
from app.core.database import SessionLocal
from app.models.investigation import Investigation
from app.models.artifact import Artifact

BASE_URL = "http://127.0.0.1:8000"

def get(path):
    req = urllib.request.Request(f"{BASE_URL}{path}")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def post(path, body=None):
    req = urllib.request.Request(f"{BASE_URL}{path}", data=body, method="POST")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def test_database_threat_persistence():
    print("=== Testing Database Threat Persistence & Multi-Vector Storage ===")
    db = SessionLocal()
    try:
        # Create a temporary test investigation record
        inv = Investigation(
            case_id="MG-TEST-DAY3-CORR",
            case_name="Synthetic Threat Correlation Test Case",
            investigator="Forensic Auditor",
            file_name="memdump_test.raw",
            file_path="C:\\test\\memdump_test.raw",
            file_size=1048576,
            sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            file_extension=".raw",
            status="COMPLETED",
            progress=100,
        )
        db.add(inv)
        db.commit()
        db.refresh(inv)
        inv_id = inv.id

        # Insert process artifacts: Office spawning shell + mimikatz
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="PROCESS",
            severity="INFO",
            title="winword.exe",
            data={"PID": 1000, "PPID": 4, "ImageFileName": "winword.exe"},
        ))
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="PROCESS",
            severity="INFO",
            title="powershell.exe",
            data={
                "PID": 1024,
                "PPID": 1000,
                "ImageFileName": "powershell.exe",
                "CommandLine": "powershell.exe -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
            },
        ))
        # Insert network socket for PID 1024 to C2 port 4444
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="NETWORK",
            severity="INFO",
            title="Socket: powershell.exe",
            data={
                "PID": 1024,
                "Proto": "TCP",
                "LocalAddr": "192.168.1.10",
                "LocalPort": 49300,
                "ForeignAddr": "185.220.101.5",
                "ForeignPort": 4444,
                "State": "ESTABLISHED",
                "Owner": "powershell.exe",
            },
        ))
        # Insert malfind RWX section for PID 1024
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="MALFIND",
            severity="HIGH",
            title="Malfind Injected Section",
            data={
                "PID": 1024,
                "Process": "powershell.exe",
                "Protection": "PAGE_EXECUTE_READWRITE",
                "Start VPN": "0x1d40000",
                "End VPN": "0x1d4ffff",
                "CommitCharge": 1,
                "Tag": "VadS",
                "Disasm": "mov eax, 1; ret",
            },
        ))
        db.commit()

        # Trigger detection via API
        print(f"Triggering threat detection for test case {inv_id}...")
        status, _, data = post(f"/api/v1/investigations/{inv_id}/threats/detect")
        assert status == 200
        res = json.loads(data.decode("utf-8"))
        print(f"Detection Result: Total={res['total_threats']}, High/Crit={res['high_critical_threats']}, Risk Score={res['risk_score']} ({res['risk_level']})")
        assert res["risk_score"] >= 80, "Multi-vector intrusion must evaluate to CRITICAL risk"
        assert res["risk_level"] == "CRITICAL"

        # Fetch Summary
        status, _, data = get(f"/api/v1/investigations/{inv_id}/threats/summary")
        assert status == 200
        summary = json.loads(data.decode("utf-8"))
        print(f"Summary: Risk={summary['risk_score']}, Total={summary['total_findings']}")
        print(f"Severity Breakdown: {summary['severity_breakdown']}")
        print(f"Category Breakdown: {summary['category_breakdown']}")
        print(f"Top Affected Processes: {summary['top_affected_processes']}")

        # Fetch Threat List and check for Correlated Threat
        status, _, data = get(f"/api/v1/investigations/{inv_id}/threats")
        assert status == 200
        threat_list = json.loads(data.decode("utf-8"))
        corr_threats = [t for t in threat_list["threats"] if t.get("is_correlated")]
        assert len(corr_threats) >= 1, "Correlated multi-vector threat must be present in API results"
        print(f"Correlated Threat Found: '{corr_threats[0]['title']}' (Score: {corr_threats[0]['risk_score']})")

        # Clean up synthetic test case
        db.query(Artifact).filter(Artifact.investigation_id == inv_id).delete()
        db.query(Investigation).filter(Investigation.id == inv_id).delete()
        db.commit()
        print("Synthetic test case cleaned up successfully.")

    finally:
        db.close()

if __name__ == "__main__":
    test_database_threat_persistence()
