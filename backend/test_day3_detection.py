import urllib.request
import urllib.parse
import json
import sys
from app.services.rules_engine import RulesEngine

BASE_URL = "http://127.0.0.1:8000"

def get(path):
    req = urllib.request.Request(f"{BASE_URL}{path}")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def post(path, body=None):
    req = urllib.request.Request(f"{BASE_URL}{path}", data=body, method="POST")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def test_rules_engine_synthetic_fixtures():
    print("\n--- 1. Testing Rules Engine with Synthetic Fixtures (Clearly Marked Unit Tests) ---")
    
    synthetic_processes = [
        # Normal process
        {"PID": 4, "PPID": 0, "ImageFileName": "System", "CommandLine": ""},
        {"PID": 600, "PPID": 4, "ImageFileName": "smss.exe", "CommandLine": r"\SystemRoot\System32\smss.exe"},
        {"PID": 700, "PPID": 600, "ImageFileName": "wininit.exe", "CommandLine": "wininit.exe"},
        # 1. Office spawning shell (MG-PROC-001)
        {"PID": 1200, "PPID": 4, "ImageFileName": "winword.exe", "CommandLine": r"C:\Office\WINWORD.EXE"},
        {"PID": 1208, "PPID": 1200, "ImageFileName": "powershell.exe", "CommandLine": "powershell.exe -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA="},
        # 2. System process parent mismatch (MG-PROC-002: lsass spawned by explorer instead of wininit)
        {"PID": 3000, "PPID": 4, "ImageFileName": "explorer.exe", "CommandLine": "explorer.exe"},
        {"PID": 2040, "PPID": 3000, "ImageFileName": "lsass.exe", "CommandLine": "C:\\Windows\\System32\\lsass.exe"},
        # 3. DKOM unlinked process (MG-PROC-003)
        {"PID": 3120, "PPID": 700, "ImageFileName": "rootkit_svc.exe", "CommandLine": "", "is_unlinked": True, "source_plugin": "windows.psscan"},
        # 4. Suspicious execution directory (MG-PROC-004: running from AppData)
        {"PID": 4010, "PPID": 1000, "ImageFileName": "update.exe", "CommandLine": r"C:\Users\Target\AppData\Roaming\update.exe"},
        # 5. Typo-squatting masquerade (MG-PROC-005: svch0st.exe)
        {"PID": 4020, "PPID": 700, "ImageFileName": "svch0st.exe", "CommandLine": "svch0st.exe"},
        # 6. Ransomware inhibitor (MG-CMD-006)
        {"PID": 5010, "PPID": 1208, "ImageFileName": "vssadmin.exe", "CommandLine": "vssadmin delete shadows /all /quiet"},
        # 7. Credential dumping (MG-CMD-007)
        {"PID": 5020, "PPID": 1208, "ImageFileName": "rundll32.exe", "CommandLine": "rundll32.exe C:\\tools\\mimikatz.dll,sekurlsa::logonpasswords"},
    ]

    synthetic_connections = [
        # Normal socket
        {"PID": 700, "Proto": "TCP", "LocalAddr": "192.168.1.50", "LocalPort": 49152, "ForeignAddr": "192.168.1.1", "ForeignPort": 445, "State": "ESTABLISHED"},
        # 8. Shell with remote socket (MG-NET-001) + C2 port 4444 (MG-NET-002) on PID 1208!
        {"PID": 1208, "Proto": "TCP", "LocalAddr": "192.168.1.50", "LocalPort": 49200, "ForeignAddr": "198.51.100.25", "ForeignPort": 4444, "State": "ESTABLISHED", "Owner": "powershell.exe"},
    ]

    synthetic_malfind = [
        # 9. Injected RWX section on PID 1208 (MG-MEM-001)
        {
            "PID": 1208,
            "Process": "powershell.exe",
            "Protection": "PAGE_EXECUTE_READWRITE",
            "Start VPN": "0x20a0000",
            "End VPN": "0x20affff",
            "CommitCharge": 1,
            "Tag": "VadS",
            "Hexdump": "4d 5a 90 00 03 00 00 00 ...",
            "Disasm": "push ebp; mov ebp, esp; sub esp, 0x20",
        }
    ]

    findings = RulesEngine.evaluate_all(
        processes=synthetic_processes,
        connections=synthetic_connections,
        malfind_hits=synthetic_malfind,
    )

    print(f"    Evaluated {len(findings)} explainable threat detections.")
    rule_ids = {f["rule_id"] for f in findings}
    print(f"    Triggered Rule IDs: {sorted(list(rule_ids))}")

    # Verify key detections were triggered
    assert any("MG-PROC-001" in r for r in rule_ids), "Office spawning shell must be detected"
    assert any("MG-PROC-002" in r for r in rule_ids), "Parent PID spoofing must be detected"
    assert any("MG-PROC-003" in r for r in rule_ids), "DKOM unlinked process must be detected"
    assert any("MG-PROC-004" in r for r in rule_ids), "Suspicious directory execution must be detected"
    assert any("MG-PROC-005" in r for r in rule_ids), "Typo-squatting masquerade must be detected"
    assert any("MG-CMD-001" in r for r in rule_ids), "Encoded command must be detected"
    assert any("MG-CMD-006" in r for r in rule_ids), "Shadow copy deletion must be detected"
    assert any("MG-CMD-007" in r for r in rule_ids), "Credential dumping must be detected"
    assert any("MG-NET-001" in r for r in rule_ids), "Shell remote socket must be detected"
    assert any("MG-NET-002" in r for r in rule_ids), "Suspicious C2 port must be detected"
    assert any("MG-MEM-001" in r for r in rule_ids), "Malfind RWX injection must be detected"

    # Verify Multi-Vector Correlation: PID 1208 has Process Execution + CmdLine + Net C2 + Memory Injection
    corr_findings = [f for f in findings if f.get("is_correlated")]
    print(f"    Correlated Multi-Vector Findings: {len(corr_findings)}")
    assert len(corr_findings) >= 1, "Multi-vector threat correlation must be triggered for PID 1208"
    assert corr_findings[0]["pid"] == 1208
    print(f"    Correlation Title: {corr_findings[0]['title']}")
    print(f"    Correlation Rule: {corr_findings[0]['rule_id']}")

    # Verify Risk Score Formula
    risk_score, risk_level = RulesEngine.calculate_investigation_risk_score(findings)
    print(f"    Calculated Investigation Risk Score: {risk_score}/100 ({risk_level})")
    assert risk_score >= 80, "High volume of critical threats must evaluate to CRITICAL risk"
    assert risk_level == "CRITICAL"

    print("    [PASS] Synthetic Fixtures & Correlation Engine Verified!")

def test_empty_artifacts_handling():
    print("\n--- 2. Testing Empty / Failed Plugin Artifacts Handling ---")
    findings = RulesEngine.evaluate_all(processes=[], connections=[], malfind_hits=[])
    assert len(findings) == 0, "No threats should be fabricated on empty artifacts"
    score, level = RulesEngine.calculate_investigation_risk_score(findings)
    assert score == 0, "Risk score must be 0 for empty artifacts"
    assert level == "MINIMAL", "Risk level must be MINIMAL for empty artifacts"
    print("    [PASS] Empty analysis produces 0 threats and 0 risk score (No fabrication).")

def test_api_threat_endpoints():
    print("\n--- 3. Testing Backend Threat APIs on Running Server ---")

    # Fetch existing investigations or create a test investigation
    status, _, data = get("/api/v1/investigations")
    assert status == 200
    invs = json.loads(data.decode("utf-8"))
    
    if not invs:
        print("    No existing investigation found. Uploading test evidence for endpoint testing...")
        boundary = "----WebKitFormBoundary7MA4YWxkTrZu0gW"
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="endpoint_test.raw"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
            f"TEST_IMAGE_DATA_PADDING_BYTES\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="case_name"\r\n\r\n'
            f"API Test Case\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="investigator"\r\n\r\n'
            f"QA Engineer\r\n"
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="description"\r\n\r\n'
            f"Automated test case for threat API endpoints\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{BASE_URL}/api/v1/investigations/upload",
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            new_inv = json.loads(resp.read().decode("utf-8"))
            invs = [new_inv]

    inv_id = invs[0]["id"]
    print(f"    Testing on Investigation ID: {inv_id} (Case: {invs[0]['case_id']})")

    # 1. Test Threat Summary Endpoint
    print(f"    [3.1] Testing GET /api/v1/investigations/{inv_id}/threats/summary...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/threats/summary")
    assert status == 200
    summary = json.loads(data.decode("utf-8"))
    print(f"          Risk Score: {summary.get('risk_score')}, Risk Level: {summary.get('risk_level')}")
    print(f"          Total Findings: {summary.get('total_findings')}")
    print(f"          Severity Breakdown: {summary.get('severity_breakdown')}")

    # 2. Test Threat List Endpoint
    print(f"    [3.2] Testing GET /api/v1/investigations/{inv_id}/threats...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/threats")
    assert status == 200
    threats_res = json.loads(data.decode("utf-8"))
    print(f"          Returned Threats Count: {threats_res.get('count')}")

    # 3. Test Threat Detection Trigger (POST detect)
    print(f"    [3.3] Testing POST /api/v1/investigations/{inv_id}/threats/detect (Duplicate prevention check)...")
    status, _, data = post(f"/api/v1/investigations/{inv_id}/threats/detect")
    assert status == 200
    detect_res = json.loads(data.decode("utf-8"))
    print(f"          Detect Response: {detect_res.get('message')}, Total: {detect_res.get('total_threats')}")

    # Re-trigger to verify duplicate prevention
    status, _, data = post(f"/api/v1/investigations/{inv_id}/threats/detect")
    assert status == 200
    detect_res_2 = json.loads(data.decode("utf-8"))
    assert detect_res["total_threats"] == detect_res_2["total_threats"], "Re-detect must prevent duplicate threat records!"
    print(f"          [PASS] Idempotency & duplicate prevention verified ({detect_res_2['total_threats']} == {detect_res['total_threats']}).")

    # 4. Test Severity Filtering
    print(f"    [3.4] Testing Severity Filter GET /api/v1/investigations/{inv_id}/threats?severity=CRITICAL...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/threats?severity=CRITICAL")
    assert status == 200
    filtered = json.loads(data.decode("utf-8"))
    for t in filtered.get("threats", []):
        assert t["severity"] == "CRITICAL", f"Expected CRITICAL, got {t['severity']}"
    print(f"          [PASS] Severity filter returned {filtered.get('count')} CRITICAL threats.")

    print("\n=== ALL DAY 3 THREAT DETECTION & RISK SCORING TESTS PASSED! ===")

if __name__ == "__main__":
    test_rules_engine_synthetic_fixtures()
    test_empty_artifacts_handling()
    test_api_threat_endpoints()
