import urllib.request
import urllib.parse
import json
import time
import os
import io

BASE_URL = "http://127.0.0.1:8000"
AUTH_TOKEN = None

def ensure_auth():
    global AUTH_TOKEN
    if AUTH_TOKEN:
        return
    email = f"e2e_analyst_{os.urandom(3).hex()}@memoryguard.org"
    body = json.dumps({
        "full_name": "E2E Lead Analyst",
        "email": email,
        "password": "E2EPassword2026!"
    }).encode("utf-8")
    req = urllib.request.Request(f"{BASE_URL}/api/v1/auth/register", data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req) as resp:
        res_json = json.loads(resp.read().decode("utf-8"))
        AUTH_TOKEN = res_json.get("access_token")

def get(path):
    ensure_auth()
    req = urllib.request.Request(f"{BASE_URL}{path}")
    if AUTH_TOKEN:
        req.add_header("Authorization", f"Bearer {AUTH_TOKEN}")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def post_json(path, data_dict=None):
    ensure_auth()
    body = json.dumps(data_dict).encode("utf-8") if data_dict else b""
    req = urllib.request.Request(f"{BASE_URL}{path}", data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    if AUTH_TOKEN:
        req.add_header("Authorization", f"Bearer {AUTH_TOKEN}")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def post_multipart(path, fields, file_field, filename, file_bytes):
    ensure_auth()
    boundary = "----MemoryGuardBoundary7MA4YWxkTrZu0gW"
    data = io.BytesIO()
    for k, v in fields.items():
        data.write(f"--{boundary}\r\n".encode("utf-8"))
        data.write(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8"))
        data.write(f"{v}\r\n".encode("utf-8"))
    data.write(f"--{boundary}\r\n".encode("utf-8"))
    data.write(f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'.encode("utf-8"))
    data.write(b"Content-Type: application/octet-stream\r\n\r\n")
    data.write(file_bytes)
    data.write(b"\r\n")
    data.write(f"--{boundary}--\r\n".encode("utf-8"))

    req = urllib.request.Request(f"{BASE_URL}{path}", data=data.getvalue(), method="POST")
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    if AUTH_TOKEN:
        req.add_header("Authorization", f"Bearer {AUTH_TOKEN}")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def delete(path):
    ensure_auth()
    req = urllib.request.Request(f"{BASE_URL}{path}", method="DELETE")
    if AUTH_TOKEN:
        req.add_header("Authorization", f"Bearer {AUTH_TOKEN}")
    with urllib.request.urlopen(req) as resp:
        return resp.status, resp.headers, resp.read()

def run_day4_e2e_tests():
    print("=" * 70)
    print("MEMORYGUARD DAY 4: COMPREHENSIVE END-TO-END QA & DEMO VERIFICATION")
    print("=" * 70)

    # 1. System Health Check
    print("\n[STEP 1] Testing /health and System Status...")
    status, _, data = get("/health")
    assert status == 200
    health = json.loads(data.decode("utf-8"))
    print(f"    Status: {health.get('status')}")
    print(f"    Volatility 3 Available: {health.get('volatility_available')}")
    print(f"    Database: {health.get('database')}")
    assert health.get("volatility_available") is True

    # 2. Ingest Memory Dump Sample
    print("\n[STEP 2] Ingesting Memory Dump Sample with Streaming SHA-256...")
    sample_content = b"\x00" * 1024 * 64 + b"COMPROMISED_HOST_MEMORY_DUMP_STREAM_VALIDATION"
    status, _, data = post_multipart(
        path="/api/v1/investigations/upload",
        fields={
            "case_name": "E2E Final QA Case",
            "investigator": "Lead Forensic Engineer",
            "description": "Final Day 4 automated end-to-end integration and demonstration case.",
        },
        file_field="file",
        filename="e2e_evidence_dump.raw",
        file_bytes=sample_content,
    )
    assert status == 201, f"Upload failed with status {status}"
    inv = json.loads(data.decode("utf-8"))
    inv_id = inv["id"]
    case_id = inv["case_id"]
    sha256 = inv["sha256_hash"]
    print(f"    Investigation Created: ID {inv_id}, Case ID {case_id}")
    print(f"    Calculated SHA-256 Hash: {sha256}")
    assert len(sha256) == 64, "SHA-256 hash must be 64 hexadecimal characters"

    # 3. Verify Investigation Detail and 7 Default Registered Plugins
    print("\n[STEP 3] Verifying Registered Volatility 3 Analysis Jobs...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}")
    assert status == 200
    detail = json.loads(data.decode("utf-8"))
    jobs = detail.get("jobs", [])
    registered_plugins = [j["plugin_name"] for j in jobs]
    print(f"    Registered Plugins ({len(registered_plugins)}): {registered_plugins}")
    assert len(registered_plugins) == 7, "All 7 Volatility 3 plugins must be registered"

    # 4. Process Tree & Malfind Endpoints (Empty / Initial State)
    print("\n[STEP 4] Verifying Process Tree & Malfind Endpoints...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/processes/tree")
    assert status == 200
    status, _, data = get(f"/api/v1/investigations/{inv_id}/malfind")
    assert status == 200
    print("    Process Tree and Malfind endpoints returned HTTP 200.")

    # 5. Insert Synthetic Forensic Artifacts for Complete Threat Demonstration
    print("\n[STEP 5] Populating Forensic Artifacts (Process, Network, Malfind, CmdLine)...")
    from app.core.database import SessionLocal
    from app.models.artifact import Artifact
    db = SessionLocal()
    try:
        # Process 1: Office Macro
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="PROCESS",
            severity="INFO",
            title="winword.exe",
            data={"PID": 2400, "PPID": 4, "ImageFileName": "winword.exe", "Threads": 12, "Handles": 320, "CreateTime": "2026-11-21 08:30:12 UTC"},
        ))
        # Process 2: Spawned PowerShell with Encoded Command
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="PROCESS",
            severity="INFO",
            title="powershell.exe",
            data={
                "PID": 2412,
                "PPID": 2400,
                "ImageFileName": "powershell.exe",
                "CommandLine": "powershell.exe -w hidden -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
                "Threads": 8,
                "Handles": 190,
                "CreateTime": "2026-11-21 08:30:15 UTC",
            },
        ))
        # Process 3: DKOM Unlinked Rootkit Service
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="PROCESS",
            severity="CRITICAL",
            title="stealth_driver.exe",
            data={
                "PID": 3900,
                "PPID": 600,
                "ImageFileName": "stealth_driver.exe",
                "source_plugin": "windows.psscan",
                "is_unlinked": True,
                "Offset(V)": "0x85c21000",
                "Threads": 2,
                "Handles": 15,
                "CreateTime": "2026-11-21 08:35:00 UTC",
            },
        ))
        # Network Socket for PID 2412 connecting to C2 port 4444
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="NETWORK",
            severity="CRITICAL",
            title="Socket: powershell.exe -> 185.220.101.5:4444",
            data={
                "PID": 2412,
                "Proto": "TCP",
                "LocalAddr": "192.168.1.15",
                "LocalPort": 49200,
                "ForeignAddr": "185.220.101.5",
                "ForeignPort": 4444,
                "State": "ESTABLISHED",
                "Owner": "powershell.exe",
            },
        ))
        # Malfind Injected RWX Memory Section on PID 2412
        db.add(Artifact(
            investigation_id=inv_id,
            artifact_type="MALFIND",
            severity="CRITICAL",
            title="RWX Injected Allocation (powershell.exe)",
            data={
                "PID": 2412,
                "Process": "powershell.exe",
                "Protection": "PAGE_EXECUTE_READWRITE",
                "Start VPN": "0x2a00000",
                "End VPN": "0x2a0ffff",
                "CommitCharge": 1,
                "Tag": "VadS",
                "Disasm": "mov eax, 1; call [ebp-4]; ret",
                "Hexdump": "4d 5a 90 00 03 00 00 00 04 00 00 00 ...",
            },
        ))
        db.commit()
        print("    Artifacts committed successfully.")
    finally:
        db.close()

    # 6. Trigger Threat Detection & Correlation
    print("\n[STEP 6] Triggering Explainable Threat Detection & Multi-Vector Correlation...")
    status, _, data = post_json(f"/api/v1/investigations/{inv_id}/threats/detect")
    assert status == 200
    detect_res = json.loads(data.decode("utf-8"))
    print(f"    Threats Detected: {detect_res.get('total_threats')}")
    print(f"    High/Critical Threats: {detect_res.get('high_critical_threats')}")
    print(f"    Investigation Risk Score: {detect_res.get('risk_score')}/100 ({detect_res.get('risk_level')})")
    assert detect_res.get("total_threats") >= 5, "Expected at least 5 threat detections"
    assert detect_res.get("risk_score") >= 80, "Expected CRITICAL risk score >= 80"

    # 7. Threat Summary Verification
    print("\n[STEP 7] Verifying /threats/summary Endpoint...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/threats/summary")
    assert status == 200
    summary = json.loads(data.decode("utf-8"))
    print(f"    Severity Breakdown: {summary.get('severity_breakdown')}")
    print(f"    Category Breakdown: {summary.get('category_breakdown')}")
    print(f"    Top Affected Processes: {summary.get('top_affected_processes')}")
    assert summary.get("severity_breakdown", {}).get("CRITICAL", 0) >= 3

    # 8. Check Threat List & Multi-Vector Correlated Finding
    print("\n[STEP 8] Verifying Correlated Multi-Vector Attack Finding...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/threats")
    assert status == 200
    threats_data = json.loads(data.decode("utf-8"))
    threat_list = threats_data.get("threats", [])
    corr_findings = [t for t in threat_list if t.get("is_correlated")]
    print(f"    Total Threats: {len(threat_list)}, Correlated Findings: {len(corr_findings)}")
    assert len(corr_findings) >= 1, "Expected correlated multi-vector finding for PID 2412"
    print(f"    Correlated Finding: '{corr_findings[0]['title']}' (Score: {corr_findings[0]['risk_score']})")

    # 9. Dashboard Metrics Verification
    print("\n[STEP 9] Verifying /dashboard/metrics Endpoint...")
    status, _, data = get("/api/v1/dashboard/metrics")
    assert status == 200
    metrics = json.loads(data.decode("utf-8"))
    print(f"    Total Ingested Cases: {metrics.get('total_investigations')}")
    print(f"    Total Threats Logged: {metrics.get('total_threats_detected')}")
    print(f"    Risk Level Distribution: {metrics.get('risk_level_distribution')}")
    assert metrics.get("total_investigations") >= 1

    # 10. Generate and Validate Official Forensic PDF Report
    print("\n[STEP 10] Generating Official Forensic PDF Report...")
    status, headers, pdf_bytes = get(f"/api/v1/investigations/{inv_id}/reports/pdf")
    assert status == 200, f"PDF generation failed with status {status}"
    assert headers.get("content-type") == "application/pdf", "Expected application/pdf content type"
    print(f"    PDF Byte Size: {len(pdf_bytes)} bytes")
    assert len(pdf_bytes) > 5000, "PDF size must be greater than 5KB"
    # Verify PDF Magic Header
    assert pdf_bytes.startswith(b"%PDF-"), "File must start with %PDF- magic bytes"
    print("    [PASS] PDF Magic Bytes Verified: %PDF- header valid.")

    # 11. Cleanup E2E Test Case
    print("\n[STEP 11] Cleaning up E2E Test Case...")
    status, _, _ = delete(f"/api/v1/investigations/{inv_id}")
    assert status == 204
    print("    [PASS] E2E Case deleted cleanly from database and disk.")

    print("\n" + "=" * 70)
    print("ALL 11 END-TO-END QA PHASES PASSED WITH ZERO ERRORS!")
    print("MEMORYGUARD IS READY FOR ACADEMIC B.TECH MAJOR PROJECT DEMONSTRATION!")
    print("=" * 70)

if __name__ == "__main__":
    run_day4_e2e_tests()
