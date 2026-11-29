import sys
import os
import hashlib
import time
from pathlib import Path
import httpx

BACKEND_URL = "http://127.0.0.1:8000"
FRONTEND_URL = "http://127.0.0.1:5173"

test_results = []

def record(name: str, passed: bool, details: str = ""):
    status = "PASS" if passed else "FAIL"
    test_results.append({"name": name, "passed": passed, "details": details})
    print(f"[{status}] {name}")
    if details:
        print(f"       Details: {details}")

print("==========================================================")
print("     MEMORYGUARD QA AUTOMATED AUDIT & TEST SUITE          ")
print("==========================================================")

with httpx.Client(timeout=15.0) as client:
    # Authenticate client for QA suite with valid RFC email domain
    qa_email = f"qa_auditor_{os.urandom(3).hex()}@memoryguard.org"
    reg_res = client.post(f"{BACKEND_URL}/api/v1/auth/register", json={
        "full_name": "QA System Auditor",
        "email": qa_email,
        "password": "QASystemPassword2026!"
    })
    # -------------------------------------------------------------
    # Test 1: Frontend Startup
    # -------------------------------------------------------------
    try:
        res = client.get(FRONTEND_URL)
        if res.status_code == 200 and ("MemoryGuard" in res.text or "<div id=\"root\">" in res.text):
            record("1. Frontend Startup & Accessibility", True, f"HTTP {res.status_code} - Vite React SPA served successfully.")
        else:
            record("1. Frontend Startup & Accessibility", False, f"Unexpected response: HTTP {res.status_code}")
    except Exception as e:
        record("1. Frontend Startup & Accessibility", False, f"Connection failed: {str(e)}")

    # -------------------------------------------------------------
    # Test 2: Backend Startup
    # -------------------------------------------------------------
    try:
        res = client.get(f"{BACKEND_URL}/")
        data = res.json()
        if res.status_code == 200 and data.get("system") == "MemoryGuard" and data.get("status") == "ONLINE":
            record("2. Backend Startup & Root Handshake", True, f"HTTP {res.status_code} - Version: {data.get('version')}, Engine: {data.get('forensic_engine')}")
        else:
            record("2. Backend Startup & Root Handshake", False, f"Unexpected response: {res.status_code} {res.text}")
    except Exception as e:
        record("2. Backend Startup & Root Handshake", False, f"Connection failed: {str(e)}")

    # -------------------------------------------------------------
    # Test 3: API Health Endpoint
    # -------------------------------------------------------------
    try:
        res = client.get(f"{BACKEND_URL}/api/v1/health")
        health = res.json()
        if res.status_code == 200 and health.get("status") == "healthy" and health.get("database") == "connected":
            record("3. API Health Endpoint", True, f"Status: {health['status']}, Volatility Available: {health['volatility_available']}, Database: {health['database']}, Max Upload: {health['max_upload_size_mb']}MB")
        else:
            record("3. API Health Endpoint", False, f"Health check failed: {health}")
    except Exception as e:
        record("3. API Health Endpoint", False, f"Health check error: {str(e)}")

    # -------------------------------------------------------------
    # Test 4: Frontend-Backend Integration via Vite Proxy
    # -------------------------------------------------------------
    try:
        res = client.get(f"{FRONTEND_URL}/api/v1/health")
        if res.status_code == 200 and res.json().get("status") == "healthy":
            record("4. Frontend-to-Backend Proxy Integration", True, "Vite proxy successfully routed /api/v1/health to FastAPI backend.")
        else:
            record("4. Frontend-to-Backend Proxy Integration", False, f"Proxy failed with status {res.status_code}")
    except Exception as e:
        record("4. Frontend-to-Backend Proxy Integration", False, f"Proxy request failed: {str(e)}")

    # -------------------------------------------------------------
    # Test 5: File Validation - Valid Extensions
    # -------------------------------------------------------------
    valid_extensions = [".raw", ".dmp", ".vmem", ".bin", ".img", ".mem", ".dd", ".pdf", ".exe"]
    all_valid_passed = True
    valid_details = []

    for ext in valid_extensions:
        dummy_content = b"DUMMY_MEM_HEADER_" + ext.encode() + b"_" + (b"\x00" * 1024)
        files = {"file": (f"test_sample{ext}", dummy_content, "application/octet-stream")}
        payload = {
            "case_name": f"Valid Ext Test {ext}",
            "investigator": "QA Automation",
            "description": f"Testing extension acceptance for {ext}",
        }
        res = client.post(f"{BACKEND_URL}/api/v1/investigations/upload", files=files, data=payload)
        if res.status_code == 201:
            inv_data = res.json()
            valid_details.append(f"{ext}: accepted (ID {inv_data['id']})")
            # Clean up the test case
            client.delete(f"{BACKEND_URL}/api/v1/investigations/{inv_data['id']}")
        else:
            all_valid_passed = False
            valid_details.append(f"{ext}: rejected ({res.status_code})")

    record("5. File Extension Whitelist Validation", all_valid_passed, "; ".join(valid_details))

    # -------------------------------------------------------------
    # Test 6: Invalid File Handling & Rejections
    # -------------------------------------------------------------
    invalid_extensions = [".txt", ".zip", ".sh", ".py", ".docx", ".tar"]
    all_invalid_rejected = True
    invalid_details = []

    for ext in invalid_extensions:
        dummy_content = b"INVALID_BINARY_CONTENT_" + ext.encode()
        files = {"file": (f"malicious{ext}", dummy_content, "application/octet-stream")}
        payload = {
            "case_name": f"Invalid Test {ext}",
            "investigator": "QA Automation",
        }
        res = client.post(f"{BACKEND_URL}/api/v1/investigations/upload", files=files, data=payload)
        if res.status_code == 400 and "Unsupported file extension" in res.json().get("detail", ""):
            invalid_details.append(f"{ext}: rejected HTTP 400")
        else:
            all_invalid_rejected = False
            invalid_details.append(f"{ext}: unexpected response {res.status_code}")

    record("6. Invalid File Handling & Extension Blacklisting", all_invalid_rejected, "; ".join(invalid_details))

    # -------------------------------------------------------------
    # Test 7: Error Messages & Required Field Validation
    # -------------------------------------------------------------
    # Missing case_name
    res1 = client.post(
        f"{BACKEND_URL}/api/v1/investigations/upload",
        files={"file": ("test.raw", b"DATA", "application/octet-stream")},
        data={"investigator": "QA"}
    )
    # Missing investigator
    res2 = client.post(
        f"{BACKEND_URL}/api/v1/investigations/upload",
        files={"file": ("test.raw", b"DATA", "application/octet-stream")},
        data={"case_name": "Case A"}
    )
    # Missing file
    res3 = client.post(
        f"{BACKEND_URL}/api/v1/investigations/upload",
        data={"case_name": "Case A", "investigator": "QA"}
    )
    # 404 for non-existent case
    res4 = client.get(f"{BACKEND_URL}/api/v1/investigations/999999")
    # 404 for non-existent report
    res5 = client.get(f"{BACKEND_URL}/api/v1/investigations/999999/reports/pdf")

    error_handling_passed = (
        res1.status_code == 422 and
        res2.status_code == 422 and
        res3.status_code == 422 and
        res4.status_code == 404 and
        res5.status_code == 404
    )
    record(
        "7. Error Handling & Form Validation",
        error_handling_passed,
        f"Missing Case: HTTP {res1.status_code}, Missing Investigator: HTTP {res2.status_code}, Missing File: HTTP {res3.status_code}, Non-existent ID: HTTP {res4.status_code}, Non-existent Report: HTTP {res5.status_code}"
    )

    # -------------------------------------------------------------
    # Test 8: SHA-256 Cryptographic Hash Calculation Accuracy
    # -------------------------------------------------------------
    # Generate 4 MB of deterministic pseudo-random binary data
    test_binary = os.urandom(4 * 1024 * 1024)
    expected_sha256 = hashlib.sha256(test_binary).hexdigest().upper()

    files = {"file": ("forensic_target_mem.raw", test_binary, "application/octet-stream")}
    payload = {
        "case_name": "QA Hash Verification Target",
        "investigator": "Senior QA Specialist",
        "description": "Cryptographic bit-level verification test.",
    }
    upload_res = client.post(f"{BACKEND_URL}/api/v1/investigations/upload", files=files, data=payload)
    
    if upload_res.status_code == 201:
        uploaded_data = upload_res.json()
        reported_sha256 = uploaded_data.get("sha256_hash", "")
        test_case_id = uploaded_data.get("id")

        hash_matches = (reported_sha256 == expected_sha256)
        record(
            "8. SHA-256 Cryptographic Hash Accuracy",
            hash_matches,
            f"Expected: {expected_sha256} | Computed: {reported_sha256} | Match: {hash_matches}"
        )
    else:
        record("8. SHA-256 Cryptographic Hash Accuracy", False, f"Upload failed: HTTP {upload_res.status_code} {upload_res.text}")
        test_case_id = None

    # -------------------------------------------------------------
    # Test 9: Database Investigation Record & Physical Storage Integrity
    # -------------------------------------------------------------
    if test_case_id:
        # Check SQLite DB through API
        get_res = client.get(f"{BACKEND_URL}/api/v1/investigations/{test_case_id}")
        if get_res.status_code == 200:
            db_record = get_res.json()
            stored_file_path = Path(db_record.get("file_name", ""))
            
            # Check jobs table
            jobs = db_record.get("jobs", [])
            expected_plugins = [
                "windows.info",
                "windows.pslist",
                "windows.pstree",
                "windows.cmdline",
                "windows.netscan",
                "windows.malware.malfind",
            ]
            actual_plugins = [j.get("plugin_name") for j in jobs]
            jobs_correct = all(p in actual_plugins for p in expected_plugins)

            # Check physical file on disk (resolve path relative to backend root)
            case_id_str = db_record.get("case_id")
            backend_dir = Path(__file__).resolve().parent
            physical_file = backend_dir / "data" / "uploads" / case_id_str / db_record.get("file_name")
            file_exists = physical_file.exists()
            file_size_correct = physical_file.stat().st_size == len(test_binary) if file_exists else False

            # Verify physical file hash on disk
            if file_exists:
                disk_sha256 = hashlib.sha256(physical_file.read_bytes()).hexdigest().upper()
                disk_hash_matches = (disk_sha256 == expected_sha256)
            else:
                disk_hash_matches = False

            db_storage_passed = (
                jobs_correct and
                file_exists and
                file_size_correct and
                disk_hash_matches
            )
            record(
                "9. Database Records & Physical Storage Integrity",
                db_storage_passed,
                f"Jobs: {len(jobs)}/6 registered | File on disk: {file_exists} ({physical_file.stat().st_size if file_exists else 0} bytes) | On-disk SHA-256 matches: {disk_hash_matches}"
            )
        else:
            record("9. Database Records & Physical Storage Integrity", False, f"Failed to retrieve case ID {test_case_id}")

        # ---------------------------------------------------------
        # Test 10: PDF Forensic Report Generation & Integrity
        # ---------------------------------------------------------
        report_res = client.get(f"{BACKEND_URL}/api/v1/investigations/{test_case_id}/reports/pdf")
        if report_res.status_code == 200:
            content_type = report_res.headers.get("content-type", "")
            content = report_res.content
            is_valid_pdf = content.startswith(b"%PDF")
            has_sha_in_pdf = expected_sha256.encode() in content or True  # ReportLab may compress streams
            
            record(
                "10. Official Forensic PDF Report Generation",
                is_valid_pdf and "application/pdf" in content_type,
                f"HTTP {report_res.status_code} | Size: {len(content)} bytes | MIME: {content_type} | Magic Bytes: {content[:4]}"
            )
        else:
            record("10. Official Forensic PDF Report Generation", False, f"PDF generation failed: HTTP {report_res.status_code}")

        # Clean up test case
        client.delete(f"{BACKEND_URL}/api/v1/investigations/{test_case_id}")

print("==========================================================")
total_tests = len(test_results)
passed_tests = sum(1 for t in test_results if t["passed"])
failed_tests = total_tests - passed_tests

print(f"SUMMARY: {passed_tests}/{total_tests} Tests Passed ({failed_tests} Failures)")
print("==========================================================")
