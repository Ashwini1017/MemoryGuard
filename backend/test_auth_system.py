import os
import sys
import json
import httpx
from pathlib import Path

BASE_URL = "http://127.0.0.1:8000"

def run_tests():
    print("=" * 65)
    print("      MEMORYGUARD AUTHENTICATION & ACCESS CONTROL TESTS")
    print("=" * 65)

    passed = 0
    total = 0

    def check(name, condition, details=""):
        nonlocal passed, total
        total += 1
        status = "PASS" if condition else "FAIL"
        if condition:
            passed += 1
        print(f"[{status}] {total}. {name}")
        if details:
            print(f"       -> {details}")

    # Client A (Examiner Alpha)
    client_a = httpx.Client(base_url=BASE_URL, timeout=10.0)
    # Client B (Examiner Beta)
    client_b = httpx.Client(base_url=BASE_URL, timeout=10.0)
    # Unauthenticated Client
    client_anon = httpx.Client(base_url=BASE_URL, timeout=10.0)

    try:
        # Scenario 1: Unauthenticated user rejected from protected endpoints
        res = client_anon.get("/api/v1/auth/me")
        check("Logged-out user rejected from GET /auth/me", res.status_code == 401, f"HTTP {res.status_code}")

        res = client_anon.get("/api/v1/investigations")
        check("Logged-out user rejected from GET /investigations", res.status_code == 401, f"HTTP {res.status_code}")

        res = client_anon.get("/api/v1/dashboard/metrics")
        check("Logged-out user rejected from GET /dashboard/metrics", res.status_code == 401, f"HTTP {res.status_code}")

        # Scenario 2: Weak password rejection
        res = client_a.post("/api/v1/auth/register", json={
            "full_name": "Test User",
            "email": "weak@agency.gov",
            "password": "short"
        })
        check("Weak password (<8 chars) rejected during registration", res.status_code == 422 or res.status_code == 400, f"HTTP {res.status_code}")

        # Scenario 3: Successful registration for User A
        user_a_email = f"examiner.alpha_{os.urandom(4).hex()}@agency.gov"
        res_a = client_a.post("/api/v1/auth/register", json={
            "full_name": "Examiner Alpha",
            "email": user_a_email,
            "password": "CyberPassword2026!"
        })
        check("New examiner registration succeeds", res_a.status_code == 201, f"HTTP {res_a.status_code} - Email: {user_a_email}")

        # Check HTTP-only cookie was set
        cookies_a = client_a.cookies
        has_auth_cookie = "memoryguard_access_token" in cookies_a
        check("HTTP-only session cookie set automatically on registration", has_auth_cookie, f"Cookies: {list(cookies_a.keys())}")

        # Scenario 4: Duplicate email registration rejected
        res_dup = client_b.post("/api/v1/auth/register", json={
            "full_name": "Impostor",
            "email": user_a_email,
            "password": "DifferentPassword123"
        })
        check("Duplicate email registration rejected", res_dup.status_code == 400, f"HTTP {res_dup.status_code}: {res_dup.text}")

        # Scenario 5: User A profile retrieval via /auth/me
        res_me = client_a.get("/api/v1/auth/me")
        check("Authenticated investigator can read profile via GET /auth/me", res_me.status_code == 200 and res_me.json().get("email") == user_a_email, f"User: {res_me.json().get('full_name')}")

        # Scenario 6: Incorrect password login rejected
        res_bad_pw = client_b.post("/api/v1/auth/login", json={
            "email": user_a_email,
            "password": "WrongPasswordXYZ"
        })
        check("Incorrect password login fails with 401", res_bad_pw.status_code == 401, f"HTTP {res_bad_pw.status_code}")

        # Scenario 7: Correct password login succeeds
        client_login_test = httpx.Client(base_url=BASE_URL, timeout=10.0)
        res_login = client_login_test.post("/api/v1/auth/login", json={
            "email": user_a_email,
            "password": "CyberPassword2026!"
        })
        check("Login with correct credentials succeeds", res_login.status_code == 200, f"HTTP {res_login.status_code}")

        # Scenario 8: User A uploads an investigation
        dummy_file = b"DUMMY_RAW_DUMP_CONTENT_USER_A_" + os.urandom(1024)
        upload_res = client_a.post(
            "/api/v1/investigations/upload",
            files={"file": ("alpha_case.raw", dummy_file, "application/octet-stream")},
            data={"case_name": "Alpha Secret Case", "investigator": "Examiner Alpha", "description": "Top secret case"}
        )
        check("Authenticated User A uploads memory dump", upload_res.status_code == 201, f"HTTP {upload_res.status_code}")
        case_a_id = upload_res.json()["id"]

        # Scenario 9: Register User B
        user_b_email = f"examiner.beta_{os.urandom(4).hex()}@agency.gov"
        res_b = client_b.post("/api/v1/auth/register", json={
            "full_name": "Examiner Beta",
            "email": user_b_email,
            "password": "BetaPassword2026!"
        })
        check("Examiner Beta registers successfully", res_b.status_code == 201, f"User B: {user_b_email}")

        # Scenario 10: Cross-user data isolation: User B CANNOT access User A's case
        res_b_access_a = client_b.get(f"/api/v1/investigations/{case_a_id}")
        check("Cross-user isolation: User B blocked from User A's case (403)", res_b_access_a.status_code == 403, f"HTTP {res_b_access_a.status_code}: {res_b_access_a.text}")

        # User B cannot access User A's processes, threats, or PDF report
        res_b_procs = client_b.get(f"/api/v1/investigations/{case_a_id}/processes")
        check("User B blocked from User A's extracted processes (403)", res_b_procs.status_code == 403, f"HTTP {res_b_procs.status_code}")

        res_b_threats = client_b.get(f"/api/v1/investigations/{case_a_id}/threats")
        check("User B blocked from User A's threat detections (403)", res_b_threats.status_code == 403, f"HTTP {res_b_threats.status_code}")

        res_b_pdf = client_b.get(f"/api/v1/investigations/{case_a_id}/reports/pdf")
        check("User B blocked from downloading User A's PDF report (403)", res_b_pdf.status_code == 403, f"HTTP {res_b_pdf.status_code}")

        # Scenario 11: User A CAN access their own case
        res_a_access = client_a.get(f"/api/v1/investigations/{case_a_id}")
        check("User A successfully accesses own investigation details", res_a_access.status_code == 200, f"Case ID: {res_a_access.json().get('case_id')}")

        # Scenario 12: User A verifies file hash
        res_a_hash = client_a.post(f"/api/v1/investigations/{case_a_id}/verify-hash")
        check("User A re-verifies stored dump hash successfully", res_a_hash.status_code == 200 and res_a_hash.json().get("integrity_status") == "VERIFIED", f"Integrity: {res_a_hash.json().get('integrity_status')}")

        # Scenario 13: User A dashboard metrics are isolated
        res_dash_a = client_a.get("/api/v1/dashboard/metrics")
        check("User A dashboard reflects user's own cases", res_dash_a.status_code == 200 and res_dash_a.json()["total_investigations"] >= 1, f"Cases: {res_dash_a.json()['total_investigations']}")

        # User B dashboard should have 0 investigations
        res_dash_b = client_b.get("/api/v1/dashboard/metrics")
        check("User B dashboard isolates data (0 investigations for new User B)", res_dash_b.status_code == 200 and res_dash_b.json()["total_investigations"] == 0, f"User B Cases: {res_dash_b.json()['total_investigations']}")

        # Scenario 14: Logout invalidates session
        res_logout = client_a.post("/api/v1/auth/logout")
        check("Logout endpoint responds successfully", res_logout.status_code == 200, f"Message: {res_logout.json().get('message')}")

        res_after_logout = client_a.get("/api/v1/auth/me")
        check("After logout, GET /auth/me returns 401 Unauthorized", res_after_logout.status_code == 401, f"HTTP {res_after_logout.status_code}")

    finally:
        client_a.close()
        client_b.close()
        client_anon.close()

    print("=" * 65)
    print(f"AUTHENTICATION TEST SUMMARY: {passed}/{total} Passed ({total - passed} Failed)")
    print("=" * 65)

    if passed == total:
        print("[SUCCESS] All authentication, session, and isolation tests PASSED!")
        return 0
    else:
        print("[FAIL] Some authentication tests failed.")
        return 1

if __name__ == "__main__":
    sys.exit(run_tests())
