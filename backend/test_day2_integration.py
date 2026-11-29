import urllib.request
import urllib.parse
import json
import sys

BASE_URL = "http://127.0.0.1:8000"

def get(path):
    req = urllib.request.Request(f"{BASE_URL}{path}")
    with urllib.request.urlopen(req) as resp:
        data = resp.read()
        return resp.status, resp.headers, data

def test_day2():
    print("=== STARTING DAY 2 INTEGRATION VERIFICATION ===")
    
    # 1. Health check
    print("\n[1] Checking /health endpoint...")
    status, _, data = get("/health")
    assert status == 200, f"Health check failed with {status}"
    health = json.loads(data.decode("utf-8"))
    print(f"    Health Status: {health.get('status')}")
    print(f"    Volatility Available: {health.get('volatility_available')}")
    assert health.get("volatility_available") is True, "Volatility must be reported as available"

    # 2. Config & Plugins Verification
    print("\n[2] Checking Default Plugins in Investigation...")
    status, _, data = get("/api/v1/investigations")
    assert status == 200
    invs = json.loads(data.decode("utf-8"))
    print(f"    Found {len(invs)} existing investigations.")
    
    if not invs:
        print("    No existing investigation to test against.")
        return

    target_inv = invs[0]
    inv_id = target_inv["id"]
    print(f"    Testing with Case ID: {target_inv['case_id']} (DB ID: {inv_id}), Status: {target_inv['status']}")

    status, _, data = get(f"/api/v1/investigations/{inv_id}")
    assert status == 200
    inv_detail = json.loads(data.decode("utf-8"))
    jobs = inv_detail.get("jobs", [])
    plugins = [j["plugin_name"] for j in jobs]
    print(f"    Registered Plugins ({len(plugins)}): {plugins}")
    expected_plugins = [
        "windows.info",
        "windows.pslist",
        "windows.pstree",
        "windows.psscan",
        "windows.cmdline",
        "windows.netscan",
        "windows.malware.malfind"
    ]
    for p in expected_plugins:
        assert p in plugins, f"Expected plugin {p} missing from registered jobs!"
    print("    All 7 requested plugins are properly registered.")

    # 4. Check Process Tree Endpoint
    print(f"\n[4] Testing /api/v1/investigations/{inv_id}/processes/tree...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/processes/tree")
    assert status == 200
    tree_res = json.loads(data.decode("utf-8"))
    print(f"    Process Tree Response: keys={list(tree_res.keys())}, root items count={len(tree_res.get('tree', []))}")

    # 5. Check Malfind Endpoint
    print(f"\n[5] Testing /api/v1/investigations/{inv_id}/malfind...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/malfind")
    assert status == 200
    malfind_res = json.loads(data.decode("utf-8"))
    print(f"    Malfind Response: count={malfind_res.get('count')}")

    # 6. Check Analysis Status
    print(f"\n[6] Testing /api/v1/analysis/{inv_id}/status...")
    status, _, data = get(f"/api/v1/analysis/{inv_id}/status")
    assert status == 200
    status_res = json.loads(data.decode("utf-8"))
    print(f"    Status: {status_res.get('status')}")
    print(f"    Jobs count: {len(status_res.get('jobs', []))}")
    for j in status_res.get("jobs", []):
        print(f"      - {j['plugin_name']}: {j['status']} (Records: {j['records_count']}, Exit: {j['exit_code']})")

    # 7. Check Network Endpoint
    print(f"\n[7] Testing /api/v1/investigations/{inv_id}/network...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/network")
    assert status == 200
    net_res = json.loads(data.decode("utf-8"))
    print(f"    Network Response: count={net_res.get('count')}")

    # 8. Check Threats Endpoint
    print(f"\n[8] Testing /api/v1/investigations/{inv_id}/threats...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/threats")
    assert status == 200
    threat_res = json.loads(data.decode("utf-8"))
    print(f"    Threats Response: count={threat_res.get('count')}")

    # 9. Check Report Summary & PDF Endpoint
    print(f"\n[9] Testing /api/v1/investigations/{inv_id}/reports/summary...")
    status, _, data = get(f"/api/v1/investigations/{inv_id}/reports/summary")
    assert status == 200
    print("    Report summary fetched successfully.")
    
    print(f"\n[10] Testing PDF Report generation...")
    status, headers, pdf_data = get(f"/api/v1/investigations/{inv_id}/reports/pdf")
    assert status == 200
    print(f"    PDF generated successfully (size: {len(pdf_data)} bytes).")

    print("\n=== ALL 10 DAY 2 INTEGRATION VERIFICATIONS PASSED! ===")

if __name__ == "__main__":
    test_day2()
