import urllib.request
import json
import time

BASE_URL = "http://127.0.0.1:8000"

def trigger_analysis(inv_id=None):
    if inv_id is None:
        # Fetch first available investigation or create one
        req = urllib.request.Request(f"{BASE_URL}/api/v1/investigations")
        with urllib.request.urlopen(req) as resp:
            invs = json.loads(resp.read().decode("utf-8"))
            if invs:
                inv_id = invs[0]["id"]
            else:
                print("No investigation found to analyze.")
                return

    print(f"Triggering analysis for investigation {inv_id}...")
    req = urllib.request.Request(f"{BASE_URL}/api/v1/analysis/{inv_id}/start", method="POST")
    with urllib.request.urlopen(req) as resp:
        print("Start response:", resp.read().decode("utf-8"))

    # Poll status for up to 60 seconds
    for _ in range(30):
        time.sleep(2)
        req = urllib.request.Request(f"{BASE_URL}/api/v1/analysis/{inv_id}/status")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            status = data.get("status")
            progress = data.get("progress")
            current_step = data.get("current_step")
            print(f"Status: {status} ({progress}%) - {current_step}")
            if status in ["COMPLETED", "FAILED", "PARTIAL"]:
                print("\nFinal Result:")
                print("Investigation Status:", data.get("status"))
                print("Error Message:", data.get("error_message"))
                print("Jobs:")
                for j in data.get("jobs", []):
                    print(f"  {j['plugin_name']}: {j['status']} | Exit: {j['exit_code']} | Records: {j['records_count']} | Error: {j['error_message'][:80] if j['error_message'] else 'None'}")
                break

if __name__ == "__main__":
    trigger_analysis()
