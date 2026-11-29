import httpx
import time

with httpx.Client(timeout=60.0) as client:
    res = client.post('http://127.0.0.1:8000/api/v1/analysis/1/start')
    print('Start response:', res.status_code, res.json())

    for i in range(25):
        time.sleep(2)
        status_res = client.get('http://127.0.0.1:8000/api/v1/analysis/1/status')
        data = status_res.json()
        print(f"[{i*2}s] Progress: {data.get('progress')}% | Status: {data.get('status')} | Current Step: {data.get('current_step')}")
        if data.get('status') in ['COMPLETED', 'FAILED', 'PARTIAL']:
            print('\n=== ANALYSIS RUN TERMINATED ===')
            print('Final Investigation Status:', data.get('status'))
            print('Investigation Error Message:', data.get('error_message'))
            print('\nPlugin Jobs Breakdown:')
            for j in data.get('jobs', []):
                err = j.get('error_message')
                err_preview = (err[:80] + '...') if err and len(err) > 80 else str(err)
                print(f"  * {j.get('plugin_name'):<25}: {j.get('status'):<10} | Records: {j.get('records_count'):<4} | Time: {j.get('execution_time_seconds')}s | Error: {err_preview}")
            break
