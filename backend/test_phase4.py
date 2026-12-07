import urllib.request
import json

def get(url):
    req = urllib.request.Request(url)
    try:
        res = urllib.request.urlopen(req)
        return res.status, json.loads(res.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode('utf-8'))

print("=== 1. GET /api/dashboard/summary ===")
code1, res1 = get("http://127.0.0.1:8000/api/dashboard/summary")
print(f"Status: {code1}", json.dumps(res1, indent=2))

print("\n=== 2. GET /api/dashboard/trends?period=30 ===")
code2, res2 = get("http://127.0.0.1:8000/api/dashboard/trends?period=30")
print(f"Status: {code2}", f"Period: {res2.get('period_days')} days", f"Items Count: {len(res2.get('trends', []))}")
if res2.get('trends'):
    print("Sample Trend Item:", json.dumps(res2['trends'][0], indent=2))

print("\n=== 3. GET /api/dashboard/countries ===")
code3, res3 = get("http://127.0.0.1:8000/api/dashboard/countries")
print(f"Status: {code3}", json.dumps(res3, indent=2))

print("\n=== 4. GET /api/dashboard/threat-types ===")
code4, res4 = get("http://127.0.0.1:8000/api/dashboard/threat-types")
print(f"Status: {code4}", json.dumps(res4, indent=2))

print("\n=== 5. GET /api/dashboard/source-health ===")
code5, res5 = get("http://127.0.0.1:8000/api/dashboard/source-health")
print(f"Status: {code5}", json.dumps(res5, indent=2))
