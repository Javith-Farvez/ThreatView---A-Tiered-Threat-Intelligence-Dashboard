import urllib.request
import json
from app.normalization.validators import detect_indicator_type, clean_defanged_indicator

print("=== 1. NORMALIZATION & VALIDATION UNIT TESTS ===")
test_cases = [
    ("198[.]51[.]100[.]42", "IP"),
    ("hxxp://phish-update.top/login", "URL"),
    ("SPEARPHISH@FRAUD.COM", "EMAIL"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "HASH"),
    ("999.999.999.999", "MALFORMED"),
    ("http://invalid-url-domain", "MALFORMED")
]

for val, expected in test_cases:
    cleaned = clean_defanged_indicator(val)
    is_valid, dtype = detect_indicator_type(cleaned)
    status = f"VALID ({dtype.value})" if is_valid else "MALFORMED (REJECTED)"
    print(f"Input: '{val}' -> Cleaned: '{cleaned}' -> Result: {status}")

def post(url, data={}, headers={}):
    req = urllib.request.Request(
        url,
        data=json.dumps(data).encode('utf-8'),
        headers={'Content-Type': 'application/json', **headers}
    )
    try:
        res = urllib.request.urlopen(req)
        return res.status, json.loads(res.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode('utf-8'))

def get(url, token=None):
    headers = {'Authorization': f'Bearer {token}'} if token else {}
    req = urllib.request.Request(url, headers=headers)
    try:
        res = urllib.request.urlopen(req)
        return res.status, json.loads(res.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode('utf-8'))

print("\n=== 2. PRIVILEGE ESCALATION BLOCK & ADMIN LOGIN ===")
code_escalate, res_escalate = post('http://127.0.0.1:8000/api/auth/register', {
    'name': 'Untrusted Escalation',
    'email': 'escalate_check@threatview.io',
    'password': 'AdminPassword123!',
    'industry': 'Technology',
    'role': 'ADMIN',
    'plan': 'PRO'
})
assert code_escalate == 403, f"Expected 403 blocking ADMIN/PRO public registration, got {code_escalate}: {res_escalate}"
print(f"Blocked public ADMIN/PRO signup cleanly: HTTP {code_escalate}")

code_login, res_login = post('http://127.0.0.1:8000/api/auth/login', {
    'email': 'sysadmin@threatview.io',
    'password': 'AdminPassword123!',
})
admin_token = res_login.get('access_token')
print(f"Admin Auth Status: {code_login}", "Token Acquired:", bool(admin_token))

print("\n=== 3. GET /api/admin/sources (Source Health Telemetry) ===")
code_src, res_src = get('http://127.0.0.1:8000/api/admin/sources', admin_token)
print(f"Status: {code_src}", json.dumps(res_src, indent=2))

print("\n=== 4. POST /api/admin/sources/1/sync (Manual Trigger Feed Sync) ===")
code_sync, res_sync = post(
    'http://127.0.0.1:8000/api/admin/sources/1/sync',
    {},
    {'Authorization': f'Bearer {admin_token}'}
)
print(f"Status: {code_sync}", json.dumps(res_sync, indent=2))
