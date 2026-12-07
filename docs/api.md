# ThreatView - REST API Reference Specification

All ThreatView REST endpoints are served under the `/api` route prefix. Authentication is enforced via Bearer JWT tokens in the `Authorization: Bearer <token>` HTTP header (validated with `jti` server-side revocation on `/api/auth/logout`).

### Intentionally Public Endpoints (Strict Zero-PII Exposure)
Only the following non-PII, aggregate/lookup endpoints are accessible without a Bearer token:
- `GET /api/health` — Infrastructure liveness/readiness telemetry for container/load-balancer probes.
- `POST /api/auth/register` & `POST /api/auth/login` — Account onboarding (`USER`/`FREE` only; rate-limited) and authentication.
- `GET /api/dashboard/summary`, `/api/dashboard/countries`, `/api/dashboard/threat-types`, `/api/dashboard/source-health` — Aggregate, public threat-landscape telemetry for the SOC landing/preview view (`active_watchlist_count`, `open_investigations_count`, `unread_alerts_count`, and `recent_security_activities` strictly return `0`/`[]` unless authenticated).
- `GET /api/threats/search`, `GET /api/threats/sources`, `GET /api/threats/{threat_id}` — Public single-IoC lookup and feed attribution (rate-limited; no user-private watchlists, alerts, or investigations exposed).

All workspace, user-scoped, PRO-tier, and ADMIN endpoints strictly require a valid, non-revoked JWT Bearer token (`get_current_user`, `require_pro`, or `require_admin`).

---

## 1. System Health

### `GET /api/health`
Returns the operational health of all core subsystems. Accessible publicly and without authentication.

- **Response `200 OK`**:
```json
{
  "api": "healthy",
  "database": "healthy",
  "scheduler": "healthy",
  "feeds": "healthy"
}
```
*Status values*: `healthy` (operational) or `degraded` (attention needed).

---

## 2. Authentication & Identity

### `POST /api/auth/register`
Registers a new ThreatView account (public signup strictly assigns `USER` role and `FREE` plan; client-supplied `ADMIN`/`PRO` escalation attempts are rejected with `403`). Password must be 8–128 characters.
- **Request Body**:
```json
{
  "name": "Jane Doe",
  "email": "jane@example.com",
  "password": "SecurePassword123!",
  "industry": "Healthcare"
}
```
- **Response `201 Created`**:
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsIn...",
  "token_type": "bearer",
  "user": {
    "id": 1,
    "name": "Jane Doe",
    "email": "jane@example.com",
    "role": "USER",
    "plan": "FREE",
    "industry": "Healthcare",
    "is_active": true,
    "created_at": "2026-10-21T10:00:00Z",
    "updated_at": "2026-10-21T10:00:00Z"
  }
}
```

### `POST /api/auth/login`
Authenticates credentials and issues a signed JWT access token. Protected with sliding-window rate limiting (20 requests/minute).
- **Request Body**:
```json
{
  "email": "jane@example.com",
  "password": "SecurePassword123!"
}
```
- **Response `200 OK`**:
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsIn...",
  "token_type": "bearer",
  "user": { ... }
}
```

### `GET /api/auth/me`
Retrieves profile information for the authenticated user.
- **Headers**: `Authorization: Bearer <token>`
- **Response `200 OK`**: `UserOut` object.

---

## 3. Executive Dashboard & Metrics

### `GET /api/dashboard/summary`
Returns high-level SOC KPI metrics.
- **Query Parameters**:
  - `severity` *(optional)*: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`
  - `threat_type` *(optional)*: Category filter
  - `country_code` *(optional)*: Two-letter ISO country code
- **Response `200 OK`**:
```json
{
  "total_threats": 2450,
  "critical_threats": 320,
  "high_threats": 680,
  "new_threats_today": 42,
  "active_sources": 3,
  "last_sync": "2026-10-21T12:00:00Z"
}
```

### `GET /api/dashboard/trends`
Returns daily threat count aggregations over a historical window.
- **Access**: `period=7|30|90` requires **PRO** plan.
- **Query Parameters**:
  - `period`: `7`, `30`, or `90` (default: 30)
- **Response `200 OK`**:
```json
{
  "period_days": 30,
  "trends": [
    { "date": "2026-10-01", "threat_type": "RANSOMWARE", "count": 12 },
    { "date": "2026-10-01", "threat_type": "PHISHING", "count": 28 }
  ]
}
```

### `GET /api/dashboard/countries`
Returns country threat distribution ordered by volume.
- **Query Parameters**: `limit` (default: 10), `days`, `severity`.
- **Response `200 OK`**: List of countries with counts and percentage share.

### `GET /api/dashboard/threat-types`
Returns category distribution breakdown across Ransomware, Phishing, Malware, Botnet, Trojan, Exploit, etc.

---

## 4. Threat Intelligence & Investigation

### `GET /api/threats`
Paginated listing of normalized threat indicators.
- **Access**: Free plan users receive indicators within the current 24-hour window; Pro users receive full historical data.
- **Query Parameters**: `skip`, `limit` (max 100), `indicator_type`, `threat_type`, `severity`, `search`.
- **Response `200 OK`**:
```json
{
  "items": [
    {
      "id": 142,
      "indicator": "185.220.101.5",
      "indicator_type": "IP",
      "threat_type": "RANSOMWARE",
      "severity": "CRITICAL",
      "risk_score": 85,
      "confidence_score": 90,
      "country": "Russian Federation",
      "country_code": "RU",
      "industry": "Healthcare",
      "description": "LockBit 3.0 Ransomware affiliate C2 node.",
      "first_seen": "2026-09-15T08:30:00Z",
      "last_seen": "2026-10-21T11:20:00Z",
      "is_active": true
    }
  ],
  "total": 2450,
  "skip": 0,
  "limit": 20,
  "pages": 123
}
```

### `GET /api/threats/search`
Investigates an indicator value (exact or defanged). Automatically normalizes protocols (`hxxp://`) and bracketed defanging (`198[.]51[.]100[.]42`).
- **Query Parameters**: `indicator=<value>`
- **Response `200 OK`**:
```json
{
  "found": true,
  "query": "185.220.101.5",
  "cleaned_query": "185.220.101.5",
  "detected_type": "IP",
  "is_valid_format": true,
  "threat": { ... },
  "sources": ["AlienVault OTX"],
  "message": "Threat detected across active intelligence feeds."
}
```

### `GET /api/threats/{id}`
Retrieves complete threat dossier including:
- Transparent **ThreatView Risk Score** calculation (0–100) and point breakdown.
- Recommended defense posture.
- Visual timeline events (`FIRST_SEEN`, `SOURCE_DETECTION`, `LAST_SEEN`, `LATEST_ACTIVITY`).
- Correlated intelligence (same threat category, same country).

---

## 5. Security Alerts

### `GET /api/alerts`
Returns alerts generated for the authenticated user based on active rules.
- **Query Parameters**: `unread_only=true|false`, `severity`, `skip`, `limit`.
- **Response `200 OK`**: List of alerts with total and `unread_count`.

### `PUT /api/alerts/{id}/read`
Marks a specific alert as read.

### `POST /api/alerts/read-all`
Marks all unread alerts as read in a single batch operation.

---

## 6. Brand Monitoring (PRO Plan)

### `GET /api/brands`
Lists all monitored brand domains registered by the authenticated user.
- **Access**: Requires `PRO` plan.

### `POST /api/brands`
Registers a new official domain for typo-squatting and phishing impersonation monitoring.
- **Request Body**:
```json
{
  "brand_name": "Acme Hospital",
  "domain": "acmehospital.com",
  "enabled": true
}
```

### `PUT /api/brands/{id}`
Updates brand details or toggles monitoring state.

### `DELETE /api/brands/{id}`
Removes a brand registration.

---

## 7. Reports & SIEM Exports (PRO Plan)

### `GET /api/reports/weekly`
Returns dynamic JSON metrics and generated executive summary for preview.
- **Access**: Requires `PRO` plan.

### `GET /api/reports/weekly/pdf`
Generates and streams a 10-section executive PDF report using ReportLab 5.0.
- **Access**: Requires `PRO` plan.
- **Content-Type**: `application/pdf`
- **Header**: `Content-Disposition: attachment; filename=threatview-weekly-report.pdf`

### `GET /api/exports/threats.csv`
Exports threat indicators as an RFC 4180 compliant CSV file for SIEM ingestion (Splunk, Elastic, Sentinel).
- **Access**: Requires `PRO` plan.
- **Content-Type**: `text/csv; charset=utf-8`

---

## 8. Administration & Feeds (ADMIN Role)

### `GET /api/admin/dashboard`
Returns platform telemetry:
- `total_users`, `free_users`, `pro_users`
- `total_threats`, `threats_today`
- `active_feeds`, `failed_feeds`
- `last_successful_ingestion`

### `GET /api/admin/users`
Lists all registered users with optional search query (`?search=`). Plaintext passwords and bcrypt hashes are excluded from output.

### `PUT /api/admin/users/{id}/plan`
Upgrades or downgrades user plan (`FREE` / `PRO`).

### `PUT /api/admin/users/{id}/status`
Activates or deactivates user accounts (`is_active: true|false`).

### `GET /api/admin/sources`
Returns operational telemetry for all threat feed ingestors:
- `source`, `enabled`, `status` (`operational`, `degraded`, `disabled`), `last_sync`, `last_success`, `last_error`, `records`.

### `PUT /api/admin/sources/{id}/status`
Enables or disables an ingestion feed source.

### `POST /api/admin/sources/{id}/sync`
Manually triggers an immediate synchronization of the specified feed source.

---

## 9. Feed Health, Watchlists, Alert Rules & Investigations

- **Feed Health Monitoring**:
  - `GET /api/feeds/health` — Returns all configured feed sources, separate `health_status` and `normalization_quality` fields, and 6 ingestion counters (`fetched`, `inserted`, `updated`, `duplicate`, `rejected`, `unsupported`).
  - `GET /api/feeds/health/summary` — Global feed counts across status buckets and scheduler interval.
  - `GET /api/feeds/{source_id}/logs` — Paginated synchronization logs (`skip`, `limit`).
  - `POST /api/feeds/{source_id}/sync` *(Admin only)* & `POST /api/feeds/sync-all` *(Admin only)* — Manual sync endpoints protected by concurrent lock guards (`HTTP 409`).
- **IoC Relationship Graph**:
  - `GET /api/threats/{threat_id}/graph` — Evidence-backed relationship graph (shared campaigns/pulses, URL-to-domain links, co-occurring investigations).
- **Watchlist, Custom Alert Rules & SOC Investigations**:
  - `GET / POST / PUT / DELETE /api/watchlist` — Personal analyst IoC watchlist with alert rules.
  - `GET / POST / PUT / PATCH / DELETE /api/alert-rules` and `/api/alert-rules/history` — User-defined alert rule engine.
  - `GET / POST / PUT /api/investigations` — Case management for triaging threats, attaching indicators, and analyst notes.
- **Audit Logs**:
  - `GET /api/audit` *(Admin only)* — Paginated security audit trail with action/status filters.

---

## HTTP Status Codes & Error Responses

| Code | Status | Meaning |
| :--- | :--- | :--- |
| `200` | OK | Successful operation |
| `201` | Created | Resource successfully created |
| `204` | No Content | Resource deleted successfully |
| `400` | Bad Request | Validation error, duplicate item, or invalid payload |
| `401` | Unauthorized | Missing, expired, or tampered JWT Bearer token |
| `403` | Forbidden | Insufficient plan tier (Free attempting Pro action) or non-admin |
| `404` | Not Found | Requested indicator, user, or resource does not exist |
| `422` | Unprocessable Entity | Pydantic schema validation failure |
| `429` | Too Many Requests | Rate limit exceeded on authentication endpoints |
| `500` | Internal Server Error | Unexpected server exception |
