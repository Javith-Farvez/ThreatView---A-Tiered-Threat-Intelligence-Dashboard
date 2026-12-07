# ThreatView - System Architecture & Technical Design

ThreatView is a modern, cloud-native Threat Intelligence Platform (TIP) and Attack Surface Management (ASM) solution engineered specifically for Small and Medium Businesses (SMBs) and Security Operations Centers (SOCs).

---

## 1. End-to-End Data Pipeline Flow

```
                      +-----------------------------+
                      |       Threat Sources        |
                      | AlienVault OTX & PhishTank  |
                      |    (Real Threat Feeds)      |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |     Modular Ingestion       |
                      |  Extract raw threat pulses  |
                      |   and active phishing URLs  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |     Normalization Engine    |
                      |  Protocol defang (hxxp->http)|
                      |  Bracket defang ([.] -> .)  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |      Validation Layer       |
                      | IPv4/6, Domain, URL, Email, |
                      | MD5/SHA1/256/512, CVE       |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |    Deduplication Engine     |
                      | Matches unique indicator;   |
                      | updates last_seen & sources |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      | PostgreSQL / SQLite Engine  |
                      |   Indexed storage & source  |
                      |      mapping correlation    |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |       FastAPI Backend       |
                      |  JWT Auth, RBAC, Scoring,   |
                      |  Alert Engine, Rate Limits  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |      React Frontend         |
                      |  Tailwind CSS, Lucide Icons |
                      |    Recharts, React-Leaflet  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |    Executive SOC Dashboard  |
                      | Threat telemetry, IoC Search|
                      |   Brand alerts & Reports    |
                      +-----------------------------+
```

---

## 2. Subsystem Architecture

### A. Frontend Architecture (React 18 + TypeScript + Vite)
- **Framework & Tooling**: Built with React 18, TypeScript, and Vite for fast production builds and static asset bundling.
- **Styling & Theme**: Vanilla Tailwind CSS enforcing a dark, SOC-inspired aesthetic:
  - Deep dark background tones (`#060913`, `#080d1a`, `#0d1527`).
  - High-contrast severity tokens (`CRITICAL`: Red `#ef4444`, `HIGH`: Amber `#f59e0b`, `MEDIUM`: Blue `#06b6d4`, `LOW`: Emerald `#10b981`).
  - Typography powered by modern sans and monospace font families.
- **Visual Telemetry Components**:
  - **Recharts**: Responsive area and bar charts for daily threat trends and threat category breakdowns.
  - **React Leaflet**: Interactive global geospatial threat map pinpointing active adversary origin countries.
  - **Lucide Icons**: Consistent cybersecurity iconography.
- **State Management & Routing**:
  - `AuthContext`: Centralized JWT storage, user profile state, and automatic logout upon 401 response.
  - `ProtectedRoute`: Route guard restricting unauthorized visitors to `/login` and unprivileged users from Admin routes.
  - `SOCLayout`: Standard layout framing pages with top telemetry bar and sidebar navigation.

### B. Backend Architecture (FastAPI + Gunicorn/Uvicorn)
- **Runtime**: Python 3.12 running under FastAPI for asynchronous high-throughput REST APIs.
- **ASGI Process Model**: Gunicorn process manager running multiple Uvicorn worker threads for concurrency and non-blocking I/O.
- **Request Validation**: Pydantic v2 schemas validating request payloads and sanitizing API output. Passwords and hashes are strictly excluded from output models.
- **Security & Authorization**:
  - Password hashing: Constant-time Bcrypt with per-user salt.
  - Access control: Role-Based Access Control (`UserRole.ADMIN`, `UserRole.USER`) and Plan-Based Access Control (`UserPlan.FREE`, `UserPlan.PRO`).
  - Rate Limiting: Sliding-window in-memory limiter protecting `/api/auth/login` from credential brute-forcing.

### C. Database Architecture (PostgreSQL 16 + SQLAlchemy)
- **ORM & Connection Pooling**: SQLAlchemy 2.0 with connection pooling (`pool_size=10`, `max_overflow=20`, `pool_recycle=1800`, `pool_pre_ping=True`).
- **Resilience Fallback**: Automatically connects to local SQLite fallback if local PostgreSQL is unreachable in development.
- **Schema & Indexes**:
  - `threats`: Primary indicator repository indexed on `indicator` (unique), `indicator_type`, `threat_type`, `severity`, `risk_score`, `country_code`, `industry`, `first_seen`, `last_seen`, and `created_at`.
  - `threat_sources`: Ingestor metadata tracking enabled state, sync timestamps, error logs, and record counters.
  - `threat_source_mappings`: Many-to-many relationship linking a single indicator to multiple correlated intelligence feeds.
  - `users`: User profiles indexed on `email`, `role`, and `plan`.
  - `alerts`: In-app security notifications indexed on `user_id`, `threat_id`, and `alert_type`.
  - `brands`: Monitored corporate domains indexed on `user_id`.
  - `audit_logs`: Immutable compliance audit trail tracking security actions, plan modifications, and data exports.

### D. ETL Pipeline & Normalization
The ingestion pipeline follows a 6-stage lifecycle:
1. **EXTRACT**: Real ingestors (`AlienVaultOTXIngestor`, `PhishTankIngestor`) fetch raw threat indicators via REST APIs and JSON feeds while respecting timeouts and rate-limit cooldowns.
2. **TRANSFORM & ISOLATE METADATA**: Feed responses are parsed into intermediate dictionaries; non-IoC metadata (`YARA`, `FilePath`, `Mutex`, `JA3`, etc.) is isolated cleanly into `unsupported` counters without poisoning `rejected` error metrics.
3. **DEFANG & SANITIZE**: Defanged protocols (`hxxp://`, `h**ps://`) and bracketed domain/IP notations (`198[.]51[.]100[.]42`) are stripped to canonical representations.
4. **VALIDATE**: Validators verify conformance:
   - IPv4/IPv6: `ipaddress` parsing verifying non-loopback, non-multicast public addresses.
   - Domains: Length and regex character set compliance.
   - Hashes: 32 (MD5), 40 (SHA1), 64 (SHA256), and 128 (SHA512) character hexadecimal validation.
   - CVE: Standard `CVE-YYYY-NNNN+` validation normalized to uppercase.
   - URLs & Emails: RFC-compliant scheme/netloc and email regex parsing.
5. **DEDUPLICATE**: Checks intra-batch and database uniqueness on `indicator`. If found, preserves the newest `last_seen` timestamp and appends a `ThreatSourceMapping` instead of creating duplicate rows.
6. **CORRELATE & SCORE**: Runs alert rule evaluations and updates threat risk scoring.

### E. Background Scheduler (APScheduler)
- **Engine**: Background `APScheduler` configured with `ThreadPoolExecutor(max_workers=3)`.
- **Sync Cadence**: Configured by `INGESTION_INTERVAL_MINUTES` (default: 60 minutes).
- **Fault Isolation**: A failure or timeout in one feed (e.g. AlienVault rate limiting) is caught and recorded without stopping subsequent feeds.
- **Lifecycle**: Integrated into FastAPI lifespan handler (`lifespan(app)`), ensuring clean background startup and shutdown.

### F. ThreatView Risk Score Algorithm
A transparent, rule-based 0–100 scoring engine that calculates severity without arbitrary black-box values:

$$\text{Score} = \min(100, \text{Sources} + \text{Recent} + \text{Malware} + \text{Phishing} + \text{Confidence})$$

- **Multiple Sources**: Detected across $>1$ intelligence feed: **+25 points**
- **Recent Activity**: Observed in feeds within the last 7 days: **+20 points**
- **Known Malware / Ransomware / C2 / Botnet**: **+20 points**
- **Active Phishing Campaign**: **+20 points**
- **High Confidence Score ($\ge 80$)**: **+15 points**

#### Severity Tiers:
- **0–29 (LOW)**: Low priority; baseline monitoring.
- **30–59 (MEDIUM)**: Suspicious indicator; internal log review suggested.
- **60–79 (HIGH)**: Validated adversary infrastructure; prioritize investigation and blocking.
- **80–100 (CRITICAL)**: Actively exploited high-impact threat; immediate firewall/EDR block recommended.

### G. Security Alert Engine
When a threat indicator is ingested, the alert engine evaluates 6 rules against active users:
1. **CRITICAL_THREAT**: Triggers when a newly ingested threat has a calculated risk score $\ge 80$.
2. **INDUSTRY_THREAT**: Triggers when `threat.industry == user.industry` (e.g., Healthcare, Finance, Retail).
3. **MULTIPLE_SOURCES**: Triggers when an indicator is correlated across multiple independent feeds.
4. **NEW_RANSOMWARE**: Triggers when a new ransomware indicator is detected.
5. **NEW_PHISHING**: Triggers when active phishing infrastructure is logged.
6. **BRAND_MONITORING**: Evaluates domain typosquatting and keyword impersonation against user-registered domains.

#### Brand Impersonation Detection Logic:
- Checks keyword containment (e.g. `abchospital-login.com` contains `abchospital`).
- Calculates Levenshtein edit distance on Second-Level Domains (SLD) to detect character substitution (e.g., `abchosp1tal.com` vs `abchospital.com`).
- **False Positive Protection**: Explicitly verifies that the candidate is not the exact official registered domain.
- **Dispatch**: Sends dark-themed HTML emails via SendGrid or logs to structured audit events if email delivery is disabled.
