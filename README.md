# THREATVIEW

> **Next-Generation Cyber Threat Intelligence and Attack Surface Monitoring for SMBs**

ThreatView is a modern, lightweight, full-stack Threat Intelligence Platform (TIP) and Attack Surface Monitoring (ASM) system designed for Small and Medium-sized Businesses (SMBs) and Security Operations Centers (SOCs). It ingests Indicators of Compromise (IoCs) from global threat feeds, normalizes and deduplicates them, calculates transparent risk scores, monitors brand assets for phishing and typosquatting impersonation, generates executive reports, and provides real-time alerting.

---

## 📌 Problem Statement

Small and medium-sized organizations face the same advanced persistent threats, ransomware syndicates, and targeted phishing campaigns as Fortune 500 enterprises. However, existing threat intelligence solutions present insurmountable hurdles:
- **Prohibitive Cost**: Enterprise TIPs cost tens of thousands of dollars per year.
- **Extreme Complexity**: Massive data lakes requiring dedicated threat analysts to parse STIX/TAXII feeds.
- **False Positive Fatigue**: Security operators are overwhelmed with unranked, noisy alert backlogs.
- **Lack of Context**: Raw indicator lists lack actionable severity guidance, remediation advice, and industry correlation.

---

## 💡 Solution

ThreatView bridges the gap by offering an accessible, automated SOC intelligence engine:
1. **Automated Real-Source Feed Ingestion**: Ingests live threat intelligence from AlienVault OTX and PhishTank (zero synthetic or demo records).
2. **Deterministic Normalization & Deduplication**: Cleans defanged indicators (`hxxp://`, bracketed IPs), isolates non-IoC metadata (`YARA`, `FilePath`, `Mutex`), validates `IP`, `DOMAIN`, `URL`, `HASH` (MD5/SHA1/SHA256/SHA512), `EMAIL`, and `CVE`, and deduplicates across sources.
3. **Transparent ThreatView Risk Score (0–100)**: A clear, rule-based algorithm providing instant severity categorization (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with actionable defense recommendations.
4. **Proactive Brand Monitoring**: Automatically alerts organizations when phishing domains typosquat or mimic registered company assets.
5. **Executive Reporting & SIEM Exports**: Generates ReportLab executive PDF landscape reports and RFC 4180 CSV exports for SIEMs (Splunk, Elastic, Sentinel).
6. **Tiered Access & RBAC**: Enforces Free vs. Pro feature boundaries and administrative controls.

---

## ✨ Features

- 🛡️ **Executive SOC Dashboard**: Real-time KPI telemetry (Total Threats, Critical, High, New Today, Active Sources, Ingestion Telemetry).
- 🗺️ **Geospatial Threat Map**: Interactive Leaflet world map plotting threat distribution by originating country.
- 📈 **Trend Analysis**: Recharts visualization of threat categories over 7, 30, and 90-day timeframes.
- 🔎 **Deep IoC Search & Investigation**: Search IP addresses, domain names, URLs, file hashes (MD5, SHA1, SHA256, SHA512), emails, and CVE identifiers with auto-defanging, visual timelines, and relationship graphs.
- 🚨 **Multi-Rule Alert Engine**: 6 automated rules evaluating Critical Threats, Industry Alignment, Multi-Source Detection, Ransomware, Phishing, and Brand Impersonation.
- 👁️ **Brand Monitoring**: Fuzzy SLD and Levenshtein distance detection for brand impersonation and typo-squatting with false positive protection.
- 📄 **Dynamic PDF & CSV Exports**: Executive Weekly Threat Landscape PDF reports and SIEM CSV exports.
- 👥 **Role-Based Access Control (RBAC)**: Free vs. Pro subscription gating, user activation toggles, source status controls, and audit trails.
- 🩺 **System Health Telemetry**: Live subsystem health check endpoint (`/api/health`) tracking API, Database, Scheduler, and Feeds.

---

## 🏗️ Architecture

```
                      +-----------------------------+
                      |       Threat Sources        |
                      | AlienVault OTX & PhishTank  |
                      |   (Real-Data-Only Feeds)    |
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
                      |  Metadata isolation (YARA)  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |      Validation Layer       |
                      | IPv4/6, Domain, URL, Email, |
                      |  MD5/SHA1/256/512, CVE      |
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

## 🛠️ Technology Stack

| Component | Technologies |
| :--- | :--- |
| **Backend Framework** | FastAPI (Python 3.12), Pydantic v2 |
| **ASGI Server** | Gunicorn (Process Manager) + Uvicorn (Workers) |
| **Database & ORM** | PostgreSQL 16, SQLAlchemy 2.0, Alembic |
| **Job Scheduling** | APScheduler (Async Background ThreadPool) |
| **PDF Reporting** | ReportLab 5.0 |
| **Email Dispatch** | SendGrid API (with structured development fallback) |
| **Authentication** | PyJWT (HMAC-SHA256), Bcrypt Password Hashing |
| **Frontend Framework** | React 18, TypeScript, Vite |
| **Styling & UI** | Tailwind CSS (Dark SOC Theme), Lucide React |
| **Data Visualizations** | Recharts (Area/Bar Charts), React Leaflet (Geospatial Map) |
| **Web Server / Proxy** | Nginx Alpine (Reverse Proxy, Gzip, Security Headers, SPA Routing) |
| **Containers** | Docker Engine 24+, Docker Compose v2 |

---

## 📸 Screenshots & UI Overview

| Section | Route | Description |
| :--- | :--- | :--- |
| **Executive SOC Dashboard** | `/dashboard` | High-level KPI cards, interactive world map, threat trend area chart, and category breakdown. |
| **Threat Explorer** | `/threats` | Filterable and searchable intelligence data grid with severity indicators and 24h window badge. |
| **IoC Investigation** | `/search` | Deep investigation page with automatic defanging, ThreatView Risk Score dial, timeline events, and correlated intelligence. |
| **Security Alerts** | `/alerts` | Chronological alert feed with severity filters, unread badges, and mark-as-read controls. |
| **Brand Monitoring** | `/brand-monitoring` | Monitored corporate domains management and detected typosquatting incident alerts. |
| **Executive Reports** | `/reports` | Dynamic weekly landscape metrics preview and downloadable ReportLab PDF report. |
| **SIEM Exports** | `/exports` | Filterable CSV export tool for SIEM ingestion with configurable limit controls. |
| **Admin Console** | `/admin` | System user management, threat feed status toggles, manual sync triggers, and health status. |

---

## 🔒 Free vs. Pro Subscription Tiers

| Feature | Free Tier | Pro Tier |
| :--- | :---: | :---: |
| Executive SOC Dashboard | ✅ | ✅ |
| Current Threat Data Window | 24 Hours | Complete History |
| IoC Search & ThreatView Risk Score | Basic | Full Deep Dossier |
| In-App Alerts | Basic | Real-Time + Industry Matching |
| Historical Trend Analytics (7/30/90 Days) | ❌ | ✅ |
| Brand Typosquatting Monitoring | ❌ | ✅ |
| Dynamic Executive PDF Reports | ❌ | ✅ |
| SIEM CSV Data Export | ❌ | ✅ |
| Threat Filtering & Advanced Search | ❌ | ✅ |
| REST API Programmatic Access | ❌ | ✅ |

*Backend enforcement is strictly implemented via FastAPI dependency `require_pro()`, returning `HTTP 403 Forbidden` for unauthorized requests.*

---

## ⚙️ Environment Variables

Copy the template configuration before running:
```bash
cp .env.example .env
```

| Variable | Description | Default | Required in Production |
| :--- | :--- | :--- | :---: |
| `ENVIRONMENT` | Runtime environment (`production`, `development`) | `production` | Yes |
| `SECRET_KEY` | High-entropy 64-character JWT secret | *(Generate via `openssl rand -hex 32`)* | **Yes** |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | JWT access token lifetime in minutes | `480` | No |
| `POSTGRES_USER` | PostgreSQL administrative username | `threatview` | Yes |
| `POSTGRES_PASSWORD` | PostgreSQL user password | *(Set strong random password)* | **Yes** |
| `POSTGRES_DB` | PostgreSQL database name | `threatview` | Yes |
| `POSTGRES_PORT` | Host port mapping for PostgreSQL container | `5433` | No |
| `DATABASE_URL` | SQLAlchemy connection string | `postgresql+psycopg2://...` | Yes |
| `REDIS_URL` | Redis URL for shared rate limits & distributed locks | `redis://redis:6379/0` | **Yes** |
| `ENABLE_EMBEDDED_SCHEDULER` | Keep `false` when running singleton `scheduler_worker` | `false` | No |
| `CORS_ALLOWED_ORIGINS` | Whitelisted frontend origins (`CORS_ORIGINS` alias) | `["https://soc.yourcompany.com"]` | Yes |
| `INGESTION_INTERVAL_MINUTES` | Feed sync interval in minutes | `60` | No |
| `FEED_REQUEST_TIMEOUT_SECONDS` | External HTTP request timeout (seconds) | `20` | No |
| `ALIENVAULT_OTX_API_KEY` | AlienVault OTX REST API Key | `""` | Recommended |
| `PHISHTANK_API_KEY` | PhishTank Feed API Key | `""` | Optional |
| `PHISHTANK_FEED_URL` | PhishTank JSON feed endpoint | `https://data.phishtank.com/data/online-valid.json` | No |
| `SENDGRID_API_KEY` | SendGrid Email API Key | `""` | Optional |
| `SENDGRID_FROM_EMAIL` | Sender email for alert notifications | `alerts@threatview.io` | No |
| `FRONTEND_PORT` | Host port for Nginx web server | `80` | No |
| `BACKEND_PORT` | Host port for FastAPI ASGI server | `8000` | No |

*Backend settings resolve `backend/.env` automatically regardless of startup working directory.*

---

## 🚀 Running via Docker Compose (Recommended)

1. **Build and launch the complete stack**:
   ```bash
   docker compose up -d --build
   ```
2. **Verify running containers**:
   ```bash
   docker compose ps
   ```
3. **Verify system healthcheck**:
   ```bash
   curl -f http://localhost/api/health
   ```
4. Access endpoints:
   - **Frontend Application**: [http://localhost](http://localhost) (Port 80)
   - **Backend API**: [http://localhost:8000](http://localhost:8000)
   - **Interactive API Docs**: [http://localhost:8000/api/docs](http://localhost:8000/api/docs)
   - **System Health**: [http://localhost/api/health](http://localhost/api/health)

---

## 💻 Running Locally (Manual Development)

### 1. Database Setup
Start a local PostgreSQL server on port 5432 or allow ThreatView to automatically fall back to its internal SQLite engine (`threatview.db`).

### 2. Backend Setup
```bash
cd backend
python -m venv venv

# Windows:
.\venv\Scripts\activate
# Linux/macOS:
source venv/bin/activate

pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open [http://localhost:5173](http://localhost:5173) in your browser.

---

## 📡 Threat Feed Configuration

ThreatView ships with two verified real-world threat intelligence ingestors:
- **AlienVault OTX**: Crowdsourced community pulses providing malware, C2, ransomware, phishing, and `CVE` indicators (`X-OTX-API-KEY`), while isolating non-IoC metadata (`YARA`, `FilePath`, `Mutex`, `JA3`, etc.) cleanly into `unsupported` telemetry counters.
- **PhishTank**: Real-time verified phishing URLs (`PHISHTANK_FEED_URL`), with automatic HTTP 429 cooldown backoff protection.

Each feed tracks independent source health (`Connected`, `Degraded`, `Rate Limited`, `Failed`, `Not Configured`), separate normalization quality (`Clean`, `Unsupported Metadata Skipped`, `Partial Rejections`, `Validation Failed`), and 6 granular counters (`fetched`, `inserted`, `updated`, `duplicate`, `rejected`, `unsupported`).

For full ingestor specifications, refer to [**`docs/threat-feeds.md`**](docs/threat-feeds.md).

---

## ⏰ Background Ingestion Scheduler

- Orchestrated using **APScheduler** (`ThreadPoolExecutor(max_workers=3)`).
- Triggers periodic ingestion cycles every **60 minutes** (customizable via `INGESTION_INTERVAL_MINUTES`).
- Fault-tolerant: Feed failures or rate limits are caught, logged to `ThreatSource.last_error`, and isolated without crashing the application.
- Administrators can manually trigger an immediate on-demand sync from the **Feed Health** UI or via `POST /api/feeds/{source_id}/sync` / `POST /api/feeds/sync-all` (guarded against concurrent duplicate runs with `HTTP 409`).

---

## 📖 API Documentation

Comprehensive REST API documentation covering authentication, dashboard metrics, search, alerts, brand monitoring, reports, and admin endpoints is available at:
- **Interactive Swagger UI**: [http://localhost:8000/api/docs](http://localhost:8000/api/docs)
- **ReDoc UI**: [http://localhost:8000/api/redoc](http://localhost:8000/api/redoc)
- **API Markdown Reference**: [**`docs/api.md`**](docs/api.md)

---

## 🧪 Testing & Verification

Run the comprehensive QA and security test suite:
```bash
cd backend
venv\Scripts\python test_real_data_only.py
venv\Scripts\python test_feed_health.py
venv\Scripts\python test_phase13_qa.py
```

### Test Coverage Highlights:
- **Authentication**: Registration, password length (8–128), duplicate emails, login, inactive account rejection, token tampering, expired tokens.
- **Edge Cases**: Empty queries, extreme input strings (>2,048 chars), invalid IPs, invalid domains, non-hex hashes, SQL injection resistance.
- **Scoring**: Verified mathematical accuracy of ThreatView Risk Score formula.
- **Brand Monitoring**: Levenshtein distance typosquatting and false positive prevention.
- **Tier Enforcement**: Free user 403 blocks across trends, PDF, CSV, and brand monitoring.
- **Resilience**: Simulated feed timeouts and missing API key tolerance.

---

## 🌐 Production Deployment

ThreatView is cloud-agnostic and ready for deployment on:
- **AWS**: ECS Fargate + RDS PostgreSQL + Application Load Balancer.
- **GCP**: Cloud Run + Cloud SQL PostgreSQL.
- **DigitalOcean**: Droplet with Docker Compose or App Platform.
- **Azure**: Azure Container Apps + Azure Database for PostgreSQL.

Consult the comprehensive [**`docs/DEPLOYMENT.md`**](docs/DEPLOYMENT.md) guide for step-by-step instructions, Alembic migrations, SSL/TLS termination, worker concurrency guidance, and automated database backup/restore configurations.

---

## 🔮 Future Improvements

1. **STIX 2.1 / TAXII 2.1 Feed Integration**: Native support for commercial STIX/TAXII threat feeds.
2. **Automated Firewall/EDR Push**: Webhook integrations to automatically push Critical IoCs to CrowdStrike, SentinelOne, and Palo Alto Networks firewalls.
3. **MITRE ATT&CK Mapping**: Automated mapping of IoCs to adversary tactics, techniques, and procedures (TTPs).
4. **SSO / SAML 2.0**: Enterprise Single Sign-On integration with Okta, Azure AD, and Google Workspace.
5. **Dark Web Credential Breach Monitoring**: Automated alerts for leaked corporate email credentials.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
