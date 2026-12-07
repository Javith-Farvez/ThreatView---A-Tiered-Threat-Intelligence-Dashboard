# ThreatView - Production Deployment Guide

This guide describes how to deploy the ThreatView SOC intelligence platform to production environments using containerization, automated orchestration, and industry-standard security practices.

---

## Architecture Overview

ThreatView is architected as a modular, 3-tier containerized platform:

```
                          [ Internet / Browser Traffic ]
                                        │
                                        ▼ Port 80 / 443 (HTTPS)
                      ┌────────────────────────────────────┐
                      │    Nginx Alpine Web Server (SPA)   │
                      │    - Gzip Compression              │
                      │    - Security Headers              │
                      │    - Static Asset Caching          │
                      │    - API Reverse Proxy (/api/)     │
                      └─────────────────┬──────────────────┘
                                        │
                                        ▼ Port 8000 (Internal Bridge)
                      ┌────────────────────────────────────┐
                      │    ThreatView FastAPI Backend      │
                      │    - Gunicorn ASGI Process Manager │
                      │    - Uvicorn Asynchronous Workers  │
                      │    - Threat Ingestion Scheduler    │
                      │    - Rule Engine & Risk Scoring    │
                      └─────────────────┬──────────────────┘
                                        │
                                        ▼ Port 5432 (Internal Network)
                      ┌────────────────────────────────────┐
                      │    PostgreSQL 16 Database          │
                      │    - Dedicated Volume Storage      │
                      │    - Connection Pool Management    │
                      │    - Indexed IoC Search Engine     │
                      └────────────────────────────────────┘
```

---

## 1. Prerequisites

Before deploying to a production virtual machine or container cluster:

- **Operating System**: Linux (Ubuntu 22.04 LTS, Debian 12, RHEL 9, or Amazon Linux 2023)
- **Container Engine**: Docker Engine 24.0+ and Docker Compose v2.20+
- **Hardware Sizing**:
  - Minimum: 2 vCPU, 4 GB RAM, 20 GB SSD
  - Recommended: 4 vCPU, 8 GB RAM, 50 GB NVMe SSD
- **Network**: Inbound ports `80` (HTTP) and `443` (HTTPS) open; port `5432` kept private.

---

## 2. Docker Compose Deployment (Standard)

### Step 1: Clone Repository
```bash
git clone https://github.com/your-org/ThreatView.git /opt/threatview
cd /opt/threatview
```

### Step 2: Configure Production Environment Variables
Copy the template configuration:
```bash
cp .env.example .env
```

Generate secure production secrets:
```bash
# Generate 64-character JWT secret
openssl rand -hex 32

# Generate secure database password
openssl rand -base64 24
```

Edit `.env` and set production values:
```ini
ENVIRONMENT=production

# High-entropy JWT Secret (64-char hex)
SECRET_KEY=paste_generated_jwt_secret_here
ACCESS_TOKEN_EXPIRE_MINUTES=480

# Shared Redis (Required in production for rate limiting & distributed locks)
REDIS_URL=redis://redis:6379/0
ALLOW_INMEMORY_RATE_LIMIT_SINGLE_WORKER=false
ENABLE_EMBEDDED_SCHEDULER=false
TRUSTED_PROXY_IPS=

# PostgreSQL 16 Credentials (NEVER use default 'threatview')
POSTGRES_DB=threatview
POSTGRES_USER=threatview_prod
POSTGRES_PASSWORD=paste_generated_db_password_here
POSTGRES_PORT=5433

# Database Connection URL
DATABASE_URL=postgresql+psycopg2://threatview_prod:paste_generated_db_password_here@postgres:5432/threatview

# CORS Settings (Replace with your actual public domains)
CORS_ALLOWED_ORIGINS=["https://soc.yourcompany.com","https://threatview.yourcompany.com"]

# Ports
FRONTEND_PORT=80
BACKEND_PORT=8000

# Threat Feed Sources & Cadence (Real Data Only)
INGESTION_INTERVAL_MINUTES=60
FEED_REQUEST_TIMEOUT_SECONDS=20
ALIENVAULT_OTX_API_KEY=your_otx_api_key_here
PHISHTANK_API_KEY=your_phishtank_key_here
PHISHTANK_FEED_URL=https://data.phishtank.com/data/online-valid.json
SENDGRID_API_KEY=your_sendgrid_key_here
SENDGRID_FROM_EMAIL=alerts@yourcompany.com
```

> **Security & Runtime Note (`SECRET_KEY` & Workers):**
> - Never use the development fallback `SECRET_KEY` in `config.py`; `Settings` rejects default or `<32`-char secrets at startup when `ENVIRONMENT=production`.
> - **Dedicated Singleton Scheduler & Shared Redis:** `ENABLE_EMBEDDED_SCHEDULER` defaults to `false` so multi-worker Gunicorn API servers (`gunicorn -w 4`) remain decoupled from scheduling. Run `python -m app.scheduler_worker` as a dedicated singleton container/process (`docker-compose.yml` defines the `scheduler` service) backed by Redis (`REDIS_URL`) and DB leader locks (`distributed_sync_locks`) for cross-worker rate limiting and ingestion mutual exclusion.

### Step 3: Run Database Migrations
Before accepting traffic on a fresh PostgreSQL database, apply all Alembic schema revisions (`2026_10_07_0001` through `2026_12_06_0009`):
```bash
docker compose run --rm backend alembic upgrade head
```

### Step 4: Build and Launch Containers
```bash
# Build production images
docker compose build --no-cache

# Start services in detached mode
docker compose up -d
```

### Step 4: Verify Deployment & Health
```bash
# Check container status (All should report 'Up' and 'healthy')
docker compose ps

# Check API health check endpoint
curl -f http://localhost/api/health
```

Expected Output:
```json
{
  "api": "healthy",
  "database": "healthy",
  "scheduler": "healthy",
  "feeds": "healthy"
}
```

---

## 3. SSL/TLS Certificate Configuration (HTTPS)

For production, terminate SSL using **Certbot / Let's Encrypt** or an external Cloud Load Balancer.

### Using Nginx & Certbot on the Host:
1. Point your domain DNS `A` record (e.g. `soc.yourcompany.com`) to your server IP.
2. Install Certbot:
   ```bash
   sudo apt-get update && sudo apt-get install -y certbot python3-certbot-nginx
   ```
3. Issue SSL certificate:
   ```bash
   sudo certbot certonly --standalone -d soc.yourcompany.com
   ```
4. ThreatView includes a ready-to-mount TLS reverse proxy template at [`frontend/nginx-https.conf`](../frontend/nginx-https.conf) (enforcing TLS 1.2/1.3, HSTS, CSP, `limit_req` zones, and HTTP->HTTPS redirect), or you can use a host-level reverse proxy:
   ```nginx
   server {
       listen 443 ssl http2;
       server_name soc.yourcompany.com;

       ssl_certificate /etc/letsencrypt/live/soc.yourcompany.com/fullchain.pem;
       ssl_certificate_key /etc/letsencrypt/live/soc.yourcompany.com/privkey.pem;

       location / {
           proxy_pass http://127.0.0.1:80;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto https;
       }
   }
   ```

---

## 4. Cloud Platform Deployments

ThreatView is provider-agnostic and runs on any cloud infrastructure:

### A. AWS (Amazon Web Services)
- **Compute**: Deploy `backend` and `frontend` containers to **AWS ECS (Elastic Container Service)** using Fargate.
- **Database**: Use **Amazon RDS for PostgreSQL 16** with Multi-AZ redundancy.
- **Ingress**: Attach an **AWS Application Load Balancer (ALB)** with an AWS Certificate Manager (ACM) free SSL certificate.
- **Secrets**: Store `DATABASE_URL` and `SECRET_KEY` in **AWS Secrets Manager**.

### B. Google Cloud Platform (GCP)
- **Compute**: Deploy the backend container to **Google Cloud Run** with min-instances set to 1.
- **Static Frontend**: Host compiled React assets on **Google Cloud Storage** + **Cloud CDN**, or deploy the Nginx container on Cloud Run.
- **Database**: Use **Google Cloud SQL for PostgreSQL**.
- **Secrets**: Inject configuration via **Secret Manager**.

### C. DigitalOcean
- **Option 1 (App Platform)**: Connect repository, deploy backend as Python/Docker service, frontend as Static Site or Docker component, and attach Managed PostgreSQL.
- **Option 2 (Droplet)**: Provision an Ubuntu Droplet (4GB RAM) with Docker Compose and follow Section 2 above.

### D. Microsoft Azure
- **Compute**: Deploy containers to **Azure Container Apps** or **Azure App Service for Containers**.
- **Database**: Use **Azure Database for PostgreSQL Flexible Server**.
- **Key Management**: Use **Azure Key Vault**.

### E. Free-Tier Cloud Stack (Vercel + Render + Supabase + Upstash + GitHub Actions)
ThreatView includes preconfigured deployment manifests for a zero-cost cloud stack:
- **PostgreSQL 16 (Supabase)**: Create a Supabase project and copy its direct/session PostgreSQL connection URI into `DATABASE_URL` (`postgresql://...`). Run schema migrations and optionally migrate only genuine threat intelligence records (excluding local QA users/alerts) from SQLite:
  ```bash
  cd backend
  alembic upgrade head
  python -m app.cli.migrate_sqlite_to_postgres --target-url "$DATABASE_URL"
  python -m app.cli.provision_admin --email admin@example.com --full-name "SOC Admin" --confirm-admin-provision
  ```
- **Redis 7 (Upstash)**: Provision an Upstash Redis database and set `REDIS_URL=rediss://default:<token>@<endpoint>.upstash.io:6379`. Production rate limiting and distributed locks automatically enable TLS via `rediss://` and fail closed (`HTTP 503`) if Redis is unreachable.
- **Backend API (Render Free Web Service)**: Uses [`render.yaml`](../render.yaml) (`rootDir: backend`, `alembic upgrade head`, `uvicorn app.main:app --host 0.0.0.0 --port $PORT`, `healthCheckPath: /api/health`, `ENABLE_EMBEDDED_SCHEDULER=false`). Set `DATABASE_URL`, `REDIS_URL`, `SECRET_KEY`, `CORS_ALLOWED_ORIGINS` (your Vercel origin JSON list), `ALIENVAULT_OTX_API_KEY`, and `PHISHTANK_API_KEY`.
- **Frontend SPA (Vercel Hobby)**: Import the repository with Root Directory `frontend`. [`frontend/vercel.json`](../frontend/vercel.json) configures SPA fallback rewrites (`/(.*) -> /index.html`) and security headers. Set `VITE_API_URL=https://<your-render-service>.onrender.com/api`.
- **Hourly Feed Sync (GitHub Actions)**: [`.github/workflows/threatview-sync.yml`](../.github/workflows/threatview-sync.yml) runs `python -m app.scheduler_worker --once` every hour (`17 * * * *`) and supports manual `workflow_dispatch` using repository secrets (`DATABASE_URL`, `REDIS_URL`, `SECRET_KEY`, `ALIENVAULT_OTX_API_KEY`, `PHISHTANK_API_KEY`).

---

## 5. Database Backups & Maintenance

### Automated Daily PostgreSQL Backups
Add a daily cron job on the host server:
```bash
# Open crontab
crontab -e

# Run backup every day at 02:00 AM UTC
0 2 * * * docker exec threatview-postgres pg_dump -U threatview_prod threatview | gzip > /opt/backups/threatview_$(date +\%Y\%m\%d).sql.gz
```

### Database Restore Procedure (PostgreSQL)
```bash
# Decompress and restore into running database container
gunzip -c /opt/backups/threatview_20261206.sql.gz | docker exec -i threatview-postgres psql -U threatview_prod -d threatview
```

### Local SQLite Backup & Restore (Development / Standalone)
```bash
# Online hot backup without locking out active readers/writers
sqlite3 backend/threatview.db ".backup 'backups/threatview_backup.db'"

# Integrity verification
sqlite3 backups/threatview_backup.db "PRAGMA integrity_check;"

# Restore (stop backend process first)
cp backups/threatview_backup.db backend/threatview.db
```

---

## 6. Security Hardening Checklist

- [x] **Unprivileged Containers**: Backend runs under dedicated non-root user `threatview` (`UID 1000`).
- [x] **No Hardcoded Secrets**: `Settings` enforces strong >=32-char `SECRET_KEY` and refuses default keys when `ENVIRONMENT=production`.
- [x] **Encrypted Passwords**: Passwords hashed with bcrypt and per-user salt; JWTs issue `jti` and revoke server-side on `/api/auth/logout`.
- [x] **Rate Limiting**: Auth, search, CSV export, PDF report, and feed sync endpoints protected with Redis/sliding-window limiters (`HTTP 429`) without trusting arbitrary `X-Forwarded-For` headers.
- [x] **Network Isolation**: PostgreSQL is on a private Docker bridge network; do not expose port 5432 to the public internet.
- [x] **Audit Trail**: Administrative actions, exports, feed syncs, and login events logged to `audit_logs` with secret pattern redaction.
- [x] **CORS Whitelist**: Explicitly restricted to trusted application origins via `CORS_ALLOWED_ORIGINS` / `CORS_ORIGINS`.

### Access-Control Architecture Decision
ThreatView is intentionally designed as an **Authenticated Private SOC Workspace with a Public Non-PII Threat Lookup Preview**:
- **Public Non-PII Preview**: `GET /api/health`, `GET /api/dashboard/summary` (returns `0`/`[]` for watchlists, alerts, investigations, and audit logs when unauthenticated), `/api/dashboard/countries`, `/api/dashboard/threat-types`, `/api/dashboard/source-health`, `GET /api/threats/search` (rate-limited), `GET /api/threats/sources`, `GET /api/threats/{id}`.
- **Authenticated Workspace / User-Scoped Endpoints**: `GET /api/threats` (Free 24h vs Pro full history), `GET /api/threats/{id}/graph`, `/api/watchlist`, `/api/alerts`, `/api/alert-rules`, `/api/investigations`, `/api/auth/me`, `/api/auth/logout`, `/api/feeds/health`.
- **PRO Tier (`403` for Free)**: `/api/dashboard/trends?period=7|30|90`, `/api/brands`, `/api/reports/weekly`, `/api/reports/weekly/pdf`, `/api/exports/threats.csv`.
- **ADMIN Only (`403` for Non-Admin)**: `/api/admin/*`, `/api/audit`, `/api/feeds/*/sync`, `/api/feeds/sync-all`, `/api/threats/ingest`. Admin provisioning is restricted to the authorized CLI `python -m app.cli.provision_admin`.

---

## 7. Service Management Commands

```bash
# View live logs
docker compose logs -f backend
docker compose logs -f frontend

# Restart services
docker compose restart backend

# Update to latest version
git pull
docker compose build --no-cache
docker compose up -d

# Stop services
docker compose down
```
