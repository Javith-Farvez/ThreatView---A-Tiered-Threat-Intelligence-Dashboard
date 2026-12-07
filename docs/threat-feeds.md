# ThreatView - Threat Feeds Specification

ThreatView aggregates, processes, and normalizes cyber threat intelligence from multiple external and internal feeds to deliver high-fidelity Indicators of Compromise (IoCs) to SMB security teams.

---

## Architecture Flow

```
┌─────────────────────────┐   ┌─────────────────────────┐
│     AlienVault OTX      │   │        PhishTank        │
│   (Community Pulses)    │   │     (Phishing URLs)     │
└────────────┬────────────┘   └────────────┬────────────┘
             │                             │
             ▼                             ▼
   [ Extract / Fetch ]           [ Extract / Fetch ]
             │                             │
             └──────────────┬──────────────┘
                            ▼
             [ Data Transformation & Cleaning ]
              - Protocol sanitization (hxxp -> http)
              - Defanging neutralization (198[.]51[.]100[.]42)
              - Non-IoC metadata isolation (YARA, FilePath, Mutex -> unsupported)
                            ▼
             [ Validation & Type Detection ]
              - IPv4 / IPv6 & Domain RFC compliance
              - MD5 / SHA1 / SHA256 / SHA512 hex verification
              - URL RFC 3986, Email, & CVE (CVE-YYYY-NNNN+) validation
                            ▼
              [ Indicator Deduplication ]
              - Correlate existing indicator (DB + intra-batch)
              - Preserve newest last_seen & ThreatSourceMapping
                            ▼
            [ Risk Scoring & Alert Evaluation ]
              - ThreatView Risk Score calculation (0-100)
              - Rule evaluation & telemetry logging (6 counters + quality status)
```

---

## 1. AlienVault Open Threat Exchange (OTX)

### Purpose
AlienVault OTX is the world's largest open threat intelligence community. It provides crowdsourced threat data in the form of "Pulses" created by security researchers, government agencies, and SOC teams worldwide. ThreatView uses OTX to identify emerging malware campaigns, botnets, command-and-control (C2) servers, and malicious IP ranges.

### Data Collected
- **Indicators**: IPv4, IPv6, Domain names, Hostnames, URLs, File Hashes (MD5, SHA1, SHA256, SHA512), Email, and CVE identifiers (`CVE-YYYY-NNNN+`).
- **Non-IoC Metadata Isolation**: OTX metadata types such as `YARA`, `FilePath`, `Mutex`, `Sigma`, `OSQuery`, `JA3`, `CIDR`, and `ASN` are separated into the `unsupported` counter (`quality_status: "Unsupported Metadata Skipped"`) rather than being coerced into IoC fields or failing feed health.
- **Metadata**: Pulse title, pulse ID attribution, threat description, tags, targeted countries, industries, and original `created`/`modified` timestamps.
- **Threat Classification**: Automatically mapped to `RANSOMWARE`, `BOTNET`, `MALWARE`, `TROJAN`, `SPYWARE`, `PHISHING`, `EXPLOIT`, or `SUSPICIOUS` based on pulse metadata and CVE indicators.

### Authentication
- **Mechanism**: API Key via HTTP Header (`X-OTX-API-KEY`).
- **Registration**: Free accounts can generate an API key at [https://otx.alienvault.com/api](https://otx.alienvault.com/api).

### Configuration
```ini
# .env Configuration
ALIENVAULT_OTX_API_KEY=your_64_character_otx_api_key_here
```

### Limitations & Edge Case Handling
- **Rate Limiting**: Free OTX tier limits rapid queries; HTTP `429 Too Many Requests` is handled gracefully without blocking other feeds.
- **Pulse Size**: Certain pulses contain thousands of indicators; ThreatView streams pulses in manageable batches to prevent memory spikes.
- **Missing API Key**: If `ALIENVAULT_OTX_API_KEY` is omitted, the ingestor logs a warning and cleanly skips execution without crashing the application.

### Sync Frequency
- **Default Schedule**: Every **60 minutes** via APScheduler.
- **Manual Trigger**: Can be triggered on-demand by administrators via `POST /api/admin/sources/{id}/sync`.

---

## 2. PhishTank

### Purpose
PhishTank is a collaborative clearing house for data and information about phishing on the internet. Run by Cisco Talos, it provides verified real-time feeds of phishing URLs targeting banks, healthcare portals, e-commerce platforms, and enterprise cloud logins.

### Data Collected
- **Indicators**: Full URL paths (e.g., `https://secure-login-portal.com/auth`).
- **Metadata**: PhishTank ID, targeted brand/institution (e.g., Microsoft, PayPal, Hospital portals), submission timestamp, verification status (`yes`/`no`), and verification timestamp.
- **Confidence**: Verified phishing submissions are assigned a baseline confidence of 90%; unverified submissions are weighted at 60%.

### Authentication
- **Mechanism**: Optional API key via query parameter (`app_key`). The feed is publicly accessible with rate limits.
- **Registration**: Free registration at [https://phishtank.org/](https://phishtank.org/).

### Configuration
```ini
# .env Configuration
PHISHTANK_API_KEY=your_optional_phishtank_key
PHISHTANK_FEED_URL=https://data.phishtank.com/data/online-valid.json
```

### Limitations & Edge Case Handling
- **Payload Size**: The full valid feed is approximately 30–50 MB uncompressed. ThreatView processes the most recent active batches (100 URLs per sync) to optimize memory and ingestion throughput.
- **Network Timeouts**: External network failures or HTTP 404/503 errors are caught and logged to `ThreatSource.last_error` without impacting the scheduler or database state.
- **URL Normalization**: Phishing URLs with defanged protocols (`hxxp://`, `h**ps://`) are cleaned before storage.

### Sync Frequency
- **Default Schedule**: Every **60 minutes** via APScheduler.
- **Manual Trigger**: On-demand execution available via `POST /api/admin/sources/{id}/sync`.

---

## Feed Health & Normalization Quality Telemetry

Every sync records 6 granular counters (`fetched`, `inserted`, `updated`, `duplicate`, `rejected`, `unsupported`) alongside two distinct statuses:
- **Source Connection Status**: `Connected`, `Degraded`, `Rate Limited` (HTTP 429 with automatic cooldown backoff), `Failed` (HTTP 401/403/5xx/timeout), or `Not Configured`.
- **Normalization Quality Status**: `Clean`, `Unsupported Metadata Skipped`, `Partial Rejections`, `Validation Failed`, `Rate Limited`, `Upstream Error`, `Pipeline Error`, or `Unconfigured`.

---

## Summary Comparison Matrix

| Threat Feed | Primary Indicator Types | Auth Required | Default Interval | Primary Threat Categories | Source Type |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AlienVault OTX** | IP, Domain, Hash, URL, Email, CVE | Yes (`X-OTX-API-KEY`) | 60 min | Ransomware, Botnet, Malware, Trojan, Exploit | REST API |
| **PhishTank** | URL | Optional (`app_key`) | 60 min | Phishing, Credential Theft | JSON Feed |
