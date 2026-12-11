# CTI Dashboard - System Architecture & Scoring Blueprint

## 1. End-to-End Request Flow

```mermaid
flowchart TD
    A[SOC Analyst - Dashboard UI] -->|Submit IP or Domain| B[Flask Backend Route]
    B --> C{Input Validation}
    C -->|Invalid Format| D[Return HTTP 400 Error]
    C -->|Valid IOC| E{Check MongoDB Cache < 24h}
    E -->|Cache Hit| I[Return Enriched JSON to UI]
    E -->|Cache Miss| F[Query Threat APIs]
    F --> F1[VirusTotal API - IP & Domain]
    F --> F2[AbuseIPDB API - IP Only]
    F1 --> G[Unified Threat Scoring Engine]
    F2 --> G
    G --> H[Save Record to MongoDB]
    H --> I
    I --> J[Update Threat Cards, Chart.js & Tagging Controls]
```

## 2. API Free-Tier Constraints & Caching Policy

- **VirusTotal Free Tier:** 4 requests/minute, 500 requests/day.
- **AbuseIPDB Free Tier:** 1,000 requests/day (IPv4/IPv6 only).
- **Cache TTL (Time-To-Live):** 24 hours in MongoDB to prevent `HTTP 429 Too Many Requests` rate-limit errors.
- **Fallback Behavior:** If one external API times out or hits a rate limit, return available intelligence from the other source with a partial-data warning instead of crashing the lookup.

## 3. Unified Threat Scoring Rules

- **VirusTotal Normalized Score:** `vt_score = min(vt_malicious_count * 10, 100)`
- **IP Address Lookup:** `final_score = max(vt_score, abuse_confidence_score)`
- **Domain Lookup:** `final_score = vt_score` *(AbuseIPDB does not support domains)*

| Score Range | Threat Level | Recommended SOC Action |
| :--- | :--- | :--- |
| **0 - 24** | **Low** | Likely benign; log and monitor |
| **25 - 49** | **Medium** | Suspicious; correlate with SIEM logs |
| **50 - 79** | **High** | Malicious indicators; prepare block/escalation |
| **80 - 100** | **Critical** | High-confidence threat; immediate containment |

## 4. Standard IOC Document Schema (MongoDB & API Contract)

```json
{
  "ioc": "185.220.101.45",
  "ioc_type": "ip",
  "threat_score": 90,
  "threat_level": "Critical",
  "sources": {
    "virustotal": {
      "malicious": 9,
      "suspicious": 2,
      "harmless": 70,
      "country": "DE"
    },
    "abuseipdb": {
      "abuse_confidence_score": 88,
      "total_reports": 142,
      "isp": "Example Hosting Ltd",
      "usage_type": "Data Center/Web Hosting/Transit"
    }
  },
  "tags": ["tor-exit-node", "brute-force"],
  "analyst_notes": "",
  "last_checked": "2026-12-09T11:00:00Z"
}
```