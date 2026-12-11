# CTI Dashboard - Phase 1 Notes

## Project Goal
A centralized Threat Intelligence Dashboard for L1/L2 SOC Analysts to:
- Enrich IOCs (IPs & Domains) using VirusTotal and AbuseIPDB.
- Aggregate open threat feeds and visualize threat trends over time.
- Tag IOCs (phishing, malware, false-positive) and export reports (CSV/JSON).

## Folder Architecture
- `services/`   -> External API integrations (VirusTotal, AbuseIPDB, Open Feeds)
- `database/`   -> MongoDB connection, schemas, and lookup caching logic
- `templates/`  -> Flask HTML pages (Dashboard UI)
- `static/css/` -> Custom styling
- `static/js/`  -> Frontend fetch calls & Chart.js visualizations
- `docs/`       -> Architecture diagrams & SOC notes