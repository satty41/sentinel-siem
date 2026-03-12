# SENTINEL SIEM — Enterprise Cybersecurity Project
## Wazuh + Python FastAPI + Real-Time Correlation Engine

### Quick Start (3 commands)
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```
Then open frontend/index.html in your browser, enter http://localhost:8000, click CONNECT.

### Files
- backend/main.py                  FastAPI server: log parser, correlation engine, GeoIP, WebSocket
- backend/requirements.txt         pip dependencies
- backend/wazuh_tail.py            Stream live Wazuh alerts.json to backend
- backend/wazuh_ossec_config.xml   Paste into /var/ossec/etc/ossec.conf
- frontend/index.html              Dashboard (connects to Python backend)
- frontend/dashboard-v1.html       Standalone snow dashboard (no backend needed)
- frontend/dashboard-v2-engine.html Full engine demo (no backend needed)
- SENTINEL_SIEM_Guide.docx         Complete build guide + resume talking points

### API Endpoints
GET  /                Health check
GET  /api/stats       Live stats
GET  /api/events      Recent events
GET  /api/incidents   Correlated incidents
POST /api/upload      Upload log file
POST /api/simulate    Inject sample attack logs
POST /api/wazuh/ingest  Wazuh webhook endpoint
WS   /ws              Real-time WebSocket stream

### Tech Stack
Python · FastAPI · WebSocket · Regex Detection Engine · GeoIP · Wazuh · Splunk HEC

Sentinel SIEM

A lightweight Security Information and Event Management (SIEM) platform
with log parsing, detection rules, and real-time dashboard.

Features:
- FastAPI backend
- WebSocket event streaming
- Detection rule engine
- Wazuh integration
- SOC dashboard