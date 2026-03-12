"""
SENTINEL SIEM — Python Backend
Wazuh log ingestion, real-time parsing, correlation engine, GeoIP
Run: uvicorn main:app --reload --port 8000
"""

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, UploadFile, File, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import asyncio, json, re, time, ipaddress
from datetime import datetime
from collections import defaultdict, deque
from typing import Optional
import httpx

app = FastAPI(title="Sentinel SIEM API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── In-memory event store ────────────────────────────────
event_store    = deque(maxlen=5000)   # rolling 5000 events
incidents      = deque(maxlen=500)
stats          = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "eps": 0}
rule_hit_counts= defaultdict(int)
ws_clients     = set()

# ─── DETECTION RULES (Real Wazuh-style regex) ─────────────
RULES = [
    {
        "id": "5710", "name": "SSH Brute Force",
        "severity": "CRITICAL", "mitre": "T1110.001",
        "pattern": re.compile(r"sshd.*Failed password.*from (\d+\.\d+\.\d+\.\d+)", re.I),
        "type": "frequency", "threshold": 5, "window": 60,
        "description": ">=5 SSH failures from same IP within 60 seconds"
    },
    {
        "id": "5501", "name": "Root Login",
        "severity": "CRITICAL", "mitre": "T1078.003",
        "pattern": re.compile(r"sshd.*Accepted.*root@|su.*Successful su for root", re.I),
        "type": "single",
        "description": "Direct root SSH login detected"
    },
    {
        "id": "5503", "name": "Sudo Escalation",
        "severity": "HIGH", "mitre": "T1548.003",
        "pattern": re.compile(r"sudo.*COMMAND=|pam_unix.*sudo.*authentication failure", re.I),
        "type": "single",
        "description": "Privilege escalation via sudo"
    },
    {
        "id": "2502", "name": "New User Created",
        "severity": "HIGH", "mitre": "T1136.001",
        "pattern": re.compile(r"useradd|adduser|new user.*name=", re.I),
        "type": "single",
        "description": "New system user account created"
    },
    {
        "id": "0550", "name": "Malware Detected",
        "severity": "CRITICAL", "mitre": "T1059",
        "pattern": re.compile(r"trojan|rootkit|backdoor|meterpreter|mimikatz|ransomware|malware|FOUND", re.I),
        "type": "single",
        "description": "Malware or known malicious tool detected"
    },
    {
        "id": "31101", "name": "SQL Injection",
        "severity": "HIGH", "mitre": "T1190",
        "pattern": re.compile(r"(%27|'|--).*?(select|union|insert|drop|exec)", re.I),
        "type": "single",
        "description": "SQL injection attempt in web request"
    },
    {
        "id": "31166", "name": "Web Scanner",
        "severity": "MEDIUM", "mitre": "T1595",
        "pattern": re.compile(r"nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wfuzz|hydra", re.I),
        "type": "single",
        "description": "Known web scanner/attack tool signature"
    },
    {
        "id": "0040", "name": "Crontab Modified",
        "severity": "HIGH", "mitre": "T1053.003",
        "pattern": re.compile(r"crontab|cron\.d|/etc/cron", re.I),
        "type": "single",
        "description": "Scheduled task/cron modified — persistence indicator"
    },
    {
        "id": "9200", "name": "Firewall Rule Change",
        "severity": "MEDIUM", "mitre": "T1562.004",
        "pattern": re.compile(r"iptables|ufw|firewall-cmd|nft.*rule", re.I),
        "type": "single",
        "description": "Firewall rule modified — possible defense evasion"
    },
    {
        "id": "5402", "name": "Auth Failures",
        "severity": "MEDIUM", "mitre": "T1110.004",
        "pattern": re.compile(r"authentication failure|Failed password|Invalid user", re.I),
        "type": "frequency", "threshold": 10, "window": 120,
        "description": "Multiple authentication failures — possible credential stuffing"
    },
]

# ─── CORRELATION RULES ────────────────────────────────────
# Tracks recent rule hits per IP for multi-stage detection
recent_hits = defaultdict(lambda: defaultdict(list))  # ip -> rule_id -> [timestamps]

CORRELATION_RULES = [
    {
        "id": "CR-001", "name": "Brute Force → Account Takeover",
        "severity": "CRITICAL", "confidence": 97,
        "sequence": ["5710", "5501"],  # brute force then root login
        "window": 300,
        "description": "SSH brute force followed by successful root login within 5 minutes",
        "mitre": "T1110.001 → T1078.003"
    },
    {
        "id": "CR-002", "name": "Web Shell → Privilege Escalation",
        "severity": "CRITICAL", "confidence": 91,
        "sequence": ["31101", "5503"],
        "window": 600,
        "description": "SQL injection/web exploit followed by sudo escalation",
        "mitre": "T1190 → T1548.003"
    },
    {
        "id": "CR-003", "name": "Ransomware Kill Chain",
        "severity": "CRITICAL", "confidence": 96,
        "any_of": ["0550", "0040", "9200"],  # any 2 of these = ransomware pattern
        "min_match": 2,
        "window": 900,
        "description": "Malware + persistence + defense evasion = ransomware deployment",
        "mitre": "T1059 + T1053 + T1562"
    },
    {
        "id": "CR-004", "name": "Persistence After Compromise",
        "severity": "HIGH", "confidence": 88,
        "sequence": ["5501", "2502"],
        "window": 600,
        "description": "Root login followed by new user creation — backdoor persistence",
        "mitre": "T1078.003 → T1136.001"
    },
]

# ─── GEOIP DATABASE (offline — in prod use MaxMind or ip-api.com) ────
GEO_DB = {
    "185.220.101": {"country": "DE", "org": "TOR Exit Node", "threat": "CRITICAL", "reputation": "malicious"},
    "192.168.":    {"country": "INTERNAL", "org": "Corporate LAN", "threat": "LOW", "reputation": "trusted"},
    "10.":         {"country": "INTERNAL", "org": "Private Network", "threat": "LOW", "reputation": "trusted"},
    "172.16.":     {"country": "INTERNAL", "org": "Private Network", "threat": "LOW", "reputation": "trusted"},
    "1.2.3.":      {"country": "CN", "org": "ChinaNet", "threat": "HIGH", "reputation": "suspicious"},
}

def geoip_lookup(ip: str) -> dict:
    """Offline GeoIP — checks prefix. In prod, call MaxMind or ip-api.com."""
    for prefix, info in GEO_DB.items():
        if ip.startswith(prefix):
            return {**info, "ip": ip}
    # Try external API for unknown IPs (optional, requires internet)
    return {"ip": ip, "country": "UNKNOWN", "org": "Unknown", "threat": "UNKNOWN", "reputation": "unknown"}

async def geoip_lookup_live(ip: str) -> dict:
    """Live GeoIP via ip-api.com (free, no key needed for low volume)."""
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            r = await client.get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,org,isp,lat,lon")
            if r.status_code == 200:
                data = r.json()
                if data.get("status") == "success":
                    return {
                        "ip": ip, "country": data.get("countryCode","?"),
                        "org": data.get("org", data.get("isp","?")),
                        "lat": data.get("lat", 0), "lon": data.get("lon", 0),
                        "threat": "UNKNOWN", "reputation": "unknown"
                    }
    except Exception:
        pass
    return geoip_lookup(ip)  # fallback to offline

# ─── LOG PARSER ───────────────────────────────────────────
IP_RE = re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b')
TS_RE = re.compile(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})')
HOST_RE = re.compile(r'^\w{3}\s+\d+\s+\d+:\d+:\d+\s+(\S+)')

def parse_log_line(raw_line: str) -> dict:
    """Parse a raw syslog/auth.log/JSON line into a structured event."""
    line = raw_line.strip()
    if not line:
        return None

    # Try JSON first (Wazuh/Splunk output)
    if line.startswith('{'):
        try:
            obj = json.loads(line)
            return {
                "timestamp": obj.get("timestamp", datetime.now().isoformat()),
                "level": _wazuh_level_to_sev(obj.get("rule", {}).get("level", 3)),
                "src_ip": obj.get("agent", {}).get("ip", "unknown"),
                "hostname": obj.get("agent", {}).get("name", "unknown"),
                "message": obj.get("rule", {}).get("description", line[:120]),
                "rule_id": str(obj.get("rule", {}).get("id", "—")),
                "raw": line,
                "format": "json_wazuh"
            }
        except json.JSONDecodeError:
            pass

    # CEF format
    if "CEF:" in line:
        return _parse_cef(line)

    # Standard syslog / auth.log
    ts_match = TS_RE.search(line)
    host_match = HOST_RE.match(line)
    ip_match = IP_RE.search(line)

    src_ip = ip_match.group(1) if ip_match else "—"
    hostname = host_match.group(1) if host_match else "unknown"
    timestamp = ts_match.group(1) if ts_match else datetime.now().strftime("%H:%M:%S")

    # Strip timestamp+hostname prefix for cleaner message
    msg = re.sub(r'^\w{3}\s+\d+\s+\d+:\d+:\d+\s+\S+\s+', '', line)[:120]

    # Match detection rules
    matched_rule = None
    for rule in RULES:
        if rule["pattern"].search(line):
            matched_rule = rule
            break

    level = matched_rule["severity"] if matched_rule else _keyword_level(line)
    rule_id = matched_rule["id"] if matched_rule else "—"

    return {
        "timestamp": timestamp,
        "level": level,
        "src_ip": src_ip,
        "hostname": hostname,
        "message": msg,
        "rule_id": rule_id,
        "rule_name": matched_rule["name"] if matched_rule else None,
        "mitre": matched_rule.get("mitre") if matched_rule else None,
        "raw": line,
        "format": "syslog",
        "matched": matched_rule is not None
    }

def _parse_cef(line: str) -> dict:
    """Parse CEF (Common Event Format) log line."""
    parts = line.split("|")
    if len(parts) >= 7:
        return {
            "timestamp": datetime.now().isoformat(),
            "level": "HIGH" if int(parts[6].strip() or 5) >= 7 else "MEDIUM",
            "src_ip": re.search(r'src=(\S+)', line, re.I).group(1) if re.search(r'src=', line, re.I) else "—",
            "hostname": parts[1] if len(parts) > 1 else "unknown",
            "message": parts[5] if len(parts) > 5 else line[:100],
            "rule_id": parts[4] if len(parts) > 4 else "—",
            "raw": line, "format": "cef", "matched": True
        }
    return {"timestamp": datetime.now().isoformat(), "level": "INFO", "src_ip": "—",
            "hostname": "unknown", "message": line[:100], "rule_id": "—", "raw": line, "format": "cef"}

def _keyword_level(line: str) -> str:
    line_lower = line.lower()
    if any(w in line_lower for w in ["critical","emergency","alert","emerg"]): return "CRITICAL"
    if any(w in line_lower for w in ["error","failed","failure","denied","refused"]): return "LOW"
    if any(w in line_lower for w in ["warning","warn","rejected"]): return "MEDIUM"
    return "INFO"

def _wazuh_level_to_sev(level: int) -> str:
    if level >= 13: return "CRITICAL"
    if level >= 10: return "HIGH"
    if level >= 7:  return "MEDIUM"
    return "LOW"

# ─── CORRELATION ENGINE ───────────────────────────────────
def run_correlation(event: dict) -> Optional[dict]:
    """Check if event triggers a correlation rule (multi-stage attack detection)."""
    rule_id = event.get("rule_id")
    src_ip  = event.get("src_ip", "unknown")
    now     = time.time()

    if rule_id == "—" or not rule_id:
        return None

    # Record this hit
    recent_hits[src_ip][rule_id].append(now)

    # Clean old hits outside any window
    for ip in list(recent_hits.keys()):
        for rid in list(recent_hits[ip].keys()):
            recent_hits[ip][rid] = [t for t in recent_hits[ip][rid] if now - t < 1800]

    # Check correlation rules
    for crule in CORRELATION_RULES:
        window = crule["window"]

        if "sequence" in crule:
            seq = crule["sequence"]
            # Check all rules in sequence have hits within window
            if all(
                any(now - t <= window for t in recent_hits[src_ip].get(r, []))
                for r in seq
            ) and rule_id == seq[-1]:
                return _make_incident(crule, src_ip, event)

        elif "any_of" in crule:
            matched_rules = [
                r for r in crule["any_of"]
                if any(now - t <= window for t in recent_hits[src_ip].get(r, []))
            ]
            if len(matched_rules) >= crule["min_match"]:
                return _make_incident(crule, src_ip, event)

    return None

def _make_incident(crule: dict, src_ip: str, trigger_event: dict) -> dict:
    return {
        "id": f"INC-{int(time.time()*1000)}",
        "timestamp": datetime.now().isoformat(),
        "correlation_rule": crule["id"],
        "name": crule["name"],
        "severity": crule["severity"],
        "confidence": crule["confidence"],
        "description": crule["description"],
        "mitre": crule["mitre"],
        "src_ip": src_ip,
        "trigger_event": trigger_event.get("rule_id"),
        "geo": geoip_lookup(src_ip)
    }

# ─── WEBSOCKET BROADCAST ──────────────────────────────────
async def broadcast(data: dict):
    dead = set()
    for ws in ws_clients:
        try:
            await ws.send_json(data)
        except Exception:
            dead.add(ws)
    ws_clients -= dead

# ─── EVENT PROCESSOR ─────────────────────────────────────
async def process_event(event: dict):
    """Enrich event, update stats, check correlation, broadcast."""
    # Update stats
    stats["total"] += 1
    level = event.get("level","INFO").upper()
    if "CRIT" in level: stats["critical"] += 1
    elif "HIGH" in level: stats["high"] += 1
    elif "MED" in level: stats["medium"] += 1
    else: stats["low"] += 1

    # Update rule hit count
    if event.get("rule_id") and event["rule_id"] != "—":
        rule_hit_counts[event["rule_id"]] += 1

    # GeoIP enrich (offline for speed)
    if event.get("src_ip") and event["src_ip"] not in ("—", "unknown"):
        event["geo"] = geoip_lookup(event["src_ip"])

    # Store
    event_store.appendleft(event)

    # Correlation check
    incident = run_correlation(event)
    if incident:
        incidents.appendleft(incident)
        await broadcast({"type": "incident", "data": incident})

    # Broadcast event
    await broadcast({"type": "event", "data": event})
    await broadcast({"type": "stats", "data": {**stats, "rule_hits": dict(rule_hit_counts)}})

# ─── API ROUTES ───────────────────────────────────────────

@app.get("/")
def root():
    return {"status": "ok", "service": "Sentinel SIEM API", "version": "1.0.0"}

@app.get("/api/stats")
def get_stats():
    return {**stats, "rule_hits": dict(rule_hit_counts), "event_count": len(event_store), "incident_count": len(incidents)}

@app.get("/api/events")
def get_events(limit: int = 100, level: Optional[str] = None):
    events = list(event_store)
    if level:
        events = [e for e in events if level.upper() in e.get("level","").upper()]
    return {"events": events[:limit], "total": len(events)}

@app.get("/api/incidents")
def get_incidents(limit: int = 50):
    return {"incidents": list(incidents)[:limit], "total": len(incidents)}

@app.get("/api/rules")
def get_rules():
    return {"rules": [
        {k: v for k, v in r.items() if k != "pattern"}
        for r in RULES
    ]}

@app.post("/api/ingest")
async def ingest_raw(background_tasks: BackgroundTasks, body: dict):
    """Ingest a single raw log line or structured event."""
    raw = body.get("raw", "")
    if raw:
        event = parse_log_line(raw)
        if event:
            background_tasks.add_task(process_event, event)
            return {"status": "accepted", "parsed": event}
    return {"status": "error", "msg": "No raw field"}

@app.post("/api/upload")
async def upload_logfile(background_tasks: BackgroundTasks, file: UploadFile = File(...)):
    """Upload a log file — parse all lines, return summary."""
    content = await file.read()
    lines = content.decode("utf-8", errors="replace").splitlines()
    parsed = []
    for line in lines:
        event = parse_log_line(line)
        if event:
            parsed.append(event)
            background_tasks.add_task(process_event, event)
    matched = [e for e in parsed if e.get("matched")]
    return {
        "status": "ok",
        "filename": file.filename,
        "total_lines": len(lines),
        "parsed_events": len(parsed),
        "rule_matches": len(matched),
        "critical": sum(1 for e in parsed if "CRIT" in e.get("level","")),
        "high": sum(1 for e in parsed if "HIGH" in e.get("level","")),
        "events": parsed[:200]  # return first 200
    }

@app.get("/api/geoip/{ip}")
async def geoip(ip: str):
    """GeoIP lookup — offline first, then live ip-api.com."""
    offline = geoip_lookup(ip)
    if offline.get("country") != "UNKNOWN":
        return offline
    return await geoip_lookup_live(ip)

@app.post("/api/wazuh/ingest")
async def wazuh_ingest(background_tasks: BackgroundTasks, body: dict):
    """Wazuh alert webhook endpoint — paste into /var/ossec/etc/ossec.conf integration."""
    alerts = body.get("alerts", [body])
    for alert in alerts:
        event = {
            "timestamp": alert.get("timestamp", datetime.now().isoformat()),
            "level": _wazuh_level_to_sev(alert.get("rule", {}).get("level", 3)),
            "src_ip": alert.get("agent", {}).get("ip", alert.get("srcip", "unknown")),
            "hostname": alert.get("agent", {}).get("name", "unknown"),
            "message": alert.get("rule", {}).get("description", "Wazuh alert"),
            "rule_id": str(alert.get("rule", {}).get("id", "—")),
            "rule_name": alert.get("rule", {}).get("description"),
            "mitre": alert.get("rule", {}).get("mitre", {}).get("id", [None])[0],
            "raw": json.dumps(alert),
            "format": "wazuh_webhook",
            "matched": True
        }
        background_tasks.add_task(process_event, event)
    return {"status": "accepted", "count": len(alerts)}

# ─── WEBSOCKET ────────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    ws_clients.add(ws)
    # Send current state on connect
    await ws.send_json({"type": "init", "data": {
        "stats": stats,
        "events": list(event_store)[:50],
        "incidents": list(incidents)[:20]
    }})
    try:
        while True:
            await ws.receive_text()  # keep alive
    except WebSocketDisconnect:
        ws_clients.discard(ws)

# ─── SIMULATE (for testing without Wazuh) ────────────────
SAMPLE_ATTACK_LOGS = [
    "Jan 15 07:32:11 auth-srv sshd[100]: Failed password for admin from 192.168.44.12 port 52341 ssh2",
    "Jan 15 07:32:12 auth-srv sshd[101]: Failed password for root from 192.168.44.12 port 52342 ssh2",
    "Jan 15 07:32:13 auth-srv sshd[102]: Failed password for ubuntu from 192.168.44.12 port 52343 ssh2",
    "Jan 15 07:32:14 auth-srv sshd[103]: Failed password for pi from 192.168.44.12 port 52344 ssh2",
    "Jan 15 07:32:15 auth-srv sshd[104]: Failed password for deploy from 192.168.44.12 port 52345 ssh2",
    "Jan 15 07:32:16 auth-srv sshd[105]: Failed password for oracle from 192.168.44.12 port 52346 ssh2",
    "Jan 15 07:33:01 db-prod-02 sudo[8821]: www-data TTY=pts/1 COMMAND=/bin/bash",
    "Jan 15 07:34:12 ws-finance-07 kernel: Trojan.GenericKD.48120034 DETECTED in /tmp/.x/payload.elf",
    "Jan 15 07:35:01 auth-srv sshd[500]: Accepted publickey for root from 10.0.5.99 port 44321 ssh2",
    "Jan 15 07:35:22 db-prod-01 useradd[9910]: new user: name=backdoor, UID=0, GID=0",
    "Jan 15 07:36:01 web-srv apache2: 10.0.9.3 GET /?id=1%27+UNION+SELECT+1,password+FROM+users-- 200",
    "Jan 15 07:37:30 db-prod-02 crontab[4421]: (root) BEGIN EDIT (www-data)",
    "Jan 15 07:38:00 edge-gw firewall-cmd: removing rule ACCEPT tcp --dport 22",
    "Jan 15 07:39:00 k8s-node systemd: mimikatz process suspected: lsass memory read from pid 9912",
]

@app.post("/api/simulate")
async def simulate(background_tasks: BackgroundTasks):
    """Inject sample attack logs for demo/testing."""
    for i, line in enumerate(SAMPLE_ATTACK_LOGS):
        event = parse_log_line(line)
        if event:
            # stagger events slightly
            await asyncio.sleep(0.05)
            await process_event(event)
    return {"status": "ok", "injected": len(SAMPLE_ATTACK_LOGS)}
