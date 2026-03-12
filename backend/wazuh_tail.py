"""
wazuh_tail.py — Stream Wazuh alerts.json to Sentinel backend in real-time
Run on your Wazuh manager: python3 wazuh_tail.py

Requires: pip install httpx
"""
import json, time, sys, httpx
from pathlib import Path

ALERTS_FILE   = "/var/ossec/logs/alerts/alerts.json"
SENTINEL_URL  = "http://localhost:8000/api/wazuh/ingest"
POLL_INTERVAL = 0.5  # seconds

def tail_wazuh(filepath: str, sentinel_url: str):
    print(f"[*] Tailing {filepath}")
    print(f"[*] Forwarding to {sentinel_url}")
    with open(filepath, "r") as f:
        f.seek(0, 2)  # seek to end
        buffer = ""
        while True:
            chunk = f.read(4096)
            if chunk:
                buffer += chunk
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if line:
                        try:
                            alert = json.loads(line)
                            resp = httpx.post(sentinel_url, json={"alerts": [alert]}, timeout=3)
                            print(f"[+] Alert forwarded: rule {alert.get('rule',{}).get('id','?')} → {resp.status_code}")
                        except json.JSONDecodeError:
                            pass
                        except httpx.RequestError as e:
                            print(f"[!] Forward failed: {e}", file=sys.stderr)
            else:
                time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    filepath = sys.argv[1] if len(sys.argv) > 1 else ALERTS_FILE
    if not Path(filepath).exists():
        print(f"[!] File not found: {filepath}")
        print(f"    On Wazuh manager, use: /var/ossec/logs/alerts/alerts.json")
        sys.exit(1)
    tail_wazuh(filepath, SENTINEL_URL)
