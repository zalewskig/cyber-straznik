#!/usr/bin/env python3
"""
Integracja Wazuh -> GZEEK Cyber-Straznik (v2.0)
Pomyslodawca i Autor (Creator & Author): Grzegorz Zalewski
Licencja: MIT (wymagane zachowanie informacji o autorze/pomyslodawcy)
Wysyla alerty z Wazuh do mostka wazuh-alert-bridge.py (port 8888).
Przekazuje poziom, regule, agenta, opis oraz grupy do klasyfikacji zagrozen.
"""

import sys
import json
import datetime
import urllib.request
import urllib.error

BRIDGE_URL = "http://127.0.0.1:8888/push"
LOG_FILE = "/var/ossec/logs/integrations.log"
MIN_LEVEL = 12  # Prog: reaguj wylacznie na alerty od Level >= 12 (Critical)

def log(msg):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{now} custom-esp32: {msg}\n"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass

def main():
    if len(sys.argv) < 2:
        sys.exit(1)

    alert_file = sys.argv[1]

    try:
        with open(alert_file, "r", encoding="utf-8") as f:
            alert = json.load(f)
    except Exception as e:
        log(f"Blad odczytu alertu: {e}")
        sys.exit(1)

    level = alert.get("rule", {}).get("level", 0)
    rule_id = str(alert.get("rule", {}).get("id", "0"))
    agent_name = alert.get("agent", {}).get("name", "manager")
    description = alert.get("rule", {}).get("description", "")
    groups = alert.get("rule", {}).get("groups", [])

    if level < MIN_LEVEL:
        return

    payload = {
        "level": level,
        "rule_id": rule_id,
        "agent": agent_name,
        "desc": description,
        "groups": groups
    }

    req = urllib.request.Request(
        BRIDGE_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            log(f"Alert przekazany do mostka -> LVL {level} ({rule_id}: {agent_name})")
    except Exception as e:
        log(f"Blad polaczenia z mostkiem: {e}")

if __name__ == "__main__":
    main()
