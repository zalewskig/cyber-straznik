#!/usr/bin/env python3
"""
Wazuh -> ESP32 Cyber-Straznik Alert Bridge v2.5 (Multithreaded + Persistent State + Long-Polling)
Pomyslodawca i Autor (Creator & Author): Grzegorz Zalewski
Licencja: MIT (wymagane zachowanie informacji o autorze/pomyslodawcy)

Uslugi i punkty koncowe:
- GET  /alert   : Pobranie biezacego stanu dla ESP32 + zegar serwera (obsluga ?wait=&last_id=&last_seq=&boot_id=)
- GET  /health  : Diagnostyka stanu mostka, boot_id, uptime i licznik alertow
- GET  /history : Historia ostatnich alertow (HISTORY_MAX) dla panelu SOC (wymaga X-Token poza localhost)
- POST /push    : Odbior alertu z integracji Wazuh (custom-esp32.py lub webhook)
- POST /alert   : Kompatybilny alias dla /push
- POST /ack     : Zdalne potwierdzenie incydentu (wyciszenie i powrot do czuwania)
- POST /clear   : Alias dla /ack
- OPTIONS *     : Obsluga CORS preflight dla paneli webowych
"""

import os
import re
import sys
import hmac
import uuid
import json
import time
import datetime
import threading
from urllib.parse import urlsplit, parse_qs
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8888
# Token NIE jest przechowywany w kodzie. Zrodla (w kolejnosci): zmienna srodowiskowa
# WAZUH_BRIDGE_TOKEN albo plik wskazany w WAZUH_BRIDGE_TOKEN_FILE (domyslnie /var/ossec/etc/wazuh-bridge.token).
TOKEN_FILE = os.environ.get("WAZUH_BRIDGE_TOKEN_FILE", "/var/ossec/etc/wazuh-bridge.token")
PLACEHOLDER_TOKEN = "CHANGE_ME_TOKEN"


def load_api_token():
    tok = os.environ.get("WAZUH_BRIDGE_TOKEN", "").strip()
    if not tok and TOKEN_FILE and os.path.isfile(TOKEN_FILE):
        try:
            with open(TOKEN_FILE, "r", encoding="utf-8") as f:
                tok = f.read().strip()
        except OSError:
            tok = ""
    return tok


API_TOKEN = load_api_token()
# Zaufanie do localhost (integracja Wazuh na tym samym hoscie). Wylacz (0) za reverse proxy.
TRUST_LOCALHOST = os.environ.get("WAZUH_BRIDGE_TRUST_LOCALHOST", "1") != "0"
CORS_ORIGIN = os.environ.get("WAZUH_BRIDGE_CORS_ORIGIN", "*")
HISTORY_MAX = 20  # jedna stala: pamiec, zapis stanu i /history
AUTH_FAIL_LIMIT = 10     # nieudanych prob na okno
AUTH_FAIL_WINDOW = 60.0  # sekundy (blokada tyle samo)
MIN_LEVEL = 12  # Prog krytyczny zgodny z ESP32 (Level >= 12)
LOG_FILE = "/var/ossec/logs/integrations.log"
STATE_FILE = "/var/ossec/logs/wazuh-bridge-state.json"
MAX_BODY_BYTES = 65536
MAX_LONG_POLL_SEC = 30.0
LOCALHOST_IPS = ("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost")
BOOT_ID = uuid.uuid4().hex[:8]

server_start_time = time.time()
alert_lock = threading.Lock()
state_cond = threading.Condition(alert_lock)
state_seq = 0
auth_fail_lock = threading.Lock()
auth_fail_log = {}


def make_idle_alert(alert_id=0):
    """Tworzy domyslny obiekt stanu spoczynkowego dla podanego ID."""
    now_ts = int(time.time())
    return {
        "id": int(alert_id),
        "level": 0,
        "rule_id": "0",
        "agent": "wazuh-manager",
        "desc": "Czuwanie SOC...",
        "category": "system",
        "timestamp": now_ts,
        "timestr": datetime.datetime.now().strftime("%H:%M:%S"),
        "acked": True,
    }


current_alert = make_idle_alert(0)
alert_history = []


def log(msg):
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{now} wazuh-bridge: {msg}\n"
    print(line, end="", flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception as e:
        print(f"{now} wazuh-bridge: BLAD zapisu logu {LOG_FILE}: {e}", file=sys.stderr, flush=True)


def load_state(state_path=None):
    """Wczytuje ostatnie ID, bieżący stan i historie z dysku po restarcie uslugi."""
    global current_alert, alert_history
    if state_path is None:
        state_path = STATE_FILE
    if not state_path or not os.path.exists(state_path):
        return
    try:
        with open(state_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            return
        saved_curr = raw.get("current_alert")
        if isinstance(saved_curr, dict):
            idle = make_idle_alert(saved_curr.get("id", 0))
            idle.update(saved_curr)
            idle["id"] = int(idle.get("id", 0))
            idle["level"] = int(idle.get("level", 0))
            idle["acked"] = bool(idle.get("acked", idle["level"] == 0))
            current_alert = idle
        saved_hist = raw.get("history")
        if isinstance(saved_hist, list):
            alert_history = [e for e in saved_hist if isinstance(e, dict)][-20:]
        log(f"Przywrocono stan z dysku: last_id={current_alert['id']}, historia={len(alert_history)}")
    except Exception as e:
        log(f"Ostrzezenie odczytu stanu ({state_path}): {e}")


def save_state(state_path=None):
    """Atomowo zapisuje stan mostka do pliku JSON (wywolywac pod alert_lock)."""
    if state_path is None:
        state_path = STATE_FILE
    if not state_path:
        return
    parent = os.path.dirname(state_path)
    if parent and not os.path.exists(parent):
        return
    tmp_path = f"{state_path}.tmp"
    try:
        payload = {
            "current_alert": current_alert,
            "history": alert_history[-HISTORY_MAX:],
        }
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=True)
        os.replace(tmp_path, state_path)
    except Exception as e:
        log(f"Ostrzezenie zapisu stanu ({state_path}): {e}")


def sanitize_text(text):
    """
    Normalizacja tekstu do czystego ASCII (usuwanie polskich znakow diakrytycznych
    oraz zamiana polpauz i pauz na standardowy myslnik ASCII).
    Zabezpiecza bufor i renderowanie czcionek U8g2 na ekranie OLED ESP32.
    """
    if not text:
        return ""
    trans = str.maketrans({
        "ą": "a", "ć": "c", "ę": "e", "ł": "l", "ń": "n", "ó": "o", "ś": "s", "ź": "z", "ż": "z",
        "Ą": "A", "Ć": "C", "Ę": "E", "Ł": "L", "Ń": "N", "Ó": "O", "Ś": "S", "Ź": "Z", "Ż": "Z",
        "\u2013": "-", "\u2014": "-", "„": '"', "”": '"', "’": "'"
    })
    cleaned = str(text).translate(trans)
    return "".join(c for c in cleaned if 32 <= ord(c) <= 126)


def detect_category(groups, desc, rule_id="0"):
    """
    Klasyfikacja zagrozenia 5 kategorii ikon na ekranie ESP32 Cyber-Straznika:
    - malware : Ransomware, PowerShell, ClamAV, Yara, Rootcheck, LOLBins
    - web     : Webshell, RCE, SQLi/XSS, Nginx/Apache, kontenery Docker
    - auth    : Active Directory, Kerberos/NTLM, SSH, PAM, eskalacja uprawnien
    - firewall: Zapora sieciowa (FortiGate/iptables), IPS/IDS Suricata, skany, DDoS
    - system  : Kopie zapasowe, bazy danych, bledy uslug, integralnosc FIM (domyslna)
    """
    r_id = str(rule_id).strip()

    # 1. Opcjonalne mapowanie wlasnych regul Wazuh (np. if r_id in ('100001',): return 'web')
    g_str = " ".join(groups).lower() if isinstance(groups, list) else str(groups).lower()
    d_str = str(desc).lower()
    combined = f"{g_str} {d_str}"

    def has_any(keys):
        return any(re.search(r"(?<![a-z0-9])" + re.escape(k), combined) for k in keys)

    # 2. Malware / Defense Evasion / Ransomware
    if has_any([
        "powershell", "scriptblock", "mimikatz", "cobalt", "ransomware",
        "yara", "rootcheck", "virus", "trojan", "malware", "backdoor",
        "clamav", "amavis", "malware_email", "gpo_attack", "defense_evasion"
    ]):
        return "malware"

    # 3. Web / Aplikacje / Webshell / Kontenery
    if has_any([
        "www_exec", "webshell", "rce", "sqli", "injection", "xss",
        "apache", "nginx", "traefik", "web", "http", "docker", "cms_probe", "dirbuster", "web_scan"
    ]):
        return "web"

    # 4. Uwierzytelnianie / AD / Konta uprzywilejowane / Poczta
    if has_any([
        "ssh", "auth", "login", "pam", "password", "failure", "brute",
        "spraying", "lateral_movement", "privileged_account", "privileged_access",
        "local_admin", "break_glass", "audit_tampering", "privilege_escalation",
        "kerberos", "ntlm", "4625", "4768", "4776", "sasl", "dovecot",
        "compromised_account"
    ]):
        return "auth"

    # 5. Perymetr / FortiGate / Zapora / Skany
    if has_any([
        "fortigate", "firewall", "drop", "deny", "blacklist", "iptables", "ddos", "flood", "syn_flood", "denial", "recon", "scan",
        "port_scan", "suricata", "network_ids", "ips_alert"
    ]) or re.search(r"\b(ips|ids)\b", combined):
        return "firewall"

    # 6. Domyslna kategoria: Backup / Infrastruktura / System
    return "system"


def build_alert_payload():
    """Buduje biezacy JSON alertu wraz z zywa sygnatura czasu serwera (wywolywac pod alert_lock)."""
    now_ts = int(time.time())
    now_dt = datetime.datetime.now()
    payload = dict(current_alert)
    payload.update({
        "boot_id": BOOT_ID,
        "seq": state_seq,
        "server_time": now_ts,
        "server_timestr": now_dt.strftime("%H:%M:%S"),
        "server_hm": now_dt.strftime("%H:%M"),
        "server_hour": now_dt.hour,
        "server_min": now_dt.minute,
        "server_date": now_dt.strftime("%Y-%m-%d"),
    })
    return payload


def _parse_optional_int(qs, name):
    raw = qs.get(name, [None])[0]
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _should_wake_now(last_id, last_seq, client_boot):
    """Sprawdza pod alert_lock, czy klient powinien dostac natychmiastowa odpowiedz."""
    if client_boot and client_boot != BOOT_ID:
        return True
    if last_id is not None and current_alert["id"] != last_id:
        return True
    if last_seq is not None and last_seq >= 0 and state_seq != last_seq:
        return True
    return False


class AlertBridgeHandler(BaseHTTPRequestHandler):
    timeout = 20  # Zabezpieczenie przed wiszacymi gniazdami TCP przy Long-Pollingu

    def log_message(self, format, *args):
        pass

    def send_cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", CORS_ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Token")

    def _send_json(self, status_code, obj):
        data = json.dumps(obj, ensure_ascii=True).encode("utf-8")
        try:
            self.send_response(status_code)
            self.send_cors_headers()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _client_ip(self):
        return self.client_address[0]

    def _is_authorized(self, allow_localhost=False):
        ip = self._client_ip()
        # localhost ufamy tylko, gdy zadanie nie przeszlo przez proxy (brak naglowkow forwarded)
        proxied = bool(self.headers.get("X-Forwarded-For") or self.headers.get("Forwarded"))
        if allow_localhost and TRUST_LOCALHOST and not proxied and ip in LOCALHOST_IPS:
            return True
        if not API_TOKEN:
            return False  # brak tokena = odmowa (serwer i tak nie wystartuje)
        now = time.monotonic()
        with auth_fail_lock:
            fails = [t for t in auth_fail_log.get(ip, []) if now - t < AUTH_FAIL_WINDOW]
            auth_fail_log[ip] = fails
            if len(fails) >= AUTH_FAIL_LIMIT:
                return False
        given = self.headers.get("X-Token", "").encode("utf-8")
        ok = hmac.compare_digest(given, API_TOKEN.encode("utf-8"))
        if not ok:
            with auth_fail_lock:
                auth_fail_log.setdefault(ip, []).append(now)
        return ok

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/alert":
            if not self._is_authorized(allow_localhost=False):
                self._send_json(401, {"error": "unauthorized"})
                return

            qs = parse_qs(parsed.query, keep_blank_values=False)
            try:
                wait_sec = float(qs.get("wait", ["0"])[0])
            except (TypeError, ValueError):
                wait_sec = 0.0
            wait_sec = max(0.0, min(MAX_LONG_POLL_SEC, wait_sec))

            last_id = _parse_optional_int(qs, "last_id")
            last_seq = _parse_optional_int(qs, "last_seq")
            client_boot = qs.get("boot_id", [None])[0]

            with state_cond:
                if wait_sec > 0.0 and not _should_wake_now(last_id, last_seq, client_boot):
                    obs_seq = state_seq
                    deadline = time.monotonic() + wait_sec
                    while state_seq == obs_seq:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0.0:
                            break
                        state_cond.wait(timeout=remaining)
                payload = build_alert_payload()
            self._send_json(200, payload)

        elif path == "/health":
            with alert_lock:
                now_dt = datetime.datetime.now()
                payload = {
                    "status": "online",
                    "server": "wazuh-manager",
                    "boot_id": BOOT_ID,
                    "seq": state_seq,
                    "uptime_seconds": int(time.time() - server_start_time),
                    "latest_alert_id": current_alert["id"],
                    "category": current_alert["category"],
                    "level": current_alert["level"],
                    "agent": current_alert["agent"],
                    "acked": current_alert.get("acked", True),
                    "server_timestr": now_dt.strftime("%H:%M:%S"),
                    "history_count": len(alert_history),
                }
            self._send_json(200, payload)

        elif path == "/history":
            if not self._is_authorized(allow_localhost=True):
                self._send_json(401, {"error": "unauthorized"})
                return
            with alert_lock:
                payload = {
                    "latest": build_alert_payload(),
                    "history": list(alert_history[-HISTORY_MAX:]),
                }
            self._send_json(200, payload)

        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        global current_alert, alert_history, state_seq
        path = self.path.split("?", 1)[0]

        if not self._is_authorized(allow_localhost=True):
            self._send_json(401, {"error": "unauthorized"})
            return

        if path in ("/push", "/alert"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return

            if length <= 0 or length > MAX_BODY_BYTES:
                self._send_json(400, {"error": "invalid_body_size"})
                return

            body = self.rfile.read(length)
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return

            if not isinstance(data, dict):
                self._send_json(400, {"error": "json_object_required"})
                return

            # Obsluga formatu plaskiego (custom-esp32.py) oraz surowego alertu Wazuh (rule/agent dict)
            rule_obj = data.get("rule") if isinstance(data.get("rule"), dict) else {}
            agent_obj = data.get("agent") if isinstance(data.get("agent"), dict) else {}

            raw_level = data.get("level", rule_obj.get("level", 0))
            try:
                level = int(raw_level)
            except (TypeError, ValueError):
                self._send_json(400, {"error": "invalid_level"})
                return

            force = bool(data.get("force", False))
            if level < MIN_LEVEL and not force:
                self._send_json(200, {
                    "status": "ignored_below_min_level",
                    "level": level,
                    "min_level": MIN_LEVEL,
                })
                return

            rule_id = sanitize_text(str(data.get("rule_id", rule_obj.get("id", "0"))))[:16]

            raw_agent = data.get("agent", agent_obj.get("name", "wazuh-manager"))
            if isinstance(raw_agent, dict):
                agent_name = raw_agent.get("name", "wazuh-manager")
            else:
                agent_name = str(raw_agent)

            if agent_name in ("000", "none", "unknown", ""):
                agent_name = "wazuh-manager"

            raw_desc = str(data.get("desc", rule_obj.get("description", "")))
            groups = data.get("groups", rule_obj.get("groups", []))
            if isinstance(groups, str):
                groups = [groups]
            elif not isinstance(groups, list):
                groups = []

            category = data.get("category") or detect_category(groups, raw_desc, rule_id)
            category = sanitize_text(str(category)).lower()[:16] or "system"

            # Sanityzacja do ASCII pod wyswietlacz OLED ESP32
            agent_clean = sanitize_text(agent_name)[:20]
            desc_clean = sanitize_text(raw_desc)[:60]

            with state_cond:
                new_id = current_alert["id"] + 1
                entry = {
                    "id": new_id,
                    "level": level,
                    "rule_id": rule_id,
                    "agent": agent_clean,
                    "desc": desc_clean,
                    "category": category,
                    "timestamp": int(time.time()),
                    "timestr": datetime.datetime.now().strftime("%H:%M:%S"),
                    "acked": False,
                }
                current_alert = entry
                alert_history.append(entry)
                if len(alert_history) > HISTORY_MAX:
                    del alert_history[:-HISTORY_MAX]
                state_seq += 1
                save_state()
                state_cond.notify_all()

            log(f"Alert [ID: {new_id}]: LVL {level} | Kat: {category.upper()} | Reg: {rule_id} | Agent: {agent_clean} | Opis: {desc_clean}")
            self._send_json(200, {"status": "ok", "id": new_id, "category": category})

        elif path in ("/ack", "/clear"):
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if 0 < length <= MAX_BODY_BYTES:
                    self.rfile.read(length)
            except ValueError:
                pass

            with state_cond:
                current_alert = make_idle_alert(current_alert["id"])
                state_seq += 1
                save_state()
                state_cond.notify_all()

            log("Potwierdzenie alertu (ACK) - powrot mostka do trybu czuwania")
            self._send_json(200, {"status": "cleared", "latest_alert_id": current_alert["id"]})

        else:
            self._send_json(404, {"error": "not_found"})


def run_server():
    if not API_TOKEN or API_TOKEN == PLACEHOLDER_TOKEN:
        print("BLAD: brak tokena API. Ustaw WAZUH_BRIDGE_TOKEN lub plik " + TOKEN_FILE +
              " (nie uzywaj wartosci CHANGE_ME_TOKEN).", file=sys.stderr, flush=True)
        sys.exit(2)
    with alert_lock:
        load_state()
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), AlertBridgeHandler)
    server.daemon_threads = True
    log(f"Serwis wazuh-alert-bridge v2.5 (multithreaded + long-polling, boot_id={BOOT_ID}) wystartowal na {LISTEN_HOST}:{LISTEN_PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    server.server_close()


if __name__ == "__main__":
    run_server()
