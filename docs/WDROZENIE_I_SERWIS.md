# Instrukcja wdrozenia, aktualizacji i serwisu

**Pomyslodawca i Autor:** Grzegorz Zalewski  
**Licencja:** [MIT](../LICENSE)

Kompletna procedura uruchomienia systemu **GZEEK Cyber-Straznik Wazuh** na serwerze Wazuh Manager oraz konfiguracji plytki ESP32-C3 (GZEEK Xmini-C3).

---

## 1. Instalacja na serwerze Wazuh Manager

### 1.1. Usluga `wazuh-alert-bridge`
Skopiuj mostek i plik jednostki `systemd`:
```bash
sudo mkdir -p /opt/skrypty
sudo cp server/wazuh-alert-bridge.py /opt/skrypty/wazuh-alert-bridge.py
sudo chmod 755 /opt/skrypty/wazuh-alert-bridge.py
sudo cp server/wazuh-alert-bridge.service /etc/systemd/system/wazuh-alert-bridge.service
```

W pliku `/etc/systemd/system/wazuh-alert-bridge.service` zmien domyslny token w linii `Environment=WAZUH_BRIDGE_TOKEN=CHANGE_ME_TOKEN` na wlasne haslo. Potem wlacz usluge i sprawdz odpowiedzi lokalnie:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-alert-bridge
sudo systemctl status wazuh-alert-bridge
curl -s http://127.0.0.1:8888/health | python3 -m json.tool
curl -i -H "X-Token: <TWOJ_SILNY_TOKEN>" http://127.0.0.1:8888/alert
```

### 1.2. Integracja z `wazuh-manager`
1. Wrzuc skrypt [`server/custom-esp32.py`](../server/custom-esp32.py) do katalogu integracji Wazuh:
   ```bash
   sudo cp server/custom-esp32.py /var/ossec/integrations/custom-esp32.py
   sudo chmod 750 /var/ossec/integrations/custom-esp32.py
   sudo chown root:wazuh /var/ossec/integrations/custom-esp32.py
   ```
2. Wklej blok z [`server/ossec_integration_snippet.xml`](../server/ossec_integration_snippet.xml) do `/var/ossec/etc/ossec.conf` wewnatrz `<ossec_config>` (podmien `CHANGE_ME_TOKEN` na swoj token) i zrestartuj managera:
   ```bash
   sudo systemctl restart wazuh-manager
   ```

### 1.3. Zapora sieciowa (Firewall)
Wystarczy jedna regula zezwalajaca na ruch z podsieci ESP32 do mostka: **`<SIEC_ESP32> -> <WAZUH_SERVER_IP>:8888/TCP`**. Serwer nie otwiera zadnych polaczen w druga strone.

---

## 2. Kompilacja i flashowanie ESP32-C3

### 2.1. Srodowisko `arduino-cli`
Zainstaluj rdzen `esp32:esp32` oraz trzy biblioteki: `U8g2`, `WiFiManager`, `ArduinoJson`.

### 2.2. Wgrywanie przez USB
Uruchom [`compile_and_flash.ps1`](../compile_and_flash.ps1):
```powershell
.\compile_and_flash.ps1 -Port COM3
```
Skrypt przekazuje do `arduino-cli` flagi `FlashFreq=40,FlashMode=dio,FlashSize=4M,PartitionScheme=min_spiffs`. To wazne: na domyslnych ustawieniach (`FlashFreq=80`, `qio`, `huge_app`) plytka nie wstaje z partycji.

Jesli chcesz wygenerowac sam plik `.bin` pod aktualizacje sieciowa:
```powershell
.\compile_and_flash.ps1 -CompileOnly
```
Gdyby port COM3 nie przyjmowal flashowania, przytrzymaj `BOOT` (`GPIO 9`), wcisnij krotko `RESET`, pusc `BOOT` i odpal skrypt ponownie.

### 2.3. Aktualizacja przez Web OTA
Wejdz na `http://<IP_ESP32>/` albo `http://wazuh-eyes.local/`, w sekcji OTA wskaz `wazuh_eyes.ino.bin`, podaj swoj `X-Token` i kliknij wysylanie.

---

## 3. Konfiguracja Wi-Fi (WPA2-PSK i WPA2-Enterprise)

ESP32-C3 obsluguje wylacznie **2.4 GHz**. W praktyce sieci korporacyjne WPA2-Enterprise z agresywnym roamingiem (`802.11k/v`, `OKC`, `fast-roaming`, `TWT`) potrafia zrywac autoryzacje z `AUTH_EXPIRE` jeszcze przed serwerem RADIUS. Jesli tak sie dzieje na Twoim kontrolerze Wi-Fi, najstabilniej dziala osobny SSID 2.4 GHz na WPA2-PSK.

Po czystym flashowaniu (albo po przytrzymaniu `BOOT` dluzej niz 5 sekund) plytka stawia otwarty punkt dostepowy **`GZeek-Wazuh-Setup`** (`192.168.4.1`, timeout 180 s). Portal nie blokuje USB, wiec w tym samym czasie dziala tez konfiguracja po kablu.

W portalu podajesz SSID, haslo Wi-Fi, opcjonalnie login/haslo EAP (dla zwyklych sieci PSK zostaw oba pola EAP puste) oraz `Wazuh X-Token`.

To samo zrobisz szybciej z PowerShella przez USB:
```powershell
# Zwykle Wi-Fi 2.4 GHz (WPA2-PSK)
.\test_alert.ps1 -Port COM3 -Command "wifi <SSID> <HASLO>"

# Siec korporacyjna WPA2-Enterprise (EAP)
.\test_alert.ps1 -Port COM3 -Command "eap <SSID> <LOGIN_EAP> <HASLO_EAP>"

# Adres mostka i test polaczenia
.\test_alert.ps1 -Port COM3 -Command "server <WAZUH_SERVER_IP>:8888"
.\test_alert.ps1 -Action status
```

---

## 4. Testy i narzedzia operatorskie

Skrypty `test_alert.ps1` i `demo_prezentacja.ps1` same sprawdzaja najpierw `http://wazuh-eyes.local/health`. Gdy plytka odpowiada po Wi-Fi, polecenia leca po HTTP bez ruszania portu COM3 (otwieranie portu USB-JTAG na Windows przez `usbser.sys` lubi resetowac ESP32-C3 przez linie DTR/RTS). Dopiero gdy mDNS nie odpowiada, skrypt przechodzi na port szeregowy.

```powershell
.\test_alert.ps1 -Action status
.\test_alert.ps1 -Action diaglog
.\test_alert.ps1 -Action critical -Token "<TWOJ_SILNY_TOKEN>"
.\demo_prezentacja.ps1
```

---

## 5. Rozwiazywanie problemow

| Objaw | Co sie stalo | Co zrobic |
| :--- | :--- | :--- |
| Pusta migajaca ramka 3x3 px w prawym rogu | Brak Wi-Fi ponad 20 s | Przytrzymaj `BOOT` przez 1.5-3.5 s (`SYS_INFO_SCREEN`) albo wyslij `status` i `scan`. Sprawdz, czy AP nadaje na 2.4 GHz. |
| Wypelniona kropka 3x3 px (wolne miganie 700 ms) | Brak HTTP 200 z mostka ponad 180 s | Zrob `3x klik` (`BRG:E-1` to blad sieci/timeout, `BRG:E-2` to zly JSON). Sprawdz `systemctl status wazuh-alert-bridge` i port `8888/TCP`. |
| Wypelniona kropka 3x3 px (szybkie miganie 350 ms) | Blad `HTTP 401` | Token na ESP32 nie zgadza sie z `WAZUH_BRIDGE_TOKEN` w `wazuh-alert-bridge.service`. |
| Alert na ekranie, ale cisza w glosniku | Aktywne `MUTE` albo glosnosc `0` | `2x klik` zdejmuje `MUTE`; przez USB mozesz sprawdzic kodek komendami `audiodiag` i `beep`. |
| Alert widac w Wazuh, brak reakcji na biurku | Regula ma `level < 12` | Mostek przepuszcza tylko alerty krytyczne od 12 w gore. Do testow `curl` przekaz `"level": 12` albo `"force": true`. |

### Szybka diagnostyka po stronie serwera Wazuh
```bash
sudo journalctl -u wazuh-alert-bridge -n 50 --no-pager
tail -f /var/ossec/logs/integrations.log
cat /var/ossec/logs/wazuh-bridge-state.json
```

Na koniec jedna rzecz z praktyki: przy kazdej zmianie tokena pamietaj o wszystkich trzech miejscach naraz (`wazuh-alert-bridge.service`, `ossec.conf` oraz NVS na ESP32), inaczej po restarcie plytka przywita Cie szybko migajaca kropka `HTTP 401`.

## Token mostka (od v2.5)
Mostek nie startuje bez tokena. Na serwerze:
```bash
echo 'WAZUH_BRIDGE_TOKEN=TWOJ_TOKEN' | sudo tee /etc/default/wazuh-alert-bridge
sudo chmod 600 /etc/default/wazuh-alert-bridge
sudo systemctl daemon-reload && sudo systemctl restart wazuh-alert-bridge
```r
Ten sam token wpisz w `wazuh_eyes/secrets.h` (wzor: `secrets.example.h`) i w `api_key` integracji Wazuh. Opcje: `WAZUH_BRIDGE_TRUST_LOCALHOST=0` (za reverse proxy), `WAZUH_BRIDGE_CORS_ORIGIN`. Publiczny katalog odswiezysz `.\build_public.ps1`.

