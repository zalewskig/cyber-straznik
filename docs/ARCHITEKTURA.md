# Dokumentacja techniczna i architektura

**Pomyslodawca i Autor:** Grzegorz Zalewski  
**Licencja:** [MIT](../LICENSE)

Specyfikacja sprzetu GZEEK Xmini-C3, podzial zadan FreeRTOS w firmware `wazuh_eyes.ino` (v2.4), protokol Long-Polling mostka `wazuh-alert-bridge.py`, klasyfikacja alertow oraz endpointy HTTP i komendy Serial.

---

## 1. Platforma sprzetowa (GZEEK Xmini-C3)

| Podzespol | Parametr / Uklad | Szczegoly techniczne |
| :--- | :--- | :--- |
| **Mikrokontroler** | ESP32-C3 (QFN32 rev v0.4) | 1 rdzen RISC-V 160 MHz, Flash 4 MB (DIO 40 MHz), USB-Serial/JTAG |
| **Radio Wi-Fi** | 802.11 b/g/n | Wylacznie pasmo **2.4 GHz** (WPA2-PSK oraz WPA2-Enterprise EAP) |
| **Partycje Flash** | `min_spiffs` | 2 sloty OTA po 1 966 080 B (konieczne przez rozmiar tablicy `vader_pcm.h`) |
| **Ekran OLED** | SSD1306 0.96" 128x64 Yellow-Blue | I2C `0x3C`, `SDA = GPIO 3`, `SCL = GPIO 4` |
| **Podzial matrycy** | Pasek zolty / Obszar niebieski | Zolty: `Y = 0..15` (16 px), Niebieski: `Y = 16..63` (48 px) |
| **Kodek audio** | ES8311 (I2C `0x18`) | Wspolna magistrala I2C z ekranem (`SDA = GPIO 3`, `SCL = GPIO 4`) |
| **Wzmacniacz** | NS4150 | Podpiety do wyjscia analogowego ES8311 na 2-pinowe zlacze glosnika |
| **Magistrala I2S** | `ESP_I2S` | `MCLK = GPIO 10`, `BCLK = GPIO 8`, `WS/LRC = GPIO 6`, `DOUT = GPIO 5` |
| **Przycisk** | `BOOT` (`GPIO 9`) | `INPUT_PULLUP`, stan aktywny `LOW` |

---

## 2. Architektura firmware (`wazuh_eyes.ino`)

### 2.1. Zadania FreeRTOS i muteksy
ESP32-C3 ma tylko jeden rdzen RISC-V. Z tego powodu dostep do wspolnych zasobow musi byc pilnowany muteksami FreeRTOS:
- **`i2cMutex` (`xSemaphoreCreateRecursiveMutex`):** chroni magistrale I2C dzielona miedzy OLED (`0x3C`) i kodek ES8311 (`0x18`) przez helpery `lockI2C()`, `unlockI2C()`, `safeSendBuffer()` i `safeSetContrast()`. Bez tego jednoczesne odswiezenie ekranu i zmiana rejestru audio konczy sie zawieszeniem szyny I2C.
- **`stateMutex` (`xSemaphoreCreateMutex`):** zabezpiecza zmienne stanu alertu (`lastLevel`, `lastRuleId`, `lastAgent`, `lastCategory`, `lastDesc`, `todayAlertCount`, `recentAlertTimestamps`, `syncedLocalSecOfDay`, `syncedDateStr`).
- **Podzial watkow:**
  1. `loop()` (glowny watek Arduino): obsluga `server.handleClient()`, parser komend Serial, obsluga przycisku `BOOT`, maszyna stanow animacji, odtwarzanie `pendingSound` i przerysowanie `pendingRedraw`.
  2. `pollWazuhTask()` (stos `12288 B`, kontrolowany przez `uxTaskGetStackHighWaterMark`): zapytania HTTP Long-Polling do mostka i wznawianie Wi-Fi w tle (co 60 s przy braku sieci).
  3. `sendAckTask()` (watek dorazny `6144 B`): wysyla asynchronicznie `POST /ack` po kliknieciu `BOOT` albo przycisku w panelu WWW, zeby nie czekac na koniec wiszacego polaczenia w `pollWazuhTask`.

### 2.2. Cykl dobowy i jasnosc ekranu
Czas lokalny przychodzi w kazdej odpowiedzi `/alert` (`server_time`, `server_hour`, `server_min`, `server_date`). Miedzy `22:00` a `05:59` OLED schodzi z kontrastem (`safeSetContrast`), na gornym pasku pojawia sie ksiezyc z gwiazdami, a na dole symbol drzemki `z Z Z`.

Nowy incydent albo aktywny **DEFCON 2** (co najmniej 3 alerty `Level >= 12` w 15 minut) od razu wybudzaja uklad i przywracaja pelny kontrast. Gdy mostek nie odpowiada od startu, dziala lokalny cykl awaryjny 505 s (480 s czuwania i 25 s drzemki).

### 2.3. Pasek stanu i dioda programowa (`Y = 0..15`)
- **Lewa strona:** ramka `!DEFCON 2!` (w trybie DEFCON 2) albo ikona tarczy z licznikiem dobowym (`todayAlertCount`, zerowany o polnocy wg `server_date` lub recznie przez 4x klik).
- **Prawy rog (`X = 123, Y = 6`, rozmiar `3x3 px`):**
  - pusta migajaca ramka (okres 650 ms): brak Wi-Fi dluzej niz 20 s (`wifiDisconnectedSinceMs`),
  - pelna migajaca kropka (okres 700 ms): brak HTTP 200 z mostka dluzej niz 180 s (`BRIDGE_OUTAGE_THRESHOLD_MS`),
  - pelna kropka migajaca szybko (okres 350 ms): blad `HTTP 401` (rozjechany `X-Token`).
- **Srodek i prawo:** zegar `HH:MM` oraz animacje tla.

### 2.4. Tor audio (`ES8311` + `vader_pcm.h`)
Dzwieki alarmowe (`soundConfirm`, `soundWarning`, `soundCritical`, `playR2D2Happy`, `playImperialMarch`) generowane sa programowo na I2S (16-bit stereo). Po zakonczeniu odtwarzania kodek przechodzi w `dacPowerDown()`, bo zostawienie wlaczonego DAC powoduje wyrazne syczenie na wzmacniaczu NS4150.

Krotkie klikniecie `BOOT` w spoczynku uruchamia 8.40 s probek z [`vader_pcm.h`](../wazuh_eyes/vader_pcm.h) (16 kHz, 134400 probek) wraz z 3-fazowa animacja helmu (`drawVaderMask(phase)`). Kolejne klikniecie przerywa odtwarzanie.

### 2.5. Zapis w NVS (`Preferences`, przestrzen `wazuh-cfg`)
Klucze trwale w pamieci flash: `ssid`, `pass`, `eap_user`, `eap_pass`, `token`, `wazuh_ip`, `wazuh_port`, `volume`, `muted`, `today_cnt`, `today_date`.

### 2.6. Przycisk `BOOT` (`GPIO 9`)
| Akcja | Efekt |
| :--- | :--- |
| **1x klik** *(podczas alertu)* | Ucisza alarm, kwituje lokalnie i wysyla `POST /ack` |
| **1x klik** *(ekrany diagnostyczne)* | Zamyka ekran i wraca do oczu |
| **1x klik** *(tryb normalny)* | Animacja helmu i odtworzenie `vader_pcm.h` |
| **2x klik** | Przelaczenie `MUTE` na ES8311 |
| **3x klik** | Ekran `DETAILS_SCREEN` (5 s): dane ostatniego alertu i kod mostka |
| **4x klik** | Reset licznika dobowego i wyjscie z DEFCON 2 |
| **Przytrzymanie 1.5-3.5 s** | `SYS_INFO_SCREEN` (9 s): FW, SSID, IP, RSSI, HTTP/seq, uptime, wolny RAM |
| **Przytrzymanie ponad 5 s** | Kasuje Wi-Fi w NVS i stawia AP `GZeek-Wazuh-Setup` (`192.168.4.1`) |

---

## 3. Mostek `wazuh-alert-bridge.py` (v2.4)

### 3.1. Mechanizm Long-Polling
1. Pierwsze zapytanie po starcie ESP32 (oraz pierwsza proba po kazdym bledzie `lastBridgeHttpCode != 200`) idzie z `?wait=0` i timeoutem `3500 ms`, zeby natychmiast pobrac czas, `id`, `seq` i `boot_id`.
2. W normalnej pracy ESP32 wysyla `GET /alert?wait=7&last_id=<id>&last_seq=<seq>&boot_id=<boot_id>` z timeoutem gniazda `11500 ms`. Okno 7 sekund jest wystarczajaco krotkie, zeby po drodze zapory i AP nie zabily cichej sesji TCP.
3. Serwer pod `state_cond` sprawdza, czy zmienil sie `boot_id`, wzroslo `current_alert["id"]` albo zmienil sie `state_seq`. Jesli tak, odpowiada od razu (ponizej 10 ms). Jesli nie, watek spi na `state_cond.wait(timeout=7.0)` i budzi sie przez `notify_all()` przy `POST /push`, `/alert`, `/ack` lub `/clear`.
4. Gdy starsza wersja serwera zignoruje `?wait=7` i od razu zwroci odpowiedz bez zmian, ESP32 samo wstawia pauze `1600 ms`, zeby nie zaspamowac sieci.
5. Jesli `WiFi.status() == WL_CONNECTED`, ale `pollWazuhTask` dostanie 6 bledow sieciowych pod rzad (`HTTP -1` lub `-11` przy zawieszonej warstwie L2/EAP), watek sam rozlacza i wznawia Wi-Fi.

### 3.2. Zapis stanu i `BOOT_ID`
Biezacy alert i 20 ostatnich wpisow z historii zapisuja sie atomowo (`plik.tmp` + `os.replace`) do `/var/ossec/logs/wazuh-bridge-state.json`.

Przy kazdym starcie mostek losuje 8-znakowy `BOOT_ID`. Gdy ESP32 zobaczy nowy `boot_id`, zeruje u siebie `lastSeenAlertId`, dzieki czemu nie odrzuci alertow, jesli numeracja na serwerze zaczela sie od nowa. Alerty starsze niz 120 s w chwili pierwszego pobrania po starcie plytki (`isStaleOnBoot`) wpadaja do licznika bez wycia syreny.

### 3.3. Klasyfikacja kategorii (`detect_category`)
Mostek przyjmuje zarowno plaski JSON z `custom-esp32.py`, jak i natywny zagniezdzony format Wazuh, mapujac zdarzenia na 5 ikon:
- **`malware`**: PowerShell ScriptBlock, Ransomware, ClamAV/Amavis, Mimikatz, Cobalt Strike, Yara, Rootcheck.
- **`web`**: Webshell, RCE, SQLi/XSS, Apache/Nginx/Traefik, Docker, skanery webowe.
- **`auth`**: Active Directory, Kerberos/NTLM, logowania uprzywilejowane, SSH/PAM/SASL/Dovecot, brute-force.
- **`firewall`**: zapora (FortiGate/iptables), skany portow, DDoS/SYN flood, alerty Suricata IPS/IDS.
- **`system`**: kopie zapasowe, bledy uslug, naruszenia integralnosci FIM (kategoria domyslna).

### 3.4. Bezpieczenstwo mostka (od v2.5)
- **Token API** nie jest zapisany w kodzie: zmienna `WAZUH_BRIDGE_TOKEN` albo plik `WAZUH_BRIDGE_TOKEN_FILE` (domyslnie `/var/ossec/etc/wazuh-bridge.token`). Bez tokena (lub z wartoscia `CHANGE_ME_TOKEN`) mostek odmawia startu.
- Porownanie tokena `hmac.compare_digest`; pusty token nigdy nie oznacza dostepu bez autoryzacji.
- **Limit prob:** 10 blednych prob na adres IP w oknie 60 s, potem odmowa (401) przez kolejne 60 s.
- **Localhost:** zaufany tylko dla `/history`, `/push`, `/ack` i tylko bez naglowkow `X-Forwarded-For`/`Forwarded`; wylaczany przez `WAZUH_BRIDGE_TRUST_LOCALHOST=0` (np. za reverse proxy).
- **CORS:** domyslnie `*`, zmieniany przez `WAZUH_BRIDGE_CORS_ORIGIN`. Historia: jedna stala `HISTORY_MAX = 20`.
- **Firmware:** token domyslny z `wazuh_eyes/secrets.h` (poza repozytorium, wzor `secrets.example.h`); token nie jest wypisywany na Serial; OTA odrzuca pusty token.

---

## 4. Interfejsy HTTP (API)

### 4.1. Mostek na serwerze Wazuh (`http://<WAZUH_SERVER_IP>:8888`)
| Endpoint | Metoda | `X-Token` | Przeznaczenie |
| :--- | :--- | :--- | :--- |
| `/alert` | `GET` | Wymagany | Biezacy alert, czas serwera, `seq`, `boot_id`. Obsluguje `wait`, `last_id`, `last_seq`, `boot_id`. |
| `/health` | `GET` | Brak | Uptime, `boot_id`, `seq`, `latest_alert_id`, `acked`, rozmiar historii. |
| `/history` | `GET` | Wymagany poza localhost | Biezacy alert i lista 20 ostatnich wpisow (CORS `*`). |
| `/push`, `/alert` | `POST` | Wymagany poza localhost | Odbior nowego alertu (odrzuca `level < 12`, chyba ze `"force": true`), czysci tekst do ASCII, budzi Long-Polling. |
| `/ack`, `/clear` | `POST` | Wymagany poza localhost | Kwitowanie alertu (`acked: true`, powrot do czuwania), budzi Long-Polling. |

### 4.2. Cyber Dashboard na ESP32 (`http://<IP_ESP32>:80`)
| Endpoint | Metoda | Przeznaczenie |
| :--- | :--- | :--- |
| `/` | `GET` | Panel HTML/JS (telemetria, historia, przyciski testowe, OTA) |
| `/api/status` | `GET` | JSON ze stanem plytki (`fw_version`, `mood`, `defcon`, `today_alerts`, `bridge_ok`, `bridge_http`, `bridge_seq`, `ssid`, `mac`, `rssi`, `volume`, `free_heap`, `uptime_s`) |
| `/api/history` | `GET` | Proxy do `/history` na mostku z automatycznym naglowkiem `X-Token` |
| `/api/action` | `POST` | Zdalne akcje (`test_l12`, `test_critical`, `vader`, `volume`, `happy`, `mute`, `dismiss`, `reset_counter`, `details`, `sysinfo`) |
| `/update` | `POST` | Wgrywanie pliku `.bin` przez OTA |
| `/alert` | `POST` | Bezposrednie wstrzykniecie alertu JSON na plytke (wymaga `X-Token`) |
| `/health`, `/beep` | `GET` | Test HTTP oraz krotki sygnal na I2S |
| `/api/debug` | `GET` | Tryb debug (`debug`, `wifi_status`, `l2_connected`, `eap_burst`, `logs[15]`, `BOOT reset=...`, `PollStackMin`) |

---

## 5. Komendy konsoli USB Serial (`115200 baud`)

Mozesz je wysylac przez terminal szeregowy albo przez `.\test_alert.ps1 -Command "..."`:
- **Siec i diagnostyka:** `status`, `ip`, `details`, `sysinfo`, `sys`, `debug on|off`, `diaglog`, `scan`, `server <ip[:port]>`, `wifi <ssid> <haslo>`, `eap <ssid> <user> <pass>`
- **Tryby ekranu:** `warning`, `critical`, `happy`, `squint`, `vader`, `breath`, `normal`, `clear`, `defcon5`, `reboot`
- **Audio i testy:** `beep`, `r2d2`, `march`, `vol <0-100>`, `mute`, `unmute`, `audiodiag`, `diag`
