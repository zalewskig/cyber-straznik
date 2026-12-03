# GZEEK Cyber-Straznik Wazuh (v2.4)

**Pomyslodawca i Autor:** Grzegorz Zalewski  
**Licencja:** [MIT](LICENSE) (Open Source, wymagane zachowanie informacji o autorze i pomyslodawcy)

Biurkowy sygnalizator incydentow SIEM Wazuh zbudowany na plytce **GZEEK Xmini-C3 (ESP32-C3)** z dwukolorowym ekranem OLED 128x64 (Yellow-Blue), kodekiem audio ES8311 oraz wzmacniaczem NS4150. Zamiast otwierac porty w sieci lokalnej czy wystawiac ESP32 bezposrednio na ruch z serwera, uklad sam odpytuje mostek HTTP na serwerze Wazuh przez Long-Polling.

## Jak to dziala w praktyce

Ruch sieciowy idzie wylacznie w jedna strone: od ESP32-C3 do mostka na porcie `8888/TCP`. Serwer SIEM nie musi wiedziec, pod jakim adresem IP aktualnie siedzi mikrokontroler ani przebijac sie przez NAT czy zapore do podsieci Wi-Fi.

```text
[Wazuh Manager] ---> custom-esp32.py ---> [wazuh-alert-bridge.py v2.4 :8888]
 (Level >= 12)       POST /push (local)        (<WAZUH_SERVER_IP>:8888)
                                                         ^
                                                         | GET /alert?wait=7&last_id=...&last_seq=...
                                                         | (Long-Polling 7s + synchronizacja zegara)
                                              [ESP32-C3 Cyber-Straznik]
                                               (Wi-Fi 2.4 GHz WPA2-PSK / EAP)
```

## Zawartosc katalogu

| Sciezka | Co robi |
| :--- | :--- |
| [`wazuh_eyes/wazuh_eyes.ino`](wazuh_eyes/wazuh_eyes.ino) | Firmware Arduino/ESP32-C3 (v2.4): OLED SSD1306, animacje oczu, audio I2S, Long-Polling, Web Dashboard i OTA |
| [`wazuh_eyes/vader_pcm.h`](wazuh_eyes/vader_pcm.h) | Probki audio PCM 16 kHz / 16-bit Mono wbudowane we flash (8.40 s) |
| [`server/wazuh-alert-bridge.py`](server/wazuh-alert-bridge.py) | Wielowatkowy mostek HTTP v2.4 (Long-Polling, zapis stanu do JSON, historia 20 alertow, CORS, `X-Token`) |
| [`server/custom-esp32.py`](server/custom-esp32.py) | Skrypt integracji Wazuh (`/var/ossec/integrations/custom-esp32.py`) dla alertow `Level >= 12` |
| [`server/ossec_integration_snippet.xml`](server/ossec_integration_snippet.xml) | Gotowy blok `<integration>` do `/var/ossec/etc/ossec.conf` |
| [`server/wazuh-alert-bridge.service`](server/wazuh-alert-bridge.service) | Plik uslugi `systemd` dla mostka |
| [`compile_and_flash.ps1`](compile_and_flash.ps1) | Kompilacja (`min_spiffs`) i flashowanie przez `arduino-cli` |
| [`test_alert.ps1`](test_alert.ps1) | Narzedzie CLI (auto-detekcja HTTP Wi-Fi lub USB Serial) do testow alertow, audio i diagnostyki |
| [`demo_prezentacja.ps1`](demo_prezentacja.ps1) | Skrypt prezentacji trybow straznika (HTTP albo jedna stala sesja COM) |
| [`backup_flash.ps1`](backup_flash.ps1) | Zrzut calego Flasha 4 MB przez `esptool` |
| [`assets/vader_quicksounds.mp3`](assets/vader_quicksounds.mp3) | Plik zrodlowy MP3 do tablicy `vader_pcm.h` |
| [`docs/ARCHITEKTURA.md`](docs/ARCHITEKTURA.md) | Pinout, FreeRTOS, protokol Long-Polling, API HTTP i komendy Serial |
| [`docs/WDROZENIE_I_SERWIS.md`](docs/WDROZENIE_I_SERWIS.md) | Instalacja na serwerze Wazuh, OTA, konfiguracja Wi-Fi i diagnostyka |
| [`LICENSE`](LICENSE) | Licencja MIT |

## Co potrafi urzadzenie

- **Tylko powazne alerty (`Level >= 12`):** szum informacyjny zostaje w SIEM. Na biurko trafiaja wylacznie incydenty krytyczne, przypisane do 5 kategorii z wlasnymi ikonami (`malware`, `web`, `auth`, `firewall`, `system`).
- **Long-Polling `wait=7`:** klient trzyma otwarte zapytanie przez 7 sekund i dostaje odpowiedz w ciagu milisekund po `POST /push`. Po bledzie HTTP przechodzi na szybki powrot `?wait=0`, a po 6 kolejnych bledach sieciowych (`-1` lub `-11`) sam odswieza sesje Wi-Fi.
- **Tryb DEFCON 2:** trzy lub wiecej alertow `Level >= 12` w ciagu 15 minut przelaczaja ekran w stan podwyzszonej gotowosci (`!DEFCON 2!` na zoltym pasku, wybudzenie z trybu nocnego).
- **Kontrolka lacznosci (`X: 123, Y: 6`, piksel 3x3):** pusta migajaca ramka oznacza brak Wi-Fi ponad 20 s, wypelniona migajaca kropka oznacza brak HTTP 200 z mostka ponad 180 s (albo natychmiastowe 401 przy zlym tokenie).
- **Harmonogram nocny (22:00-05:59):** zegar synchronizuje sie bezposrednio z naglowkow/JSON mostka, w nocy OLED zjezdza z kontrastem i przechodzi w stan drzemki (chyba ze wpadnie alert albo trwa DEFCON 2).
- **Przycisk `BOOT` (`GPIO 9`):**
  - **1x klik (podczas alertu):** ucisza sygnal i wysyla `POST /ack` do mostka,
  - **1x klik (ekrany diagnostyczne):** zamyka widok i wraca do oczu,
  - **1x klik (czuwanie):** animacja helmu i sekwencja audio `vader_pcm.h`,
  - **2x klik:** wyciszenie/odciszenie kodeka ES8311 (`MUTE`),
  - **3x klik:** szczegoly ostatniego alertu i kod mostka (`BRG:OK`, `BRG:E<kod>`, `WIFI:OFF`),
  - **4x klik:** zerowanie licznika dobowego i wyjscie z DEFCON 2,
  - **Przytrzymanie 1.5-3.5 s:** ekran statusu (wersja FW, Wi-Fi, IP, RSSI, mostek, uptime, wolny RAM, glosnosc),
  - **Przytrzymanie powyzej 5 s:** wyczyszczenie danych sieciowych w NVS i uruchomienie AP `GZeek-Wazuh-Setup` (`192.168.4.1`).
- **Cyber Dashboard (`http://<IP_ESP32>/`):** podglad stanu, historia 20 alertow z mostka, regulacja glosnosci i wgrywanie nowego firmware przez OTA (`/update`).

## Szybki start

### 1. Zmiana domyslnego tokena i IP serwera
Przed wdrozeniem podmien `CHANGE_ME_TOKEN` oraz `192.0.2.10` na wlasne dane w plikach:
- `wazuh_eyes/secrets.h` (skopiuj z [`secrets.example.h`](wazuh_eyes/secrets.example.h); plik jest w `.gitignore`) oraz `wazuhServerIp` w [`wazuh_eyes/wazuh_eyes.ino`](wazuh_eyes/wazuh_eyes.ino), albo ustaw je pozniej przez portal AP / USB Serial,
- `/etc/default/wazuh-alert-bridge` na serwerze: `WAZUH_BRIDGE_TOKEN=...` (plik uzywany przez [`wazuh-alert-bridge.service`](server/wazuh-alert-bridge.service); mostek bez tokena nie wystartuje),
- [`server/ossec_integration_snippet.xml`](server/ossec_integration_snippet.xml) (`<api_key>`),
- [`test_alert.ps1`](test_alert.ps1) (parametr `-Token`).

### 2. Kompilacja i wgranie na plytke
```powershell
.\compile_and_flash.ps1 -Port COM3
```
Skrypt sam ustawia wymagane flagi plytki (`FlashFreq=40,FlashMode=dio,FlashSize=4M,PartitionScheme=min_spiffs`). Na domyslnych ustawieniach Arduino IDE (`qio` / `80 MHz` / `huge_app`) ESP32-C3 wpada w petle bledow partycji.

### 3. Mostek na serwerze Wazuh
```bash
sudo mkdir -p /opt/skrypty
sudo cp server/wazuh-alert-bridge.py /opt/skrypty/wazuh-alert-bridge.py
sudo cp server/wazuh-alert-bridge.service /etc/systemd/system/wazuh-alert-bridge.service
echo 'WAZUH_BRIDGE_TOKEN=TWOJ_TOKEN' | sudo tee /etc/default/wazuh-alert-bridge && sudo chmod 600 /etc/default/wazuh-alert-bridge
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-alert-bridge
```

### 4. Konfiguracja Wi-Fi i test
Radio ESP32-C3 widzi wylacznie pasmo **2.4 GHz**. Dane sieci podasz przez portal `GZeek-Wazuh-Setup` (`192.168.4.1`) albo po kablu:
```powershell
.\test_alert.ps1 -Port COM3 -Command "wifi <SSID> <HASLO>"
.\test_alert.ps1 -Port COM3 -Command "server <IP_SERWERA_WAZUH>:8888"
.\test_alert.ps1 -Action status
```

Pelny opis sprzetu i protokolu siedzi w [`docs/ARCHITEKTURA.md`](docs/ARCHITEKTURA.md), a procedura serwerowa i diagnostyka bledow w [`docs/WDROZENIE_I_SERWIS.md`](docs/WDROZENIE_I_SERWIS.md).
