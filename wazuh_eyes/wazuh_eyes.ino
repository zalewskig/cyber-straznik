/*
 * GZEEK Cyber-Straznik Wazuh (ESP32-C3)
 * Pomyslodawca i Autor (Creator & Author): Grzegorz Zalewski
 * Licencja: MIT (wymagane zachowanie informacji o autorze/pomyslodawcy)
 */
#include <WiFi.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <ESPmDNS.h>
#include <WiFiManager.h>
#include <Preferences.h>
#include <ArduinoJson.h>
#include <Wire.h>
#include <U8g2lib.h>
#include <ESP_I2S.h>
#include "esp_wifi.h"
#include "esp_eap_client.h"
#include "esp_err.h"
#include "esp_system.h"
#include <Update.h>
#include "vader_pcm.h"

#define FW_VERSION "v2.5"

// ============================================================================
// HARDWARE PROFILE: GZEEK Xmini-C3 (ESP32-C3 Conference Badge)
// Ekran: 0.96" SSD1306 Yellow-Blue OLED (128x64 px)
//   - Pasek żółty (góra): Y = 0..15 (wysokość 16 px)
//   - Obszar niebieski (dół): Y = 16..63 (wysokość 48 px)
// Audio: ES8311 Codec (I2C: 0x18, I2S: MCLK=10, BCLK=8, WS=6, DOUT=5) + NS4150
// Przycisk: BOOT (GPIO 9, active LOW)
// ============================================================================

#define OLED_SDA_DEFAULT 3
#define OLED_SCL_DEFAULT 4
#define BUTTON_PIN 9

#define ES8311_ADDR 0x18
#define I2S_MCLK_PIN 10
#define I2S_BCLK_PIN 8
#define I2S_WS_PIN   6
#define I2S_DOUT_PIN 5

// Pełna rozdzielczość 128x64 dla dwukolorowego ekranu Yellow/Blue:
U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2(U8G2_R0, U8X8_PIN_NONE);
WebServer server(80);
Preferences prefs;
I2SClass i2s;

// Domyslny token pochodzi z pliku secrets.h (poza repozytorium, patrz secrets.example.h).
#if __has_include("secrets.h")
#include "secrets.h"
#endif
#ifndef DEFAULT_API_TOKEN
#define DEFAULT_API_TOKEN "CHANGE_ME_TOKEN"
#endif
char apiToken[40] = DEFAULT_API_TOKEN;
const char* MDNS_HOST = "wazuh-eyes";

// Konfiguracja odpytywania mostka Wazuh na serwerze:
String wazuhServerIp = "192.0.2.10";
int wazuhServerPort = 8888;
unsigned long lastSeenAlertId = 0;

enum Mood { NORMAL, SURPRISED, ANGRY, DETAILS_SCREEN, SYS_INFO_SCREEN, VADER_BREATH };
void drawVaderMask(int phase);
void triggerVaderBreathing();
void drawScreen();
void safeSendBuffer();
void safeSetContrast(uint8_t c);
bool pumpAudioLoop(bool allowScreenRefresh = false);
void handleSerialCommands();
Mood currentMood = NORMAL;

// Synchronizacja FreeRTOS (I2C Wire oraz stan współdzielony między pollWazuhTask a loop)
SemaphoreHandle_t i2cMutex = NULL;
SemaphoreHandle_t stateMutex = NULL;

inline bool lockI2C(TickType_t waitTicks = pdMS_TO_TICKS(150)) {
  return (!i2cMutex || xSemaphoreTakeRecursive(i2cMutex, waitTicks) == pdTRUE);
}
inline void unlockI2C() {
  if (i2cMutex) xSemaphoreGiveRecursive(i2cMutex);
}
inline bool lockState(TickType_t waitTicks = pdMS_TO_TICKS(100)) {
  return (!stateMutex || xSemaphoreTake(stateMutex, waitTicks) == pdTRUE);
}
inline void unlockState() {
  if (stateMutex) xSemaphoreGive(stateMutex);
}

enum PendingSoundType { PS_NONE = 0, PS_CONFIRM, PS_WARNING, PS_CRITICAL, PS_VADER };
volatile PendingSoundType pendingSound = PS_NONE;
volatile bool pendingRedraw = false;
volatile bool pendingMdnsBegin = false;
volatile bool pendingAckBridge = false;
volatile bool pendingSaveTodayCount = false;
volatile bool abortAudioFlag = false;
volatile bool otaInProgress = false;
bool webServerStarted = false;
bool btnUsedToAbortAudio = false;

// Watchdog mostka Wazuh & zegar z serwera mostka Wazuh:
unsigned long lastBridgeOkMs = 0;
int lastBridgeHttpCode = 0;
bool bridgeEverConnected = false;
String lastBridgeBootId = "";
long lastBridgeSeq = -1;
bool firstBridgeSync = true;
unsigned long wifiConnectedSinceMs = 0;
unsigned long wifiDisconnectedSinceMs = 0;
volatile bool wifiL2Connected = false;
volatile unsigned long lastWifiL2Ms = 0;
volatile bool wifiAttemptInProgress = false;
volatile bool abortWifiAttempt = false;
volatile int eapDisconnectBurst = 0;
bool debugMode = false;
#define MAX_DIAG_LOG 15
String diagLog[MAX_DIAG_LOG];
int diagLogIdx = 0;
int diagLogCount = 0;
RTC_DATA_ATTR char rtcLastDrop[96] = "brak";
volatile bool hadGotIpThisSession = false;
volatile UBaseType_t pollMinStack = 0;

void addDiagLog(const String& msg) {
  String entry = "[+" + String(millis() / 1000UL) + "s] " + msg;
  if (lockState()) {
    diagLog[diagLogIdx] = entry;
    diagLogIdx = (diagLogIdx + 1) % MAX_DIAG_LOG;
    if (diagLogCount < MAX_DIAG_LOG) diagLogCount++;
    unlockState();
  }
  if (debugMode) {
    Serial.println("[DBG] " + entry);
  }
}

const char* wifiReasonToStr(uint8_t r) {
  switch (r) {
    case 1: return "UNSPECIFIED";
    case 2: return "AUTH_EXPIRE";
    case 3: return "AUTH_LEAVE";
    case 4: return "ASSOC_EXPIRE";
    case 5: return "ASSOC_TOOMANY";
    case 6: return "NOT_AUTHED";
    case 7: return "NOT_ASSOCED";
    case 8: return "ASSOC_LEAVE";
    case 15: return "4WAY_HANDSHAKE_TIMEOUT";
    case 23: return "802_1X_AUTH_FAILED";
    case 200: return "BEACON_TIMEOUT";
    case 201: return "NO_AP_FOUND";
    case 202: return "AUTH_FAIL";
    case 203: return "ASSOC_FAIL";
    case 204: return "HANDSHAKE_TIMEOUT";
    case 205: return "CONNECTION_FAIL";
    default: return "OTHER";
  }
}
volatile bool forceImmediatePoll = false;
volatile bool ackTaskRunning = false;
const unsigned long BRIDGE_OUTAGE_THRESHOLD_MS = 180000UL; // 3 minuty ciaglego braku kontaktu

bool timeSynced = false;
unsigned long syncedLocalSecOfDay = 0;
unsigned long syncedMillisAtSync = 0;
String syncedDateStr = "";
String lastSavedDateStr = "";
int lastAppliedContrast = -1;

int lastLevel = 0;
String lastRuleId = "-";
String lastAgent = "NONE";
String lastCategory = "system";
String lastDesc = "Czuwanie cyber-strażnika...";
int unackedAlerts = 0;
bool isMuted = false;
bool es8311_ok = false;

// Statystyki alertów i tryb DEFCON 2:
int todayAlertCount = 0;
#define MAX_DEFCON_HISTORY 12
unsigned long recentAlertTimestamps[MAX_DEFCON_HISTORY] = {0};
int recentAlertIndex = 0;
int recentAlertCount = 0;
const unsigned long DEFCON_WINDOW_MS = 15 * 60 * 1000; // 15 minut

int tickerX = 128;
unsigned long lastTickerTime = 0;

// Czas trwania alertu na ekranie (po czym wraca do NORMAL)
unsigned long alertStartTime = 0;
const unsigned long ALERT_DURATION_MS = 14000; // 14 sekund

// ============================================================================
// IPHONY IKON ZAGROŻEŃ (8x8) ORAZ MINI-TARCZY
// ============================================================================

static const unsigned char PROGMEM icon_lock_8x8[] = {
  0x3C, // 00111100
  0x42, // 01000010
  0x42, // 01000010
  0xFF, // 11111111
  0xE7, // 11100111
  0xE7, // 11100111
  0xFF, // 11111111
  0x00
};

static const unsigned char PROGMEM icon_skull_8x8[] = {
  0x3C, // 00111100
  0x7E, // 01111110
  0x5A, // 01011010
  0x7E, // 01111110
  0x3C, // 00111100
  0x24, // 00100100
  0x3C, // 00111100
  0x00
};

static const unsigned char PROGMEM icon_flame_8x8[] = {
  0x10, // 00010000
  0x30, // 00110000
  0x78, // 01111000
  0x7C, // 01111100
  0xDE, // 11011110
  0xFE, // 11111110
  0x7C, // 01111100
  0x38  // 00111000
};

static const unsigned char PROGMEM icon_globe_8x8[] = {
  0x3C, // 00111100
  0x5A, // 01011010
  0xBD, // 10111101
  0xE7, // 11100111
  0xE7, // 11100111
  0xBD, // 10111101
  0x5A, // 01011010
  0x3C  // 00111100
};

static const unsigned char PROGMEM icon_shield_8x8[] = {
  0xFF, // 11111111
  0xFF, // 11111111
  0xFF, // 11111111
  0x7E, // 01111110
  0x7E, // 01111110
  0x3C, // 00111100
  0x18, // 00011000
  0x00
};

// Miniaturka hełmu Darth Vadera (16x10 px, 2 bajty w wierszu):
static const unsigned char PROGMEM icon_vader_16x10[] = {
  0x3E, 0x00, // ..#####.........
  0x7F, 0x00, // .#######........
  0xFF, 0x03, // ##########......
  0xDB, 0x03, // ##.##.####...... (oczy)
  0xFF, 0x03, // ##########......
  0x7E, 0x00, // .######.........
  0x6C, 0x00, // .##.##.......... (kratka oddechowa)
  0x38, 0x00, // ..###...........
  0x7C, 0x00, // .#####..........
  0xC6, 0x01  // ##...###........ (kołnierz)
};

// Miniaturka symbolu Rebelii (16x10 px, 2 bajty w wierszu):
static const unsigned char PROGMEM icon_rebel_16x10[] = {
  0x20, 0x00, // .....#..........
  0x70, 0x00, // ....###.........
  0x70, 0x00, // ....###.........
  0xF8, 0x00, // ...#####........
  0xDC, 0x01, // ##.###.##.......
  0xFE, 0x03, // ##########......
  0x7F, 0x07, // .###########.....
  0x3E, 0x03, // ..########......
  0x1C, 0x01, // ...######.......
  0x08, 0x00  // ....#...........
};

static const unsigned char PROGMEM icon_mini_shield[] = {
  0xFE, // 11111110
  0xFE, // 11111110
  0x7C, // 01111100
  0x7C, // 01111100
  0x38, // 00111000
  0x10, // 00010000
  0x00
};

const unsigned char* getCategoryIcon(const String& cat) {
  if (cat == "auth") return icon_lock_8x8;
  if (cat == "malware") return icon_skull_8x8;
  if (cat == "firewall") return icon_flame_8x8;
  if (cat == "web") return icon_globe_8x8;
  return icon_shield_8x8;
}

// Sprawdzanie czy jesteśmy w stanie DEFCON 2 (min. 3 alerty >= 12 w ciągu 15 min)
bool isDefconMode() {
  unsigned long now = millis();
  int count = 0;
  if (lockState()) {
    for (int i = 0; i < recentAlertCount; i++) {
      if (now - recentAlertTimestamps[i] <= DEFCON_WINDOW_MS) {
        count++;
      }
    }
    unlockState();
  }
  return (count >= 3);
}

int alertRepeatCount = 1;

void registerAlert(int level, const String& ruleId, const String& agent, const String& cat, const String& desc, bool countAsNew = true) {
  unsigned long now = millis();
  if (lockState()) {
    if (countAsNew && ruleId == lastRuleId && agent == lastAgent && (now - alertStartTime < 15000)) {
      alertRepeatCount++;
      alertStartTime = now;
      unlockState();
      return;
    }
    alertRepeatCount = 1;
    lastLevel = level;
    lastRuleId = ruleId;
    lastAgent = agent;
    lastCategory = cat;
    if (desc.length() > 0) lastDesc = desc;

    if (countAsNew) {
      alertStartTime = now;
      tickerX = 128;
      unackedAlerts++;

      if (level >= 12) {
        todayAlertCount++;
        pendingSaveTodayCount = true;
        recentAlertTimestamps[recentAlertIndex] = now;
        recentAlertIndex = (recentAlertIndex + 1) % MAX_DEFCON_HISTORY;
        if (recentAlertCount < MAX_DEFCON_HISTORY) recentAlertCount++;
      }
    }
    unlockState();
  }
}

bool isBridgeHealthy() {
  if (WiFi.status() != WL_CONNECTED) return false;
  if (lastBridgeHttpCode == 401) return false;
  unsigned long now = millis();
  if (wifiConnectedSinceMs == 0) {
    wifiConnectedSinceMs = now;
  }
  if (!bridgeEverConnected) {
    return (now - wifiConnectedSinceMs) < 45000UL; // 45s okna po podlaczeniu Wi-Fi na pierwszy poll
  }
  return (now - lastBridgeOkMs) < BRIDGE_OUTAGE_THRESHOLD_MS;
}

void updateClockFromBridge(unsigned long srvTime, int srvHour, int srvMin, const String& srvDate) {
  if (lockState()) {
    if (srvTime > 1700000000UL && srvHour >= 0 && srvHour <= 23 && srvMin >= 0 && srvMin <= 59) {
      syncedLocalSecOfDay = (unsigned long)srvHour * 3600UL + (unsigned long)srvMin * 60UL + (srvTime % 60UL);
      syncedMillisAtSync = millis();
      timeSynced = true;
    }
    if (srvDate.length() == 10) {
      if (lastSavedDateStr.length() == 10 && lastSavedDateStr != srvDate) {
        todayAlertCount = 0;
        recentAlertCount = 0;
        pendingSaveTodayCount = true;
      }
      if (syncedDateStr != srvDate) {
        syncedDateStr = srvDate;
        pendingSaveTodayCount = true;
      }
    }
    unlockState();
  }
}

bool getCurrentHourMin(int& hourOut, int& minOut) {
  if (!timeSynced) return false;
  unsigned long baseSec = 0;
  unsigned long syncMs = 0;
  if (lockState()) {
    baseSec = syncedLocalSecOfDay;
    syncMs = syncedMillisAtSync;
    unlockState();
  }
  unsigned long elapsedSec = (millis() - syncMs) / 1000UL;
  unsigned long secToday = (baseSec + elapsedSec) % 86400UL;
  hourOut = (int)(secToday / 3600UL);
  minOut = (int)((secToday % 3600UL) / 60UL);
  return true;
}

// ============================================================================
// STAN I ANIMACJE ŻÓŁTEJ CZĘŚCI EKRANU (Y = 0..15)
// ============================================================================
// (Chmurki usunięte na prośbę użytkownika - niebo jest czyste dla gwiazd, ptaka, UFO i myśliwców)
float bird_x = 160.0f;
bool bird_wing_up = false;
unsigned long lastBirdWingTime = 0;

// UFO Animacja (pojawia się rzadko, ~co 1.5 - 2.5 minuty):
float ufo_x = -50.0f;
bool ufo_active = false;
unsigned long nextUfoSpawn = 50000; // Pierwsze UFO po ~50s

// Star Wars: Myśliwiec TIE Fighter (Imperium) oraz X-Wing (Rebelia) na żółtym niebie:
float tie_x = -30.0f;
bool tie_active = false;
unsigned long nextTieSpawn = 32000;

float xwing_x = -30.0f;
bool xwing_active = false;
unsigned long nextXwingSpawn = 65000;

// Cykl dzień / noc (Słońce vs Księżyc):
// Bardzo rzadki sen: Strażnik czuwa przez 8 minut (480s), a drzemie tylko 25 sekund (cały cykl 505s)
const unsigned long CYCLE_PERIOD_MS = 505000;
const unsigned long DAY_DURATION_MS = 480000;

bool isNightTime() {
  int h = 0, m = 0;
  if (getCurrentHourMin(h, m)) {
    // Prawdziwy cykl dobowy z serwera mostka Wazuh: noc 22:00 - 05:59, czuwanie w dzien 06:00 - 21:59
    return (h >= 22 || h < 6);
  }
  unsigned long t = millis() % CYCLE_PERIOD_MS;
  return (t >= DAY_DURATION_MS);
}

// ============================================================================
// STAN I ANIMACJE NIEBIESKIEJ CZĘŚCI EKRANU (Y = 16..63)
// ============================================================================
enum EyeAction {
  ACT_CENTER,
  ACT_LOOK_LEFT,
  ACT_LOOK_RIGHT,
  ACT_LOOK_UP,
  ACT_LOOK_DOWN,
  ACT_BLINK,
  ACT_DOUBLE_BLINK,
  ACT_WINK_LEFT,
  ACT_WINK_RIGHT,
  ACT_SQUINT,
  ACT_WIDE,
  ACT_LOOK_UP_LEFT,
  ACT_LOOK_UP_RIGHT,
  ACT_HAPPY,
  ACT_CONFUSED
};
EyeAction currentAction = ACT_CENTER;
unsigned long nextActionTime = 0;
unsigned long actionEndTime = 0;

unsigned long infoScreenEnd = 0;
bool lastBtnState = HIGH;
unsigned long btnDownTime = 0;
unsigned long lastClickRelease = 0;
int clickCount = 0;
bool longResetTriggered = false;
bool sysInfoHoldTriggered = false;

int actualSda = OLED_SDA_DEFAULT;
int actualScl = OLED_SCL_DEFAULT;
bool configPortalSaved = false;

// ============================================================================
// STEROWNIK AUDIO: ES8311 CODEC + ESP_I2S
// ============================================================================

bool es8311_write_reg(uint8_t reg, uint8_t val) {
  if (!lockI2C()) return false;
  Wire.beginTransmission(ES8311_ADDR);
  Wire.write(reg);
  Wire.write(val);
  bool ok = (Wire.endTransmission() == 0);
  unlockI2C();
  return ok;
}

uint8_t es8311_read_reg(uint8_t reg) {
  if (!lockI2C()) return 0xFF;
  uint8_t val = 0xFF;
  Wire.beginTransmission(ES8311_ADDR);
  Wire.write(reg);
  if (Wire.endTransmission() == 0) {
    Wire.requestFrom((uint8_t)ES8311_ADDR, (uint8_t)1);
    if (Wire.available()) {
      val = Wire.read();
    }
  }
  unlockI2C();
  return val;
}

void dumpAudioDiagnostics() {
  Serial.println("\n--- [AUDIO DIAGNOSTYKA ES8311] ---");
  int err = 1;
  if (lockI2C()) {
    Wire.beginTransmission(ES8311_ADDR);
    err = Wire.endTransmission();
    unlockI2C();
  }
  Serial.printf("I2C Probe (0x%02X): %s\n", ES8311_ADDR, (err == 0 ? "OK (Odpowiedzial ACK)" : "BLAD (Brak odpowiedzi)"));
  if (err != 0) return;

  uint8_t chipId1 = es8311_read_reg(0xFD);
  uint8_t chipId2 = es8311_read_reg(0xFE);
  uint8_t reg00 = es8311_read_reg(0x00);
  uint8_t reg01 = es8311_read_reg(0x01);
  uint8_t reg09 = es8311_read_reg(0x09);
  uint8_t reg0A = es8311_read_reg(0x0A);
  uint8_t reg0D = es8311_read_reg(0x0D);
  uint8_t reg0E = es8311_read_reg(0x0E);
  uint8_t reg12 = es8311_read_reg(0x12);
  uint8_t reg13 = es8311_read_reg(0x13);
  uint8_t reg1C = es8311_read_reg(0x1C);
  uint8_t reg31 = es8311_read_reg(0x31);
  uint8_t reg32 = es8311_read_reg(0x32);
  uint8_t reg37 = es8311_read_reg(0x37);

  Serial.printf("Chip ID : 0x%02X 0x%02X (%s)\n", chipId1, chipId2, (chipId1 == 0x83 && chipId2 == 0x11 ? "PRAWIDLOWY ES8311" : "NIEZNANY"));
  Serial.printf("Reg 0x00: 0x%02X (CSM: 0x80=Wlaczona/Zablokowana)\n", reg00);
  Serial.printf("Reg 0x01: 0x%02X (Clock Manager: 0x3F=MCLK, 0xBF=BCLK)\n", reg01);
  Serial.printf("Reg 0x09: 0x%02X (SDP IN: 0x0C=16-bit I2S)\n", reg09);
  Serial.printf("Reg 0x0A: 0x%02X (SDP OUT: 0x0C=16-bit I2S)\n", reg0A);
  Serial.printf("Reg 0x0D: 0x%02X (Power Analog Bias)\n", reg0D);
  Serial.printf("Reg 0x0E: 0x%02X (VMID Mode)\n", reg0E);
  Serial.printf("Reg 0x12: 0x%02X (DAC Power: 0x00=Aktywny, 0x02=Standby)\n", reg12);
  Serial.printf("Reg 0x13: 0x%02X (DAC Channel Enable)\n", reg13);
  Serial.printf("Reg 0x1C: 0x%02X (Charge Pump Output Stage: 0x6A)\n", reg1C);
  Serial.printf("Reg 0x31: 0x%02X (DAC Mute: 0x00=Odmutowany, 0x20=Wyciszony)\n", reg31);
  Serial.printf("Reg 0x32: 0x%02X (Glosnosc DAC: 0xBF=0dB, 0xDA=+13.5dB)\n", reg32);
  Serial.printf("Reg 0x37: 0x%02X (DAC Ramp Control: 0x08)\n", reg37);
  Serial.println("----------------------------------\n");
}

int currentSampleRate = 16000;
int currentVolumePercent = 20;   // Domyślnie 20% głośności
uint8_t currentDacVolume = 0x92; // 20% głośności kodeka ES8311
int defaultToneVolume = 6400;    // 20% amplitudy cyfrowej (32000 * 20 / 100)

void setVolumePercent(int v, bool saveToPrefs = true) {
  if (v < 0) v = 0;
  if (v > 100) v = 100;
  currentVolumePercent = v;
  defaultToneVolume = (32000 * v) / 100;
  currentDacVolume = 0x80 + (uint8_t)((v * (0xDA - 0x80)) / 100);
  if (es8311_ok) {
    es8311_write_reg(0x32, currentDacVolume);
  }
  if (saveToPrefs) {
    prefs.putInt("volume", v);
  }
  Serial.printf("[VOLUME] Głośność: %d%% (amplituda=%d, DAC Reg 0x32=0x%02X)\n", v, defaultToneVolume, currentDacVolume);
}

void dacPowerUp() {
  if (!es8311_ok || isMuted) return;
  if (lockI2C()) {
    es8311_write_reg(0x12, 0x00); // DAC Power ON
    es8311_write_reg(0x31, 0x00); // Sprzetowy UNMUTE
    es8311_write_reg(0x32, currentDacVolume); // Glosnosc DAC
    unlockI2C();
  }
}

void dacPowerDown() {
  if (!es8311_ok) return;
  if (lockI2C()) {
    es8311_write_reg(0x31, 0x20); // Sprzetowy MUTE
    es8311_write_reg(0x12, 0x02); // DAC Standby (calkowite odciecie szumu)
    unlockI2C();
  }
}

void initAudio(int sampleRate = 16000, bool bclkClock = false) {
  int probeErr = 1;
  if (lockI2C()) {
    Wire.beginTransmission(ES8311_ADDR);
    probeErr = Wire.endTransmission();
    unlockI2C();
  }
  if (probeErr != 0) {
    Serial.println("[AUDIO] ES8311 nie odpowiedzial na adresie 0x18");
    es8311_ok = false;
    return;
  }
  currentSampleRate = sampleRate;
  Serial.printf("[AUDIO] Inicjalizacja I2S (BCLK=%d, WS=%d, DOUT=%d, MCLK=%d, Rate=%d Hz)...\n",
    I2S_BCLK_PIN, I2S_WS_PIN, I2S_DOUT_PIN, I2S_MCLK_PIN, sampleRate);

  i2s.setPins(I2S_BCLK_PIN, I2S_WS_PIN, I2S_DOUT_PIN, -1, I2S_MCLK_PIN);
  bool i2s_ok = i2s.begin(I2S_MODE_STD, sampleRate, I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_STEREO);
  Serial.printf("[AUDIO] i2s.begin() -> %s (lastError=%d, txChan=%p)\n",
    i2s_ok ? "SUKCES" : "BLAD", i2s.lastError(), i2s.txChan());

  delay(25);

  // Dokładna sekwencja rejestrów ze zdekodowanego fabrycznego firmware (gzeek_backup.bin):
  // 1. Reset i start maszyny stanów CSM
  es8311_write_reg(0x00, 0x1F); // Soft reset
  delay(20);
  es8311_write_reg(0x00, 0x00); // Zwolnienie resetu
  delay(15);
  es8311_write_reg(0x00, 0x80); // START MASZYNY ZEGARA (CSM ON) - kluczowe!
  delay(10);

  // 2. Clock Manager (Reg 0x01): 0x3F = zegar z MCLK (GPIO 10), 0xBF = z BCLK (GPIO 8)
  uint8_t clkReg = bclkClock ? 0xBF : 0x3F;
  es8311_write_reg(0x01, clkReg);

  // 3. Konfiguracja zegarów dla 16000 Hz (MCLK = 256*Fs = 4.096 MHz):
  es8311_write_reg(0x02, 0x00); // Pre-divider: 1, Pre-multiplier: 0
  es8311_write_reg(0x03, 0x10); // ADC OSR: 16
  es8311_write_reg(0x04, 0x10); // DAC OSR: 16
  es8311_write_reg(0x05, 0x00); // Dzielnik ADC/DAC: 1
  es8311_write_reg(0x06, 0x03); // BCLK divider: 4
  es8311_write_reg(0x07, 0x00); // LRCK High: 0
  es8311_write_reg(0x08, 0xFF); // LRCK Low: 255 (256 taktów zegara na ramkę)

  // 4. Format transmisji I2S (Serial Data Port):
  es8311_write_reg(0x09, 0x0C); // SDP IN: 16-bit Standard I2S Philips
  es8311_write_reg(0x0A, 0x0C); // SDP OUT: 16-bit Standard I2S Philips

  // 5. Zasilanie toru analogowego i stopień wyjściowy:
  es8311_write_reg(0x0B, 0x00);
  es8311_write_reg(0x0C, 0x00);
  es8311_write_reg(0x0D, 0x01); // Power up analog circuits & VMID
  delay(15);
  es8311_write_reg(0x0E, 0x02); // VMID normal mode
  delay(15);
  es8311_write_reg(0x12, 0x00); // DAC Power On
  es8311_write_reg(0x13, 0x10); // DAC Channel Power On / HP drive
  es8311_write_reg(0x1C, 0x6A); // Fabryczna pompa ładunku i bias stopnia analogowego!
  es8311_write_reg(0x37, 0x08); // Fabryczna kontrola rampy DAC (DAC filter ramp)!

  // 6. Głośność:
  es8311_write_reg(0x32, currentDacVolume); // Głośność DAC (+13.5 dB)
  es8311_write_reg(0x31, 0x00); // Odmutowanie początkowe

  es8311_ok = true;

  // W spoczynku DAC spi i jest wyciszony sprzetowo (calkowity brak szumu spoczynkowego)
  dacPowerDown();

  uint8_t id1 = es8311_read_reg(0xFD);
  uint8_t id2 = es8311_read_reg(0xFE);
  Serial.printf("[AUDIO] ES8311 gotowy! ID: 0x%02X 0x%02X (%s), Glosnosc: 0x%02X, Tryb zegara: 0x%02X (%s)\n",
    id1, id2, (id1 == 0x83 && id2 == 0x11) ? "OK" : "NIEZNANY",
    currentDacVolume, clkReg, bclkClock ? "BCLK (GPIO8)" : "MCLK (GPIO10)");
}

bool pumpAudioLoop(bool allowScreenRefresh) {
  if (otaInProgress) {
    abortAudioFlag = true;
    return false;
  }
  if (webServerStarted) {
    server.handleClient();
  }
  static unsigned long audioBtnLowSince = 0;
  unsigned long now = millis();
  if (digitalRead(BUTTON_PIN) == LOW) {
    if (audioBtnLowSince == 0) {
      audioBtnLowSince = now;
    } else if ((now - audioBtnLowSince) > 40) {
      abortAudioFlag = true;
      btnUsedToAbortAudio = true;
    }
  } else {
    audioBtnLowSince = 0;
  }
  if (allowScreenRefresh && !abortAudioFlag) {
    static unsigned long lastAudioFrame = 0;
    if (now - lastAudioFrame > 45) {
      drawScreen();
      lastAudioFrame = now;
    }
  }
  return !abortAudioFlag;
}

bool delayWithAudioPump(unsigned long ms, bool allowScreenRefresh = true) {
  unsigned long start = millis();
  while (millis() - start < ms) {
    if (!pumpAudioLoop(allowScreenRefresh)) return false;
    delay(8);
  }
  return true;
}

// Fala kwadratowa - wytwarza ostre zbocza i bogate harmoniczne, idealne dla miniaturowych glosniczkow
size_t playI2SSquare(int freq, int durationMs, int volume = defaultToneVolume) {
  if (!es8311_ok || isMuted || abortAudioFlag) return 0;
  dacPowerUp();
  int sampleRate = currentSampleRate;
  int totalSamples = (sampleRate * durationMs) / 1000;
  int16_t buf[128];
  int bufIndex = 0;
  float phaseStep = 2.0f * 3.14159265f * (float)freq / (float)sampleRate;
  float phase = 0.0f;
  size_t totalWritten = 0;
  int chunkCnt = 0;

  for (int i = 0; i < totalSamples; i++) {
    int16_t sample = (phase < 3.14159265f) ? (int16_t)volume : (int16_t)(-volume);
    buf[bufIndex++] = sample;
    buf[bufIndex++] = sample;
    phase += phaseStep;
    if (phase >= 2.0f * 3.14159265f) phase -= 2.0f * 3.14159265f;

    if (bufIndex >= 128) {
      totalWritten += i2s.write((const uint8_t*)buf, sizeof(buf));
      bufIndex = 0;
      if ((++chunkCnt & 3) == 0 && !pumpAudioLoop(false)) break;
    }
  }
  if (bufIndex > 0 && !abortAudioFlag) {
    totalWritten += i2s.write((const uint8_t*)buf, bufIndex * sizeof(int16_t));
  }
  return totalWritten;
}

size_t playFrequencySweep(int startFreq, int endFreq, int durationMs, int volume = defaultToneVolume) {
  if (!es8311_ok || isMuted || abortAudioFlag) return 0;
  dacPowerUp();
  int sampleRate = currentSampleRate;
  int totalSamples = (sampleRate * durationMs) / 1000;
  int16_t buf[128];
  int bufIndex = 0;
  float phase = 0.0f;
  size_t totalWritten = 0;
  int chunkCnt = 0;

  for (int i = 0; i < totalSamples; i++) {
    float curFreq = (float)startFreq + ((float)(endFreq - startFreq) * ((float)i / (float)totalSamples));
    float phaseStep = 2.0f * 3.14159265f * curFreq / (float)sampleRate;
    int16_t sample = (int16_t)(sinf(phase) * volume);
    buf[bufIndex++] = sample;
    buf[bufIndex++] = sample;
    phase += phaseStep;
    if (phase >= 2.0f * 3.14159265f) phase -= 2.0f * 3.14159265f;

    if (bufIndex >= 128) {
      totalWritten += i2s.write((const uint8_t*)buf, sizeof(buf));
      bufIndex = 0;
      if ((++chunkCnt & 3) == 0 && !pumpAudioLoop(false)) break;
    }
  }
  if (bufIndex > 0 && !abortAudioFlag) {
    totalWritten += i2s.write((const uint8_t*)buf, bufIndex * sizeof(int16_t));
  }
  return totalWritten;
}

void silenceI2S() {
  if (!es8311_ok) return;
  int16_t zero[128] = {0};
  i2s.write((const uint8_t*)zero, sizeof(zero));
  delay(80); // Czas na wypchnięcie próbek z bufora DMA przed wyłączeniem DAC
  dacPowerDown();
}

// ============================================================================
// DŹWIĘKI STAR WARS & ALARMY
// ============================================================================

// Star Wars: Radosny świergot R2-D2
void playR2D2Happy() {
  if (isMuted) return;
  abortAudioFlag = false;
  dacPowerUp();
  playFrequencySweep(1600, 3200, 70, defaultToneVolume);
  if (!delayWithAudioPump(15, false)) { silenceI2S(); return; }
  playFrequencySweep(3200, 2000, 60, defaultToneVolume);
  if (!delayWithAudioPump(10, false)) { silenceI2S(); return; }
  playI2SSquare(3500, 45, (defaultToneVolume * 15) / 16);
  if (!delayWithAudioPump(15, false)) { silenceI2S(); return; }
  playFrequencySweep(2200, 3800, 80, defaultToneVolume);
  if (!delayWithAudioPump(10, false)) { silenceI2S(); return; }
  playI2SSquare(2800, 50, (defaultToneVolume * 15) / 16);
  if (!delayWithAudioPump(15, false)) { silenceI2S(); return; }
  playFrequencySweep(3000, 1800, 90, defaultToneVolume);
  silenceI2S();
}

// Star Wars: Krzyk / panika R2-D2 (dla ostrzeżeń wysokich)
void playR2D2Alarm() {
  if (isMuted) return;
  abortAudioFlag = false;
  dacPowerUp();
  for (int i = 0; i < 4; i++) {
    if (!pumpAudioLoop(true)) break;
    playI2SSquare(2800, 50, defaultToneVolume);
    if (abortAudioFlag) break;
    playI2SSquare(1800, 50, defaultToneVolume);
    if (abortAudioFlag) break;
  }
  silenceI2S();
}

// Star Wars: Marsz Imperialny (Darth Vader) - płynne odświeżanie animacji + możliwość przerwania
void playImperialMarch() {
  if (isMuted) return;
  abortAudioFlag = false;
  dacPowerUp();
  struct Note { int f; int d; int pause; };
  Note notes[] = {
    {392, 350, 80}, {392, 350, 80}, {392, 350, 80},
    {311, 260, 50}, {466, 120, 40},
    {392, 350, 80}, {311, 260, 50}, {466, 120, 40}, {392, 500, 150},
    {587, 350, 80}, {587, 350, 80}, {587, 350, 80},
    {622, 260, 50}, {466, 120, 40},
    {370, 350, 80}, {311, 260, 50}, {466, 120, 40}, {392, 500, 100}
  };
  for (unsigned int i = 0; i < sizeof(notes)/sizeof(notes[0]); i++) {
    if (!pumpAudioLoop(true)) break;
    playI2SSquare(notes[i].f, notes[i].d, defaultToneVolume);
    if (abortAudioFlag) break;
    int16_t zero[64] = {0};
    i2s.write((const uint8_t*)zero, sizeof(zero));
    if (notes[i].pause > 0 && !delayWithAudioPump(notes[i].pause, true)) break;
  }
  silenceI2S();
}

// ============================================================================
// AUTENTYCZNY ODDECH DARTHA VADERA (Z oryginalnego pliku MP3 z QuickSounds)
// ============================================================================
void playVaderBreathing() {
  if (!es8311_ok || isMuted) return;
  abortAudioFlag = false;
  dacPowerUp();

  int16_t buf[128];
  int bufIndex = 0;
  int currentPhase = -1;
  int chunkCnt = 0;

  // Skalowanie amplitudy PCM do ustawionej glosnosci (defaultToneVolume: 6400 przy 20%)
  float volScale = (float)defaultToneVolume / 32000.0f;

  for (size_t i = 0; i < VADER_PCM_SAMPLES; i++) {
    float t = (float)i / (float)VADER_PCM_SAMPLE_RATE;

    // Fazy dla 3 pelnych oddechow z oryginalnego nagrania (8.40s):
    static const float vaderPhaseEnds[] = {1.25f, 1.34f, 2.90f, 4.05f, 4.14f, 5.70f, 6.85f, 6.94f, 99.0f};
    static const int vaderPhaseIds[]   = {0,     1,     2,     0,     1,     2,     0,     1,     2};
    int newPhase = 2;
    for (int p = 0; p < 9; p++) {
      if (t < vaderPhaseEnds[p]) {
        newPhase = vaderPhaseIds[p];
        break;
      }
    }
    if (newPhase != currentPhase) {
      currentPhase = newPhase;
      if (bufIndex > 0) {
        i2s.write((const uint8_t*)buf, bufIndex * sizeof(int16_t));
        bufIndex = 0;
      }
      drawVaderMask(currentPhase);
    }

    int16_t raw = (int16_t)pgm_read_word(&vader_breath_pcm[i]);
    int32_t val = (int32_t)(raw * volScale);
    if (val > 32767) val = 32767;
    if (val < -32768) val = -32768;
    int16_t s16 = (int16_t)val;

    buf[bufIndex++] = s16; // Lewy kanal
    buf[bufIndex++] = s16; // Prawy kanal

    if (bufIndex >= 128) {
      i2s.write((const uint8_t*)buf, sizeof(buf));
      bufIndex = 0;
      if ((++chunkCnt & 7) == 0 && !pumpAudioLoop(false)) break;
    }
  }

  if (bufIndex > 0 && !abortAudioFlag) {
    i2s.write((const uint8_t*)buf, bufIndex * sizeof(int16_t));
  }

  silenceI2S();
}

void triggerVaderBreathing() {
  abortAudioFlag = false;
  currentMood = VADER_BREATH;
  safeSetContrast(255);
  drawVaderMask(0);
  playVaderBreathing();
  abortAudioFlag = false;
  currentMood = NORMAL;
  currentAction = ACT_CENTER;
  nextActionTime = millis() + 1800;
  drawScreen();
}

void soundConfirm() {
  if (isMuted) return;
  playR2D2Happy();
}

void soundWarning() {
  if (isMuted) return;
  abortAudioFlag = false;
  playFrequencySweep(1000, 2400, 140, defaultToneVolume);
  if (delayWithAudioPump(30, false)) {
    playFrequencySweep(2400, 1200, 160, defaultToneVolume);
  }
  silenceI2S();
}

void soundCritical() {
  if (isMuted) return;
  if (isDefconMode() || lastLevel >= 14) {
    playImperialMarch();
  } else {
    playR2D2Alarm();
  }
}

// ============================================================================
// GRAFIKA: ŻÓŁTY PASEK (Y=0..15) + NIEBIESKIE OCZY (Y=16..63)
// ============================================================================

void safeSendBuffer() {
  if (lockI2C()) {
    u8g2.sendBuffer();
    unlockI2C();
  }
}

void safeSetContrast(uint8_t c) {
  if ((int)c == lastAppliedContrast) return;
  if (lockI2C()) {
    u8g2.setContrast(c);
    lastAppliedContrast = (int)c;
    unlockI2C();
  }
}

void showStatusText(const char* line1, const char* line2, const char* line3 = "") {
  safeSetContrast(255);
  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.setCursor(2, 11);
  u8g2.print(line1);
  u8g2.drawHLine(0, 15, 128);

  u8g2.setFont(u8g2_font_6x10_tf);
  u8g2.setCursor(2, 33);
  u8g2.print(line2);
  u8g2.setCursor(2, 51);
  u8g2.print(line3);
  safeSendBuffer();
}

// Rysowanie latającego spodka UFO (🛸)
void drawUFO(int x, int y) {
  if (x < 6 || x > 120) return;
  unsigned long now = millis();

  // Maszt / Antenka z mrugającym światełkiem
  u8g2.drawVLine(x, y - 4, 3);
  if ((now / 160) % 2 == 0) {
    u8g2.drawPixel(x, y - 5);
  }

  // Szklana kopuła (kokpit)
  u8g2.drawDisc(x, y - 2, 2);

  // Metalowy korpus spodka
  u8g2.drawHLine(x - 5, y, 11);
  u8g2.drawHLine(x - 3, y + 1, 7);

  // Pulsujące silniki / światła pozycyjne
  if ((now / 180) % 2 == 0) {
    u8g2.drawPixel(x - 3, y + 2);
    u8g2.drawPixel(x + 3, y + 2);
  } else {
    u8g2.drawPixel(x, y + 2);
  }
}

// Rysowanie Myśliwca TIE Fighter Imperium (10x9 px) lecącego w lewo:
void drawTIE(int x, int y) {
  if (x < 0 || x > 118) return;
  // Panele słoneczne po lewej i prawej:
  u8g2.drawVLine(x, y, 9);
  u8g2.drawVLine(x + 9, y, 9);
  // Łącznik i centralny kokpit:
  u8g2.drawHLine(x + 1, y + 4, 8);
  u8g2.drawDisc(x + 4, y + 4, 2);
  u8g2.setDrawColor(0);
  u8g2.drawPixel(x + 4, y + 4);
  u8g2.setDrawColor(1);
  // Błysk działek laserowych TIE:
  if (((millis() / 80) % 4) == 0 && x > 15) {
    u8g2.drawHLine(x - 5, y + 4, 3);
  }
}

// Rysowanie Myśliwca X-Wing Rebelii (12x7 px) lecącego w lewo:
void drawXWing(int x, int y) {
  if (x < 3 || x > 116) return;
  // Kadłub i dziób:
  u8g2.drawHLine(x, y + 3, 9);
  u8g2.drawPixel(x - 1, y + 3);
  u8g2.drawPixel(x + 3, y + 2);
  // Skrzydła w układzie X:
  u8g2.drawLine(x + 6, y + 3, x + 2, y);
  u8g2.drawHLine(x - 2, y, 3);
  u8g2.drawLine(x + 6, y + 3, x + 2, y + 6);
  u8g2.drawHLine(x - 2, y + 6, 3);
  // Błysk napędu jonowego:
  if (((millis() / 70) % 2) == 0) {
    u8g2.drawPixel(x + 10, y + 3);
  }
}

// R2-D2 Logic Display: charakterystyczne migające diody procesora astromecha
void drawR2D2LogicDisplay(int x, int y) {
  unsigned long now = millis();
  u8g2.drawFrame(x, y, 11, 8);
  int s1 = (now / 160) % 3;
  int s2 = (now / 240) % 3;
  if (s1 == 0 || s2 == 1) u8g2.drawBox(x + 2, y + 2, 2, 4);
  if (s1 == 1 || s2 == 0) u8g2.drawBox(x + 5, y + 2, 2, 4);
  if (s2 == 2) u8g2.drawBox(x + 8, y + 2, 2, 4);
}

void drawStatusBadge(const char* txt, bool filled) {
  u8g2.setFont(u8g2_font_5x7_tr);
  int boxW = u8g2.getStrWidth(txt) + 4;
  if (filled) {
    u8g2.drawBox(1, 2, boxW, 11);
    u8g2.setDrawColor(0);
    u8g2.setCursor(3, 10);
    u8g2.print(txt);
    u8g2.setDrawColor(1);
  } else {
    u8g2.drawFrame(1, 2, boxW, 11);
    u8g2.setCursor(3, 10);
    u8g2.print(txt);
  }
}

void drawYellowBar() {
  unsigned long now = millis();

  // Bezpieczna kopia zmiennych alertu spod mutexa:
  String snapCat = "system", snapRule = "-", snapAgent = "NONE";
  int snapLvl = 0, snapRep = 1, snapToday = 0;
  if (lockState()) {
    snapCat = lastCategory;
    snapRule = lastRuleId;
    snapAgent = lastAgent;
    snapLvl = lastLevel;
    snapRep = alertRepeatCount;
    snapToday = todayAlertCount;
    unlockState();
  }

  if (currentMood == SURPRISED) {
    // ----------------------------------------------------
    // TRYB WARNING: Ikona kategorii + przewijany napis
    // ----------------------------------------------------
    u8g2.drawBitmap(2, 4, 1, 8, getCategoryIcon(snapCat));
    u8g2.drawVLine(12, 1, 13);

    String repStr = (snapRep > 1) ? (" [x" + String(snapRep) + "]") : "";
    String warningMsg = " [" + snapCat + "] LVL " + String(snapLvl) + repStr + " - REG " + snapRule + " (" + snapAgent + ") *** ";
    u8g2.setFont(u8g2_font_6x10_tf);
    int strW = u8g2.getStrWidth(warningMsg.c_str());

    u8g2.setCursor(tickerX, 11);
    u8g2.print(warningMsg);

    if (now - lastTickerTime > 30) {
      tickerX--;
      if (tickerX < -strW + 15) {
        tickerX = 128;
      }
      lastTickerTime = now;
    }
  }
  else if (currentMood == ANGRY) {
    // ----------------------------------------------------
    // TRYB CRITICAL: Mrugający baner !!! CRITICAL !!! + Ikona
    // ----------------------------------------------------
    String repStr = (snapRep > 1) ? (" [x" + String(snapRep) + "]") : "";
    String criticalMsg = " !!! " + snapCat + " ATTACK" + repStr + " !!! LVL " + String(snapLvl) + " - REG " + snapRule + " (" + snapAgent + ") !!! ";
    u8g2.setFont(u8g2_font_6x10_tf);
    int strW = u8g2.getStrWidth(criticalMsg.c_str());

    bool flash = ((now / 220) % 2 == 0);
    if (flash) {
      u8g2.drawBox(0, 0, 128, 15);
      u8g2.setDrawColor(0);
      u8g2.drawBitmap(2, 4, 1, 8, getCategoryIcon(snapCat));
      u8g2.drawVLine(12, 1, 13);
      u8g2.setCursor(tickerX, 11);
      u8g2.print(criticalMsg);
      u8g2.setDrawColor(1);
    } else {
      u8g2.drawBitmap(2, 4, 1, 8, getCategoryIcon(snapCat));
      u8g2.drawVLine(12, 1, 13);
      u8g2.setCursor(tickerX, 11);
      u8g2.print(criticalMsg);
    }

    if (now - lastTickerTime > 25) {
      tickerX -= 2;
      if (tickerX < -strW + 15) {
        tickerX = 128;
      }
      lastTickerTime = now;
    }
  }
  else {
    // ----------------------------------------------------
    // TRYB NORMAL: Zegar, Watchdog mostka, DEFCON 2, niebo i statki
    // ----------------------------------------------------
    bool defcon = isDefconMode();
    bool night = isNightTime();
    bool wifiOk = (WiFi.status() == WL_CONNECTED);
    bool brgOk = isBridgeHealthy();
    bool wifiLongDown = (!wifiOk && wifiDisconnectedSinceMs > 0 && (now - wifiDisconnectedSinceMs) > 20000UL);

    // Lewa strona paska: DEFCON 2 albo licznik alertow z tarcza
    if (defcon) {
      drawStatusBadge("!DEFCON 2!", ((now / 350) % 2 == 0));
    } else if (snapToday > 0) {
      u8g2.drawBitmap(2, 4, 1, 7, icon_mini_shield);
      u8g2.setFont(u8g2_font_5x7_tr);
      u8g2.setCursor(11, 11);
      u8g2.print(snapToday);
    }

    // Wariant B: dyskretna mala migajaca kontrolka (3x3 px) w prawym gornym rogu po dluzszej awarii
    if (wifiLongDown) {
      if ((now / 650) % 2 == 0) u8g2.drawFrame(123, 6, 3, 3);
    } else if (wifiOk && !brgOk) {
      uint32_t blinkPeriod = (lastBridgeHttpCode == 401) ? 350 : 700;
      if ((now / blinkPeriod) % 2 == 0) u8g2.drawBox(123, 6, 3, 3);
    }

    // Zegar lokalny z mostka Wazuh (X=78..105):
    int ch = 0, cm = 0;
    if (getCurrentHourMin(ch, cm)) {
      char hmBuf[8];
      snprintf(hmBuf, sizeof(hmBuf), "%02d:%02d", ch, cm);
      u8g2.setFont(u8g2_font_5x7_tr);
      u8g2.setCursor(78, 10);
      u8g2.print(hmBuf);
    }

    // Słońce (dzień) lub Księżyc (noc) w prawym rogu:
    if (!night) {
      u8g2.drawDisc(114, 7, 3);
      u8g2.drawPixel(114, 2);
      u8g2.drawPixel(114, 12);
      u8g2.drawPixel(109, 7);
      u8g2.drawPixel(119, 7);
      u8g2.drawPixel(111, 4);
      u8g2.drawPixel(117, 10);
      u8g2.drawPixel(111, 10);
      u8g2.drawPixel(117, 4);
    } else {
      u8g2.drawDisc(114, 7, 4);
      u8g2.setDrawColor(0);
      u8g2.drawDisc(112, 5, 3);
      u8g2.setDrawColor(1);

      if (((now / 400) % 3) != 0) u8g2.drawPixel(48, 4);
      if (((now / 600) % 3) != 1) u8g2.drawPixel(65, 6);
      if (((now / 500) % 3) != 2) u8g2.drawPixel(85, 3);
    }

    // Ptak (dzień) lub Nietoperz (noc):
    if (now - lastBirdWingTime > 130) {
      bird_wing_up = !bird_wing_up;
      lastBirdWingTime = now;
    }

    bird_x -= 0.95f;
    if (bird_x < -20.0f) {
      bird_x = (float)random(150, 260);
    }

    if (bird_x >= 4.0f && bird_x <= 124.0f) {
      int bx = (int)bird_x;
      int by = 6;
      if (!night) {
        if (bird_wing_up) {
          u8g2.drawPixel(bx - 2, by - 1);
          u8g2.drawPixel(bx - 1, by);
          u8g2.drawPixel(bx, by + 1);
          u8g2.drawPixel(bx + 1, by);
          u8g2.drawPixel(bx + 2, by - 1);
        } else {
          u8g2.drawPixel(bx - 2, by + 1);
          u8g2.drawPixel(bx - 1, by);
          u8g2.drawPixel(bx, by - 1);
          u8g2.drawPixel(bx + 1, by);
          u8g2.drawPixel(bx + 2, by + 1);
        }
      } else {
        u8g2.drawPixel(bx, by);
        if (bird_wing_up) {
          u8g2.drawLine(bx - 3, by - 2, bx - 1, by);
          u8g2.drawLine(bx + 1, by, bx + 3, by - 2);
        } else {
          u8g2.drawLine(bx - 3, by + 2, bx - 1, by);
          u8g2.drawLine(bx + 1, by, bx + 3, by + 2);
        }
      }
    }

    // Rzadkie UFO (🛸) sunące z sinusoidalnym lewitowaniem:
    if (!ufo_active && now > nextUfoSpawn) {
      ufo_active = true;
      ufo_x = 135.0f;
    }

    if (ufo_active) {
      int ufo_y = 6 + (int)(sinf(ufo_x * 0.18f) * 1.5f);
      drawUFO((int)ufo_x, ufo_y);
      ufo_x -= 0.65f;
      if (ufo_x < -20.0f) {
        ufo_active = false;
        nextUfoSpawn = now + random(60000, 120000);
      }
    }

    // Star Wars: Myśliwiec TIE Fighter (Imperium):
    if (!tie_active && now > nextTieSpawn) {
      tie_active = true;
      tie_x = 135.0f;
    }
    if (tie_active) {
      drawTIE((int)tie_x, 4);
      tie_x -= 0.85f;
      if (tie_x < -20.0f) {
        tie_active = false;
        nextTieSpawn = now + random(45000, 95000); // Co ~1-1.5 minuty
      }
    }

    // Star Wars: Myśliwiec X-Wing (Rebelia):
    if (!xwing_active && now > nextXwingSpawn) {
      xwing_active = true;
      xwing_x = 135.0f;
    }
    if (xwing_active) {
      drawXWing((int)xwing_x, 5);
      xwing_x -= 0.95f;
      if (xwing_x < -25.0f) {
        xwing_active = false;
        nextXwingSpawn = now + random(55000, 110000); // Co ~1-2 minuty
      }
    }
  }
}

// ============================================================================
// WEKTOROWE ZBLIZENIE NA MASKE DARTHA VADERA (U8G2 PRIMITIVES)
// ============================================================================
void drawVaderMask(int phase) {
  safeSetContrast(255);
  u8g2.clearBuffer();
  // 1. Zolty pasek statusu (Y: 0..15):
  u8g2.setFont(u8g2_font_5x7_tr);
  u8g2.setCursor(2, 10);
  u8g2.print("LORD VADER // RESP");
  u8g2.drawBitmap(110, 2, 2, 10, icon_vader_16x10);

  // 2. Niebieska strefa: Zblizenie wektorowe na maske Vadera (Y = 16..63):
  
  // A. Grozny luk brwiowy kopuly helmu
  for (int x = 20; x <= 107; x++) {
    float dx = (float)(x - 63.5f) / 44.0f;
    int yB = 16 + (int)(3.0f + 3.0f * (dx * dx));
    u8g2.drawPixel(x, yB);
    u8g2.drawPixel(x, yB + 1);
  }

  // B. Skosne trojkatno-wieloboczne soczewki maski Vadera
  // Lewe oko (X=26..54, Y=23..37)
  u8g2.drawTriangle(26, 23, 54, 31, 30, 36);
  u8g2.drawTriangle(54, 31, 30, 36, 52, 37);

  // Prawe oko (X=73..101, Y=23..37)
  u8g2.drawTriangle(101, 23, 73, 31, 97, 36);
  u8g2.drawTriangle(73, 31, 97, 36, 75, 37);

  // Wewnetrzne wyciecie soczewki (kontur + wewnetrzny blysk)
  u8g2.setDrawColor(0);
  u8g2.drawTriangle(29, 25, 50, 31, 33, 34);
  u8g2.drawTriangle(50, 31, 33, 34, 48, 35);
  u8g2.drawTriangle(98, 25, 77, 31, 94, 34);
  u8g2.drawTriangle(77, 31, 94, 34, 79, 35);

  // Blask/refleks w soczewkach
  u8g2.setDrawColor(1);
  if (phase == 0) { // WDECH - soczewki jarza sie
    u8g2.drawBox(35, 29, 8, 2);
    u8g2.drawBox(84, 29, 8, 2);
  } else {
    u8g2.drawHLine(36, 30, 6);
    u8g2.drawHLine(85, 30, 6);
  }

  // C. Nosek i centralny grzbiet helmu
  for (int y = 18; y <= 38; y++) {
    u8g2.drawVLine(63, y, 1);
    u8g2.drawVLine(64, y, 1);
  }
  for (int y = 30; y <= 38; y++) {
    u8g2.drawVLine(61, y, 1);
    u8g2.drawVLine(62, y, 1);
    u8g2.drawVLine(65, y, 1);
    u8g2.drawVLine(66, y, 1);
  }

  // D. Trojkatna maska oddechowa (respirator / mouth grille Y=38..62)
  u8g2.drawTriangle(63, 38, 44, 62, 83, 62);

  // Poziome wyciecia kratek wentylacyjnych
  u8g2.setDrawColor(0);
  for (int y = 42; y <= 60; y += 4) {
    float t = (float)(y - 38) / 24.0f;
    int halfW = (int)(t * 18.0f);
    u8g2.drawHLine(63 - halfW, y, 2 * halfW + 2);
  }
  u8g2.setDrawColor(1);

  // Pionowa centralna listwa przez srodek respiratora
  u8g2.drawVLine(63, 38, 25);
  u8g2.drawVLine(64, 38, 25);

  // E. Boczne cylindry / filtry (Tusks na brodzie)
  u8g2.drawDisc(41, 60, 2);
  u8g2.drawDisc(86, 60, 2);

  // F. Dynamiczne wskazniki oddechu po bokach:
  u8g2.setFont(u8g2_font_5x7_tr);
  if (phase == 0) {
    u8g2.setCursor(4, 48);
    u8g2.print(">>> IN");
    u8g2.setCursor(96, 48);
    u8g2.print("IN <<<");
  } else if (phase == 2) {
    u8g2.setCursor(2, 48);
    u8g2.print("<<< OUT");
    u8g2.setCursor(92, 48);
    u8g2.print("OUT >>>");
  } else {
    u8g2.setCursor(4, 48);
    u8g2.print(" HOLD");
    u8g2.setCursor(96, 48);
    u8g2.print("HOLD ");
  }

  safeSendBuffer();
}
void drawScreen() {
  if (otaInProgress) return;
  u8g2.clearBuffer();

  if (currentMood == VADER_BREATH) {
    drawVaderMask(0);
    return;
  }

  String snapCat = "system", snapRule = "-", snapAgent = "NONE";
  int snapLvl = 0, snapToday = 0;
  if (lockState()) {
    snapCat = lastCategory;
    snapRule = lastRuleId;
    snapAgent = lastAgent;
    snapLvl = lastLevel;
    snapToday = todayAlertCount;
    unlockState();
  }

  // 3-klik BOOT: Pełny ekran szczegółów ostatniego alertu
  if (currentMood == DETAILS_SCREEN) {
    safeSetContrast(255);
    u8g2.setFont(u8g2_font_6x10_tf);
    u8g2.setCursor(2, 11);
    u8g2.print("WAZUH ALERT DETAIL");
    u8g2.drawBitmap(116, 3, 1, 8, getCategoryIcon(snapCat));

    u8g2.setCursor(2, 28);
    u8g2.print("LVL:" + String(snapLvl) + " REG:" + snapRule);
    u8g2.setCursor(2, 40);
    u8g2.print("AGT:" + snapAgent.substring(0, 14));
    u8g2.setCursor(2, 52);
    u8g2.print("KAT:" + snapCat.substring(0, 14) + " V:" + String(currentVolumePercent) + "%");
    u8g2.setCursor(2, 63);
    String brgStr = (WiFi.status() != WL_CONNECTED) ? "WIFI:OFF" :
                    (isBridgeHealthy() ? "BRG:OK" : ("BRG:E" + String(lastBridgeHttpCode)));
    u8g2.print("TOT:" + String(snapToday) + " | " + (isDefconMode() ? "DEFCON-2" : brgStr));
    safeSendBuffer();
    return;
  }

  // Przytrzymanie ~1.5-3.5s: Ekran stanu modułu, Wi-Fi i mostka Wazuh
  if (currentMood == SYS_INFO_SCREEN) {
    safeSetContrast(255);
    bool wifiOk = (WiFi.status() == WL_CONNECTED);

    // Zółty pasek (Y: 0..15): Naglowek lub ostrzezenie przy zblizaniu sie do 5s resetu Wi-Fi
    if (digitalRead(BUTTON_PIN) == LOW && !longResetTriggered && (millis() - btnDownTime >= 3500)) {
      int remSec = (int)((5000UL - (millis() - btnDownTime) + 999UL) / 1000UL);
      if (remSec < 1) remSec = 1;
      u8g2.drawBox(0, 0, 128, 15);
      u8g2.setDrawColor(0);
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.setCursor(4, 11);
      u8g2.print("RESET WIFI ZA " + String(remSec) + "s");
      u8g2.setDrawColor(1);
    } else {
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.setCursor(2, 11);
      u8g2.print("STAN MODULU");
      u8g2.setFont(u8g2_font_5x7_tr);
      u8g2.setCursor(80, 10);
      u8g2.print(FW_VERSION);
    }

    // Niebieska strefa (Y: 16..63): 5 czytelnych linii diagnostycznych
    u8g2.setFont(u8g2_font_5x7_tr);

    String ssidDisp = wifiOk ? WiFi.SSID() : prefs.getString("ssid", "-");
    if (ssidDisp.length() == 0) ssidDisp = "-";
    u8g2.setCursor(2, 24);
    u8g2.print((wifiOk ? "WIFI:OK " : ("WIFI:ERR(" + String(WiFi.status()) + ") ")) + ssidDisp.substring(0, 16));

    u8g2.setCursor(2, 33);
    if (wifiOk) {
      u8g2.print("IP:" + WiFi.localIP().toString() + " " + String(WiFi.RSSI()) + "dB");
    } else {
      u8g2.print("IP:0.0.0.0 MAC:" + WiFi.macAddress().substring(9));
    }

    String brgHost = wazuhServerIp.length() > 0 ? wazuhServerIp : "-";
    String brgState = !wifiOk ? "OFF" : (isBridgeHealthy() ? "OK" : "ERR");
    u8g2.setCursor(2, 42);
    u8g2.print("BRG:" + brgHost.substring(0, 13) + " " + brgState + ":" + String(lastBridgeHttpCode));

    String ageStr = bridgeEverConnected ? (String((millis() - lastBridgeOkMs) / 1000UL) + "s") : "-";
    u8g2.setCursor(2, 51);
    u8g2.print("ID:" + String(lastSeenAlertId) + " SQ:" + String(lastBridgeSeq) + " T:" + ageStr);

    unsigned long upMin = millis() / 60000UL;
    String upStr = (upMin < 60) ? (String(upMin) + "m") : (String(upMin / 60UL) + "h" + String(upMin % 60UL) + "m");
    u8g2.setCursor(2, 60);
    u8g2.print("UP:" + upStr + " RAM:" + String(ESP.getFreeHeap() / 1024) + "K " + (isMuted ? "MUTE" : ("V" + String(currentVolumePercent) + "%")));

    safeSendBuffer();
    return;
  }

  // 1. Rysowanie żółtego paska u góry (Y: 0..15)
  drawYellowBar();

  // 2. Rysowanie niebieskiej strefy (Y: 16..63, wysokość: 48 px)
  int baseX = 30;
  int baseY = 23;
  int eyeW = 28;
  int eyeH = 34;
  int eyeR = 7;
  int gap = 12;

  int dx = 0;
  int dy = 0;

  int leftW = eyeW, rightW = eyeW;
  int leftH = eyeH, rightH = eyeH;
  int leftR = eyeR, rightR = eyeR;
  int dyLeft = 0, dyRight = 0;

  bool night = isNightTime();

  // Jeśli DEFCON 2 jest aktywny, Strażnik czuwa i NIE ŚPI w nocy!
  if (night && isDefconMode()) {
    night = false;
  }

  // Automatyczne przyciemnianie OLED w nocy (ochrona przed wypalaniem)
  if (currentMood == ANGRY || currentMood == SURPRISED || !night) {
    safeSetContrast(255);
  } else {
    safeSetContrast(45);
  }

  if (currentMood == SURPRISED) {
    // ALERT WARNING: Oczy rozszerzone, zaniepokojone, lekko drżące
    leftW = 30; rightW = 30;
    leftH = 36; rightH = 36;
    leftR = 8; rightR = 8;
    baseY = 22;
    dx = ((millis() / 150) % 2 == 0) ? -2 : 2;
  }
  else if (currentMood == ANGRY) {
    // ALERT CRITICAL: Groźne, wściekłe cyber-oczy (> <)
    leftW = 30; rightW = 30;
    leftH = 36; rightH = 36;
    baseY = 22;
    int lx = baseX - 2;
    int rx = lx + leftW + gap;
    u8g2.drawRBox(lx, baseY, leftW, leftH, 5);
    u8g2.drawRBox(rx, baseY, rightW, rightH, 5);
    u8g2.setDrawColor(0);
    u8g2.drawTriangle(lx, baseY - 1, lx + leftW + 2, baseY - 1, lx + leftW + 2, baseY + 18);
    u8g2.drawTriangle(rx - 2, baseY - 1, rx + rightW, baseY - 1, rx - 2, baseY + 18);
    u8g2.setDrawColor(1);

    // Star Wars: Hełm Vadera w prawym dolnym rogu + R2-D2 Logic Display w lewym dolnym rogu
    u8g2.drawBitmap(110, 52, 2, 10, icon_vader_16x10);
    drawR2D2LogicDisplay(1, 54);

    safeSendBuffer();
    return;
  }
  else {
    // TRYB NORMAL:
    if (night) {
      // NOC: Cyber-Strażnik udaje, że śpi (chyba że DEFCON 2)
      leftH = 4; rightH = 4;
      leftR = 2; rightR = 2;
      baseY = 38;

      int curLeftX = baseX;
      int curRightX = curLeftX + leftW + gap;

      u8g2.drawRBox(curLeftX, baseY, leftW, leftH, leftR);
      u8g2.drawRBox(curRightX, baseY, rightW, rightH, rightR);

      int zAnim = (millis() / 200) % 24;
      u8g2.setFont(u8g2_font_5x7_tr);
      u8g2.setCursor(curRightX + rightW + 4, 38 - zAnim);
      u8g2.print("z");
      if (zAnim > 8) {
        u8g2.setCursor(curRightX + rightW + 11, 32 - zAnim);
        u8g2.print("Z");
      }
      safeSendBuffer();
      return;
    }
    else {
      // Radosne oczy głaskanego Strażnika (^ _ ^)
      if (currentAction == ACT_HAPPY) {
        int lx = baseX - 2;
        int rx = lx + leftW + gap;
        int hy = baseY + 10;

        // Lewe oko (^)
        u8g2.drawLine(lx + 2, hy + 10, lx + 14, hy + 1);
        u8g2.drawLine(lx + 14, hy + 1, lx + 26, hy + 10);
        u8g2.drawLine(lx + 2, hy + 11, lx + 14, hy + 2);
        u8g2.drawLine(lx + 14, hy + 2, lx + 26, hy + 11);
        u8g2.drawLine(lx + 2, hy + 12, lx + 14, hy + 3);
        u8g2.drawLine(lx + 14, hy + 3, lx + 26, hy + 12);

        // Prawe oko (^)
        u8g2.drawLine(rx + 2, hy + 10, rx + 14, hy + 1);
        u8g2.drawLine(rx + 14, hy + 1, rx + 26, hy + 10);
        u8g2.drawLine(rx + 2, hy + 11, rx + 14, hy + 2);
        u8g2.drawLine(rx + 14, hy + 2, rx + 26, hy + 11);
        u8g2.drawLine(rx + 2, hy + 12, rx + 14, hy + 3);
        u8g2.drawLine(rx + 14, hy + 3, rx + 26, hy + 12);

        // Błyszczące iskierki radości wokół oczu
        if (((millis() / 140) % 2) == 0) {
          u8g2.drawPixel(lx - 2, hy + 3);
          u8g2.drawPixel(rx + 29, hy + 3);
          u8g2.drawPixel(lx + 14, hy - 4);
          u8g2.drawPixel(rx + 14, hy - 4);
        }
        safeSendBuffer();
        return;
      }

      // DZIEŃ: Rozglądanie się po całym ekranie
      switch (currentAction) {
        case ACT_CENTER:
          dx = 0; dy = 0;
          break;
        case ACT_LOOK_LEFT:
          dx = -18; dy = 0;
          break;
        case ACT_LOOK_RIGHT:
          dx = 18; dy = 0;
          break;
        case ACT_LOOK_UP:
          dx = 0; dy = -5;
          break;
        case ACT_LOOK_DOWN:
          dx = 0; dy = 5;
          break;
        case ACT_LOOK_UP_LEFT:
          dx = -14; dy = -4;
          break;
        case ACT_LOOK_UP_RIGHT:
          dx = 14; dy = -4;
          break;
        case ACT_BLINK:
          leftH = 3; rightH = 3;
          leftR = 1; rightR = 1;
          dy = 15;
          break;
        case ACT_WINK_LEFT:
          leftH = 3; leftR = 1; dyLeft = 15;
          break;
        case ACT_WINK_RIGHT:
          rightH = 3; rightR = 1; dyRight = 15;
          break;
        case ACT_SQUINT:
          leftW = 28; rightW = 28;
          leftH = 12; rightH = 12;
          leftR = 3; rightR = 3;
          dy = 11;
          break;
        case ACT_WIDE:
          leftW = 32; rightW = 32;
          leftH = 38; rightH = 38;
          leftR = 8; rightR = 8;
          baseY = 21;
          break;
        case ACT_DOUBLE_BLINK: {
          unsigned long phase = (actionEndTime > millis()) ? (actionEndTime - millis()) : 0;
          if (phase > 220 || phase < 110) {
            leftH = 3; rightH = 3;
            leftR = 1; rightR = 1;
            dy = 15;
          }
          break;
        }
        case ACT_CONFUSED:
          dyLeft = -3; dyRight = 3;
          leftH = 26; leftR = 5;
          rightH = 36; rightR = 8;
          break;
        default:
          break;
      }
    }
  }

  int curLeftX = baseX + dx;
  int curRightX = curLeftX + leftW + gap;
  int curLeftY = baseY + dy + dyLeft;
  int curRightY = baseY + dy + dyRight;

  if (curLeftX < 2) curLeftX = 2;
  if (curRightX + rightW > 126) curRightX = 126 - rightW;

  u8g2.drawRBox(curLeftX, curLeftY, leftW, leftH, leftR);
  u8g2.drawRBox(curRightX, curRightY, rightW, rightH, rightR);

  // Star Wars:
  // 1. R2-D2 Logic Display (pulsujący procesor astromecha w lewym dolnym rogu)
  drawR2D2LogicDisplay(1, 54);

  // 2. Ikona frakcji w prawym dolnym rogu (16x10):
  if (currentMood == SURPRISED) {
    // Rebel Phoenix dla ostrzeżenia (Level 10-11):
    u8g2.drawBitmap(110, 52, 2, 10, icon_rebel_16x10);
  } else if (isDefconMode()) {
    // Hełm Vadera dla stanu DEFCON 2:
    u8g2.drawBitmap(110, 52, 2, 10, icon_vader_16x10);
  }

  // Wskaźnik MUTE
  if (isMuted) {
    u8g2.drawLine(15, 59, 19, 63);
    u8g2.drawLine(19, 59, 15, 63);
  }

  safeSendBuffer();
}

// ============================================================================
// CYBER DASHBOARD HTML & ENDPOINTS
// ============================================================================

const char INDEX_HTML[] PROGMEM = R"rawliteral(<!DOCTYPE html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GZEEK Cyber-Strażnik Wazuh</title>
<style>
:root {
  --bg: #0b0f19;
  --card: #121826;
  --card-border: #1f293d;
  --cyan: #00f0ff;
  --yellow: #ffd700;
  --red: #ff3366;
  --green: #00ff88;
  --text: #e2e8f0;
  --muted: #8b9bb4;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace, sans-serif;
  padding: 16px;
  max-width: 960px;
  margin: 0 auto;
}
header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  border-bottom: 2px solid var(--card-border);
  padding-bottom: 12px;
  margin-bottom: 20px;
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 1.25rem; letter-spacing: 1px; color: var(--cyan); }
.brand span { color: var(--yellow); }
.badge-pill {
  padding: 4px 12px;
  border-radius: 20px;
  font-size: 0.8rem;
  font-weight: 600;
  letter-spacing: 0.5px;
  background: rgba(0,255,136,0.15);
  color: var(--green);
  border: 1px solid var(--green);
}
.badge-pill.defcon {
  background: rgba(255,51,102,0.25);
  color: var(--red);
  border-color: var(--red);
  animation: pulse 1s infinite alternate;
}
.badge-pill.err {
  background: rgba(255,215,0,0.2);
  color: var(--yellow);
  border-color: var(--yellow);
}
@keyframes pulse { from { opacity: 0.7; } to { opacity: 1; transform: scale(1.04); } }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 20px; }
.card {
  background: var(--card);
  border: 1px solid var(--card-border);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 16px;
  box-shadow: 0 4px 20px rgba(0,0,0,0.4);
}
.grid .card { margin-bottom: 0; }
.card-title {
  font-size: 0.8rem;
  text-transform: uppercase;
  letter-spacing: 1.5px;
  color: var(--muted);
  margin-bottom: 10px;
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.mood-box {
  font-size: 1.8rem;
  font-weight: 800;
  letter-spacing: 1px;
  color: var(--cyan);
  margin-bottom: 6px;
}
.mood-box.warning { color: var(--yellow); }
.mood-box.critical { color: var(--red); animation: pulse 0.8s infinite alternate; }
.stat-row { display: flex; justify-content: space-between; padding: 6px 0; border-bottom: 1px solid rgba(255,255,255,0.05); font-size: 0.9rem; }
.stat-row:last-child { border-bottom: none; }
.stat-val { font-weight: 600; font-family: monospace; color: #fff; }
.btn-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; margin-top: 12px; }
button {
  background: #1a2234;
  border: 1px solid var(--card-border);
  color: var(--text);
  padding: 10px 12px;
  border-radius: 6px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.2s;
  font-size: 0.85rem;
}
button:hover { background: #25314a; border-color: var(--cyan); color: var(--cyan); }
button.btn-warn { border-color: rgba(255,215,0,0.4); }
button.btn-warn:hover { background: rgba(255,215,0,0.2); border-color: var(--yellow); color: var(--yellow); }
button.btn-crit { border-color: rgba(255,51,102,0.4); }
button.btn-crit:hover { background: rgba(255,51,102,0.2); border-color: var(--red); color: var(--red); }
.vol-row { display: flex; align-items: center; gap: 12px; margin-top: 14px; padding-top: 12px; border-top: 1px solid rgba(255,255,255,0.08); font-size: 0.9rem; }
input[type=range] { flex: 1; accent-color: var(--cyan); cursor: pointer; }
input[type=password], input[type=file] {
  background: #080c14; border: 1px solid #25314a; color: var(--text);
  padding: 8px 10px; border-radius: 6px; font-size: 0.85rem;
}
.desc-box {
  background: #080c14;
  border: 1px solid #1a2234;
  padding: 10px;
  border-radius: 6px;
  font-size: 0.85rem;
  font-family: monospace;
  color: #a0aec0;
  margin-top: 8px;
  word-break: break-word;
}
.hist-wrap { overflow-x: auto; margin-top: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 0.82rem; font-family: monospace; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid rgba(255,255,255,0.06); }
th { color: var(--muted); text-transform: uppercase; font-size: 0.72rem; letter-spacing: 0.8px; }
.lvl-badge { padding: 2px 6px; border-radius: 4px; background: rgba(255,51,102,0.2); color: var(--red); font-weight: 700; }
.ota-row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
.progress-bar { height: 6px; background: #080c14; border-radius: 3px; overflow: hidden; margin-top: 10px; display: none; }
.progress-fill { height: 100%; width: 0%; background: var(--cyan); transition: width 0.2s; }
footer { text-align: center; color: var(--muted); font-size: 0.75rem; margin-top: 20px; }
</style>
</head>
<body>
<header>
  <div class="brand">GZEEK <span>CYBER-STRAŻNIK</span></div>
  <div style="display:flex; gap:8px; flex-wrap:wrap;">
    <div id="clockPill" class="badge-pill" style="background:rgba(0,240,255,0.12);border-color:var(--cyan);color:var(--cyan);">--:--</div>
    <div id="defconPill" class="badge-pill">DEFCON 5 [SPOKÓJ]</div>
  </div>
</header>

<div class="grid">
  <!-- KARTA 1: NASTRÓJ & STATUS -->
  <div class="card">
    <div class="card-title">Stan Strażnika</div>
    <div id="moodVal" class="mood-box">NORMAL</div>
    <div class="stat-row"><span>Audio:</span><span id="audioVal" class="stat-val">AKTYWNE (20%)</span></div>
    <div class="stat-row"><span>DEFCON Mode:</span><span id="defconVal" class="stat-val">DEFCON 5</span></div>
    <div class="stat-row"><span>Uptime:</span><span id="uptimeVal" class="stat-val">-</span></div>
    <div class="stat-row"><span>Wi-Fi IP (RSSI):</span><span id="ipVal" class="stat-val">-</span></div>
  </div>

  <!-- KARTA 2: STATYSTYKI DNIA -->
  <div class="card">
    <div class="card-title">Statystyki Zagrożeń</div>
    <div class="stat-row"><span>Alerty dzisiaj (L&ge;12):</span><span id="todayCount" class="stat-val" style="color:var(--yellow);font-size:1.2rem;">0</span></div>
    <div class="stat-row"><span>Niepotwierdzone:</span><span id="unackedVal" class="stat-val">0</span></div>
    <div class="stat-row"><span>Mostek Wazuh:</span><span id="bridgeVal" class="stat-val">-</span></div>
    <div class="stat-row"><span>Ostatnie Alert ID:</span><span id="alertIdVal" class="stat-val">-</span></div>
  </div>

  <!-- KARTA 3: OSTATNI ALERT -->
  <div class="card" style="grid-column: 1 / -1;">
    <div class="card-title">Ostatnie Zdarzenie Wazuh</div>
    <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:8px;">
      <span class="badge-pill" id="catPill" style="background:rgba(0,240,255,0.15); border-color:var(--cyan); color:var(--cyan);">KAT: SYSTEM</span>
      <span class="badge-pill" id="lvlPill">POZIOM: -</span>
      <span class="badge-pill" id="regPill">REGUŁA: -</span>
      <span class="badge-pill" id="agtPill">AGENT: -</span>
    </div>
    <div class="desc-box" id="descBox">Czuwanie cyber-strażnika...</div>
  </div>
</div>

<!-- PANEL STEROWANIA -->
<div class="card">
  <div class="card-title">Cyber Control Pad</div>
  <div class="btn-grid">
    <button class="btn-crit" onclick="sendAction('test_critical')">🔥 Test Critical (L14)</button>
    <button class="btn-warn" onclick="sendAction('test_l12')">🚨 Test Alert (L12)</button>
    <button onclick="sendAction('vader')">🌑 Oddech Vadera</button>
    <button onclick="sendAction('happy')">😊 Głaskaj (^ _ ^)</button>
    <button onclick="sendAction('mute')">🔇 Mute / Unmute</button>
    <button onclick="sendAction('dismiss')">🧹 Skwituj Alert</button>
    <button onclick="sendAction('details')">📋 Detale na OLED</button>
    <button onclick="sendAction('reset_counter')">🔄 Zeruj Licznik</button>
  </div>
  <div class="vol-row">
    <span>🔊 Głośność:</span>
    <input type="range" id="volSlider" min="0" max="100" value="20"
      oninput="document.getElementById('volPct').innerText=this.value+'%'"
      onchange="setVolume(this.value)">
    <span id="volPct" class="stat-val" style="min-width:42px;text-align:right;">20%</span>
  </div>
</div>

<!-- HISTORIA ALERTÓW Z MOSTKA -->
<div class="card">
  <div class="card-title">
    <span>Historia Alertów SOC (Mostek)</span>
    <button style="padding:4px 10px;font-size:0.75rem;" onclick="loadHistory()">Odśwież</button>
  </div>
  <div class="hist-wrap">
    <table>
      <thead><tr><th>Czas</th><th>Lvl</th><th>Kat</th><th>Reguła</th><th>Agent</th><th>Opis</th></tr></thead>
      <tbody id="histBody"><tr><td colspan="6" style="color:var(--muted);">Ładowanie historii...</td></tr></tbody>
    </table>
  </div>
</div>

<!-- AKTUALIZACJA OTA -->
<div class="card">
  <div class="card-title">Aktualizacja Firmware OTA (Wi-Fi) <span id="fwVer" style="color:var(--cyan);"></span></div>
  <div class="ota-row">
    <input type="password" id="otaToken" placeholder="X-Token (wymagany)" style="min-width:190px;">
    <input type="file" id="otaFile" accept=".bin" style="flex:1;">
    <button onclick="uploadOTA()">⬆️ Wgraj .bin</button>
  </div>
  <div class="progress-bar" id="otaProg"><div class="progress-fill" id="otaFill"></div></div>
  <div id="otaMsg" style="font-size:0.8rem;color:var(--muted);margin-top:8px;"></div>
</div>

<footer>Xmini-C3 Wazuh Cyber-Badge &bull; FreeRTOS Bridge Polling &bull; <span id="footerVer"></span></footer>

<script>
let lastHistAlertId = -1;
let volEditing = false;
document.getElementById('volSlider').addEventListener('pointerdown', () => volEditing = true);
document.getElementById('volSlider').addEventListener('pointerup', () => setTimeout(() => volEditing = false, 500));

function updateStatus() {
  fetch('/api/status')
    .then(r => r.json())
    .then(d => {
      const moodEl = document.getElementById('moodVal');
      moodEl.innerText = d.mood;
      moodEl.className = 'mood-box ' + (d.mood === 'CRITICAL' ? 'critical' : (d.mood === 'WARNING' ? 'warning' : ''));

      const pill = document.getElementById('defconPill');
      if (d.defcon === 2) {
        pill.innerText = '! DEFCON 2 [ATAK] !';
        pill.className = 'badge-pill defcon';
      } else {
        pill.innerText = 'DEFCON 5 [SPOKÓJ]';
        pill.className = 'badge-pill';
      }

      document.getElementById('clockPill').innerText = d.server_hm || '--:--';
      document.getElementById('audioVal').innerText = (d.muted ? 'WYCISZONY (MUTE)' : 'AKTYWNE') + ' (' + d.volume + '%)';
      document.getElementById('defconVal').innerText = 'DEFCON ' + d.defcon;
      document.getElementById('uptimeVal').innerText = Math.floor(d.uptime_s / 60) + ' min ' + (d.uptime_s % 60) + ' s';
      document.getElementById('ipVal').innerText = d.ip + ' (' + d.rssi + ' dBm)';

      if (!volEditing) {
        document.getElementById('volSlider').value = d.volume;
        document.getElementById('volPct').innerText = d.volume + '%';
      }

      document.getElementById('todayCount').innerText = d.today_alerts;
      document.getElementById('unackedVal').innerText = d.unacked;
      const brgTxt = d.bridge_server + (d.bridge_ok ? ' [OK]' : ' [BLAD HTTP ' + d.bridge_http + ']');
      const brgEl = document.getElementById('bridgeVal');
      brgEl.innerText = brgTxt;
      brgEl.style.color = d.bridge_ok ? 'var(--green)' : 'var(--red)';
      document.getElementById('alertIdVal').innerText = '#' + d.last_alert_id;

      document.getElementById('catPill').innerText = 'KAT: ' + d.last_category.toUpperCase();
      document.getElementById('lvlPill').innerText = 'POZIOM: ' + d.last_level;
      document.getElementById('regPill').innerText = 'REGUŁA: #' + d.last_rule;
      document.getElementById('agtPill').innerText = 'AGENT: ' + d.last_agent;
      document.getElementById('descBox').innerText = d.last_desc || 'Brak dodatkowego opisu.';
      document.getElementById('fwVer').innerText = d.fw_version || '';
      document.getElementById('footerVer').innerText = d.fw_version || '';

      if (d.last_alert_id !== lastHistAlertId) {
        lastHistAlertId = d.last_alert_id;
        loadHistory();
      }
    })
    .catch(e => console.error(e));
}

function loadHistory() {
  fetch('/api/history')
    .then(r => r.json())
    .then(d => {
      const tb = document.getElementById('histBody');
      const items = (d && d.history) ? d.history.slice().reverse() : [];
      if (!items.length) {
        tb.innerHTML = '<tr><td colspan="6" style="color:var(--muted);">Brak alertów w pamięci mostka.</td></tr>';
        return;
      }
      tb.innerHTML = items.map(e => {
        const esc = s => String(s || '').replace(/[<>&"]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c]));
        return '<tr><td>'+esc(e.timestr)+'</td><td><span class="lvl-badge">'+esc(e.level)+'</span></td><td>'+esc(e.category)+'</td><td>#'+esc(e.rule_id)+'</td><td>'+esc(e.agent)+'</td><td>'+esc(e.desc)+'</td></tr>';
      }).join('');
    })
    .catch(() => {
      document.getElementById('histBody').innerHTML = '<tr><td colspan="6" style="color:var(--yellow);">Brak połączenia z historią mostka.</td></tr>';
    });
}

function sendAction(act) {
  fetch('/api/action', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: act })
  }).then(() => setTimeout(updateStatus, 200));
}

function setVolume(val) {
  fetch('/api/action', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'volume', value: parseInt(val, 10) })
  }).then(() => setTimeout(updateStatus, 200));
}

function uploadOTA() {
  const fileIn = document.getElementById('otaFile');
  const tok = document.getElementById('otaToken').value.trim();
  const msg = document.getElementById('otaMsg');
  const prog = document.getElementById('otaProg');
  const fill = document.getElementById('otaFill');
  if (!fileIn.files.length) { msg.innerText = 'Wybierz plik .bin!'; return; }
  if (!tok) { msg.innerText = 'Podaj X-Token autoryzacyjny!'; return; }

  const fd = new FormData();
  fd.append('update', fileIn.files[0]);
  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/update', true);
  xhr.setRequestHeader('X-Token', tok);
  prog.style.display = 'block';
  fill.style.width = '0%';
  msg.style.color = 'var(--cyan)';
  msg.innerText = 'Wysyłanie firmware...';

  xhr.upload.onprogress = e => {
    if (e.lengthComputable) fill.style.width = Math.round((e.loaded / e.total) * 100) + '%';
  };
  xhr.onload = () => {
    if (xhr.status === 200) {
      msg.style.color = 'var(--green)';
      msg.innerText = 'Sukces! ESP32 restartuje się... Odśwież stronę za ~15s.';
    } else {
      msg.style.color = 'var(--red)';
      msg.innerText = 'Błąd OTA HTTP ' + xhr.status + ': ' + xhr.responseText;
    }
  };
  xhr.onerror = () => { msg.style.color = 'var(--red)'; msg.innerText = 'Błąd połączenia podczas OTA.'; };
  xhr.send(fd);
}

setInterval(updateStatus, 2000);
updateStatus();
</script>
</body>
</html>
)rawliteral";

void handleRoot() {
  server.send_P(200, "text/html", INDEX_HTML);
}

void handleApiStatus() {
  String snapCat = "system", snapRule = "-", snapAgent = "NONE", snapDesc = "";
  int snapLvl = 0, snapToday = 0, snapUnacked = 0;
  if (lockState()) {
    snapCat = lastCategory;
    snapRule = lastRuleId;
    snapAgent = lastAgent;
    snapDesc = lastDesc;
    snapLvl = lastLevel;
    snapToday = todayAlertCount;
    snapUnacked = unackedAlerts;
    unlockState();
  }

  int ch = 0, cm = 0;
  char hmBuf[8] = "--:--";
  if (getCurrentHourMin(ch, cm)) {
    snprintf(hmBuf, sizeof(hmBuf), "%02d:%02d", ch, cm);
  }

  JsonDocument doc;
  doc["status"] = "online";
  doc["fw_version"] = FW_VERSION;
  doc["mood"] = (currentMood == ANGRY) ? "CRITICAL" :
                (currentMood == SURPRISED) ? "WARNING" :
                (currentMood == VADER_BREATH) ? "VADER" :
                (currentMood == DETAILS_SCREEN) ? "DETAILS" :
                (currentMood == SYS_INFO_SCREEN) ? "SYS_INFO" : "NORMAL";
  doc["defcon"] = isDefconMode() ? 2 : 5;
  doc["today_alerts"] = snapToday;
  doc["unacked"] = snapUnacked;
  doc["last_level"] = snapLvl;
  doc["last_rule"] = snapRule;
  doc["last_agent"] = snapAgent;
  doc["last_category"] = snapCat;
  doc["last_desc"] = snapDesc;
  doc["muted"] = isMuted;
  doc["volume"] = currentVolumePercent;
  doc["ip"] = WiFi.localIP().toString();
  doc["ssid"] = WiFi.SSID();
  doc["mac"] = WiFi.macAddress();
  doc["rssi"] = WiFi.RSSI();
  doc["bridge_server"] = wazuhServerIp + ":" + String(wazuhServerPort);
  doc["bridge_ok"] = isBridgeHealthy();
  doc["bridge_http"] = lastBridgeHttpCode;
  doc["bridge_seq"] = lastBridgeSeq;
  doc["server_hm"] = String(hmBuf);
  doc["last_alert_id"] = lastSeenAlertId;
  doc["free_heap"] = ESP.getFreeHeap();
  doc["uptime_s"] = millis() / 1000;

  String resp;
  serializeJson(doc, resp);
  server.send(200, "application/json", resp);
}

void handleApiHistory() {
  if (WiFi.status() != WL_CONNECTED || wazuhServerIp.length() == 0) {
    server.send(503, "application/json", "{\"error\":\"offline\"}");
    return;
  }
  HTTPClient http;
  WiFiClient client;
  String url = "http://" + wazuhServerIp + ":" + String(wazuhServerPort) + "/history";
  http.begin(client, url);
  http.setTimeout(1500);
  http.addHeader("X-Token", apiToken);
  int code = http.GET();
  if (code == 200) {
    String body = http.getString();
    http.end();
    server.send(200, "application/json", body);
  } else {
    http.end();
    server.send(502, "application/json", "{\"error\":\"bridge_http_" + String(code) + "\"}");
  }
}

void handleApiAction() {
  String act = "";
  int val = -1;
  if (server.hasArg("action")) {
    act = server.arg("action");
    if (server.hasArg("value")) val = server.arg("value").toInt();
  } else if (server.hasArg("plain")) {
    JsonDocument doc;
    deserializeJson(doc, server.arg("plain"));
    act = doc["action"] | "";
    val = doc["value"] | -1;
  }
  act.toLowerCase();
  Serial.println("[HTTP] Action: " + act);

  if (act == "test_l12" || act == "test_warning") {
    registerAlert(12, "100002", "srv-db-01", "firewall", "Critical perimeter scan / policy breach (L12)");
    currentMood = ANGRY;
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"test_l12\"}");
    pendingSound = PS_CRITICAL;
  } else if (act == "test_critical") {
    registerAlert(14, "100099", "srv-prod-01", "malware", "Rootcheck / Trojan binary signature detected");
    currentMood = ANGRY;
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"test_critical\"}");
    pendingSound = PS_CRITICAL;
  } else if (act == "vader") {
    isMuted = false;
    prefs.putBool("muted", false);
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"vader\"}");
    pendingSound = PS_VADER;
  } else if (act == "volume" && val >= 0 && val <= 100) {
    setVolumePercent(val, true);
    server.send(200, "application/json", "{\"status\":\"ok\",\"volume\":" + String(currentVolumePercent) + "}");
  } else if (act == "happy") {
    currentAction = ACT_HAPPY;
    actionEndTime = millis() + 2800;
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"happy\"}");
    pendingSound = PS_CONFIRM;
  } else if (act == "mute") {
    isMuted = !isMuted;
    prefs.putBool("muted", isMuted);
    abortAudioFlag = true;
    if (isMuted) dacPowerDown();
    else { dacPowerUp(); pendingSound = PS_CONFIRM; }
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"muted\":" + String(isMuted ? "true" : "false") + "}");
  } else if (act == "dismiss") {
    abortAudioFlag = true;
    if (lockState()) {
      unackedAlerts = 0;
      unlockState();
    }
    currentMood = NORMAL;
    currentAction = ACT_CENTER;
    pendingAckBridge = true;
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"dismiss\"}");
  } else if (act == "reset_counter") {
    if (lockState()) {
      todayAlertCount = 0;
      recentAlertCount = 0;
      pendingSaveTodayCount = true;
      unlockState();
    }
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"reset_counter\"}");
  } else if (act == "details") {
    currentMood = DETAILS_SCREEN;
    infoScreenEnd = millis() + 5000;
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"details\"}");
    pendingSound = PS_CONFIRM;
  } else if (act == "sysinfo") {
    currentMood = SYS_INFO_SCREEN;
    infoScreenEnd = millis() + 9000;
    drawScreen();
    server.send(200, "application/json", "{\"status\":\"ok\",\"action\":\"sysinfo\"}");
    pendingSound = PS_CONFIRM;
  } else {
    server.send(400, "application/json", "{\"error\":\"unknown_action\"}");
  }
}

bool otaAuthOk = false;
bool otaUpdateStarted = false;
String otaErrMsg = "";

void handleOtaUpload() {
  HTTPUpload& upload = server.upload();
  if (upload.status == UPLOAD_FILE_START) {
    otaAuthOk = (strlen(apiToken) > 0) && server.hasHeader("X-Token") && server.header("X-Token") == String(apiToken);
    otaUpdateStarted = false;
    otaErrMsg = "";
    if (!otaAuthOk) {
      otaErrMsg = "unauthorized";
      Serial.println("[OTA] Odrzucono upload - brak poprawnego X-Token!");
      return;
    }
    otaInProgress = true;
    abortAudioFlag = true;
    dacPowerDown();
    Serial.printf("[OTA] Start aktualizacji: %s\n", upload.filename.c_str());
    showStatusText("OTA UPDATE...", upload.filename.substring(0, 18).c_str(), "NIE WYLACZAJ!");
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) {
      otaErrMsg = Update.errorString();
      Serial.printf("[OTA] Blad begin: %s\n", otaErrMsg.c_str());
    } else {
      otaUpdateStarted = true;
    }
  } else if (upload.status == UPLOAD_FILE_WRITE) {
    if (otaAuthOk && otaUpdateStarted && otaErrMsg.length() == 0) {
      if (Update.write(upload.buf, upload.currentSize) != upload.currentSize) {
        otaErrMsg = Update.errorString();
      }
    }
  } else if (upload.status == UPLOAD_FILE_END) {
    if (otaAuthOk && otaUpdateStarted && otaErrMsg.length() == 0) {
      if (!Update.end(true)) {
        otaErrMsg = Update.errorString();
      } else {
        Serial.printf("[OTA] Zapisano %u bajtow pomyslnie!\n", upload.totalSize);
      }
    }
    otaInProgress = false;
  } else if (upload.status == UPLOAD_FILE_ABORTED) {
    if (otaUpdateStarted) Update.abort();
    otaInProgress = false;
    otaErrMsg = "aborted";
    Serial.println("[OTA] Upload przerwany.");
  }
}

void handleOtaDone() {
  otaInProgress = false;
  if (!otaAuthOk) {
    server.send(401, "application/json", "{\"error\":\"unauthorized\"}");
    return;
  }
  if (Update.hasError() || otaErrMsg.length() > 0 || !otaUpdateStarted) {
    String err = (otaErrMsg.length() > 0) ? otaErrMsg : String(Update.errorString());
    showStatusText("OTA BLAD!", err.substring(0, 18).c_str(), "POWROT...");
    server.send(500, "application/json", "{\"error\":\"" + err + "\"}");
    delay(1200);
    drawScreen();
    return;
  }
  showStatusText("OTA SUKCES!", "RESTART ESP32", "ZA CHWILE...");
  server.send(200, "application/json", "{\"status\":\"ok\",\"rebooting\":true}");
  delay(600);
  ESP.restart();
}

// ============================================================================
// OBSŁUGA ALERTÓW WAZUH & HTTP
// ============================================================================

void handleWazuhAlert() {
  Serial.println("[HTTP] Żądanie POST /alert");
  if (!server.hasHeader("X-Token") || server.header("X-Token") != String(apiToken)) {
    Serial.println("[HTTP] 401 Unauthorized - niepoprawny token");
    server.send(401, "application/json", "{\"error\":\"unauthorized\"}");
    return;
  }
  if (!server.hasArg("plain")) {
    Serial.println("[HTTP] 400 Bad Request - brak treści");
    server.send(400, "application/json", "{\"error\":\"empty_body\"}");
    return;
  }

  JsonDocument doc;
  if (deserializeJson(doc, server.arg("plain"))) {
    Serial.println("[HTTP] 400 Bad Request - błędny JSON");
    server.send(400, "application/json", "{\"error\":\"invalid_json\"}");
    return;
  }

  int lvl = doc["level"] | 0;
  String rId = doc["rule_id"] | "0";
  String agt = doc["agent"] | "unknown";
  String cat = doc["category"] | "system";
  String dsc = doc["desc"] | "Wazuh Alert";

  // Filtrowanie: ignoruj rutynowy szum - reaguj wyłącznie na alerty od poziomu 12 w górę (CRITICAL)
  if (lvl < 12) {
    server.send(200, "application/json", "{\"status\":\"ignored_below_level_12\"}");
    return;
  }

  registerAlert(lvl, rId, agt, cat, dsc, true);

  Serial.printf("[ALERT] Level: %d, Reguła: %s, Agent: %s, Kategoria: %s (Powtórzenie: %d)\n",
    lvl, rId.c_str(), agt.c_str(), cat.c_str(), alertRepeatCount);

  if (alertRepeatCount == 1) {
    currentMood = ANGRY;
    drawScreen();
    pendingSound = PS_CRITICAL;
  } else {
    drawScreen(); // Odśwież pasek, by pokazać licznik [xN] bez powtarzania melodyjki
  }

  server.send(200, "application/json", "{\"status\":\"ok\"}");
}

void handleHealth() {
  Serial.println("[HTTP] Żądanie GET /health");
  int snapUnacked = 0, snapToday = 0;
  if (lockState()) {
    snapUnacked = unackedAlerts;
    snapToday = todayAlertCount;
    unlockState();
  }
  String resp = "{\"status\":\"online\",\"fw\":\"" + String(FW_VERSION) +
                "\",\"unacked\":" + String(snapUnacked) +
                ",\"muted\":" + String(isMuted ? "true" : "false") +
                ",\"volume\":" + String(currentVolumePercent) +
                ",\"codec\":" + String(es8311_ok ? "true" : "false") +
                ",\"bridge_ok\":" + String(isBridgeHealthy() ? "true" : "false") +
                ",\"defcon\":" + String(isDefconMode() ? 2 : 5) +
                ",\"today_alerts\":" + String(snapToday) + "}";
  server.send(200, "application/json", resp);
}

void handleApiDebug() {
  JsonDocument doc;
  doc["debug"] = debugMode;
  doc["wifi_status"] = (int)WiFi.status();
  doc["l2_connected"] = wifiL2Connected;
  doc["eap_burst"] = eapDisconnectBurst;
  doc["rssi"] = WiFi.RSSI();
  doc["mac"] = WiFi.macAddress();
  doc["bridge_http"] = lastBridgeHttpCode;
  JsonArray arr = doc["logs"].to<JsonArray>();
  if (lockState()) {
    int start = (diagLogIdx - diagLogCount + MAX_DIAG_LOG) % MAX_DIAG_LOG;
    for (int i = 0; i < diagLogCount; i++) {
      arr.add(diagLog[(start + i) % MAX_DIAG_LOG]);
    }
    unlockState();
  }
  String out;
  serializeJson(doc, out);
  server.send(200, "application/json", out);
}

void handleBeep() {
  Serial.println("[HTTP] Żądanie GET /beep - test dźwięku I2S");
  isMuted = false;
  prefs.putBool("muted", false);
  pendingSound = PS_CONFIRM;
  server.send(200, "application/json", "{\"status\":\"beep_ok\",\"muted\":false,\"codec\":true}");
}

// ============================================================================
// WI-FI & MENEDŻER POŁĄCZEŃ
// ============================================================================

void configModeCallback(WiFiManager* myWiFiManager) {
  Serial.println("[WIFI] Uruchomiono tryb AP: GZeek-Wazuh-Setup");
  showStatusText("SETUP WIFI:", "AP: GZeek-Wazuh-Setup", "IP: 192.168.4.1");
}

void saveConfigCallback() {
  Serial.println("[WIFI] Formularz zapisany!");
  configPortalSaved = true;
}

void onWiFiEvent(WiFiEvent_t event, WiFiEventInfo_t info) {
  if (event == ARDUINO_EVENT_WIFI_STA_CONNECTED) {
    wifiL2Connected = true;
    lastWifiL2Ms = millis();
    char bbuf[20];
    snprintf(bbuf, sizeof(bbuf), "%02X:%02X:%02X:%02X:%02X:%02X",
      info.wifi_sta_connected.bssid[0], info.wifi_sta_connected.bssid[1], info.wifi_sta_connected.bssid[2],
      info.wifi_sta_connected.bssid[3], info.wifi_sta_connected.bssid[4], info.wifi_sta_connected.bssid[5]);
    addDiagLog("L2 OK BSSID=" + String(bbuf) + " ch=" + String(info.wifi_sta_connected.channel));
    Serial.printf("\n[WIFI-EVT] Polaczono L2 z BSSID %s (kanal %d)\n", bbuf, info.wifi_sta_connected.channel);
  } else if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) {
    wifiL2Connected = false;
    unsigned long connDurSec = (wifiConnectedSinceMs > 0) ? ((millis() - wifiConnectedSinceMs) / 1000UL) : 0;
    wifiConnectedSinceMs = 0;
    if (wifiDisconnectedSinceMs == 0) wifiDisconnectedSinceMs = millis();
    eapDisconnectBurst++;
    uint8_t rsn = info.wifi_sta_disconnected.reason;
    if (hadGotIpThisSession) {
      hadGotIpThisSession = false;
      snprintf(rtcLastDrop, sizeof(rtcLastDrop), "[+%lus] po %lus reason=%u (%s)",
               millis() / 1000UL, connDurSec, rsn, wifiReasonToStr(rsn));
    }
    addDiagLog("DISCONN reason=" + String(rsn) + " (" + String(wifiReasonToStr(rsn)) + ") burst=" + String(eapDisconnectBurst));
    Serial.printf("\n[WIFI-EVT] Rozlaczono (reason=%d: %s)\n", rsn, wifiReasonToStr(rsn));
  } else if (event == ARDUINO_EVENT_WIFI_STA_GOT_IP) {
    wifiL2Connected = true;
    hadGotIpThisSession = true;
    eapDisconnectBurst = 0;
    wifiConnectedSinceMs = millis();
    wifiDisconnectedSinceMs = 0;
    forceImmediatePoll = true;
    addDiagLog("GOT_IP " + WiFi.localIP().toString() + " RSSI=" + String(WiFi.RSSI()));
    Serial.println("\n[WIFI-EVT] Otrzymano IP: " + WiFi.localIP().toString());
  }
}

bool connectEnterprise(const String& ssid, const String& username, const String& password, bool showOnOled = true) {
  if (wifiAttemptInProgress) return false;
  wifiAttemptInProgress = true;
  eapDisconnectBurst = 0;
  addDiagLog("EAP_START ssid=" + ssid + " user=" + username);
  Serial.println("[WIFI] Łączenie WPA2-Enterprise do: " + ssid + " (User: " + username + ")");
  if (showOnOled) showStatusText("CONNECTING...", ssid.substring(0, 18).c_str(), "EAP ENTERPRISE");

  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  esp_wifi_sta_enterprise_disable();
  esp_eap_client_clear_identity();
  esp_eap_client_clear_username();
  esp_eap_client_clear_password();
  WiFi.disconnect(false);
  delay(150);
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.setScanMethod(WIFI_ALL_CHANNEL_SCAN);
  WiFi.setSortMethod(WIFI_CONNECT_AP_BY_SIGNAL);
  delay(150);

  esp_err_t e1 = esp_eap_client_set_identity((const unsigned char *)username.c_str(), username.length());
  esp_err_t e2 = esp_eap_client_set_username((const unsigned char *)username.c_str(), username.length());
  esp_err_t e3 = esp_eap_client_set_password((const unsigned char *)password.c_str(), password.length());
  esp_err_t e4 = esp_wifi_sta_enterprise_enable();
  if (debugMode || e1 != ESP_OK || e2 != ESP_OK || e3 != ESP_OK || e4 != ESP_OK) {
    addDiagLog("EAP_CFG id=" + String(esp_err_to_name(e1)) + " usr=" + String(esp_err_to_name(e2)) +
               " pwd=" + String(esp_err_to_name(e3)) + " en=" + String(esp_err_to_name(e4)));
  }

  WiFi.begin(ssid.c_str());

  unsigned long startWait = millis();
  while (WiFi.status() != WL_CONNECTED && !abortWifiAttempt && (millis() - startWait < 25000)) {
    if (!webServerStarted) handleSerialCommands();
    delay(250);
    Serial.print(".");
  }
  Serial.println();
  wifiAttemptInProgress = false;

  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("[WIFI] Sukces EAP! IP: " + WiFi.localIP().toString());
    return true;
  } else {
    addDiagLog("EAP_TIMEOUT status=" + String((int)WiFi.status()));
    Serial.printf("[WIFI] Błąd EAP - status WiFi: %d\n", WiFi.status());
    return false;
  }
}

bool connectStandard(const String& ssid, const String& pass, bool showOnOled = true) {
  if (wifiAttemptInProgress) return false;
  wifiAttemptInProgress = true;
  Serial.println("[WIFI] Łączenie WPA2-PSK do: " + ssid);
  if (showOnOled) showStatusText("CONNECTING...", ssid.substring(0, 18).c_str(), "STANDARD PSK");

  WiFi.persistent(false);
  WiFi.setAutoReconnect(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(false);
  esp_wifi_disconnect();
  delay(200);
  esp_wifi_sta_enterprise_disable();
  delay(100);
  WiFi.setSleep(false);
  WiFi.setAutoReconnect(true);
  WiFi.setScanMethod(WIFI_ALL_CHANNEL_SCAN);
  WiFi.setSortMethod(WIFI_CONNECT_AP_BY_SIGNAL);
  delay(150);

  if (pass.length() > 0) {
    WiFi.begin(ssid.c_str(), pass.c_str());
  } else {
    WiFi.begin(ssid.c_str());
  }

  unsigned long startWait = millis();
  while (WiFi.status() != WL_CONNECTED && !abortWifiAttempt && (millis() - startWait < 20000)) {
    if (!webServerStarted) handleSerialCommands();
    delay(250);
    Serial.print(".");
  }
  Serial.println();
  wifiAttemptInProgress = false;

  return (WiFi.status() == WL_CONNECTED);
}

void clearEntireSSD1306(uint8_t addr) {
  if (!lockI2C()) return;
  Wire.beginTransmission(addr);
  Wire.write(0x00);
  Wire.write(0x20); // Horizontal mode
  Wire.write(0x00);
  Wire.write(0x21); // Columns 0-127
  Wire.write(0x00);
  Wire.write(0x7F);
  Wire.write(0x22); // Pages 0-7
  Wire.write(0x00);
  Wire.write(0x07);
  Wire.endTransmission();

  for (int i = 0; i < 64; i++) {
    Wire.beginTransmission(addr);
    Wire.write(0x40);
    for (int j = 0; j < 16; j++) {
      Wire.write(0x00);
    }
    Wire.endTransmission();
  }
  unlockI2C();
}

void initOLED() {
  if (lockI2C()) {
    Wire.begin(actualSda, actualScl);
    clearEntireSSD1306(0x3C);
    u8g2.begin();
    unlockI2C();
  }
  safeSetContrast(255);
  showStatusText("STARTUJEMY...", "CYBER-STRAZNIK", FW_VERSION);
}

// ============================================================================
// KLIENT LONG-POLLING MOSTKA WAZUH (POLLING W TLE - FREERTOS)
// ============================================================================

void sendAckToBridgeNow() {
  if (WiFi.status() != WL_CONNECTED || wazuhServerIp.length() == 0) return;
  HTTPClient ackHttp;
  WiFiClient ackClient;
  String ackUrl = "http://" + wazuhServerIp + ":" + String(wazuhServerPort) + "/ack";
  ackHttp.begin(ackClient, ackUrl);
  ackHttp.setTimeout(3000);
  ackHttp.addHeader("X-Token", apiToken);
  int ackCode = ackHttp.POST("{}");
  ackHttp.end();
  Serial.printf("[POLL] Wyslano ACK do mostka -> HTTP %d\n", ackCode);
}

void sendAckTask(void *pvParameters) {
  sendAckToBridgeNow();
  ackTaskRunning = false;
  vTaskDelete(NULL);
}

void pollWazuhTask(void *pvParameters) {
  unsigned long lastReconnectAttempt = millis();
  int consecutiveNetErrors = 0;
  int failedWifiCycles = 0;
  while (true) {
    pollMinStack = uxTaskGetStackHighWaterMark(NULL);
    if (otaInProgress) {
      vTaskDelay(pdMS_TO_TICKS(500));
      continue;
    }

    if (WiFi.status() != WL_CONNECTED) {
      unsigned long now = millis();
      bool l2HandshakeActive = (wifiL2Connected && (now - lastWifiL2Ms < 20000));
      // Szybkie ponawianie (15 s), a po nieudanym cyklu 30 s - hotspot/AP moze pojawic sie pozniej niz urzadzenie.
      unsigned long retryInterval = (failedWifiCycles == 0) ? 15000UL : 30000UL;
      if (!l2HandshakeActive && !wifiAttemptInProgress && (now - lastReconnectAttempt > retryInterval)) {
        lastReconnectAttempt = millis();
        String savedSSID = prefs.getString("ssid", "");
        String eapUser = prefs.getString("eap_user", "");
        String eapPass = prefs.getString("eap_pass", "");
        String savedPass = prefs.getString("pass", "");
        if (eapPass.length() == 0 && savedPass.length() > 0) {
          eapPass = savedPass;
        }
        if (savedSSID.length() > 0 && eapUser.length() == 0) {
          // WPA2-PSK: laczymy sie dopiero, gdy AP jest widoczny. Brak AP (np. wylaczony hotspot laptopa)
          // nie jest awaria urzadzenia - nie liczymy cykli i nie restartujemy ukladu.
          int n = WiFi.scanNetworks(false, true);
          bool ssidVisible = false;
          for (int i = 0; i < n; i++) {
            if (WiFi.SSID(i) == savedSSID) { ssidVisible = true; break; }
          }
          WiFi.scanDelete();
          if (!ssidVisible) {
            Serial.println("[WIFI] SSID '" + savedSSID + "' niewidoczny (AP wylaczony?) - ponowne skanowanie za 15 s");
            lastReconnectAttempt = millis();
            vTaskDelay(pdMS_TO_TICKS(1500));
            continue;
          }
        }
        if (savedSSID.length() > 0) {
          Serial.println("[WIFI] Wznawianie polaczenia w tle (czysty reset RF/EAP)...");
          bool ok = false;
          if (eapUser.length() > 0) {
            ok = connectEnterprise(savedSSID, eapUser, eapPass, false);
          } else {
            ok = connectStandard(savedSSID, savedPass, false);
          }
          if (ok) {
            failedWifiCycles = 0;
            Serial.println("[WIFI] Polaczono w tle! IP: " + WiFi.localIP().toString());
            pendingMdnsBegin = true;
            pendingRedraw = true;
          } else {
            failedWifiCycles++;
            if (failedWifiCycles >= 3) {
              Serial.println("[WIFI] 3 nieudane cykle wznowienia Wi-Fi - cichy restart ukladu...");
              delay(200);
              ESP.restart();
            }
          }
        }
        lastReconnectAttempt = millis();
      }
      vTaskDelay(pdMS_TO_TICKS(1500));
      continue;
    }
    failedWifiCycles = 0;

    // 1. Wysylanie zaleglego potwierdzenia ACK (awaryjnie, jesli nie wyslal watek sendAckTask)
    if (pendingAckBridge && !ackTaskRunning && wazuhServerIp.length() > 0) {
      pendingAckBridge = false;
      sendAckToBridgeNow();
    }

    // 2. Odpytywanie GET /alert (Long-Polling 7s z szybkim probowaniem wait=0 po bledzie)
    unsigned long nextDelayMs = 1500;
    if (wazuhServerIp.length() > 0) {
      bool quickProbe = (firstBridgeSync || !bridgeEverConnected || forceImmediatePoll || lastBridgeHttpCode != 200);
      int waitSec = quickProbe ? 0 : 7;
      forceImmediatePoll = false;

      HTTPClient http;
      WiFiClient client;
      String url = "http://" + wazuhServerIp + ":" + String(wazuhServerPort) + "/alert";
      if (waitSec > 0) {
        url += "?wait=" + String(waitSec) + "&last_id=" + String(lastSeenAlertId) + "&last_seq=" + String(lastBridgeSeq);
        if (lastBridgeBootId.length() > 0) {
          url += "&boot_id=" + lastBridgeBootId;
        }
      }

      http.begin(client, url);
      http.setTimeout(waitSec > 0 ? 11500 : 3500);
      http.addHeader("X-Token", apiToken);

      unsigned long reqStart = millis();
      int code = http.GET();
      unsigned long elapsed = millis() - reqStart;

      if (code == 200) {
        String payload = http.getString();
        JsonDocument doc;
        if (!deserializeJson(doc, payload)) {
          lastBridgeOkMs = millis();
          lastBridgeHttpCode = 200;
          bridgeEverConnected = true;
          consecutiveNetErrors = 0;

          // Synchronizacja zegara z serwera mostka Wazuh:
          unsigned long srvTime = doc["server_time"] | 0UL;
          int srvH = doc["server_hour"] | -1;
          int srvM = doc["server_min"] | -1;
          String srvDate = doc["server_date"] | "";
          updateClockFromBridge(srvTime, srvH, srvM, srvDate);

          // Wykrywanie restartu mostka (zmiana boot_id lub spadek id):
          unsigned long id = doc["id"] | 0;
          long srvSeq = doc["seq"] | -1L;
          String bId = doc["boot_id"] | "";
          bool ackedOnBridge = doc["acked"] | false;

          bool stateChanged = (srvSeq >= 0 && srvSeq != lastBridgeSeq) || (id != lastSeenAlertId);
          if (srvSeq >= 0) lastBridgeSeq = srvSeq;

          if ((bId.length() > 0 && lastBridgeBootId.length() > 0 && bId != lastBridgeBootId) ||
              (id > 0 && id < lastSeenAlertId)) {
            Serial.printf("[POLL] Restart mostka (%s -> %s), reset lastSeenAlertId (%lu -> 0)\n",
              lastBridgeBootId.c_str(), bId.c_str(), lastSeenAlertId);
            lastSeenAlertId = 0;
            stateChanged = true;
          }
          if (bId.length() > 0) lastBridgeBootId = bId;

          // Zdalny ACK po stronie mostka wycisza aktywny alert na ESP32:
          if (id == lastSeenAlertId && ackedOnBridge) {
            bool hadUnacked = false;
            if (lockState()) {
              if (unackedAlerts > 0) {
                unackedAlerts = 0;
                hadUnacked = true;
              }
              unlockState();
            }
            if (hadUnacked || currentMood == ANGRY || currentMood == SURPRISED) {
              abortAudioFlag = true;
              currentMood = NORMAL;
              currentAction = ACT_CENTER;
              pendingRedraw = true;
            }
          }

          if (id > lastSeenAlertId && id > 0) {
            lastSeenAlertId = id;
            int lvl = doc["level"] | 0;
            String rId = doc["rule_id"] | "0";
            String agt = doc["agent"] | "unknown";
            String cat = doc["category"] | "system";
            String dsc = doc["desc"] | "Wazuh Alert";
            unsigned long alertTs = doc["timestamp"] | 0UL;

            bool isStaleOnBoot = (firstBridgeSync && srvTime > alertTs && (srvTime - alertTs) > 120);

            if (lvl >= 12 && !ackedOnBridge) {
              if (isStaleOnBoot) {
                Serial.printf("[POLL] Stary alert przy starcie [ID: %lu, wiek %lus] - pominieto syrene.\n",
                  id, (srvTime - alertTs));
                registerAlert(lvl, rId, agt, cat, dsc, false);
                pendingRedraw = true;
              } else {
                registerAlert(lvl, rId, agt, cat, dsc, true);
                Serial.printf("[POLL] Nowy alert z mostka Wazuh [ID: %lu]: Level %d, Reguła: %s, Agent: %s, Kategoria: %s (Powtórzenie: %d)\n",
                  id, lvl, rId.c_str(), agt.c_str(), cat.c_str(), alertRepeatCount);

                if (alertRepeatCount == 1) {
                  currentMood = ANGRY;
                  pendingRedraw = true;
                  pendingSound = PS_CRITICAL;
                } else {
                  pendingRedraw = true;
                }
              }
            }
          }
          firstBridgeSync = false;

          // Jesli serwer utrzymal long-poll (>=1s) albo zaszla zmiana stanu, otworz od razu kolejne oczekiwanie;
          // jesli starsza wersja mostka odpisala natychmiast bez zmian, odczekaj 1.6s zeby nie zaspamowac.
          if (waitSec == 0 || elapsed >= 1000 || stateChanged) {
            nextDelayMs = 150;
          } else {
            nextDelayMs = 1600;
          }
        } else {
          lastBridgeHttpCode = -2;
          consecutiveNetErrors++;
          nextDelayMs = 2000;
        }
      } else {
        lastBridgeHttpCode = code;
        consecutiveNetErrors++;
        Serial.printf("[POLL] Blad mostka HTTP %d (%lums, proba %d)\n", code, elapsed, consecutiveNetErrors);
        nextDelayMs = 2000;
      }
      http.end();

      // Samonaprawa cichego zawieszenia warstwy sieciowej Wi-Fi EAP mimo statusu WL_CONNECTED:
      if (consecutiveNetErrors >= 6 && WiFi.status() == WL_CONNECTED) {
        consecutiveNetErrors = 0;
        String savedSSID = prefs.getString("ssid", "");
        String eapUser = prefs.getString("eap_user", "");
        String eapPass = prefs.getString("eap_pass", "");
        String savedPass = prefs.getString("pass", "");
        if (eapPass.length() == 0 && savedPass.length() > 0) eapPass = savedPass;
        if (savedSSID.length() > 0) {
          Serial.println("[WIFI] Ciche zawieszenie ruchu IP (6 bledow HTTP) - odswiezam sesje Wi-Fi...");
          if (eapUser.length() > 0) connectEnterprise(savedSSID, eapUser, eapPass, false);
          else connectStandard(savedSSID, savedPass, false);
          forceImmediatePoll = true;
          nextDelayMs = 300;
        }
      }
    }
    vTaskDelay(pdMS_TO_TICKS(nextDelayMs));
  }
}

// ============================================================================
// SETUP & KOMENDY SERIAL
// ============================================================================

void setup() {
  Serial.begin(115200);
  Serial.setTxTimeoutMs(0);
  delay(400);
  Serial.println("\n\n========================================");
  Serial.println("  GZEEK ESP32-C3 Cyber-Straznik Wazuh   ");
  Serial.println("  Ekran: 128x64 Yellow-Blue OLED        ");
  Serial.println("  Audio: ES8311 Codec + I2S Stereo DAC  ");
  Serial.println("========================================");

  pinMode(BUTTON_PIN, INPUT_PULLUP);
  WiFi.onEvent(onWiFiEvent);

  i2cMutex = xSemaphoreCreateRecursiveMutex();
  stateMutex = xSemaphoreCreateMutex();

  esp_reset_reason_t rr = esp_reset_reason();
  const char* rrStr = (rr == ESP_RST_POWERON) ? "POWERON" :
                      (rr == ESP_RST_SW) ? "SW" :
                      (rr == ESP_RST_PANIC) ? "PANIC" :
                      (rr == ESP_RST_INT_WDT) ? "INT_WDT" :
                      (rr == ESP_RST_TASK_WDT) ? "TASK_WDT" :
                      (rr == ESP_RST_WDT) ? "WDT" :
                      (rr == ESP_RST_BROWNOUT) ? "BROWNOUT" : "OTHER";
  addDiagLog("BOOT reset=" + String(rrStr) + " (" + String((int)rr) + ")");
  Serial.printf("[BOOT] Reset reason: %s (%d)\n", rrStr, (int)rr);

  prefs.begin("wazuh-cfg", false);

  int savedVol = prefs.getInt("volume", 20); // Domyślnie 20% głośności
  setVolumePercent(savedVol, false);
  isMuted = prefs.getBool("muted", false);
  debugMode = prefs.getBool("debug", false);
  todayAlertCount = prefs.getInt("today_cnt", 0);
  lastSavedDateStr = prefs.getString("today_date", "");

  initOLED();
  initAudio();
  dumpAudioDiagnostics();

  if (digitalRead(BUTTON_PIN) == LOW) {
    Serial.println("[BOOT] Przycisk wciśnięty przy starcie - czyszczenie NVS WiFi");
    showStatusText("RESET WIFI...", "PORTAL AP", "192.168.4.1");
    prefs.remove("ssid");
    prefs.remove("pass");
    prefs.remove("eap_user");
    prefs.remove("eap_pass");
    delay(1200);
  }

  String savedSSID = prefs.getString("ssid", "");
  String savedPass = prefs.getString("pass", "");
  String eapUser = prefs.getString("eap_user", "");
  String eapPass = prefs.getString("eap_pass", "");
  String savedToken = prefs.getString("token", DEFAULT_API_TOKEN);
  savedToken.toCharArray(apiToken, sizeof(apiToken));

  Serial.printf("[CONFIG] Token: %s (dlugosc %u)\n", strlen(apiToken) ? "ustawiony" : "BRAK", (unsigned)strlen(apiToken));
  Serial.printf("[CONFIG] Zapisane: SSID='%s', EAP User='%s', EAP Pass Len=%d, Pass Len=%d\n", 
    savedSSID.c_str(), eapUser.c_str(), eapPass.length(), savedPass.length());

  if (eapPass.length() == 0 && savedPass.length() > 0) {
    Serial.println("[CONFIG] eap_pass puste, uzywam 'pass' jako haslo EAP!");
    eapPass = savedPass;
  }

  bool connected = false;

  if (savedSSID.length() > 0) {
    if (eapUser.length() > 0) {
      connected = connectEnterprise(savedSSID, eapUser, eapPass);
    } else {
      connected = connectStandard(savedSSID, savedPass);
    }
    if (!connected) {
      Serial.println("[WIFI] Nie udało się połączyć przy starcie - auto-reconnect w tle aktywny.");
    }
  }

  if (!connected && savedSSID.length() == 0) {
    Serial.println("[WIFI] Otwieranie portalu AP GZeek-Wazuh-Setup...");
    showStatusText("SETUP WIFI:", "AP: GZeek-Wazuh-Setup", "IP: 192.168.4.1");

    WiFi.persistent(false);
    WiFi.setAutoReconnect(false);
    WiFi.mode(WIFI_AP_STA);
    delay(200);
    esp_wifi_sta_enterprise_disable();
    esp_eap_client_clear_identity();
    esp_eap_client_clear_username();
    esp_eap_client_clear_password();
    delay(100);

    WiFiManager wm;
    wm.setDebugOutput(true);
    wm.setAPCallback(configModeCallback);
    wm.setSaveConfigCallback(saveConfigCallback);
    wm.setSaveConnect(false);
    wm.setBreakAfterConfig(true);
    wm.setConfigPortalTimeout(180);
    wm.setConfigPortalBlocking(false);

    WiFiManagerParameter customEapUser("eap_user", "Login EAP (opcjonalnie WPA2-Enterprise)", eapUser.c_str(), 64);
    WiFiManagerParameter customEapPass("eap_pass", "Hasło EAP (opcjonalnie WPA2-Enterprise)", eapPass.c_str(), 64, "type='password'");
    WiFiManagerParameter customToken("token", "Wazuh X-Token", apiToken, 39);

    wm.addParameter(&customEapUser);
    wm.addParameter(&customEapPass);
    wm.addParameter(&customToken);

    wm.startConfigPortal("GZeek-Wazuh-Setup");
    unsigned long portalStart = millis();
    while (millis() - portalStart < 180000UL && !configPortalSaved) {
      wm.process();
      handleSerialCommands();
      if (prefs.getString("ssid", "").length() > 0) {
        Serial.println("[WIFI] Konfiguracja Wi-Fi podana przez USB - zamykam portal AP.");
        break;
      }
      delay(10);
    }
    if (!configPortalSaved) {
      wm.stopConfigPortal();
    }

    if (configPortalSaved) {
      String newSSID = wm.getWiFiSSID();
      String newPass = wm.getWiFiPass();
      String newEapUser = String(customEapUser.getValue());
      String newEapPass = String(customEapPass.getValue());
      String newToken = String(customToken.getValue());

      Serial.println("[CONFIG] Zapisywanie konfiguracji...");
      showStatusText("ZAPISANO DANE", newSSID.c_str(), "ŁĄCZENIE...");

      if (newToken.length() > 0) {
        strncpy(apiToken, newToken.c_str(), sizeof(apiToken));
        prefs.putString("token", newToken);
      }

      if (newSSID.length() > 0) {
        prefs.putString("ssid", newSSID);
        if (newPass.length() > 0) prefs.putString("pass", newPass);

        if (newEapUser.length() > 0) {
          prefs.putString("eap_user", newEapUser);
          if (newEapPass.length() > 0) prefs.putString("eap_pass", newEapPass);
          connected = connectEnterprise(newSSID, newEapUser, (newEapPass.length() > 0 ? newEapPass : eapPass));
        } else {
          prefs.remove("eap_user");
          prefs.remove("eap_pass");
          connected = connectStandard(newSSID, (newPass.length() > 0 ? newPass : savedPass));
        }
      }
    }
  }

  if (connected) {
    MDNS.begin(MDNS_HOST);
    String ipStr = WiFi.localIP().toString();
    Serial.printf("[WIFI] Połączono! IP: %s\n", ipStr.c_str());
    showStatusText("WAZUH READY", ipStr.c_str(), "wazuh-eyes.local");
    delay(1500);
  } else {
    Serial.println("[WIFI] Tryb offline - oczy aktywne");
    showStatusText("TRYB OFFLINE", "OCZY AKTYWNE", "PORTAL NA ŻĄDANIE");
    delay(1500);
  }

  // Web Dashboard & API Endpoints:
  server.on("/", HTTP_GET, handleRoot);
  server.on("/api/status", HTTP_GET, handleApiStatus);
  server.on("/api/history", HTTP_GET, handleApiHistory);
  server.on("/api/action", HTTP_POST, handleApiAction);
  server.on("/update", HTTP_POST, handleOtaDone, handleOtaUpload);
  server.on("/alert", HTTP_POST, handleWazuhAlert);
  server.on("/health", HTTP_GET, handleHealth);
  server.on("/api/debug", HTTP_GET, handleApiDebug);
  server.on("/beep", HTTP_GET, handleBeep);

  const char* headerKeys[] = {"X-Token"};
  server.collectHeaders(headerKeys, 1);
  server.begin();
  webServerStarted = true;
  Serial.println("[HTTP] Cyber Dashboard aktywny na http://" + WiFi.localIP().toString() + "/");

  wazuhServerIp = prefs.getString("wazuh_ip", "192.0.2.10");
  wazuhServerPort = prefs.getInt("wazuh_port", 8888);
  if (wazuhServerIp.length() == 0 || wazuhServerIp == "0.0.0.0") {
    wazuhServerIp = "192.0.2.10";
  }
  prefs.putString("wazuh_ip", wazuhServerIp);
  Serial.printf("[POLL] Serwer mostka Wazuh: http://%s:%d/alert\n", wazuhServerIp.c_str(), wazuhServerPort);

  xTaskCreate(pollWazuhTask, "wazuh_poll", 12288, NULL, 1, NULL);

  currentMood = NORMAL;
  nextActionTime = millis() + 2500;
  drawScreen();
}

void handleSerialCommands() {
  while (Serial.available()) {
    String cmd = Serial.readStringUntil('\n');
    cmd.trim();
    if (cmd.length() == 0) continue;
    Serial.println("[CMD] Odebrano: " + cmd);

    if (cmd.equalsIgnoreCase("beep")) {
      Serial.println("[CMD] Test dźwięku I2S (beep - r2d2)");
      isMuted = false;
      soundConfirm();
    } else if (cmd.equalsIgnoreCase("r2d2") || cmd.equalsIgnoreCase("starwars")) {
      Serial.println("[CMD] Test Star Wars: R2-D2 Happy Chirp!");
      isMuted = false;
      playR2D2Happy();
    } else if (cmd.equalsIgnoreCase("march")) {
      Serial.println("[CMD] Test Star Wars: Imperial March (Darth Vader)!");
      isMuted = false;
      playImperialMarch();
    } else if (cmd.equalsIgnoreCase("vader") || cmd.equalsIgnoreCase("breath") || cmd.equalsIgnoreCase("darth")) {
      Serial.println("[CMD] Darth Vader - Realistyczny oddech respiratora i Maska");
      isMuted = false;
      triggerVaderBreathing();
    } else if (cmd.equalsIgnoreCase("squint")) {
      Serial.println("[CMD] Test zmrużonych oczu (ACT_SQUINT)");
      currentAction = ACT_SQUINT;
      actionEndTime = millis() + 2200;
      drawScreen();
    } else if (cmd.startsWith("vol ")) {
      int v = cmd.substring(4).toInt();
      setVolumePercent(v, true);
    } else if (cmd.equalsIgnoreCase("audiodiag") || cmd.equalsIgnoreCase("diag")) {
      dumpAudioDiagnostics();
    } else if (cmd.equalsIgnoreCase("warning") || cmd.equalsIgnoreCase("alert")) {
      Serial.println("[CMD] Test Alert Warning (Level 10 - Firewall)");
      registerAlert(10, "100002", "srv-db-01", "firewall", "Firewall drop: Multiple connections rejected");
      currentMood = SURPRISED;
      drawScreen();
      soundWarning();
    } else if (cmd.equalsIgnoreCase("critical")) {
      Serial.println("[CMD] Test Alert Critical (Level 14 - Malware)");
      registerAlert(14, "100099", "srv-prod-01", "malware", "Rootkit / Trojan signature match in /bin");
      currentMood = ANGRY;
      drawScreen();
      soundCritical();
    } else if (cmd.equalsIgnoreCase("happy")) {
      Serial.println("[CMD] Test Happy Eyes (^ _ ^)");
      currentAction = ACT_HAPPY;
      actionEndTime = millis() + 2800;
      soundConfirm();
      drawScreen();
    } else if (cmd.equalsIgnoreCase("details")) {
      Serial.println("[CMD] Ekran detali alertu");
      currentMood = DETAILS_SCREEN;
      infoScreenEnd = millis() + 5000;
      soundConfirm();
      drawScreen();
    } else if (cmd.equalsIgnoreCase("clear") || cmd.equalsIgnoreCase("reset") || cmd.equalsIgnoreCase("defcon5") || cmd.equalsIgnoreCase("defcon")) {
      Serial.println("[CMD] Wyczyszczono licznik i skasowano DEFCON 2 -> powrót do DEFCON 5 (Spokój)");
      if (lockState()) {
        todayAlertCount = 0;
        recentAlertCount = 0;
        pendingSaveTodayCount = true;
        unlockState();
      }
      soundConfirm();
      drawScreen();
    } else if (cmd.equalsIgnoreCase("normal")) {
      Serial.println("[CMD] Powrót do NORMAL");
      currentMood = NORMAL;
      currentAction = ACT_CENTER;
      drawScreen();
    } else if (cmd.equalsIgnoreCase("reboot") || cmd.equalsIgnoreCase("restart")) {
      Serial.println("[CMD] Restart mikrokontrolera...");
      delay(200);
      ESP.restart();
    } else if (cmd.equalsIgnoreCase("mute")) {
      isMuted = !isMuted;
      prefs.putBool("muted", isMuted);
      Serial.printf("[CMD] Tryb MUTE -> %s\n", isMuted ? "WYCISZONY" : "AKTYWNY");
      if (isMuted) dacPowerDown();
      else { dacPowerUp(); soundConfirm(); }
      drawScreen();
    } else if (cmd.equalsIgnoreCase("unmute")) {
      isMuted = false;
      prefs.putBool("muted", false);
      Serial.println("[CMD] Tryb MUTE wyłączony (dźwięki aktywne)");
      dacPowerUp();
      soundConfirm();
      drawScreen();
    } else if (cmd.equalsIgnoreCase("sysinfo") || cmd.equalsIgnoreCase("sys")) {
      Serial.println("[CMD] Ekran stanu modulu i polaczenia (SYS_INFO_SCREEN)");
      currentMood = SYS_INFO_SCREEN;
      infoScreenEnd = millis() + 9000;
      soundConfirm();
      drawScreen();
    } else if (cmd.startsWith("server ")) {
      String arg = cmd.substring(7);
      arg.trim();
      int col = arg.indexOf(':');
      if (col > 0) {
        wazuhServerIp = arg.substring(0, col);
        wazuhServerPort = arg.substring(col + 1).toInt();
      } else {
        wazuhServerIp = arg;
        wazuhServerPort = 8888;
      }
      prefs.putString("wazuh_ip", wazuhServerIp);
      prefs.putInt("wazuh_port", wazuhServerPort);
      lastSeenAlertId = 0;
      lastBridgeSeq = -1;
      lastBridgeBootId = "";
      forceImmediatePoll = true;
      Serial.printf("[CMD] Zapisano serwer Wazuh Bridge: http://%s:%d/alert\n", wazuhServerIp.c_str(), wazuhServerPort);
    } else if (cmd.equalsIgnoreCase("status") || cmd.equalsIgnoreCase("ip")) {
      String savedPass = prefs.getString("pass", "");
      String ePass = prefs.getString("eap_pass", "");
      Serial.printf("[STATUS] WiFi: %s (status %d), SSID: '%s', IP: %s, RSSI: %d dBm (PassLen: %d, EapPassLen: %d)\n",
        (WiFi.status() == WL_CONNECTED ? "POLACZONO" : "ROZLACZONO"),
        WiFi.status(), (WiFi.SSID().length() > 0 ? WiFi.SSID().c_str() : "-"), WiFi.localIP().toString().c_str(), WiFi.RSSI(),
        savedPass.length(), ePass.length());
      Serial.printf("[STATUS] Mostek Wazuh: http://%s:%d/alert | Stan: %s (HTTP %d, seq %ld, Alert ID: %lu)\n",
        (wazuhServerIp.length() > 0 ? wazuhServerIp.c_str() : "BRAK (uzyj: server <IP>)"),
        wazuhServerPort, (isBridgeHealthy() ? "OK" : "ERR"), lastBridgeHttpCode, lastBridgeSeq, lastSeenAlertId);
      String catSnap = "system";
      if (lockState()) { catSnap = lastCategory; unlockState(); }
      Serial.printf("[STATUS] Alerty dzisiaj: %d | DEFCON: %d | Kategoria: %s\n",
        todayAlertCount, isDefconMode() ? 2 : 5, catSnap.c_str());
    } else if (cmd.startsWith("wifi ")) {
      int sp = cmd.indexOf(' ', 5);
      String newSSID = (sp > 0) ? cmd.substring(5, sp) : cmd.substring(5);
      String newPass = (sp > 0) ? cmd.substring(sp + 1) : "";
      newSSID.trim(); newPass.trim();
      Serial.printf("[CMD] Konfiguracja Wi-Fi PSK: SSID='%s'\n", newSSID.c_str());
      prefs.putString("ssid", newSSID);
      prefs.putString("pass", newPass);
      prefs.remove("eap_user");
      prefs.remove("eap_pass");
      abortWifiAttempt = true;
      unsigned long waitStop = millis();
      while (wifiAttemptInProgress && (millis() - waitStop < 2000)) delay(20);
      abortWifiAttempt = false;
      showStatusText("ŁĄCZENIE...", newSSID.substring(0, 18).c_str(), "STANDARD PSK");
      if (connectStandard(newSSID, newPass)) {
        MDNS.begin(MDNS_HOST);
        String ipStr = WiFi.localIP().toString();
        showStatusText("WAZUH READY", ipStr.c_str(), "wazuh-eyes.local");
        soundConfirm();
        delay(2000);
        currentMood = NORMAL;
      } else {
        showStatusText("BŁĄD POŁĄCZENIA", "SPRAWDŹ DANE", "");
        delay(2000);
      }
      drawScreen();
    } else if (cmd.startsWith("eap ")) {
      int s1 = cmd.indexOf(' ', 4);
      int s2 = (s1 > 0) ? cmd.indexOf(' ', s1 + 1) : -1;
      if (s1 > 0 && s2 > 0) {
        String newSSID = cmd.substring(4, s1);
        String newUser = cmd.substring(s1 + 1, s2);
        String newPass = cmd.substring(s2 + 1);
        newSSID.trim(); newUser.trim(); newPass.trim();
        Serial.printf("[CMD] Konfiguracja EAP: SSID='%s', User='%s'\n", newSSID.c_str(), newUser.c_str());
        prefs.putString("ssid", newSSID);
        prefs.putString("eap_user", newUser);
        prefs.putString("eap_pass", newPass);
        prefs.remove("pass");
        abortWifiAttempt = true;
        unsigned long waitStop = millis();
        while (wifiAttemptInProgress && (millis() - waitStop < 2000)) delay(20);
        abortWifiAttempt = false;
        showStatusText("ŁĄCZENIE...", newSSID.substring(0, 18).c_str(), "EAP ENTERPRISE");
        if (connectEnterprise(newSSID, newUser, newPass)) {
          MDNS.begin(MDNS_HOST);
          String ipStr = WiFi.localIP().toString();
          showStatusText("WAZUH READY", ipStr.c_str(), "wazuh-eyes.local");
          soundConfirm();
          delay(2000);
          currentMood = NORMAL;
        } else {
          showStatusText("BŁĄD EAP (6)", "SPRAWDŹ DOMENĘ", "");
          delay(2000);
        }
        drawScreen();
      } else {
        Serial.println("[CMD] Użycie: eap <SSID> <LOGIN> <HASŁO>");
      }
    } else if (cmd.equalsIgnoreCase("scan")) {
      Serial.println("[CMD] Skanowanie sieci Wi-Fi...");
      if (WiFi.status() != WL_CONNECTED && !wifiAttemptInProgress) {
        WiFi.setAutoReconnect(false);
        WiFi.mode(WIFI_STA);
        WiFi.disconnect(false);
        delay(150);
      }
      int n = WiFi.scanNetworks();
      Serial.printf("[SCAN] Znaleziono %d sieci:\n", n);
      for (int i = 0; i < n; i++) {
        Serial.printf("  %2d) %-24s | RSSI:%4d dBm | Ch:%2d | BSSID:%s | Enc:%d\n",
          i + 1, WiFi.SSID(i).c_str(), WiFi.RSSI(i), WiFi.channel(i),
          WiFi.BSSIDstr(i).c_str(), (int)WiFi.encryptionType(i));
      }
      WiFi.scanDelete();
    } else if (cmd.equalsIgnoreCase("debug on") || cmd.equalsIgnoreCase("debug 1")) {
      debugMode = true;
      prefs.putBool("debug", true);
      Serial.println("[CMD] Tryb DEBUG -> WLACZONY (zapisano w NVS)");
    } else if (cmd.equalsIgnoreCase("debug off") || cmd.equalsIgnoreCase("debug 0")) {
      debugMode = false;
      prefs.putBool("debug", false);
      Serial.println("[CMD] Tryb DEBUG -> WYLACZONY");
    } else if (cmd.equalsIgnoreCase("diaglog") || cmd.equalsIgnoreCase("debug")) {
      Serial.printf("[DIAGLOG] Debug=%s | WiFi=%d | L2=%d | Burst=%d | HTTP=%d | PollStackMin=%u | OstatniDrop=%s | Zdarzenia (%d):\n",
        debugMode ? "ON" : "OFF", (int)WiFi.status(), wifiL2Connected ? 1 : 0, eapDisconnectBurst, lastBridgeHttpCode, (unsigned int)pollMinStack, rtcLastDrop, diagLogCount);
      if (lockState()) {
        int start = (diagLogIdx - diagLogCount + MAX_DIAG_LOG) % MAX_DIAG_LOG;
        for (int i = 0; i < diagLogCount; i++) {
          Serial.println("  " + diagLog[(start + i) % MAX_DIAG_LOG]);
        }
        unlockState();
      }
    } else {
      Serial.println("[CMD] Dostępne: vader, squint, march, r2d2, vol <0-100>, beep, audiodiag, warning, critical, happy, details, sysinfo, debug on|off, diaglog, clear, normal, mute, unmute, status, scan, reboot, server <ip>, wifi <ssid> <haslo>, eap <ssid> <user> <pass>");
    }
  }
}

// ============================================================================
// PĘTLA GŁÓWNA (LOOP)
// ============================================================================

void loop() {
  server.handleClient();
  if (otaInProgress) {
    delay(2);
    return;
  }

  handleSerialCommands();
  unsigned long now = millis();

  // 0. Zdarzenia odroczone z wątku HTTP / mostka:
  if (pendingMdnsBegin) {
    pendingMdnsBegin = false;
    MDNS.begin(MDNS_HOST);
  }
  if (pendingAckBridge && !ackTaskRunning && WiFi.status() == WL_CONNECTED && wazuhServerIp.length() > 0) {
    pendingAckBridge = false;
    ackTaskRunning = true;
    if (xTaskCreate(sendAckTask, "wazuh_ack", 6144, NULL, 1, NULL) != pdPASS) {
      ackTaskRunning = false;
      pendingAckBridge = true;
    }
  }
  if (pendingSaveTodayCount) {
    pendingSaveTodayCount = false;
    int cntSnap = 0;
    String dateSnap = "";
    if (lockState()) {
      cntSnap = todayAlertCount;
      dateSnap = syncedDateStr;
      unlockState();
    }
    prefs.putInt("today_cnt", cntSnap);
    if (dateSnap.length() == 10 && lastSavedDateStr != dateSnap) {
      lastSavedDateStr = dateSnap;
      prefs.putString("today_date", lastSavedDateStr);
    }
  }
  if (pendingRedraw) {
    pendingRedraw = false;
    drawScreen();
  }
  if (pendingSound != PS_NONE) {
    PendingSoundType s = pendingSound;
    pendingSound = PS_NONE;
    if (s == PS_CONFIRM) soundConfirm();
    else if (s == PS_WARNING) soundWarning();
    else if (s == PS_CRITICAL) soundCritical();
    else if (s == PS_VADER) triggerVaderBreathing();

    if (abortAudioFlag) {
      abortAudioFlag = false;
      if (currentMood == ANGRY || currentMood == SURPRISED) {
        Serial.println("[BUTTON] Przerwano alarm i skwitowano alert");
        currentMood = NORMAL;
        currentAction = ACT_CENTER;
        if (lockState()) {
          unackedAlerts = 0;
          unlockState();
        }
        pendingAckBridge = true;
      }
      drawScreen();
    }
  }

  // 1. Obsługa przycisku BOOT (GPIO 9)
  bool btn = digitalRead(BUTTON_PIN);

  if (btn == LOW && lastBtnState == HIGH) {
    btnDownTime = now;
    longResetTriggered = false;
    sysInfoHoldTriggered = false;
  }

  // Średnie przytrzymanie (~1.5s - 4.9s) -> Menu stanu modułu, Wi-Fi i mostka
  if (btn == LOW && !longResetTriggered && !sysInfoHoldTriggered && (now - btnDownTime >= 1500)) {
    sysInfoHoldTriggered = true;
    clickCount = 0;
    Serial.println("[BUTTON] Przytrzymanie ~1.5s: Ekran stanu modulu i sieci");
    currentMood = SYS_INFO_SCREEN;
    infoScreenEnd = now + 9000;
    drawScreen();
  }

  // Długie przytrzymanie (>5s) -> Reset Wi-Fi
  if (btn == LOW && !longResetTriggered && (now - btnDownTime > 5000)) {
    longResetTriggered = true;
    sysInfoHoldTriggered = false;
    Serial.println("[BUTTON] Resetowanie ustawień WiFi...");
    showStatusText("RESET WIFI!", "URUCHAMIAM", "PORTAL AP...");
    soundCritical();
    prefs.remove("ssid");
    prefs.remove("pass");
    prefs.remove("eap_user");
    prefs.remove("eap_pass");
    WiFi.disconnect(true);
    delay(1000);
    ESP.restart();
  }

  if (btn == HIGH && lastBtnState == LOW && !longResetTriggered) {
    if (btnUsedToAbortAudio) {
      btnUsedToAbortAudio = false;
      clickCount = 0;
    } else if (sysInfoHoldTriggered) {
      sysInfoHoldTriggered = false;
      clickCount = 0;
      infoScreenEnd = now + 9000;
      abortAudioFlag = false;
      soundConfirm();
      drawScreen();
    } else if (now - btnDownTime > 50) {
      clickCount++;
      lastClickRelease = now;
    }
  }
  lastBtnState = btn;

  // Rozpoznawanie 1x, 2x, 3x, 4x kliknięć:
  if (clickCount > 0 && (now - lastClickRelease > 350)) {
    if (clickCount == 1) {
      if (currentMood == SURPRISED || currentMood == ANGRY) {
        Serial.println("[BUTTON] 1x klik: Skwitowano alert, powrót do NORMAL");
        currentMood = NORMAL;
        currentAction = ACT_CENTER;
        if (lockState()) {
          unackedAlerts = 0;
          unlockState();
        }
        pendingAckBridge = true;
        soundConfirm();
      } else if (currentMood == DETAILS_SCREEN || currentMood == SYS_INFO_SCREEN) {
        Serial.println("[BUTTON] 1x klik: Zamkniecie ekranu statusu -> NORMAL");
        currentMood = NORMAL;
        currentAction = ACT_CENTER;
      } else {
        Serial.println("[BUTTON] 1x klik: Darth Vader - Oddech respiratora i Maska Lorda Vadera");
        triggerVaderBreathing();
      }
      drawScreen();
    } else if (clickCount == 2) {
      isMuted = !isMuted;
      prefs.putBool("muted", isMuted);
      Serial.printf("[BUTTON] 2x klik: MUTE -> %s\n", isMuted ? "WYCISZONY" : "AKTYWNY");
      if (isMuted) {
        dacPowerDown();
      } else {
        dacPowerUp();
        soundConfirm();
      }
      drawScreen();
    } else if (clickCount == 3) {
      Serial.println("[BUTTON] 3x klik: Ekran szczegółów alertu");
      currentMood = DETAILS_SCREEN;
      infoScreenEnd = now + 5000;
      soundConfirm();
      drawScreen();
    } else if (clickCount >= 4) {
      Serial.println("[BUTTON] 4x klik: Zerowanie licznika alertów i skasowanie DEFCON 2");
      if (lockState()) {
        todayAlertCount = 0;
        recentAlertCount = 0;
        pendingSaveTodayCount = true;
        unlockState();
      }
      soundConfirm();
      drawScreen();
    }
    clickCount = 0;
  }

  // 2. Automatyczny powrót z alertu do trybu NORMAL po kilkunastu sekundach (14s)
  if ((currentMood == SURPRISED || currentMood == ANGRY) && (now - alertStartTime > ALERT_DURATION_MS)) {
    Serial.println("[ALERT] Upłynął czas alertu (14s) - automatyczny powrót do trybu NORMAL");
    currentMood = NORMAL;
    currentAction = ACT_CENTER;
    drawScreen();
  }

  // 3. Koniec ekranu szczegółów / stanu modułu
  if ((currentMood == DETAILS_SCREEN || currentMood == SYS_INFO_SCREEN) && now > infoScreenEnd) {
    currentMood = NORMAL;
    drawScreen();
  }

  // 4. Maszyna stanów animacji oczu w trybie NORMAL
  bool defcon = isDefconMode();
  bool night = isNightTime();
  if (night && defcon) night = false; // DEFCON 2 budzi strażnika!

  if (currentMood == NORMAL && !night) {
    if (currentAction == ACT_HAPPY) {
      if (now > actionEndTime) {
        currentAction = ACT_CENTER;
        nextActionTime = now + random(1000, 2200);
      }
    } else {
      if (now > nextActionTime) {
        // Jeśli DEFCON 2: oczy czujne, mrużą się, rozglądają w lewo/prawo
        if (defcon) {
          int d = random(0, 5);
          if (d == 0) currentAction = ACT_SQUINT;
          else if (d == 1) currentAction = ACT_LOOK_LEFT;
          else if (d == 2) currentAction = ACT_LOOK_RIGHT;
          else if (d == 3) currentAction = ACT_WIDE;
          else currentAction = ACT_DOUBLE_BLINK;
        } else {
          // Normalne czuwanie: bogaty zestaw gestów i żywych reakcji oczu
          int r = random(0, 100);
          if (r < 20) {
            currentAction = ACT_CENTER;
          } else if (r < 31) {
            currentAction = ACT_LOOK_LEFT;
          } else if (r < 42) {
            currentAction = ACT_LOOK_RIGHT;
          } else if (r < 49) {
            currentAction = ACT_LOOK_UP;
          } else if (r < 56) {
            currentAction = ACT_LOOK_DOWN;
          } else if (r < 63) {
            currentAction = ACT_LOOK_UP_LEFT;
          } else if (r < 70) {
            currentAction = ACT_LOOK_UP_RIGHT;
          } else if (r < 76) {
            currentAction = ACT_BLINK;
          } else if (r < 81) {
            currentAction = ACT_DOUBLE_BLINK;
          } else if (r < 85) {
            currentAction = (random(0, 2) == 0) ? ACT_WINK_LEFT : ACT_WINK_RIGHT;
          } else if (r < 88) {
            currentAction = ACT_CONFUSED; // Zabawny, ciekawski gest robota (3%)
          } else if (r < 98) {
            currentAction = ACT_SQUINT;   // Podejrzliwe, czujne zmrużenie oczu (10%)
          } else {
            currentAction = ACT_HAPPY;    // (^ _ ^) Radosne spojrzenie z iskierkami (2%)
          }
        }

        if (currentAction == ACT_BLINK) {
          actionEndTime = now + 130;
        } else if (currentAction == ACT_DOUBLE_BLINK) {
          actionEndTime = now + 340;
        } else if (currentAction == ACT_WINK_LEFT || currentAction == ACT_WINK_RIGHT) {
          actionEndTime = now + 420;
        } else if (currentAction == ACT_HAPPY) {
          actionEndTime = now + 2400;
        } else if (currentAction == ACT_CONFUSED) {
          actionEndTime = now + random(1400, 2600);
        } else if (currentAction == ACT_SQUINT) {
          actionEndTime = now + random(1500, 2300);
        } else {
          actionEndTime = now + (defcon ? random(900, 1800) : random(1400, 2900));
        }
        nextActionTime = actionEndTime;
      }

      if ((currentAction == ACT_BLINK || currentAction == ACT_DOUBLE_BLINK || currentAction == ACT_WINK_LEFT || currentAction == ACT_WINK_RIGHT) && now > actionEndTime) {
        currentAction = ACT_CENTER;
      }
    }
  }

  // 5. Płynne odświeżanie klatki ekranu (~28 FPS)
  static unsigned long lastFrameTime = 0;
  if (now - lastFrameTime > 35) {
    drawScreen();
    lastFrameTime = now;
  }
}

