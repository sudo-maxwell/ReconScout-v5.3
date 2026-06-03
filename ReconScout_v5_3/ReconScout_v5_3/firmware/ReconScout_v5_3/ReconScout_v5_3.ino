/*
  Recon Scout v5.3 with Open Wi-Fi Connection & Port Scan
  Passive ESP32-S3 Wi-Fi + BLE Field Logger with open Wi-Fi connection
  and common port scanning on gateway IP for connected open Wi-Fi networks.
*/

#include <WiFi.h>
#include <WebServer.h>
#include <HTTPClient.h>
#include <LittleFS.h>
#include <BLEDevice.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>

// ===== CHANGE THESE =====
const char* DEVICE_NAME = "ReconScout-V5_3_Open";
const char* HOME_SSID = "YOUR_WIFI_NAME";
const char* HOME_PASS = "YOUR_WIFI_PASSWORD";
const char* SERVER_URL = "http://YOUR_SERVER_IP:5000/upload";
const char* EVENT_URL = "http://YOUR_SERVER_IP:5000/event";
// ========================

const char* LOCAL_AP_SSID = "ReconScout-V5_3";
const char* LOCAL_AP_PASS = "reconscout";

const char* LOG_FILE = "/recon_v53.csv";
const char* EVENT_FILE = "/events_v53.txt";

const int BUTTON_PIN = 0;

const unsigned long WIFI_SCAN_INTERVAL = 30000;
const unsigned long BLE_SCAN_INTERVAL = 45000;
const unsigned long UPLOAD_INTERVAL = 120000;

const size_t MAX_LOG_SIZE = 500000;
const size_t MAX_EVENT_SIZE = 30000;

unsigned long lastWiFiScan = 0;
unsigned long lastBLEScan = 0;
unsigned long lastUploadTry = 0;

int totalWiFiLogged = 0;
int totalBLELogged = 0;
int openNetworksSeen = 0;
int wpa3Seen = 0;
int uploadSuccessCount = 0;
int uploadFailCount = 0;

BLEScan* bleScanner;
WebServer server(80);

const int targetPorts[] = {21, 22, 23, 80, 443, 8080};
const int totalPorts = sizeof(targetPorts) / sizeof(targetPorts[0]);

// Track scanned open networks by BSSID
#define MAX_SCANNED_NETWORKS 20
String scannedOpenNetworks[MAX_SCANNED_NETWORKS];
int scannedOpenCount = 0;

String lastPortScanIP = "";
String lastPortScanResults = "";

int lastOpenPorts[20];
int lastOpenPortCount = 0;

void createHeaderIfNeeded() {
  if (!LittleFS.exists(LOG_FILE)) {
    File f = LittleFS.open(LOG_FILE, "w");
    f.println("device,type,uptime_ms,name,address,rssi,channel,encryption,tag");
    f.close();
  }
}

String cleanCSV(String s) {
  s.replace("\"", "'");
  s.replace("\n", " ");
  s.replace("\r", " ");
  s.replace(",", " ");
  return s;
}

String encType(wifi_auth_mode_t type) {
  switch (type) {
    case WIFI_AUTH_OPEN: return "OPEN";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA";
    case WIFI_AUTH_WPA2_PSK: return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA/WPA2";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2_ENTERPRISE";
    case WIFI_AUTH_WPA3_PSK: return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2/WPA3";
    default: return "UNKNOWN";
  }
}

String classifyWiFi(String enc, int rssi) {
  if (enc == "OPEN") return "OPEN_NETWORK";
  if (enc == "WEP") return "WEAK_SECURITY";
  if (rssi > -45) return "STRONG_SIGNAL";
  return "NORMAL";
}

String classifyBLE(int rssi) {
  if (rssi > -45) return "CLOSE_BLE";
  return "NORMAL";
}

size_t getLogSize() {
  File f = LittleFS.open(LOG_FILE, "r");
  if (!f) return 0;
  size_t size = f.size();
  f.close();
  return size;
}

bool hasScannedOpenNetwork(String bssid) {
  for (int i = 0; i < scannedOpenCount; i++) {
    if (scannedOpenNetworks[i] == bssid) {
      return true;
    }
  }
  return false;
}

void markScannedOpenNetwork(String bssid) {
  if (scannedOpenCount < MAX_SCANNED_NETWORKS) {
    scannedOpenNetworks[scannedOpenCount++] = bssid;
  }
}

void scanWiFi() {
  Serial.println("[SCAN] Wi-Fi started...");

  int count = WiFi.scanNetworks(false, true);
  File f = LittleFS.open(LOG_FILE, "a");

  if (!f) {
    Serial.println("[ERROR] Could not open log file.");
    WiFi.scanDelete();
    return;
  }

  for (int i = 0; i < count; i++) {
    String enc = encType(WiFi.encryptionType(i));
    String tag = classifyWiFi(enc, WiFi.RSSI(i));

    if (enc == "OPEN") openNetworksSeen++;
    if (enc == "WPA3" || enc == "WPA2/WPA3") wpa3Seen++;

    f.print(DEVICE_NAME); f.print(",WIFI,");
    f.print(millis()); f.print(",\"");
    f.print(cleanCSV(WiFi.SSID(i))); f.print("\",");
    f.print(WiFi.BSSIDstr(i)); f.print(",");
    f.print(WiFi.RSSI(i)); f.print(",");
    f.print(WiFi.channel(i)); f.print(",");
    f.print(enc); f.print(",");
    f.println(tag);

    totalWiFiLogged++;
  }

  f.close();
  WiFi.scanDelete();

  Serial.print("[SCAN] Wi-Fi logged: ");
  Serial.println(count);
}

void scanBLE() {
  Serial.println("[SCAN] BLE started...");

  BLEScanResults* results = bleScanner->start(5, false);
  File f = LittleFS.open(LOG_FILE, "a");

  if (!f) {
    Serial.println("[ERROR] Could not open log file.");
    bleScanner->clearResults();
    return;
  }

  for (int i = 0; i < results->getCount(); i++) {
    BLEAdvertisedDevice d = results->getDevice(i);

    String name = d.haveName() ? String(d.getName().c_str()) : "UNKNOWN";
    String address = String(d.getAddress().toString().c_str());
    int rssi = d.getRSSI();
    String tag = classifyBLE(rssi);

    f.print(DEVICE_NAME); f.print(",BLE,");
    f.print(millis()); f.print(",\"");
    f.print(cleanCSV(name)); f.print("\",");
    f.print(address); f.print(",");
    f.print(rssi); f.print(",");
    f.print("N/A,BLE_ADV,");
    f.println(tag);

    totalBLELogged++;
  }

  f.close();
  bleScanner->clearResults();

  Serial.print("[SCAN] BLE logged: ");
  Serial.println(results->getCount());
}

void scanTargetPorts(IPAddress ip) {
  Serial.print("Scanning common ports on: ");
  Serial.println(ip);

  lastPortScanIP = ip.toString();
  lastPortScanResults = "";
  lastOpenPortCount = 0;

  File f = LittleFS.open(LOG_FILE, "a");
  if (!f) {
    Serial.println("[ERROR] Could not open log file for ports.");
    return;
  }

  for (int i = 0; i < totalPorts; i++) {
    int port = targetPorts[i];
    WiFiClient client;

    bool openPort = client.connect(ip, port, 500);

    if (openPort) {
      Serial.print(" -> Port ");
      Serial.print(port);
      Serial.println(" is OPEN");

      bool alreadyLogged = false;
      for (int j = 0; j < lastOpenPortCount; j++) {
        if (lastOpenPorts[j] == port) {
          alreadyLogged = true;
          break;
        }
      }
      if (!alreadyLogged) {
        if (lastPortScanResults.length() > 0) lastPortScanResults += ", ";
        lastPortScanResults += String(port);
        lastOpenPorts[lastOpenPortCount++] = port;

        f.print(DEVICE_NAME); f.print(",PORT_SCAN,");
        f.print(millis()); f.print(",");
        f.print(ip.toString()); f.print(",Port "); f.print(port);
        f.println(",N/A,N/A,OPEN,");
      }
      client.stop();
    } else {
      Serial.print(" -> Port ");
      Serial.print(port);
      Serial.println(" is closed/filtered");
    }
  }
  f.close();
  Serial.println("Port scan complete.");
}

bool tryConnectAndScanOpenWiFi() {
  Serial.println("[OPENNET] Scanning for open Wi-Fi networks to connect...");

  int networkCount = WiFi.scanNetworks(false, true);
  if (networkCount == 0) {
    Serial.println("[OPENNET] No networks found.");
    return false;
  }

  for (int i = 0; i < networkCount; ++i) {
    if (WiFi.encryptionType(i) == WIFI_AUTH_OPEN) {
      String bssid = WiFi.BSSIDstr(i);
      if (hasScannedOpenNetwork(bssid)) {
        Serial.print("[OPENNET] Already scanned open network BSSID: ");
        Serial.println(bssid);
        continue;
      }

      String ssid = WiFi.SSID(i);
      Serial.print("[OPENNET] Attempting connection to open network: ");
      Serial.println(ssid);

      WiFi.disconnect(true);
      delay(200);

      WiFi.begin(ssid.c_str(), NULL);

      unsigned long start = millis();
      while (WiFi.status() != WL_CONNECTED && millis() - start < 10000) {
        delay(500);
        Serial.print(".");
      }
      Serial.println();

      if (WiFi.status() == WL_CONNECTED) {
        Serial.println("[OPENNET] Connected!");
        IPAddress gateway = WiFi.gatewayIP();
        scanTargetPorts(gateway);
        markScannedOpenNetwork(bssid);

        WiFi.disconnect(true);
        delay(1000);
        return true;
      } else {
        Serial.println("[OPENNET] Failed to connect.");
      }
    }
  }
  WiFi.scanDelete();
  return false;
}

void tryUploadHome() {
  Serial.println("[UPLOAD] Trying home Wi-Fi...");

  WiFi.begin(HOME_SSID, HOME_PASS);

  unsigned long start = millis();

  while (WiFi.status() != WL_CONNECTED && millis() - start < 10000) {
    delay(500);
    Serial.print(".");
  }

  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("[UPLOAD] Connected. IP: ");
    Serial.println(WiFi.localIP());
    uploadLogs();
  } else {
    uploadFailCount++;
    Serial.println("[UPLOAD] Home Wi-Fi unavailable.");
  }

  WiFi.disconnect(false);
}

void uploadLogs() {
  if (!LittleFS.exists(LOG_FILE)) {
    Serial.println("[UPLOAD] No log file.");
    return;
  }

  File f = LittleFS.open(LOG_FILE, "r");
  if (!f) {
    Serial.println("[UPLOAD] Could not read log file.");
    return;
  }

  String payload = f.readString();
  f.close();

  if (payload.length() < 100) {
    Serial.println("[UPLOAD] Not enough data to upload.");
    return;
  }

  HTTPClient http;
  http.begin(SERVER_URL);
  http.addHeader("Content-Type", "text/csv");
  http.addHeader("X-Device-Name", DEVICE_NAME);

  int code = http.POST(payload);

  Serial.print("[UPLOAD] Server response: ");
  Serial.println(code);

  if (code == 200) {
    LittleFS.remove(LOG_FILE);
    createHeaderIfNeeded();
    uploadSuccessCount++;
    Serial.println("[UPLOAD] Success. Local log cleared.");
  } else {
    uploadFailCount++;
    Serial.println("[UPLOAD] Failed. Local log kept.");
  }

  http.end();
}

void protectLogSize() {
  if (getLogSize() > MAX_LOG_SIZE) {
    Serial.println("[WARN] Log too large. Resetting local log.");
    LittleFS.remove(LOG_FILE);
    createHeaderIfNeeded();
  }
}

void setup() {
  Serial.begin(115200);
  delay(3000);

  pinMode(BUTTON_PIN, INPUT_PULLUP);

  if (!LittleFS.begin(true)) {
    Serial.println("[ERROR] LittleFS mount failed.");
    return;
  }

  createHeaderIfNeeded();

  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(LOCAL_AP_SSID, LOCAL_AP_PASS);

  server.on("/", handleStatusPage);
  server.on("/download", handleDownload);
  server.on("/force-upload", handleForceUpload);
  server.on("/clear-local", handleClearLocal);
  server.begin();

  BLEDevice::init(DEVICE_NAME);
  bleScanner = BLEDevice::getScan();
  bleScanner->setActiveScan(false);
  bleScanner->setInterval(100);
  bleScanner->setWindow(99);
}

void loop() {
  server.handleClient();

  unsigned long now = millis();

  if (now - lastWiFiScan >= WIFI_SCAN_INTERVAL) {
    lastWiFiScan = now;
    scanWiFi();

    bool connected = tryConnectAndScanOpenWiFi();
    if (connected) {
      lastBLEScan = now;
      lastUploadTry = now;
    }
  }

  if (now - lastBLEScan >= BLE_SCAN_INTERVAL) {
    lastBLEScan = now;
    scanBLE();
  }

  if (now - lastUploadTry >= UPLOAD_INTERVAL || digitalRead(BUTTON_PIN) == LOW) {
    lastUploadTry = now;
    tryUploadHome();
    delay(1000);
  }

  protectLogSize();
}

void handleStatusPage() {
  String html = "";
  html += "<html><head><title>Recon Scout v5.3</title>";
  html += "<meta name='viewport' content='width=device-width, initial-scale=1'>";
  html += "<style>";
  html += "body{font-family:Arial;background:#090909;color:#eee;padding:20px}";
  html += "h1{color:#00ff99}.card{background:#171717;padding:15px;border-radius:12px;margin:12px 0;border:1px solid #333}";
  html += "a{color:#00ff99}";
  html += "</style></head><body>";
  html += "<h1>Recon Scout v5.3</h1>";
  html += "<div class='card'>";
  html += "<p>Status: Running</p>";
  html += "<p>Device: " + String(DEVICE_NAME) + "</p>";
  html += "<p>Wi-Fi records this boot: " + String(totalWiFiLogged) + "</p>";
  html += "<p>BLE records this boot: " + String(totalBLELogged) + "</p>";
  html += "<p>Open networks seen this boot: " + String(openNetworksSeen) + "</p>";
  html += "<p>WPA3 networks seen this boot: " + String(wpa3Seen) + "</p>";
  html += "<p>Upload success count: " + String(uploadSuccessCount) + "</p>";
  html += "<p>Upload fail count: " + String(uploadFailCount) + "</p>";
  html += "<p>Local log size: " + String(getLogSize()) + " bytes</p>";
  html += "</div>";
  html += "<div class='card'>";
  html += "<h2>Last Port Scan</h2>";
  if (lastPortScanIP.length() > 0) {
    html += "<p>Scanned IP: " + lastPortScanIP + "</p>";
    html += "<p>Open ports: " + (lastPortScanResults.length() > 0 ? lastPortScanResults : "None") + "</p>";
  } else {
    html += "<p>No port scan performed yet.</p>";
  }
  html += "</div>";
  html += "<div class='card'>";
  html += "<p><a href='/download'>Download local CSV</a></p>";
  html += "<p><a href='/force-upload'>Force upload</a></p>";
  html += "<p><a href='/clear-local'>Clear local ESP32 log</a></p>";
  html += "</div>";
  html += "</body></html>";

  server.send(200, "text/html", html);
}

void handleDownload() {
  if (!LittleFS.exists(LOG_FILE)) {
    server.send(404, "text/plain", "No log file");
    return;
  }

  File f = LittleFS.open(LOG_FILE, "r");
  server.streamFile(f, "text/csv");
  f.close();
}

void handleForceUpload() {
  tryUploadHome();
  server.send(200, "text/plain", "Upload attempted. Check serial monitor and dashboard.");
}

void handleClearLocal() {
  LittleFS.remove(LOG_FILE);
  createHeaderIfNeeded();
  server.send(200, "text/plain", "Local log cleared.");
}
