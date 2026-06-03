# Recon Scout v5.3

Recon Scout v5.3 is a passive ESP32-S3 Wi-Fi/BLE field logger with a cleaner mobile-friendly Flask dashboard.

## What's new in v5.3

- Cleaner mobile-friendly dashboard
- Separate pages: Dashboard, Wi-Fi, Open Networks, Bluetooth, Logs, Analytics, Health
- Duplicate-free inventory view
- Better First Seen / Last Seen formatting
- Local ESP32 activity log at `192.168.4.1/logs`
- Flask dashboard activity logs at `/logs`
- Storage percentage bar on the ESP32 local page
- Better Bluetooth naming
- Basic vendor guessing
- Interesting findings panel
- Health page
- CSV export

## What it does

- Passively logs Wi-Fi metadata
- Passively logs BLE advertisement metadata
- Stores logs in ESP32 internal flash using LittleFS
- Auto-uploads to the Flask dashboard
- Shows clean inventory and activity logs

## What it does not do

- No deauth
- No handshake capture
- No credential capture
- No packet injection
- No random open-network connection
- No unauthorized port scanning

Use only where authorized.

## Hardware

- ESP32-S3 N16R8
- USB battery pack

## Arduino settings

```text
Board: ESP32S3 Dev Module
USB CDC On Boot: Enabled
Flash Size: 16MB
PSRAM: OPI PSRAM
Upload Speed: 921600
```

## Firmware setup

Open:

```text
firmware/ReconScout_v5_3/ReconScout_v5_3.ino
```

Change:

```cpp
const char* HOME_SSID = "YOUR_WIFI_NAME";
const char* HOME_PASS = "YOUR_WIFI_PASSWORD";
const char* SERVER_URL = "http://YOUR_SERVER_IP:5000/upload";
const char* EVENT_URL = "http://YOUR_SERVER_IP:5000/event";
```

Upload to ESP32-S3.

## Server setup

```bash
cd server
chmod +x install.sh run.sh
./install.sh
./run.sh
```

Open:

```text
http://YOUR_SERVER_IP:5000
```

## Local ESP32 page

Connect to:

```text
SSID: ReconScout-V5_3
Password: reconscout
```

Open:

```text
http://192.168.4.1
```

Local logs:

```text
http://192.168.4.1/logs
```
