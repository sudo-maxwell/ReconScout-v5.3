from flask import Flask, request, render_template_string, redirect, send_file, jsonify
from datetime import datetime
import os, csv, glob, json, io

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

def safe_text(value):
    return str(value or "").strip()

def pretty_upload_time(value):
    raw = safe_text(value)
    parts = raw.split("_")
    if len(parts) >= 3:
        date = parts[-2]
        time = parts[-1]
        try:
            dt = datetime.strptime(date + time, "%Y%m%d%H%M%S")
            return dt.strftime("%b %d, %Y %I:%M:%S %p")
        except Exception:
            return raw
    return raw

def guess_vendor(address, name=""):
    name_l = safe_text(name).lower()
    addr = safe_text(address).lower()

    if "airpods" in name_l:
        return "Apple AirPods"
    if any(x in name_l for x in ["iphone", "ipad", "apple"]):
        return "Apple"
    if any(x in name_l for x in ["galaxy", "samsung"]):
        return "Samsung"
    if "fitbit" in name_l:
        return "Fitbit"
    if "tile" in name_l:
        return "Tile"
    if "roku" in name_l:
        return "Roku"
    if any(x in name_l for x in ["echo", "alexa"]):
        return "Amazon"
    if any(x in name_l for x in ["nest", "google"]):
        return "Google/Nest"
    if "printer" in name_l:
        return "Printer"

    prefix_map = {
        "04:52:c7": "Apple", "10:40:f3": "Apple", "18:34:51": "Apple",
        "24:a0:74": "Apple", "28:cf:e9": "Apple", "3c:2e:f9": "Apple",
        "40:30:04": "Apple", "58:55:ca": "Apple", "60:f8:1d": "Apple",
        "70:3e:ac": "Apple", "88:66:5a": "Apple", "98:01:a7": "Apple",
        "ac:bc:32": "Apple", "d8:30:62": "Apple",
        "08:37:3d": "Samsung", "10:30:47": "Samsung", "40:0e:85": "Samsung",
        "50:32:37": "Samsung", "68:eb:c5": "Samsung", "90:18:7c": "Samsung",
    }
    return prefix_map.get(addr[:8], "Unknown")

@app.route("/upload", methods=["POST"])
def upload():
    device = request.headers.get("X-Device-Name", "UnknownDevice")
    safe_device = "".join(c for c in device if c.isalnum() or c in "-_")
    filename = f"{safe_device}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    path = os.path.join(UPLOAD_DIR, filename)

    data = request.data.decode("utf-8", errors="ignore")
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)

    print(f"[UPLOAD] Saved {path}")
    return "OK", 200

def load_rows():
    rows = []
    for file in glob.glob(os.path.join(UPLOAD_DIR, "*.csv")):
        upload_raw = os.path.basename(file).replace(".csv", "")
        upload_display = pretty_upload_time(upload_raw)
        with open(file, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                row["upload_time"] = upload_raw
                row["upload_display"] = upload_display
                row["source_file"] = os.path.basename(file)
                rows.append(row)
    return rows

def build_inventory(rows):
    items = {}
    port_scans = {}

    for r in rows:
        r_type = safe_text(r.get("type")) or "UNKNOWN"
        address = safe_text(r.get("address")) or "UNKNOWN"

        if r_type == "PORT_SCAN":
            ip = safe_text(r.get("name"))  # IP in 'name'
            port_desc = safe_text(r.get("address"))  # Port info e.g., "Port 22"
            if ip not in port_scans:
                port_scans[ip] = set()
            if port_desc.startswith("Port "):
                try:
                    port_num = int(port_desc.split(" ")[1])
                    port_scans[ip].add(port_num)
                except:
                    pass
            continue

        try:
            rssi = int(r.get("rssi", "-999"))
        except Exception:
            rssi = -999

        key = f"{r_type}-{address}"

        name = safe_text(r.get("name"))
        vendor = guess_vendor(address, name)
        upload_raw = safe_text(r.get("upload_time"))
        upload_display = safe_text(r.get("upload_display"))

        if key not in items:
            items[key] = {
                "type": r_type,
                "name": name,
                "vendor": vendor,
                "address": address,
                "best_rssi": rssi,
                "channel": safe_text(r.get("channel")),
                "encryption": safe_text(r.get("encryption")),
                "tag": safe_text(r.get("tag")),
                "first_seen_raw": upload_raw,
                "last_seen_raw": upload_raw,
                "first_seen": upload_display,
                "last_seen": upload_display,
                "sightings": 1,
                "source_file": safe_text(r.get("source_file")),
            }
        else:
            item = items[key]
            item["sightings"] += 1
            item["last_seen_raw"] = upload_raw
            item["last_seen"] = upload_display

            if rssi > item["best_rssi"]:
                item["best_rssi"] = rssi
                item["channel"] = safe_text(r.get("channel"))
                item["encryption"] = safe_text(r.get("encryption"))
                item["tag"] = safe_text(r.get("tag"))
                item["source_file"] = safe_text(r.get("source_file"))

    return list(items.values()), port_scans

def get_stats(data, rows):
    wifi = [x for x in data if x["type"] == "WIFI"]
    ble = [x for x in data if x["type"] == "BLE"]
    open_networks = [x for x in wifi if x["encryption"] == "OPEN"]
    wpa3 = [x for x in wifi if "WPA3" in x["encryption"]]
    weak = [x for x in wifi if x["tag"] == "WEAK_SECURITY"]

    channel_counts = {}
    encryption_counts = {}
    tag_counts = {}

    for x in wifi:
        channel = x.get("channel") or "UNKNOWN"
        encryption = x.get("encryption") or "UNKNOWN"
        channel_counts[channel] = channel_counts.get(channel, 0) + 1
        encryption_counts[encryption] = encryption_counts.get(encryption, 0) + 1

    for x in data:
        tag = x.get("tag") or "UNKNOWN"
        tag_counts[tag] = tag_counts.get(tag, 0) + 1

    return {
        "total_raw": len(rows),
        "total_unique": len(data),
        "wifi": len(wifi),
        "ble": len(ble),
        "open": len(open_networks),
        "wpa3": len(wpa3),
        "weak": len(weak),
        "channels": channel_counts,
        "encryption": encryption_counts,
        "tags": tag_counts
    }

@app.route("/")
def dashboard():
    rows = load_rows()
    data, port_scans = build_inventory(rows)
    stats = get_stats(data, rows)

    data_sorted = sorted(data, key=lambda x: x["sightings"], reverse=True)

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
<title>Recon Scout Dashboard</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
  /* Your CSS styles here */
  /* For brevity, no changes needed from previous CSS */
</style>
</head>
<body>
<header>
  <h1>Recon Scout Dashboard</h1>
</header>
<div>
  <h3>Total Raw Records: {{ stats.total_raw }}</h3>
  <h3>Total Unique: {{ stats.total_unique }}</h3>
  <h3>Wi-Fi Count: {{ stats.wifi }}</h3>
  <h3>BLE Count: {{ stats.ble }}</h3>
  <h3>Open Networks: {{ stats.open }}</h3>
  <h3>WPA3 Networks: {{ stats.wpa3 }}</h3>
  <h3>Weak Networks: {{ stats.weak }}</h3>
</div>
<div>
  <h2>Port Scan Results</h2>
  {% if port_scans %}
  <ul>
    {% for ip, ports in port_scans.items() %}
    <li><strong>{{ ip }}</strong>: Open Ports - {{ ports | list | sort | join(", ") }}</li>
    {% endfor %}
  </ul>
  {% else %}
  <p>No port scan data available.</p>
  {% endif %}
</div>
<!-- Add device tables, filters, charts, etc. as needed -->
</body>
</html>
    """, stats=stats, data=json.dumps(data_sorted), port_scans=port_scans)

@app.route("/upload", methods=["POST"])
def upload():
    device = request.headers.get("X-Device-Name", "UnknownDevice")
    safe_device = "".join(c for c in device if c.isalnum() or c in "-_")
    filename = f"{safe_device}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    path = os.path.join(UPLOAD_DIR, filename)

    data = request.data.decode("utf-8", errors="ignore")
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)

    print(f"[UPLOAD] Saved {path}")
    return "OK", 200

@app.route("/download")
def download():
    files = glob.glob(os.path.join(UPLOAD_DIR, "*.csv"))
    if not files:
        return "No data found", 404
    latest = max(files, key=os.path.getctime)
    return send_file(latest, as_attachment=True)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
