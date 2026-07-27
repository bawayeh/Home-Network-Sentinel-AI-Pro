# 🛡️ AI-SHIELD
### AI-Powered Home Network Security & Threat Detection

AI-SHIELD is a professional defensive network monitoring platform that helps identify devices connected to a home or small office network, analyze their behavior, and detect potential security risks using rule-based analysis and local AI.

> ⚠️ AI-SHIELD is designed for defensive security only.
> It does **NOT** exploit vulnerabilities, brute-force passwords, or access device contents.

---

## ✨ Features

### 🔍 Network Discovery
- Discover devices connected to your local network
- Automatic host identification
- MAC Address detection
- Hostname resolution
- Vendor identification (planned)

### 🤖 AI Risk Analysis
- AI-powered anomaly detection
- Device behavior analysis
- Risk score (0–100)
- Confidence score
- Explainable AI decisions

### 📷 Camera Detection
Detect possible:

- IP Cameras
- DVR
- NVR
- ONVIF Devices
- RTSP Devices

using:

- Service fingerprinting
- Open ports
- Banner analysis
- Device signatures

### 📊 Security Dashboard

- Modern web interface
- Live scan status
- Device history
- Trusted device management
- CSV report export

### 📈 Baseline Learning

AI-SHIELD remembers previous scans and detects:

- New devices
- New open ports
- Configuration changes
- Unusual behavior

---

# Screenshots

> Screenshots will be added soon.

---

# Architecture

```
                +----------------------+
                |    Web Dashboard     |
                +----------+-----------+
                           |
                           |
               +-----------v-----------+
               |     AI Engine         |
               +-----------+-----------+
                           |
       +-------------------+-------------------+
       |                   |                   |
       |                   |                   |
+------v------+    +--------v-------+   +------v------+
| Nmap Engine |    | Rule Engine    |   | ML Detector |
+-------------+    +----------------+   +-------------+
        |
        |
+-------v--------+
| Local Network  |
+----------------+
```

---

# Technologies

- Python 3.11+
- Flask
- SQLite
- Scikit-Learn
- Nmap
- HTML5
- CSS3

---

# Installation

## Windows

Install Python

https://www.python.org

Install Nmap

https://nmap.org/download.html

Clone repository

```bash
git clone https://github.com/bawayeh/AI-SHIELD.git
```

Go to project

```bash
cd AI-SHIELD
```

Create virtual environment

```bash
python -m venv .venv
```

Activate

```bash
.venv\Scripts\activate
```

Install dependencies

```bash
pip install -r requirements.txt
```

Run

```bash
python app.py
```

Open

```
http://127.0.0.1:8765
```

---

# Project Structure

```
AI-SHIELD
│
├── ai/
│   ├── anomaly_detector.py
│   ├── classifier.py
│   ├── risk_engine.py
│   └── baseline.py
│
├── scanner/
│   ├── nmap.py
│   ├── mdns.py
│   ├── fingerprints.py
│   └── arp.py
│
├── web/
│
├── static/
│
├── templates/
│
├── reports/
│
├── database/
│
├── tests/
│
├── plugins/
│
├── docs/
│
├── app.py
├── requirements.txt
├── SECURITY.md
└── README.md
```

---

# AI Detection Engine

AI-SHIELD combines:

- Rule-Based Analysis
- Isolation Forest
- Historical Baseline
- Service Fingerprinting
- Risk Scoring
- Explainable Decisions

No data is uploaded to cloud services.

Everything runs locally.

---

# Security

AI-SHIELD:

✅ Does

- Discover devices
- Detect suspicious services
- Analyze behavior
- Generate reports
- Identify possible IP cameras

❌ Does NOT

- Exploit devices
- Crack passwords
- Capture traffic
- Access cameras
- Perform offensive penetration testing

---

# Roadmap

## Version 1.0

- Device Discovery
- AI Detection
- Dashboard
- CSV Export

## Version 1.5

- mDNS Discovery
- UPnP Detection
- Vendor Database
- Device Icons

## Version 2.0

- Docker Support
- REST API
- PDF Reports
- Multi-user Authentication
- Notifications
- Mobile Dashboard

## Version 3.0

- Deep Learning Detection
- Threat Intelligence
- Plugin Marketplace
- SIEM Integration

---

# Contributing

Contributions are welcome.

Please open an Issue before submitting large changes.

---

# License

MIT License

---

# Disclaimer

AI-SHIELD is intended solely for defensive security, network visibility, and educational purposes.

Use only on networks that you own or have explicit authorization to assess.

The authors assume no responsibility for misuse.

---

## Author

**Mohammad Nawafleh**

AI-SHIELD Project

Jordan 🇯🇴
