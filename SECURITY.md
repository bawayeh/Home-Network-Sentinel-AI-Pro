# SECURITY MODEL
- Localhost-only web server: 127.0.0.1
- No cloud upload and no telemetry.
- Bounded IPv4 scans: maximum 1024 addresses.
- Moderate Nmap timing (-T3), limited retries and host timeout.
- No NSE exploitation scripts, credential guessing, packet capture, or stream access.
- SQLite data remains in ./data/sentinel.db.
