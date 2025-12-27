# Linux Log Analyzer – Security Monitoring Tool

## 📌 Overview

This tool analyzes Linux authentication logs (`/var/log/auth.log`) to identify
potential security threats such as:

- Repeated failed login attempts
- Attempts using invalid users
- Successful root logins
- Logins during suspicious time windows

This project demonstrates **security monitoring, log parsing, and detection logic** —
skills highly relevant for **SOC analysts, cybersecurity engineers, and blue-team roles**.

---

## 🔧 Features

- Regex-based parsing of authentication logs
- Rule-based detection of suspicious login times
- Summary reporting of key security events
- Easily extendable with additional detection rules:
  - GeoIP lookups
  - Brute-force thresholds
  - SIEM integrations

---

## ▶️ Usage

Run the analyzer with root privileges:

```bash
sudo python3 analyzer.py

▶️ Usage
sudo python3 analyzer.py

📁 Example Output
===== Failed Login Attempts =====
user from 192.168.1.10: 5 attempts

===== Invalid User Attempts =====
admin from 10.0.0.21: 3 attempts

===== Successful Root Logins =====
Feb 10 03:13:10 hostname sshd[1234]: Accepted password for root from 10.0.0.2

===== Suspicious Login Times (00:00–05:00) =====
Feb 10 03:13:10 session opened for user root

🛡️ Cybersecurity Notes

This project demonstrates:

Linux forensic log analysis

Detection engineering

SSH monitoring basics

System hardening awareness (failed login patterns)

Understanding of brute-force behavior

📚 Possible Future Improvements

GeoIP lookup for source IP

Email alerts

Brute-force threshold detection

Export to JSON

Interactive dashboard (Grafana/ELK)

✔ License

MIT License
