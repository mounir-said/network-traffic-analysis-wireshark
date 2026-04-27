# 🌐 Network Traffic Analysis — Suspicious Activity Detection

![Tool](https://img.shields.io/badge/Tool-Wireshark%20%7C%20Scapy-blue)
![OS](https://img.shields.io/badge/OS-Kali%20Linux-red)
![Language](https://img.shields.io/badge/Language-Python%203-yellow)
![Status](https://img.shields.io/badge/Status-Complete-success)
![Author](https://img.shields.io/badge/Author-Mounir%20Said-blueviolet)

Network forensics project analyzing captured PCAP files to identify suspicious activity, extract network-based IOCs, and document anomalies following SOC investigation methodology.

---

## 📌 Objective

- Analyze multi-session PCAP captures for suspicious network behavior
- Identify abnormal connection patterns, port scanning, and data exfiltration indicators
- Extract network-based Indicators of Compromise (IOCs)
- Map findings to MITRE ATT&CK framework
- Document results in a structured network analysis report

---

## 🧰 Tools & Technologies

| Tool | Purpose |
|------|---------|
| **Wireshark** | Interactive PCAP analysis and protocol dissection |
| **Scapy** | Python-based packet parsing and IOC extraction |
| **tshark** | Command-line PCAP analysis |
| **Python 3** | Automated traffic analysis scripts |

---

## 📁 Repository Structure

```
network-traffic-analysis/
├── README.md
├── scripts/
│   ├── pcap_analyzer.py        # Main PCAP analysis tool
│   └── ioc_extractor.py        # Extract and report IOCs from traffic
├── reports/
│   └── network_analysis_report.md
└── filters/
    └── wireshark_filters.md    # Useful Wireshark display filters reference
```

---

## ⚙️ Setup

```bash
# Install dependencies
pip3 install scapy pyshark

# Run analysis
python3 scripts/pcap_analyzer.py --file capture.pcap

# Extract IOCs only
python3 scripts/ioc_extractor.py --file capture.pcap --output iocs.json
```

---

## 🔍 Analysis Scenarios Covered

### 1. Port Scan Detection
Identifies SYN packets to multiple ports from a single source — MITRE T1046

### 2. Data Exfiltration Detection
Flags unusually large outbound data transfers — MITRE T1041

### 3. C2 Beaconing Detection
Identifies regular-interval connections to external IPs — MITRE T1071

### 4. DNS Anomalies
Detects high-frequency DNS queries (possible DNS tunneling) — MITRE T1071.004

---

## 📊 Sample IOCs Extracted

| Type | Value | Confidence | MITRE |
|------|-------|------------|-------|
| Suspicious IP | 185.220.101.x | High | T1041 |
| High-volume DNS | query-flood to 8.8.8.8 | Medium | T1071.004 |
| Port Scan Source | 10.0.0.5 (SYN to 1024 ports) | High | T1046 |
| Large Upload | 192.168.1.100 → external:443 (47MB) | Medium | T1041 |

---

## 👤 Author

**Mounir Said** — Aspiring SOC Analyst / DFIR Specialist  
[LinkedIn](https://www.linkedin.com/in/said-mounir) | [GitHub](https://github.com/mounir-said)
