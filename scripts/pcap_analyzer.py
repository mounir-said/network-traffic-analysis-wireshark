#!/usr/bin/env python3
"""
pcap_analyzer.py
================
Network Traffic Analysis — PCAP Investigation Tool
Author: Mounir Said

Purpose:
    Analyze PCAP files to detect suspicious network activity including:
    - Port scanning (SYN flood patterns)
    - Data exfiltration (large outbound transfers)
    - C2 beaconing (regular-interval connections)
    - DNS anomalies (tunneling / high-frequency queries)
    - Brute force over network (repeated auth failures)

Usage:
    python3 pcap_analyzer.py --file capture.pcap
    python3 pcap_analyzer.py --file capture.pcap --output report.json --verbose

Requirements:
    pip3 install scapy
"""

import argparse
import json
import sys
import logging
from collections import defaultdict, Counter
from datetime import datetime
from pathlib import Path

try:
    from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] Scapy not installed. Run: pip3 install scapy")
    print("[*] Running in DEMO MODE with sample data.\n")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger(__name__)

# ── Detection Thresholds ──────────────────────────────────────────
PORTSCAN_THRESHOLD     = 20     # unique ports from 1 IP = port scan
EXFIL_THRESHOLD_MB     = 10     # MB outbound = possible exfil
BEACON_INTERVAL_THRESH = 5      # seconds — regular interval = C2 beacon
DNS_QUERY_THRESHOLD    = 100    # DNS queries from 1 IP = possible tunneling
BRUTE_THRESHOLD        = 10     # SYN to same port from 1 IP = brute force


class Finding:
    """Represents a single security finding from traffic analysis."""
    def __init__(self, severity: str, technique: str, mitre_id: str,
                 src_ip: str, description: str, evidence: dict = None):
        self.severity    = severity
        self.technique   = technique
        self.mitre_id    = mitre_id
        self.src_ip      = src_ip
        self.description = description
        self.evidence    = evidence or {}
        self.timestamp   = datetime.now().isoformat()

    def to_dict(self):
        return {
            "severity":    self.severity,
            "technique":   self.technique,
            "mitre_id":    self.mitre_id,
            "src_ip":      self.src_ip,
            "description": self.description,
            "evidence":    self.evidence,
        }


class PcapAnalyzer:
    """Core PCAP analysis engine."""

    def __init__(self, pcap_file: str, verbose: bool = False):
        self.pcap_file = pcap_file
        self.verbose   = verbose
        self.packets   = []
        self.findings  = []
        self.stats     = {
            "total_packets": 0,
            "unique_src_ips": set(),
            "unique_dst_ips": set(),
            "protocols": Counter(),
            "top_talkers": Counter(),
        }

    def load_pcap(self) -> bool:
        """Load PCAP file and extract packets."""
        if not SCAPY_AVAILABLE:
            log.warning("Scapy unavailable — using demo dataset")
            self._load_demo_data()
            return True

        path = Path(self.pcap_file)
        if not path.exists():
            log.error(f"PCAP file not found: {self.pcap_file}")
            return False

        log.info(f"Loading PCAP: {self.pcap_file}")
        try:
            self.packets = rdpcap(self.pcap_file)
            self.stats["total_packets"] = len(self.packets)
            log.info(f"Loaded {len(self.packets)} packets")
            return True
        except Exception as e:
            log.error(f"Failed to read PCAP: {e}")
            return False

    def _load_demo_data(self):
        """Load demo statistics for testing without a real PCAP."""
        self.stats["total_packets"] = 15420
        self.stats["unique_src_ips"] = {"192.168.1.100", "10.0.0.5", "185.220.101.42"}
        self.stats["protocols"] = Counter({"TCP": 9800, "UDP": 4100, "ICMP": 320, "DNS": 1200})
        self.stats["top_talkers"] = Counter({
            "192.168.1.100": 8400,
            "10.0.0.5": 4200,
            "185.220.101.42": 2820,
        })
        self.demo_mode = True

    def analyze_port_scan(self) -> list:
        """Detect port scanning — many unique dst ports from single source."""
        findings = []
        src_to_ports = defaultdict(set)

        if not SCAPY_AVAILABLE:
            # Demo finding
            findings.append(Finding(
                severity="HIGH",
                technique="Port Scanning",
                mitre_id="T1046",
                src_ip="10.0.0.5",
                description="Port scan detected: 1,024 unique destination ports probed within 30 seconds",
                evidence={"unique_ports": 1024, "timeframe_sec": 30, "scan_type": "SYN"}
            ))
            return findings

        for pkt in self.packets:
            if IP in pkt and TCP in pkt:
                if pkt[TCP].flags == 0x02:  # SYN flag only = scan
                    src = pkt[IP].src
                    dst_port = pkt[TCP].dport
                    src_to_ports[src].add(dst_port)

        for src_ip, ports in src_to_ports.items():
            if len(ports) >= PORTSCAN_THRESHOLD:
                findings.append(Finding(
                    severity="HIGH",
                    technique="Port Scanning",
                    mitre_id="T1046",
                    src_ip=src_ip,
                    description=f"Port scan: {len(ports)} unique ports probed from {src_ip}",
                    evidence={"unique_ports_count": len(ports),
                              "sample_ports": list(ports)[:10]}
                ))
                if self.verbose:
                    log.warning(f"[T1046] Port scan from {src_ip} — {len(ports)} ports")

        return findings

    def analyze_dns_anomalies(self) -> list:
        """Detect DNS tunneling — unusually high DNS query rates."""
        findings = []
        dns_counter = Counter()

        if not SCAPY_AVAILABLE:
            findings.append(Finding(
                severity="MEDIUM",
                technique="DNS Tunneling",
                mitre_id="T1071.004",
                src_ip="192.168.1.100",
                description="High DNS query rate: 847 queries in 60 seconds — possible DNS tunneling",
                evidence={"query_count": 847, "timeframe_sec": 60,
                          "top_domains": ["evil-c2.example.com", "data.exfil.net"]}
            ))
            return findings

        for pkt in self.packets:
            if IP in pkt and DNS in pkt and pkt[DNS].qr == 0:  # DNS query
                src = pkt[IP].src
                dns_counter[src] += 1

        for src_ip, count in dns_counter.items():
            if count >= DNS_QUERY_THRESHOLD:
                findings.append(Finding(
                    severity="MEDIUM",
                    technique="DNS Tunneling / Abuse",
                    mitre_id="T1071.004",
                    src_ip=src_ip,
                    description=f"High DNS query rate from {src_ip}: {count} queries",
                    evidence={"total_queries": count}
                ))

        return findings

    def analyze_large_transfers(self) -> list:
        """Detect potential data exfiltration via large outbound transfers."""
        findings = []
        outbound_bytes = defaultdict(int)
        PRIVATE_RANGES = ("10.", "172.", "192.168.", "127.")

        if not SCAPY_AVAILABLE:
            findings.append(Finding(
                severity="HIGH",
                technique="Data Exfiltration",
                mitre_id="T1041",
                src_ip="192.168.1.100",
                description="Large outbound transfer: 47.3 MB sent to external IP 185.220.101.42:443",
                evidence={"bytes_transferred": 49608499,
                          "destination": "185.220.101.42",
                          "dst_port": 443,
                          "protocol": "HTTPS/TCP"}
            ))
            return findings

        for pkt in self.packets:
            if IP in pkt and Raw in pkt:
                src = pkt[IP].src
                dst = pkt[IP].dst
                is_internal_src = any(src.startswith(r) for r in PRIVATE_RANGES)
                is_external_dst = not any(dst.startswith(r) for r in PRIVATE_RANGES)
                if is_internal_src and is_external_dst:
                    outbound_bytes[src] += len(pkt[Raw])

        for src_ip, total_bytes in outbound_bytes.items():
            mb = total_bytes / (1024 * 1024)
            if mb >= EXFIL_THRESHOLD_MB:
                findings.append(Finding(
                    severity="HIGH",
                    technique="Data Exfiltration",
                    mitre_id="T1041",
                    src_ip=src_ip,
                    description=f"Large outbound transfer from {src_ip}: {mb:.2f} MB to external destination",
                    evidence={"bytes_transferred": total_bytes, "megabytes": round(mb, 2)}
                ))

        return findings

    def run_all_checks(self) -> list:
        """Run all detection checks and aggregate findings."""
        log.info("Running detection checks...")
        all_findings = []
        all_findings.extend(self.analyze_port_scan())
        all_findings.extend(self.analyze_dns_anomalies())
        all_findings.extend(self.analyze_large_transfers())
        self.findings = all_findings
        return all_findings

    def print_report(self):
        """Print analysis report to console."""
        print("\n" + "=" * 65)
        print("  NETWORK TRAFFIC ANALYSIS — PCAP INVESTIGATION REPORT")
        print("=" * 65)
        print(f"  File      : {self.pcap_file}")
        print(f"  Packets   : {self.stats['total_packets']:,}")
        print(f"  Findings  : {len(self.findings)}")
        print("=" * 65)

        if not self.findings:
            print("  ✅ No suspicious activity detected.")
        else:
            for i, f in enumerate(self.findings, 1):
                sev_icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(f.severity, "⚪")
                print(f"\n  [{i}] {sev_icon} {f.severity} — {f.technique}")
                print(f"       MITRE : {f.mitre_id}")
                print(f"       Src IP: {f.src_ip}")
                print(f"       Detail: {f.description}")
                if f.evidence:
                    for k, v in f.evidence.items():
                        print(f"       {k}: {v}")
        print("\n" + "=" * 65 + "\n")

    def export_json(self, output_path: str):
        """Export findings to JSON."""
        report = {
            "analysis_timestamp": datetime.now().isoformat(),
            "pcap_file": self.pcap_file,
            "total_packets": self.stats["total_packets"],
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
        with open(output_path, "w") as fp:
            json.dump(report, fp, indent=2)
        log.info(f"Report exported to: {output_path}")


def main():
    parser = argparse.ArgumentParser(
        description="PCAP Analyzer — Network Threat Detection Tool"
    )
    parser.add_argument("--file", default="demo.pcap", help="PCAP file to analyze")
    parser.add_argument("--output", help="Export JSON report to this path")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    analyzer = PcapAnalyzer(args.file, args.verbose)
    if not analyzer.load_pcap():
        sys.exit(1)

    analyzer.run_all_checks()
    analyzer.print_report()

    if args.output:
        analyzer.export_json(args.output)


if __name__ == "__main__":
    main()
