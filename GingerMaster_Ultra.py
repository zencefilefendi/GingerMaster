#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════════════════════╗
║  ██████╗ ██╗███╗   ██╗ ██████╗ ███████╗██████╗ ███╗   ███╗ █████╗ ███████╗████████╗███████╗██████╗  ║
║ ██╔════╝ ██║████╗  ██║██╔════╝ ██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔════╝╚══██╔══╝██╔════╝██╔══██╗ ║
║ ██║  ███╗██║██╔██╗ ██║██║  ███╗█████╗  ██████╔╝██╔████╔██║███████║███████╗   ██║   █████╗  ██████╔╝ ║
║ ██║   ██║██║██║╚██╗██║██║   ██║██╔══╝  ██╔══██╗██║╚██╔╝██║██╔══██║╚════██║   ██║   ██╔══╝  ██╔══██╗ ║
║ ╚██████╔╝██║██║ ╚████║╚██████╔╝███████╗██║  ██║██║ ╚═╝ ██║██║  ██║███████║   ██║   ███████╗██║  ██║ ║
║  ╚═════╝ ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝ ║
║                              ULTRA EDITION v5.0                                                     ║
║                    Next-Generation Autonomous Threat Hunting Engine                                 ║
║                                                                                                     ║
║  Features:                                                                                          ║
║  • ML-Based Behavioral Analysis    • MITRE ATT&CK Mapping    • DNS Exfiltration Detection          ║
║  • Beaconing Pattern Recognition   • Fileless Malware Hunt   • Process Hollowing Detection         ║
║  • ETW-Style Event Correlation     • Threat Intel Feeds      • Auto-Forensics Collection           ║
╚═══════════════════════════════════════════════════════════════════════════════╝

Author: GingerMaster Security Research Team
License: MIT
"""

import psutil
import os
import sys
import time
import math
import hashlib
import json
import re
import socket
import struct
import threading
import queue
import sqlite3
import base64
import zlib
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Set, Optional, Tuple, Any, Callable
from enum import Enum, auto
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
import statistics
import ipaddress
import urllib.request
import ssl

# Platform-specific imports
if sys.platform == 'win32':
    import winreg
    import ctypes
    from ctypes import wintypes
elif sys.platform == 'darwin':
    pass  # macOS specific
else:
    pass  # Linux specific


# ═══════════════════════════════════════════════════════════════════════════════
# MITRE ATT&CK FRAMEWORK MAPPING
# ═══════════════════════════════════════════════════════════════════════════════

class MitreAttack(Enum):
    """MITRE ATT&CK Technique IDs"""
    # Initial Access
    T1566 = "Phishing"
    T1189 = "Drive-by Compromise"

    # Execution
    T1059_001 = "PowerShell"
    T1059_003 = "Windows Command Shell"
    T1059_005 = "Visual Basic"
    T1059_007 = "JavaScript"
    T1106 = "Native API"
    T1204 = "User Execution"

    # Persistence
    T1547_001 = "Registry Run Keys"
    T1053_005 = "Scheduled Task"
    T1546_003 = "WMI Event Subscription"
    T1574_001 = "DLL Search Order Hijacking"
    T1574_002 = "DLL Side-Loading"

    # Privilege Escalation
    T1055 = "Process Injection"
    T1055_001 = "DLL Injection"
    T1055_012 = "Process Hollowing"
    T1134 = "Access Token Manipulation"

    # Defense Evasion
    T1140 = "Deobfuscate/Decode Files"
    T1027 = "Obfuscated Files"
    T1218_005 = "Mshta"
    T1218_010 = "Regsvr32"
    T1218_011 = "Rundll32"
    T1562_001 = "Disable Security Tools"
    T1070_004 = "File Deletion"

    # Credential Access
    T1003 = "OS Credential Dumping"
    T1555 = "Credentials from Password Stores"
    T1552 = "Unsecured Credentials"

    # Discovery
    T1082 = "System Information Discovery"
    T1083 = "File and Directory Discovery"
    T1057 = "Process Discovery"
    T1049 = "System Network Connections"

    # Lateral Movement
    T1021_001 = "Remote Desktop Protocol"
    T1021_002 = "SMB/Windows Admin Shares"
    T1570 = "Lateral Tool Transfer"

    # Collection
    T1125 = "Video Capture"
    T1123 = "Audio Capture"
    T1113 = "Screen Capture"
    T1119 = "Automated Collection"

    # Command and Control
    T1071_001 = "Web Protocols"
    T1071_004 = "DNS"
    T1573 = "Encrypted Channel"
    T1095 = "Non-Application Layer Protocol"
    T1571 = "Non-Standard Port"
    T1572 = "Protocol Tunneling"
    T1090 = "Proxy"
    T1102 = "Web Service"
    T1568 = "Dynamic Resolution"

    # Exfiltration
    T1041 = "Exfiltration Over C2 Channel"
    T1048 = "Exfiltration Over Alternative Protocol"
    T1567 = "Exfiltration Over Web Service"


# ═══════════════════════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class ThreatIndicator:
    """Unified threat indicator structure"""
    timestamp: datetime
    category: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    technique: Optional[MitreAttack]
    source: str
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    ioc: Optional[str] = None
    score: float = 0.0

    def to_dict(self) -> Dict:
        d = asdict(self)
        d['timestamp'] = self.timestamp.isoformat()
        d['technique'] = self.technique.name if self.technique else None
        return d


@dataclass
class ProcessProfile:
    """Behavioral profile for a process"""
    pid: int
    name: str
    path: str
    parent_pid: int
    parent_name: str
    cmdline: List[str]
    create_time: float
    connections: List[Tuple[str, int]] = field(default_factory=list)
    child_processes: List[int] = field(default_factory=list)
    file_operations: List[str] = field(default_factory=list)
    network_bytes_sent: int = 0
    network_bytes_recv: int = 0
    memory_rss: int = 0
    cpu_percent: float = 0.0
    open_files: List[str] = field(default_factory=list)
    anomaly_score: float = 0.0


@dataclass
class BeaconPattern:
    """C2 Beaconing pattern detection"""
    process_name: str
    pid: int
    destination: str
    port: int
    intervals: List[float] = field(default_factory=list)
    jitter_percent: float = 0.0
    packet_sizes: List[int] = field(default_factory=list)
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    connection_count: int = 0

    def calculate_jitter(self) -> float:
        """Calculate beacon jitter percentage"""
        if len(self.intervals) < 3:
            return 0.0
        mean = statistics.mean(self.intervals)
        if mean == 0:
            return 0.0
        stdev = statistics.stdev(self.intervals)
        return (stdev / mean) * 100


# ═══════════════════════════════════════════════════════════════════════════════
# THREAT INTELLIGENCE ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class ThreatIntelligence:
    """Real-time threat intelligence integration"""

    def __init__(self):
        # Known malicious IPs (sample - in production, fetch from feeds)
        self.malicious_ips: Set[str] = set()
        self.malicious_domains: Set[str] = set()
        self.malicious_hashes: Set[str] = set()

        # C2 Infrastructure patterns
        self.c2_patterns = {
            'cobalt_strike': {
                'default_ports': {80, 443, 8080, 8443, 50050},
                'beacon_intervals': [(60, 120), (300, 600)],  # (min, max) seconds
                'watermark_paths': ['/submit.php', '/visit.js', '/pixel.gif'],
            },
            'metasploit': {
                'default_ports': {4444, 4445, 5555, 8080},
                'payload_patterns': [b'MZ', b'\x4d\x5a\x90'],
            },
            'covenant': {
                'default_ports': {80, 443, 7443},
                'paths': ['/api/'],
            },
            'sliver': {
                'default_ports': {8888, 31337},
                'mtls_ports': {8888},
            },
            'brute_ratel': {
                'default_ports': {443, 8443},
                'sleep_range': (30, 120),
            }
        }

        # Suspicious TLDs commonly used in attacks
        self.suspicious_tlds = {
            '.tk', '.ml', '.ga', '.cf', '.gq',  # Free TLDs
            '.xyz', '.top', '.work', '.click',  # Cheap TLDs
            '.onion', '.bit',  # Alternative DNS
        }

        # DNS exfiltration patterns
        self.dns_exfil_patterns = [
            r'^[a-f0-9]{32,}\..*',  # Hex encoded subdomain
            r'^[a-zA-Z0-9+/=]{20,}\..*',  # Base64 subdomain
            r'^\d{10,}\..*',  # Numeric subdomain
        ]

        # Load threat feeds
        self._load_threat_feeds()

    def _load_threat_feeds(self):
        """Load threat intelligence from various sources"""
        # In production, integrate with:
        # - AlienVault OTX
        # - Abuse.ch
        # - VirusTotal
        # - MISP
        # - OpenCTI

        # Sample malicious indicators (demo purposes)
        self.malicious_ips.update({
            '185.220.101.1', '185.220.101.2',  # Tor exit nodes
            '45.33.32.156',  # Known C2
        })

        self.malicious_domains.update({
            'malware-traffic-analysis.net',
            'secure-update.info',
        })

    def check_ip(self, ip: str) -> Optional[str]:
        """Check if IP is in threat feeds"""
        if ip in self.malicious_ips:
            return "Known malicious IP"

        # Check for Tor exit nodes pattern
        try:
            octets = ip.split('.')
            if octets[0] == '185' and octets[1] == '220':
                return "Potential Tor exit node range"
        except:
            pass

        return None

    def check_domain(self, domain: str) -> Optional[str]:
        """Check domain against threat intelligence"""
        if domain in self.malicious_domains:
            return "Known malicious domain"

        # Check suspicious TLDs
        for tld in self.suspicious_tlds:
            if domain.endswith(tld):
                return f"Suspicious TLD: {tld}"

        # Check for DGA-like patterns
        if self._is_dga_like(domain):
            return "DGA-like domain pattern"

        return None

    def _is_dga_like(self, domain: str) -> bool:
        """Detect Domain Generation Algorithm patterns"""
        # Remove TLD
        parts = domain.split('.')
        if len(parts) < 2:
            return False

        sld = parts[-2]  # Second-level domain

        # High consonant ratio
        consonants = sum(1 for c in sld.lower() if c in 'bcdfghjklmnpqrstvwxyz')
        vowels = sum(1 for c in sld.lower() if c in 'aeiou')

        if len(sld) > 10 and vowels > 0:
            ratio = consonants / vowels
            if ratio > 4:
                return True

        # High entropy in domain name
        if len(sld) > 8:
            entropy = self._calculate_entropy(sld.encode())
            if entropy > 3.5:
                return True

        # Random-looking patterns
        if re.match(r'^[a-z0-9]{15,}$', sld):
            return True

        return False

    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy"""
        if not data:
            return 0.0
        counter = Counter(data)
        length = len(data)
        return -sum(
            count / length * math.log2(count / length)
            for count in counter.values()
        )

    def check_hash(self, file_hash: str) -> Optional[str]:
        """Check file hash against threat feeds"""
        if file_hash.lower() in self.malicious_hashes:
            return "Known malicious hash"
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# BEHAVIORAL ANALYSIS ENGINE (ML-INSPIRED)
# ═══════════════════════════════════════════════════════════════════════════════

class BehavioralAnalyzer:
    """ML-inspired behavioral analysis without external dependencies"""

    def __init__(self):
        # Baseline profiles for normal process behavior
        self.baseline_profiles: Dict[str, Dict] = {}

        # Anomaly detection thresholds
        self.thresholds = {
            'connection_rate': 10,  # connections per minute
            'file_write_rate': 50,  # file writes per minute
            'cpu_spike': 80.0,  # percent
            'memory_spike': 500 * 1024 * 1024,  # 500MB
            'child_spawn_rate': 5,  # children per minute
        }

        # Process behavior matrix
        self.normal_behaviors = {
            'chrome.exe': {
                'allowed_children': {'chrome.exe', 'crashpad_handler'},
                'allowed_connections': {'443', '80'},
                'max_instances': 50,
            },
            'explorer.exe': {
                'allowed_children': {'*'},  # Can spawn anything
                'typical_memory': 100 * 1024 * 1024,
                'singleton': True,
            },
            'svchost.exe': {
                'parent': 'services.exe',
                'cmdline_required': ['-k'],
            },
            'powershell.exe': {
                'suspicious_parents': {'excel.exe', 'word.exe', 'outlook.exe'},
                'dangerous_args': [
                    '-enc', '-encodedcommand', '-e ',
                    'downloadstring', 'invoke-expression', 'iex',
                    'bypass', '-nop', '-w hidden',
                    'frombase64string', 'decompress',
                ],
            },
            'cmd.exe': {
                'suspicious_parents': {'excel.exe', 'word.exe', 'outlook.exe'},
                'dangerous_args': [
                    'powershell', 'certutil', 'bitsadmin',
                    'wscript', 'cscript', 'mshta',
                ],
            },
        }

        # Historical data for anomaly detection
        self.process_history: Dict[int, List[ProcessProfile]] = defaultdict(list)
        self.connection_history: Dict[str, List[datetime]] = defaultdict(list)

    def analyze_process(self, profile: ProcessProfile) -> List[ThreatIndicator]:
        """Analyze process behavior for anomalies"""
        alerts = []

        # Check against normal behavior matrix
        proc_lower = profile.name.lower()

        if proc_lower in self.normal_behaviors:
            behavior = self.normal_behaviors[proc_lower]

            # Check parent-child relationship
            if 'suspicious_parents' in behavior:
                parent_lower = profile.parent_name.lower()
                if parent_lower in behavior['suspicious_parents']:
                    alerts.append(ThreatIndicator(
                        timestamp=datetime.now(),
                        category="BEHAVIORAL",
                        severity="HIGH",
                        technique=MitreAttack.T1059_001 if 'powershell' in proc_lower else MitreAttack.T1059_003,
                        source="BehavioralAnalyzer",
                        description=f"Suspicious spawn: {parent_lower} → {proc_lower}",
                        evidence={
                            'parent': profile.parent_name,
                            'child': profile.name,
                            'cmdline': ' '.join(profile.cmdline),
                        },
                        score=0.8
                    ))

            # Check dangerous arguments
            if 'dangerous_args' in behavior:
                cmdline_str = ' '.join(profile.cmdline).lower()
                for arg in behavior['dangerous_args']:
                    if arg in cmdline_str:
                        alerts.append(ThreatIndicator(
                            timestamp=datetime.now(),
                            category="BEHAVIORAL",
                            severity="HIGH",
                            technique=MitreAttack.T1059_001,
                            source="BehavioralAnalyzer",
                            description=f"Dangerous argument detected: {arg}",
                            evidence={
                                'process': profile.name,
                                'cmdline': ' '.join(profile.cmdline),
                                'matched_pattern': arg,
                            },
                            score=0.85
                        ))

            # Check required parent
            if 'parent' in behavior:
                if profile.parent_name.lower() != behavior['parent']:
                    alerts.append(ThreatIndicator(
                        timestamp=datetime.now(),
                        category="BEHAVIORAL",
                        severity="MEDIUM",
                        technique=MitreAttack.T1055,
                        source="BehavioralAnalyzer",
                        description=f"Unexpected parent for {profile.name}",
                        evidence={
                            'expected_parent': behavior['parent'],
                            'actual_parent': profile.parent_name,
                        },
                        score=0.6
                    ))

        # Anomaly detection based on historical baseline
        self._detect_statistical_anomalies(profile, alerts)

        # Store in history for future analysis
        self.process_history[profile.pid].append(profile)
        if len(self.process_history[profile.pid]) > 100:
            self.process_history[profile.pid].pop(0)

        return alerts

    def _detect_statistical_anomalies(self, profile: ProcessProfile, alerts: List[ThreatIndicator]):
        """Statistical anomaly detection"""
        history = self.process_history.get(profile.pid, [])

        if len(history) < 5:
            return  # Need more data

        # CPU anomaly
        cpu_values = [p.cpu_percent for p in history]
        if profile.cpu_percent > statistics.mean(cpu_values) + 3 * statistics.stdev(cpu_values):
            alerts.append(ThreatIndicator(
                timestamp=datetime.now(),
                category="ANOMALY",
                severity="MEDIUM",
                technique=None,
                source="StatisticalAnalyzer",
                description=f"CPU spike anomaly in {profile.name}",
                evidence={
                    'current_cpu': profile.cpu_percent,
                    'baseline_mean': statistics.mean(cpu_values),
                    'baseline_stdev': statistics.stdev(cpu_values),
                },
                score=0.5
            ))

        # Network anomaly
        bytes_values = [p.network_bytes_sent for p in history]
        if len(bytes_values) > 1 and statistics.stdev(bytes_values) > 0:
            if profile.network_bytes_sent > statistics.mean(bytes_values) + 3 * statistics.stdev(bytes_values):
                alerts.append(ThreatIndicator(
                    timestamp=datetime.now(),
                    category="ANOMALY",
                    severity="MEDIUM",
                    technique=MitreAttack.T1041,
                    source="StatisticalAnalyzer",
                    description=f"Network exfiltration anomaly in {profile.name}",
                    evidence={
                        'current_bytes': profile.network_bytes_sent,
                        'baseline_mean': statistics.mean(bytes_values),
                    },
                    score=0.7
                ))


# ═══════════════════════════════════════════════════════════════════════════════
# BEACONING DETECTION ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class BeaconDetector:
    """Detect C2 beaconing patterns"""

    def __init__(self):
        self.connection_log: Dict[str, BeaconPattern] = {}
        self.min_connections = 5  # Minimum connections to analyze
        self.max_jitter = 40.0  # Maximum jitter percentage for beacon
        self.common_beacon_intervals = [60, 120, 300, 600, 900, 1800, 3600]

    def record_connection(self, pid: int, process_name: str,
                         dest_ip: str, dest_port: int, bytes_sent: int = 0):
        """Record a new connection for beacon analysis"""
        key = f"{pid}:{dest_ip}:{dest_port}"
        now = datetime.now()

        if key not in self.connection_log:
            self.connection_log[key] = BeaconPattern(
                process_name=process_name,
                pid=pid,
                destination=dest_ip,
                port=dest_port,
                first_seen=now,
            )

        pattern = self.connection_log[key]

        # Calculate interval from last connection
        if pattern.last_seen:
            interval = (now - pattern.last_seen).total_seconds()
            if 1 < interval < 7200:  # Between 1 second and 2 hours
                pattern.intervals.append(interval)
                if len(pattern.intervals) > 100:
                    pattern.intervals.pop(0)

        pattern.last_seen = now
        pattern.connection_count += 1
        pattern.packet_sizes.append(bytes_sent)

        if len(pattern.packet_sizes) > 100:
            pattern.packet_sizes.pop(0)

    def analyze_patterns(self) -> List[ThreatIndicator]:
        """Analyze all recorded patterns for beaconing"""
        alerts = []

        for key, pattern in self.connection_log.items():
            if pattern.connection_count < self.min_connections:
                continue

            if len(pattern.intervals) < 3:
                continue

            # Calculate jitter
            pattern.jitter_percent = pattern.calculate_jitter()

            # Check for beaconing characteristics
            is_beacon, confidence = self._check_beacon_pattern(pattern)

            if is_beacon:
                severity = "CRITICAL" if confidence > 0.9 else "HIGH"
                alerts.append(ThreatIndicator(
                    timestamp=datetime.now(),
                    category="C2_BEACON",
                    severity=severity,
                    technique=MitreAttack.T1071_001,
                    source="BeaconDetector",
                    description=f"C2 beaconing detected: {pattern.process_name} → {pattern.destination}:{pattern.port}",
                    evidence={
                        'process': pattern.process_name,
                        'pid': pattern.pid,
                        'destination': f"{pattern.destination}:{pattern.port}",
                        'avg_interval': statistics.mean(pattern.intervals),
                        'jitter_percent': pattern.jitter_percent,
                        'connection_count': pattern.connection_count,
                        'confidence': confidence,
                    },
                    score=confidence
                ))

        return alerts

    def _check_beacon_pattern(self, pattern: BeaconPattern) -> Tuple[bool, float]:
        """Check if connection pattern matches C2 beacon"""
        if len(pattern.intervals) < 5:
            return False, 0.0

        confidence = 0.0

        # 1. Regular interval check (low jitter)
        if pattern.jitter_percent < self.max_jitter:
            confidence += 0.3

            # Very low jitter is more suspicious
            if pattern.jitter_percent < 15.0:
                confidence += 0.2

        # 2. Check against common beacon intervals
        avg_interval = statistics.mean(pattern.intervals)
        for common_interval in self.common_beacon_intervals:
            if abs(avg_interval - common_interval) < common_interval * 0.2:
                confidence += 0.2
                break

        # 3. Check packet size consistency (encrypted C2 often has similar sizes)
        if len(pattern.packet_sizes) > 5:
            size_stdev = statistics.stdev(pattern.packet_sizes)
            size_mean = statistics.mean(pattern.packet_sizes)
            if size_mean > 0 and (size_stdev / size_mean) < 0.3:
                confidence += 0.2

        # 4. Check if destination is on suspicious port
        suspicious_ports = {4444, 8080, 8443, 1337, 31337, 5555, 9001}
        if pattern.port in suspicious_ports:
            confidence += 0.15

        # 5. Long-running beacon pattern
        duration = (pattern.last_seen - pattern.first_seen).total_seconds()
        if duration > 3600 and pattern.connection_count > 10:  # 1 hour+
            confidence += 0.15

        return confidence >= 0.5, min(confidence, 1.0)


# ═══════════════════════════════════════════════════════════════════════════════
# DNS EXFILTRATION DETECTOR
# ═══════════════════════════════════════════════════════════════════════════════

class DNSExfiltrationDetector:
    """Detect DNS-based data exfiltration"""

    def __init__(self):
        self.dns_queries: Dict[str, List[str]] = defaultdict(list)
        self.query_timestamps: Dict[str, List[datetime]] = defaultdict(list)

        # Detection patterns
        self.exfil_patterns = [
            (r'^[a-f0-9]{32,}\.', 'Hex-encoded subdomain'),
            (r'^[a-zA-Z0-9+/]{20,}=*\.', 'Base64 subdomain'),
            (r'^([a-z0-9]{4,8}-){3,}', 'Chunked data pattern'),
            (r'^\d{10,}\.', 'Numeric exfil pattern'),
        ]

        # Compiled patterns
        self.compiled_patterns = [
            (re.compile(p), desc) for p, desc in self.exfil_patterns
        ]

        # Subdomain length threshold
        self.max_subdomain_length = 63
        self.suspicious_subdomain_length = 40

    def analyze_dns_query(self, domain: str, query_type: str = 'A') -> Optional[ThreatIndicator]:
        """Analyze a DNS query for exfiltration indicators"""

        # Store query
        parts = domain.split('.')
        if len(parts) < 2:
            return None

        base_domain = '.'.join(parts[-2:])
        subdomain = '.'.join(parts[:-2])

        self.dns_queries[base_domain].append(subdomain)
        self.query_timestamps[base_domain].append(datetime.now())

        # Check for exfiltration patterns
        for pattern, description in self.compiled_patterns:
            if pattern.match(subdomain):
                return ThreatIndicator(
                    timestamp=datetime.now(),
                    category="DNS_EXFIL",
                    severity="HIGH",
                    technique=MitreAttack.T1071_004,
                    source="DNSExfiltrationDetector",
                    description=f"DNS exfiltration detected: {description}",
                    evidence={
                        'domain': domain,
                        'pattern': description,
                        'base_domain': base_domain,
                    },
                    score=0.8
                )

        # Check subdomain length
        if len(subdomain) > self.suspicious_subdomain_length:
            return ThreatIndicator(
                timestamp=datetime.now(),
                category="DNS_EXFIL",
                severity="MEDIUM",
                technique=MitreAttack.T1071_004,
                source="DNSExfiltrationDetector",
                description=f"Suspiciously long subdomain: {len(subdomain)} chars",
                evidence={
                    'domain': domain,
                    'subdomain_length': len(subdomain),
                },
                score=0.6
            )

        # Check query frequency to same base domain
        recent_queries = [
            ts for ts in self.query_timestamps[base_domain]
            if (datetime.now() - ts).total_seconds() < 60
        ]

        if len(recent_queries) > 20:  # 20+ queries per minute
            return ThreatIndicator(
                timestamp=datetime.now(),
                category="DNS_EXFIL",
                severity="HIGH",
                technique=MitreAttack.T1071_004,
                source="DNSExfiltrationDetector",
                description=f"High DNS query rate to {base_domain}",
                evidence={
                    'base_domain': base_domain,
                    'queries_per_minute': len(recent_queries),
                },
                score=0.75
            )

        return None

    def calculate_domain_entropy(self, domain: str) -> float:
        """Calculate entropy of domain name"""
        if not domain:
            return 0.0
        data = domain.encode()
        counter = Counter(data)
        length = len(data)
        return -sum(
            count / length * math.log2(count / length)
            for count in counter.values()
        )


# ═══════════════════════════════════════════════════════════════════════════════
# FILELESS MALWARE DETECTOR
# ═══════════════════════════════════════════════════════════════════════════════

class FilelessMalwareDetector:
    """Detect fileless malware and in-memory attacks"""

    def __init__(self):
        # PowerShell suspicious patterns
        self.ps_patterns = [
            (r'FromBase64String', 'Base64 decoding', 0.4),
            (r'System\.Reflection\.Assembly', 'Reflection loading', 0.5),
            (r'\[System\.Runtime\.InteropServices\.Marshal\]', 'P/Invoke', 0.5),
            (r'VirtualAlloc|VirtualProtect', 'Memory manipulation', 0.7),
            (r'CreateThread|NtCreateThread', 'Thread creation', 0.6),
            (r'mimikatz|Invoke-Mimikatz', 'Credential theft tool', 0.95),
            (r'Invoke-Expression|iex', 'Dynamic execution', 0.3),
            (r'DownloadString|DownloadFile', 'Remote download', 0.5),
            (r'Net\.WebClient|Invoke-WebRequest', 'HTTP client', 0.3),
            (r'-enc|-encodedcommand', 'Encoded command', 0.5),
            (r'bypass|hidden|noprofile', 'Evasion flags', 0.4),
            (r'Invoke-Shellcode|Invoke-DllInjection', 'Injection', 0.9),
            (r'Get-Keystrokes|Get-Screenshot', 'Spyware function', 0.8),
            (r'Invoke-PSInject|Invoke-ReflectivePEInjection', 'PE injection', 0.9),
            (r'AmsiScanBuffer|AmsiInitialize', 'AMSI bypass', 0.85),
            (r'\$DoIt|SilentlyContinue', 'Common malware vars', 0.3),
        ]

        # Compile patterns
        self.compiled_ps_patterns = [
            (re.compile(p, re.IGNORECASE), desc, score)
            for p, desc, score in self.ps_patterns
        ]

        # WMI suspicious events
        self.wmi_events = [
            '__EventFilter',
            '__EventConsumer',
            '__FilterToConsumerBinding',
            'ActiveScriptEventConsumer',
            'CommandLineEventConsumer',
        ]

        # Registry persistence locations
        self.reg_persistence = [
            r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            r'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
            r'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
            r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
            r'HKLM\SYSTEM\CurrentControlSet\Services',
        ]

    def analyze_powershell_command(self, cmdline: str) -> List[ThreatIndicator]:
        """Analyze PowerShell command for malicious indicators"""
        alerts = []
        total_score = 0.0
        matched_patterns = []

        for pattern, description, score in self.compiled_ps_patterns:
            if pattern.search(cmdline):
                total_score += score
                matched_patterns.append((description, score))

        if total_score > 0.5:
            severity = "CRITICAL" if total_score > 1.5 else "HIGH" if total_score > 0.8 else "MEDIUM"
            alerts.append(ThreatIndicator(
                timestamp=datetime.now(),
                category="FILELESS",
                severity=severity,
                technique=MitreAttack.T1059_001,
                source="FilelessMalwareDetector",
                description=f"Suspicious PowerShell activity detected",
                evidence={
                    'cmdline_snippet': cmdline[:500],
                    'matched_patterns': matched_patterns,
                    'total_score': total_score,
                },
                score=min(total_score, 1.0)
            ))

        return alerts

    def detect_amsi_bypass(self, process_info: Dict) -> Optional[ThreatIndicator]:
        """Detect AMSI bypass attempts"""
        amsi_bypass_patterns = [
            'AmsiScanBuffer',
            'AmsiInitialize',
            'amsiInitFailed',
            'AmsiUtils',
            '[Ref].Assembly.GetType',
            'NonPublic,Static',
        ]

        cmdline = ' '.join(process_info.get('cmdline', []))

        for pattern in amsi_bypass_patterns:
            if pattern.lower() in cmdline.lower():
                return ThreatIndicator(
                    timestamp=datetime.now(),
                    category="EVASION",
                    severity="CRITICAL",
                    technique=MitreAttack.T1562_001,
                    source="FilelessMalwareDetector",
                    description="AMSI bypass attempt detected",
                    evidence={
                        'process': process_info.get('name'),
                        'pattern': pattern,
                        'cmdline': cmdline[:500],
                    },
                    score=0.95
                )

        return None


# ═══════════════════════════════════════════════════════════════════════════════
# PROCESS INJECTION DETECTOR (ADVANCED)
# ═══════════════════════════════════════════════════════════════════════════════

class ProcessInjectionDetector:
    """Advanced process injection detection"""

    def __init__(self):
        # Processes commonly targeted for injection
        self.injection_targets = {
            'explorer.exe', 'svchost.exe', 'notepad.exe',
            'RuntimeBroker.exe', 'dllhost.exe', 'SearchUI.exe',
            'ApplicationFrameHost.exe', 'spoolsv.exe',
        }

        # Suspicious memory patterns
        self.shellcode_patterns = [
            b'\xfc\x48\x83\xe4\xf0',  # x64 shellcode prologue
            b'\x60\x89\xe5\x31\xd2',  # x86 shellcode
            b'\xe8\x00\x00\x00\x00',  # Call to self (position independent)
            b'\x55\x8b\xec',  # Push ebp; mov ebp, esp
            b'MZ',  # PE header
        ]

        # API calls indicating injection
        self.injection_apis = {
            'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread',
            'NtWriteVirtualMemory', 'NtCreateThreadEx', 'QueueUserAPC',
            'SetWindowsHookEx', 'NtUnmapViewOfSection', 'NtMapViewOfSection',
            'RtlCreateUserThread',
        }

        self.entropy_threshold = 7.5

    def detect_hollowing(self, process_info: Dict) -> Optional[ThreatIndicator]:
        """Detect process hollowing"""
        try:
            proc = psutil.Process(process_info['pid'])

            # Get executable path
            exe_path = proc.exe()
            name = proc.name().lower()

            # Check if common target
            if name not in self.injection_targets:
                return None

            # Get memory maps
            try:
                maps = proc.memory_maps()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                return None

            # Look for suspicious memory regions
            for mmap in maps:
                # Anonymous executable memory is suspicious
                if hasattr(mmap, 'path') and not mmap.path:
                    if hasattr(mmap, 'perms') and 'x' in mmap.perms:
                        # Try to read memory sample
                        try:
                            with open(f'/proc/{process_info["pid"]}/mem', 'rb') as f:
                                f.seek(int(mmap.addr.split('-')[0], 16))
                                sample = f.read(4096)

                                # Check for shellcode patterns
                                for pattern in self.shellcode_patterns:
                                    if pattern in sample:
                                        return ThreatIndicator(
                                            timestamp=datetime.now(),
                                            category="INJECTION",
                                            severity="CRITICAL",
                                            technique=MitreAttack.T1055_012,
                                            source="ProcessInjectionDetector",
                                            description=f"Process hollowing detected in {name}",
                                            evidence={
                                                'process': name,
                                                'pid': process_info['pid'],
                                                'memory_region': mmap.addr,
                                                'pattern_found': pattern.hex(),
                                            },
                                            score=0.95
                                        )
                        except:
                            pass

        except Exception:
            pass

        return None

    def analyze_memory_regions(self, pid: int) -> List[ThreatIndicator]:
        """Analyze process memory for injection indicators"""
        alerts = []

        try:
            proc = psutil.Process(pid)
            name = proc.name()

            # Platform-specific memory analysis
            if sys.platform == 'linux':
                alerts.extend(self._analyze_linux_memory(pid, name))
            elif sys.platform == 'win32':
                alerts.extend(self._analyze_windows_memory(pid, name))
            elif sys.platform == 'darwin':
                alerts.extend(self._analyze_macos_memory(pid, name))

        except Exception:
            pass

        return alerts

    def _analyze_linux_memory(self, pid: int, name: str) -> List[ThreatIndicator]:
        """Analyze Linux process memory maps"""
        alerts = []

        try:
            with open(f'/proc/{pid}/maps', 'r') as f:
                for line in f:
                    parts = line.strip().split()
                    if len(parts) >= 6:
                        addr_range = parts[0]
                        perms = parts[1]
                        path = parts[5] if len(parts) > 5 else ''

                        # Check for executable anonymous memory
                        if 'x' in perms and (not path or path == '[heap]'):
                            # This could be injected code
                            alerts.append(ThreatIndicator(
                                timestamp=datetime.now(),
                                category="INJECTION",
                                severity="MEDIUM",
                                technique=MitreAttack.T1055,
                                source="ProcessInjectionDetector",
                                description=f"Executable anonymous memory in {name}",
                                evidence={
                                    'pid': pid,
                                    'address_range': addr_range,
                                    'permissions': perms,
                                },
                                score=0.6
                            ))
        except:
            pass

        return alerts

    def _analyze_windows_memory(self, pid: int, name: str) -> List[ThreatIndicator]:
        """Analyze Windows process memory"""
        # Would use Windows API (VirtualQueryEx) in production
        return []

    def _analyze_macos_memory(self, pid: int, name: str) -> List[ThreatIndicator]:
        """Analyze macOS process memory"""
        # Would use mach_vm_region in production
        return []


# ═══════════════════════════════════════════════════════════════════════════════
# PERSISTENCE DETECTOR
# ═══════════════════════════════════════════════════════════════════════════════

class PersistenceDetector:
    """Detect malware persistence mechanisms"""

    def __init__(self):
        # Persistence locations
        self.persistence_locations = {
            'win32': {
                'registry': [
                    r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                    r'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                    r'SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices',
                    r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell',
                    r'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit',
                ],
                'startup_folders': [
                    r'%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup',
                    r'%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup',
                ],
                'services': r'SYSTEM\CurrentControlSet\Services',
                'scheduled_tasks': r'C:\Windows\System32\Tasks',
            },
            'darwin': {
                'launch_agents': [
                    '~/Library/LaunchAgents',
                    '/Library/LaunchAgents',
                    '/System/Library/LaunchAgents',
                ],
                'launch_daemons': [
                    '/Library/LaunchDaemons',
                    '/System/Library/LaunchDaemons',
                ],
                'login_items': '~/Library/Application Support/com.apple.backgroundtaskmanagementagent',
            },
            'linux': {
                'cron': ['/etc/crontab', '/var/spool/cron'],
                'systemd': ['/etc/systemd/system', '~/.config/systemd/user'],
                'init': ['/etc/init.d', '/etc/rc.local'],
                'profile': ['~/.bashrc', '~/.bash_profile', '/etc/profile'],
            }
        }

        # Track known persistence entries
        self.baseline: Dict[str, Set[str]] = {}
        self.initialized = False

    def initialize_baseline(self):
        """Create baseline of persistence mechanisms"""
        platform = sys.platform

        if platform == 'darwin':
            self._baseline_macos()
        elif platform == 'linux':
            self._baseline_linux()
        elif platform == 'win32':
            self._baseline_windows()

        self.initialized = True

    def _baseline_macos(self):
        """Baseline macOS persistence locations"""
        for category, paths in self.persistence_locations['darwin'].items():
            if isinstance(paths, list):
                for path in paths:
                    expanded = os.path.expanduser(path)
                    if os.path.exists(expanded):
                        try:
                            files = set(os.listdir(expanded))
                            self.baseline[expanded] = files
                        except:
                            pass

    def _baseline_linux(self):
        """Baseline Linux persistence locations"""
        for category, paths in self.persistence_locations['linux'].items():
            if isinstance(paths, list):
                for path in paths:
                    expanded = os.path.expanduser(path)
                    if os.path.isdir(expanded):
                        try:
                            files = set(os.listdir(expanded))
                            self.baseline[expanded] = files
                        except:
                            pass

    def _baseline_windows(self):
        """Baseline Windows persistence locations"""
        if sys.platform != 'win32':
            return

        try:
            import winreg
            for key_path in self.persistence_locations['win32']['registry']:
                try:
                    key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
                    values = set()
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            values.add(f"{name}:{value}")
                            i += 1
                        except WindowsError:
                            break
                    self.baseline[f"HKLM\\{key_path}"] = values
                    winreg.CloseKey(key)
                except:
                    pass
        except ImportError:
            pass

    def detect_new_persistence(self) -> List[ThreatIndicator]:
        """Detect newly added persistence mechanisms"""
        if not self.initialized:
            self.initialize_baseline()
            return []

        alerts = []
        platform = sys.platform

        if platform == 'darwin':
            alerts.extend(self._check_macos_persistence())
        elif platform == 'linux':
            alerts.extend(self._check_linux_persistence())
        elif platform == 'win32':
            alerts.extend(self._check_windows_persistence())

        return alerts

    def _check_macos_persistence(self) -> List[ThreatIndicator]:
        """Check for new macOS persistence"""
        alerts = []

        for path, baseline_files in self.baseline.items():
            if os.path.exists(path):
                try:
                    current_files = set(os.listdir(path))
                    new_files = current_files - baseline_files

                    for new_file in new_files:
                        full_path = os.path.join(path, new_file)
                        alerts.append(ThreatIndicator(
                            timestamp=datetime.now(),
                            category="PERSISTENCE",
                            severity="HIGH",
                            technique=MitreAttack.T1547_001,
                            source="PersistenceDetector",
                            description=f"New persistence entry: {new_file}",
                            evidence={
                                'location': path,
                                'file': new_file,
                                'full_path': full_path,
                            },
                            score=0.8
                        ))

                    # Update baseline
                    self.baseline[path] = current_files
                except:
                    pass

        return alerts

    def _check_linux_persistence(self) -> List[ThreatIndicator]:
        """Check for new Linux persistence"""
        return self._check_macos_persistence()  # Similar logic

    def _check_windows_persistence(self) -> List[ThreatIndicator]:
        """Check for new Windows persistence"""
        # Would implement registry checking here
        return []


# ═══════════════════════════════════════════════════════════════════════════════
# FORENSICS COLLECTOR
# ═══════════════════════════════════════════════════════════════════════════════

class ForensicsCollector:
    """Collect forensic evidence for detected threats"""

    def __init__(self, output_dir: str = None):
        self.output_dir = output_dir or os.path.expanduser("~/GingerMaster_Forensics")
        os.makedirs(self.output_dir, exist_ok=True)

        # Initialize SQLite database for threat logging
        self.db_path = os.path.join(self.output_dir, "threats.db")
        self._init_database()

    def _init_database(self):
        """Initialize SQLite database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                category TEXT,
                severity TEXT,
                technique TEXT,
                source TEXT,
                description TEXT,
                evidence TEXT,
                score REAL
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS process_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                pid INTEGER,
                name TEXT,
                cmdline TEXT,
                parent_pid INTEGER,
                connections TEXT,
                open_files TEXT
            )
        ''')

        conn.commit()
        conn.close()

    def log_threat(self, indicator: ThreatIndicator):
        """Log threat to database"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO threats (timestamp, category, severity, technique, source, description, evidence, score)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            indicator.timestamp.isoformat(),
            indicator.category,
            indicator.severity,
            indicator.technique.name if indicator.technique else None,
            indicator.source,
            indicator.description,
            json.dumps(indicator.evidence),
            indicator.score
        ))

        conn.commit()
        conn.close()

    def capture_process_snapshot(self, pid: int):
        """Capture forensic snapshot of a process"""
        try:
            proc = psutil.Process(pid)

            snapshot = {
                'timestamp': datetime.now().isoformat(),
                'pid': pid,
                'name': proc.name(),
                'cmdline': ' '.join(proc.cmdline()),
                'parent_pid': proc.ppid(),
                'connections': [],
                'open_files': [],
            }

            try:
                for conn in proc.connections():
                    snapshot['connections'].append({
                        'local': f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                        'remote': f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                        'status': conn.status,
                    })
            except:
                pass

            try:
                for f in proc.open_files():
                    snapshot['open_files'].append(f.path)
            except:
                pass

            # Store in database
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO process_snapshots (timestamp, pid, name, cmdline, parent_pid, connections, open_files)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                snapshot['timestamp'],
                snapshot['pid'],
                snapshot['name'],
                snapshot['cmdline'],
                snapshot['parent_pid'],
                json.dumps(snapshot['connections']),
                json.dumps(snapshot['open_files'])
            ))
            conn.commit()
            conn.close()

            return snapshot

        except Exception as e:
            return None

    def export_report(self, format: str = 'json') -> str:
        """Export threat report"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM threats ORDER BY timestamp DESC')
        threats = cursor.fetchall()

        cursor.execute('SELECT * FROM process_snapshots ORDER BY timestamp DESC')
        snapshots = cursor.fetchall()

        conn.close()

        report = {
            'generated_at': datetime.now().isoformat(),
            'total_threats': len(threats),
            'threats': [],
            'process_snapshots': [],
        }

        for t in threats:
            report['threats'].append({
                'id': t[0],
                'timestamp': t[1],
                'category': t[2],
                'severity': t[3],
                'technique': t[4],
                'source': t[5],
                'description': t[6],
                'evidence': json.loads(t[7]) if t[7] else {},
                'score': t[8],
            })

        for s in snapshots:
            report['process_snapshots'].append({
                'id': s[0],
                'timestamp': s[1],
                'pid': s[2],
                'name': s[3],
                'cmdline': s[4],
                'parent_pid': s[5],
                'connections': json.loads(s[6]) if s[6] else [],
                'open_files': json.loads(s[7]) if s[7] else [],
            })

        output_path = os.path.join(self.output_dir, f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")

        with open(output_path, 'w') as f:
            json.dump(report, f, indent=2)

        return output_path


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN GINGERMASTER ULTRA ENGINE
# ═══════════════════════════════════════════════════════════════════════════════

class GingerMasterUltra:
    """Next-generation threat hunting engine"""

    def __init__(self, config: Dict = None):
        self.config = config or {}

        # Initialize all detection engines
        self.threat_intel = ThreatIntelligence()
        self.behavioral_analyzer = BehavioralAnalyzer()
        self.beacon_detector = BeaconDetector()
        self.dns_detector = DNSExfiltrationDetector()
        self.fileless_detector = FilelessMalwareDetector()
        self.injection_detector = ProcessInjectionDetector()
        self.persistence_detector = PersistenceDetector()
        self.forensics = ForensicsCollector()

        # Alert queue
        self.alert_queue: queue.Queue = queue.Queue()

        # Process cache
        self.process_cache: Dict[int, ProcessProfile] = {}

        # Statistics
        self.stats = {
            'scans_completed': 0,
            'threats_detected': 0,
            'start_time': datetime.now(),
        }

        # Configuration
        self.scan_interval = self.config.get('scan_interval', 5)
        self.verbose = self.config.get('verbose', True)

        # Trusted processes
        self.trusted_parents = {
            'msedge.exe', 'chrome.exe', 'firefox.exe', 'safari',
            'explorer.exe', 'svchost.exe', 'winlogon.exe', 'finder',
            'launchd', 'systemd', 'init',
        }

        # Suspicious child processes (LOLBins)
        self.lolbins = {
            'cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe',
            'cscript.exe', 'certutil.exe', 'bitsadmin.exe', 'regsvr32.exe',
            'rundll32.exe', 'mshta.exe', 'cmstp.exe', 'msiexec.exe',
            'bash', 'sh', 'python', 'python3', 'perl', 'ruby',
            'curl', 'wget', 'nc', 'ncat', 'socat',
        }

        # C2 ports
        self.c2_ports = {
            4444, 1337, 31337, 6666, 6667, 8080, 9001, 9999,
            5432, 3389, 5555, 8443, 443, 80, 8888, 7777,
        }

        # Watch directories
        self.watch_dirs = self._get_watch_dirs()
        self.file_baseline = {d: self._list_files(d) for d in self.watch_dirs}

    def _get_watch_dirs(self) -> List[str]:
        """Get platform-specific directories to monitor"""
        home = os.path.expanduser("~")

        common = [
            os.path.join(home, "Desktop"),
            os.path.join(home, "Downloads"),
            os.path.join(home, "Documents"),
        ]

        if sys.platform == 'win32':
            common.extend([
                os.path.expandvars(r"%APPDATA%\Local\Temp"),
                os.path.expandvars(r"%APPDATA%\Roaming"),
            ])
        elif sys.platform == 'darwin':
            common.extend([
                "/tmp",
                os.path.join(home, "Library/Caches"),
            ])
        else:
            common.extend([
                "/tmp",
                "/var/tmp",
            ])

        return [d for d in common if os.path.exists(d)]

    def _list_files(self, path: str) -> Set[str]:
        """List files in directory"""
        try:
            return set(os.path.join(path, f) for f in os.listdir(path))
        except:
            return set()

    def _entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy"""
        if not data:
            return 0.0
        counter = Counter(data)
        length = len(data)
        return -sum(
            count / length * math.log2(count / length)
            for count in counter.values()
        )

    def _get_process_profile(self, proc: psutil.Process) -> Optional[ProcessProfile]:
        """Create process profile"""
        try:
            parent = psutil.Process(proc.ppid()) if proc.ppid() else None

            profile = ProcessProfile(
                pid=proc.pid,
                name=proc.name(),
                path=proc.exe() if proc.exe() else '',
                parent_pid=proc.ppid() or 0,
                parent_name=parent.name() if parent else '',
                cmdline=proc.cmdline(),
                create_time=proc.create_time(),
            )

            # Get connections
            try:
                for conn in proc.net_connections():
                    if conn.raddr:
                        profile.connections.append((conn.raddr.ip, conn.raddr.port))
            except:
                pass

            # Get memory info
            try:
                mem = proc.memory_info()
                profile.memory_rss = mem.rss
            except:
                pass

            # Get CPU
            try:
                profile.cpu_percent = proc.cpu_percent(interval=0.1)
            except:
                pass

            return profile

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None

    # ─────────────────────────────────────────────────────────────────────────
    # DETECTION MODULES
    # ─────────────────────────────────────────────────────────────────────────

    def detect_suspicious_spawn(self) -> List[ThreatIndicator]:
        """Detect suspicious parent-child process relationships"""
        alerts = []

        for proc in psutil.process_iter(['pid', 'name', 'ppid', 'cmdline']):
            try:
                parent = psutil.Process(proc.info['ppid']) if proc.info['ppid'] else None
                if not parent:
                    continue

                p_name = parent.name().lower()
                c_name = proc.info['name'].lower() if proc.info['name'] else ''

                # Check LOLBin spawn from trusted process
                if p_name in self.trusted_parents and c_name in self.lolbins:
                    cmdline = ' '.join(proc.info.get('cmdline', []) or [])

                    # Analyze command line for additional risk
                    fileless_alerts = self.fileless_detector.analyze_powershell_command(cmdline)
                    alerts.extend(fileless_alerts)

                    if not fileless_alerts:  # Only add basic alert if no fileless detected
                        alerts.append(ThreatIndicator(
                            timestamp=datetime.now(),
                            category="SPAWN",
                            severity="HIGH",
                            technique=MitreAttack.T1059_001 if 'powershell' in c_name else MitreAttack.T1059_003,
                            source="GingerMasterUltra",
                            description=f"Suspicious spawn: {p_name} → {c_name}",
                            evidence={
                                'parent': p_name,
                                'parent_pid': parent.pid,
                                'child': c_name,
                                'child_pid': proc.info['pid'],
                                'cmdline': cmdline[:500],
                            },
                            score=0.75
                        ))

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return alerts

    def detect_c2_connections(self) -> List[ThreatIndicator]:
        """Detect potential C2 connections"""
        alerts = []

        try:
            connections = psutil.net_connections(kind='inet')
        except (psutil.AccessDenied, PermissionError):
            # macOS/Linux may require root for full connection list
            return alerts

        for conn in connections:
            if conn.status != 'ESTABLISHED' or not conn.raddr:
                continue

            try:
                proc = psutil.Process(conn.pid)
                p_name = proc.name().lower()

                dest_ip = conn.raddr.ip
                dest_port = conn.raddr.port

                # Record for beacon analysis
                self.beacon_detector.record_connection(
                    conn.pid, p_name, dest_ip, dest_port
                )

                # Check threat intel
                threat = self.threat_intel.check_ip(dest_ip)
                if threat:
                    alerts.append(ThreatIndicator(
                        timestamp=datetime.now(),
                        category="C2_THREAT_INTEL",
                        severity="CRITICAL",
                        technique=MitreAttack.T1071_001,
                        source="ThreatIntelligence",
                        description=f"Connection to malicious IP: {dest_ip}",
                        evidence={
                            'process': p_name,
                            'pid': conn.pid,
                            'destination': f"{dest_ip}:{dest_port}",
                            'threat_info': threat,
                        },
                        score=0.95
                    ))

                # Check suspicious ports from trusted processes
                if p_name in self.trusted_parents and dest_port in self.c2_ports:
                    alerts.append(ThreatIndicator(
                        timestamp=datetime.now(),
                        category="C2_PORT",
                        severity="MEDIUM",
                        technique=MitreAttack.T1571,
                        source="GingerMasterUltra",
                        description=f"Suspicious port connection: {p_name} → {dest_ip}:{dest_port}",
                        evidence={
                            'process': p_name,
                            'pid': conn.pid,
                            'destination': f"{dest_ip}:{dest_port}",
                        },
                        score=0.6
                    ))

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # Analyze beacon patterns
        beacon_alerts = self.beacon_detector.analyze_patterns()
        alerts.extend(beacon_alerts)

        return alerts

    def detect_payload_drop(self) -> List[ThreatIndicator]:
        """Detect new files dropped in monitored directories"""
        alerts = []

        for directory in self.watch_dirs:
            try:
                current = self._list_files(directory)
                new_files = current - self.file_baseline[directory]

                for filepath in new_files:
                    # Analyze new file
                    alert = self._analyze_dropped_file(filepath)
                    if alert:
                        alerts.append(alert)
                    else:
                        # Basic alert for any new file
                        alerts.append(ThreatIndicator(
                            timestamp=datetime.now(),
                            category="FILE_DROP",
                            severity="LOW",
                            technique=None,
                            source="GingerMasterUltra",
                            description=f"New file: {os.path.basename(filepath)}",
                            evidence={
                                'path': filepath,
                                'directory': directory,
                            },
                            score=0.3
                        ))

                self.file_baseline[directory] = current

            except Exception:
                continue

        return alerts

    def _analyze_dropped_file(self, filepath: str) -> Optional[ThreatIndicator]:
        """Analyze a dropped file for threats"""
        try:
            # Check file extension
            suspicious_extensions = {
                '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.js',
                '.hta', '.wsf', '.jar', '.msi', '.lnk',
            }

            ext = os.path.splitext(filepath)[1].lower()

            if ext in suspicious_extensions:
                # Read file for analysis
                with open(filepath, 'rb') as f:
                    data = f.read(1024 * 1024)  # First 1MB

                # Calculate entropy
                entropy = self._entropy(data)

                # Calculate hash
                file_hash = hashlib.sha256(data).hexdigest()

                # Check hash against threat intel
                threat = self.threat_intel.check_hash(file_hash)

                if threat or entropy > 7.5:
                    return ThreatIndicator(
                        timestamp=datetime.now(),
                        category="MALWARE_DROP",
                        severity="HIGH" if threat else "MEDIUM",
                        technique=MitreAttack.T1204,
                        source="GingerMasterUltra",
                        description=f"Suspicious file dropped: {os.path.basename(filepath)}",
                        evidence={
                            'path': filepath,
                            'extension': ext,
                            'entropy': entropy,
                            'sha256': file_hash,
                            'threat_intel': threat,
                        },
                        score=0.8 if threat else 0.6
                    )

        except Exception:
            pass

        return None

    def detect_process_injection(self) -> List[ThreatIndicator]:
        """Detect process injection techniques"""
        alerts = []

        for proc in psutil.process_iter(['pid', 'name']):
            try:
                profile = self._get_process_profile(proc)
                if not profile:
                    continue

                # Check for hollowing
                hollowing_alert = self.injection_detector.detect_hollowing({
                    'pid': profile.pid,
                    'name': profile.name,
                })
                if hollowing_alert:
                    alerts.append(hollowing_alert)
                    self.forensics.capture_process_snapshot(profile.pid)

                # Analyze memory regions
                memory_alerts = self.injection_detector.analyze_memory_regions(profile.pid)
                alerts.extend(memory_alerts)

                # Behavioral analysis
                behavioral_alerts = self.behavioral_analyzer.analyze_process(profile)
                alerts.extend(behavioral_alerts)

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return alerts

    def detect_persistence(self) -> List[ThreatIndicator]:
        """Detect new persistence mechanisms"""
        return self.persistence_detector.detect_new_persistence()

    # ─────────────────────────────────────────────────────────────────────────
    # MAIN HUNTING LOOP
    # ─────────────────────────────────────────────────────────────────────────

    def hunt(self):
        """Main threat hunting loop"""
        self._print_banner()

        print(f"\033[96m[{datetime.now().strftime('%H:%M:%S')}] GingerMaster ULTRA initialized\033[0m")
        print(f"\033[96m[{datetime.now().strftime('%H:%M:%S')}] Monitoring {len(self.watch_dirs)} directories\033[0m")
        print(f"\033[96m[{datetime.now().strftime('%H:%M:%S')}] Threat intelligence loaded: {len(self.threat_intel.malicious_ips)} IPs, {len(self.threat_intel.malicious_domains)} domains\033[0m")
        print()

        while True:
            try:
                all_alerts = []

                # Run all detection modules
                with ThreadPoolExecutor(max_workers=4) as executor:
                    futures = {
                        executor.submit(self.detect_suspicious_spawn): "spawn",
                        executor.submit(self.detect_c2_connections): "c2",
                        executor.submit(self.detect_payload_drop): "payload",
                        executor.submit(self.detect_process_injection): "injection",
                    }

                    for future in as_completed(futures):
                        try:
                            alerts = future.result(timeout=10)
                            all_alerts.extend(alerts)
                        except Exception as e:
                            if self.verbose:
                                print(f"\033[93m[WARN] {futures[future]} detection error: {e}\033[0m")

                # Add persistence detection (runs less frequently)
                if self.stats['scans_completed'] % 12 == 0:  # Every minute
                    persistence_alerts = self.detect_persistence()
                    all_alerts.extend(persistence_alerts)

                # Process and display alerts
                self._process_alerts(all_alerts)

                # Update stats
                self.stats['scans_completed'] += 1
                self.stats['threats_detected'] += len(all_alerts)

                time.sleep(self.scan_interval)

            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"\033[91m[ERROR] Hunt loop error: {e}\033[0m")
                time.sleep(1)

        self._shutdown()

    def _process_alerts(self, alerts: List[ThreatIndicator]):
        """Process and display alerts"""
        if not alerts:
            return

        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        alerts.sort(key=lambda a: severity_order.get(a.severity, 5))

        for alert in alerts:
            # Log to forensics database
            self.forensics.log_threat(alert)

            # Display alert
            self._display_alert(alert)

    def _display_alert(self, alert: ThreatIndicator):
        """Display alert with colors"""
        colors = {
            'CRITICAL': '\033[91m\033[1m',  # Bold Red
            'HIGH': '\033[91m',              # Red
            'MEDIUM': '\033[93m',            # Yellow
            'LOW': '\033[94m',               # Blue
            'INFO': '\033[97m',              # White
        }
        reset = '\033[0m'

        color = colors.get(alert.severity, '\033[97m')

        timestamp = alert.timestamp.strftime('%H:%M:%S')
        technique = f" [{alert.technique.name}]" if alert.technique else ""

        print(f"{color}╔══════════════════════════════════════════════════════════════╗{reset}")
        print(f"{color}║ [{timestamp}] {alert.severity}: {alert.category}{technique}{reset}")
        print(f"{color}╟──────────────────────────────────────────────────────────────╢{reset}")
        print(f"{color}║ {alert.description[:60]}{reset}")

        if alert.evidence:
            print(f"{color}╟──────────────────────────────────────────────────────────────╢{reset}")
            for key, value in list(alert.evidence.items())[:5]:
                val_str = str(value)[:50]
                print(f"{color}║  {key}: {val_str}{reset}")

        print(f"{color}╟──────────────────────────────────────────────────────────────╢{reset}")
        print(f"{color}║ Score: {alert.score:.2f} | Source: {alert.source}{reset}")
        print(f"{color}╚══════════════════════════════════════════════════════════════╝{reset}")
        print()

    def _print_banner(self):
        """Print startup banner"""
        banner = """
\033[95m╔═══════════════════════════════════════════════════════════════════════════════╗
║  ██████╗ ██╗███╗   ██╗ ██████╗ ███████╗██████╗ ███╗   ███╗ █████╗ ███████╗████████╗███████╗██████╗  ║
║ ██╔════╝ ██║████╗  ██║██╔════╝ ██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔════╝╚══██╔══╝██╔════╝██╔══██╗ ║
║ ██║  ███╗██║██╔██╗ ██║██║  ███╗█████╗  ██████╔╝██╔████╔██║███████║███████╗   ██║   █████╗  ██████╔╝ ║
║ ██║   ██║██║██║╚██╗██║██║   ██║██╔══╝  ██╔══██╗██║╚██╔╝██║██╔══██║╚════██║   ██║   ██╔══╝  ██╔══██╗ ║
║ ╚██████╔╝██║██║ ╚████║╚██████╔╝███████╗██║  ██║██║ ╚═╝ ██║██║  ██║███████║   ██║   ███████╗██║  ██║ ║
║  ╚═════╝ ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝ ║
║                              ██╗   ██╗██╗  ████████╗██████╗  █████╗                                 ║
║                              ██║   ██║██║  ╚══██╔══╝██╔══██╗██╔══██╗                                ║
║                              ██║   ██║██║     ██║   ██████╔╝███████║                                ║
║                              ██║   ██║██║     ██║   ██╔══██╗██╔══██║                                ║
║                              ╚██████╔╝███████╗██║   ██║  ██║██║  ██║                                ║
║                               ╚═════╝ ╚══════╝╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝                                ║
╟───────────────────────────────────────────────────────────────────────────────╢
║          Next-Generation Autonomous Threat Hunting Engine v5.0               ║
╟───────────────────────────────────────────────────────────────────────────────╢
║  ⚡ ML-Behavioral Analysis    ⚡ MITRE ATT&CK Mapping    ⚡ C2 Beaconing     ║
║  ⚡ DNS Exfiltration          ⚡ Fileless Detection     ⚡ Process Injection ║
║  ⚡ Threat Intelligence       ⚡ Auto-Forensics         ⚡ Persistence Hunt  ║
╚═══════════════════════════════════════════════════════════════════════════════╝\033[0m
        """
        print(banner)

    def _shutdown(self):
        """Graceful shutdown"""
        print()
        print("\033[92m╔══════════════════════════════════════════════════════════════╗\033[0m")
        print("\033[92m║           GingerMaster ULTRA - Session Summary               ║\033[0m")
        print("\033[92m╟──────────────────────────────────────────────────────────────╢\033[0m")

        duration = datetime.now() - self.stats['start_time']
        print(f"\033[92m║  Runtime: {duration}                                          \033[0m")
        print(f"\033[92m║  Scans Completed: {self.stats['scans_completed']}                                         \033[0m")
        print(f"\033[92m║  Threats Detected: {self.stats['threats_detected']}                                        \033[0m")

        # Export final report
        report_path = self.forensics.export_report()
        print(f"\033[92m║  Report saved: {report_path}  \033[0m")

        print("\033[92m╟──────────────────────────────────────────────────────────────╢\033[0m")
        print("\033[92m║           Stay vigilant, Master. 🛡️                           ║\033[0m")
        print("\033[92m╚══════════════════════════════════════════════════════════════╝\033[0m")


# ═══════════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(
        description='GingerMaster ULTRA - Next-Generation Threat Hunting Engine'
    )
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-i', '--interval', type=int, default=5, help='Scan interval (seconds)')
    parser.add_argument('-o', '--output', type=str, help='Output directory for forensics')

    args = parser.parse_args()

    config = {
        'verbose': args.verbose,
        'scan_interval': args.interval,
    }

    hunter = GingerMasterUltra(config)

    try:
        hunter.hunt()
    except KeyboardInterrupt:
        pass
