#!/usr/bin/env python3
"""
Log Analyzer - Detects attacks from logs
"""

import re
import json
import sqlite3
from datetime import datetime
from collections import defaultdict

DB_FILE = "alerts.db"
LOG_FILE = "logs/security.log"

class LogAnalyzer:
    def __init__(self):
        self.setup_database()
        self.bruteforce_attempts = defaultdict(list)
        
    def setup_database(self):
        """Create SQLite database for alerts"""
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                attack_type TEXT,
                source_ip TEXT,
                details TEXT,
                severity TEXT
            )
        ''')
        conn.commit()
        conn.close()
    
    def save_alert(self, attack_type, source_ip, details, severity):
        """Save alert to database"""
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO alerts (timestamp, attack_type, source_ip, details, severity)
            VALUES (?, ?, ?, ?, ?)
        ''', (datetime.now().isoformat(), attack_type, source_ip, details, severity))
        conn.commit()
        conn.close()
        print(f"[ALERT] {attack_type} from {source_ip} - {severity}")
    
    def detect_bruteforce(self, logs):
        """Detect brute force attacks from logs"""
        for log in logs:
            # Extract failed password attempts
            match = re.search(r'Failed password for (.*?) from ([\d.]+)', log)
            if match:
                user, ip = match.groups()
                current_time = datetime.now()
                self.bruteforce_attempts[ip].append(current_time)
                
                # Clean old entries (>60 seconds)
                self.bruteforce_attempts[ip] = [t for t in self.bruteforce_attempts[ip] 
                                                  if (current_time - t).total_seconds() < 60]
                
                # If more than 10 attempts in 60 seconds
                if len(self.bruteforce_attempts[ip]) >= 10:
                    details = f"{len(self.bruteforce_attempts[ip])} failed attempts for user {user}"
                    self.save_alert("BRUTE FORCE ATTACK", ip, details, "HIGH")
                    self.bruteforce_attempts[ip].clear()  # Reset to avoid duplicate alerts
    
    def detect_port_scan(self, logs):
        """Detect port scans from UFW logs"""
        port_scan_ips = defaultdict(set)
        
        for log in logs:
            # Extract port scan attempts
            match = re.search(r'DPT=(\d+).*SRC=([\d.]+)', log)
            if match:
                port, ip = match.groups()
                port_scan_ips[ip].add(port)
                
                # If more than 10 different ports from same IP
                if len(port_scan_ips[ip]) >= 10:
                    details = f"Scanned {len(port_scan_ips[ip])} different ports"
                    self.save_alert("PORT SCAN", ip, details, "MEDIUM")
                    port_scan_ips[ip].clear()
    
    def detect_sql_injection(self, logs):
        """Detect SQL injection attempts"""
        sql_patterns = [
            r"'\s+OR\s+'1'='1",
            r"UNION\s+SELECT",
            r"DROP\s+TABLE",
            r"'\s+OR\s+1=1",
            r"--",
            r";\s*DROP"
        ]
        
        for log in logs:
            for pattern in sql_patterns:
                if re.search(pattern, log, re.IGNORECASE):
                    match = re.search(r'([\d.]+).*GET (.*?) HTTP', log)
                    if match:
                        ip, path = match.groups()
                        details = f"SQL injection attempt: {path[:50]}"
                        self.save_alert("SQL INJECTION", ip, details, "HIGH")
                    break
    
    def analyze(self):
        """Main analysis function"""
        try:
            with open(LOG_FILE, "r") as f:
                logs = f.readlines()
        except FileNotFoundError:
            print("Waiting for logs...")
            return
        
        # Get last 100 logs for analysis
        recent_logs = logs[-100:] if len(logs) > 100 else logs
        
        self.detect_bruteforce(recent_logs)
        self.detect_port_scan(recent_logs)
        self.detect_sql_injection(recent_logs)

if __name__ == "__main__":
    analyzer = LogAnalyzer()
    print("📊 SIEM Log Analyzer Started")
    
    import time
    while True:
        analyzer.analyze()
        time.sleep(5)
