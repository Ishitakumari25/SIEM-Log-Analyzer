#!/usr/bin/env python3
"""
Log Generator - Simulates system logs for SIEM testing
"""

import random
import time
import datetime
import os

LOG_FILE = "logs/security.log"
FAILED_LOGINS = [
    "admin", "root", "user", "test", "admin123", "password", 
    "ishita", "administrator", "backup"
]
IP_ADDRESSES = [
    "192.168.1.100", "192.168.1.101", "192.168.1.102", "10.0.0.1", 
    "172.16.0.1", "8.8.8.8", "1.1.1.1", "45.33.22.11", "203.0.113.5"
]

os.makedirs("logs", exist_ok=True)

def generate_ssh_log():
    """Generate SSH authentication logs"""
    timestamp = datetime.datetime.now().strftime("%b %d %H:%M:%S")
    src_ip = random.choice(IP_ADDRESSES)
    user = random.choice(FAILED_LOGINS)
    
    # 70% chance of failed login, 30% success
    if random.random() < 0.7:
        return f"{timestamp} {src_ip} sshd[12345]: Failed password for {user} from {src_ip} port 22 ssh2"
    else:
        return f"{timestamp} {src_ip} sshd[12345]: Accepted password for ishita from {src_ip} port 22 ssh2"

def generate_apache_log():
    """Generate Apache access logs"""
    timestamp = datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")
    src_ip = random.choice(IP_ADDRESSES)
    paths = ["/", "/admin", "/login", "/wp-admin", "/phpmyadmin", "/backup.sql", ".env", "/api/v1/users"]
    path = random.choice(paths)
    status = random.choice([200, 301, 404, 403, 500])
    
    # SQL injection simulation
    if random.random() < 0.1:
        path = "/admin' OR '1'='1"
        status = 200
    
    return f'{src_ip} - - [{timestamp}] "GET {path} HTTP/1.1" {status} 1024 "-" "Mozilla/5.0"'

def generate_failed_login_attack():
    """Simulate brute force attack (multiple failed logins)"""
    logs = []
    attacker_ip = "45.33.22.11"
    timestamp_base = datetime.datetime.now()
    
    for i in range(30):  # 30 failed attempts in short time
        timestamp = (timestamp_base + datetime.timedelta(seconds=i)).strftime("%b %d %H:%M:%S")
        user = random.choice(FAILED_LOGINS)
        logs.append(f"{timestamp} {attacker_ip} sshd[12345]: Failed password for {user} from {attacker_ip} port 22 ssh2")
    
    return logs

def generate_port_scan():
    """Simulate port scan"""
    logs = []
    scanner_ip = "203.0.113.5"
    timestamp_base = datetime.datetime.now()
    ports = [22, 80, 443, 8080, 3306, 5432, 6379, 27017]
    
    for i, port in enumerate(ports):
        timestamp = (timestamp_base + datetime.timedelta(seconds=i)).strftime("%b %d %H:%M:%S")
        logs.append(f"{timestamp} {scanner_ip} kernel: [UFW BLOCK] IN=eth0 OUT= MAC= SRC={scanner_ip} DST=192.168.1.10 PROTO=TCP DPT={port}")
    
    return logs

def main():
    print("🔐 SIEM Log Generator Started")
    print("Generating realistic security logs...\n")
    
    while True:
        with open(LOG_FILE, "a") as f:
            # Normal SSH logs
            f.write(generate_ssh_log() + "\n")
            
            # Normal Apache logs
            f.write(generate_apache_log() + "\n")
            
            # Sometimes generate attack patterns
            r = random.random()
            if r < 0.05:  # 5% chance - brute force attack
                print("⚠️ Generating Brute Force Attack simulation...")
                for log in generate_failed_login_attack():
                    f.write(log + "\n")
            elif r < 0.08:  # 3% chance - port scan
                print("📡 Generating Port Scan simulation...")
                for log in generate_port_scan():
                    f.write(log + "\n")
        
        time.sleep(2)  # Wait 2 seconds between log batches

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n🛑 Log Generator Stopped")
