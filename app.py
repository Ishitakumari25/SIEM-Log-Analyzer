#!/usr/bin/env python3
"""
SIEM Dashboard - Web Interface for Alerts
"""

from flask import Flask, render_template, jsonify
import sqlite3
import json
from datetime import datetime

app = Flask(__name__)
DB_FILE = "alerts.db"

def get_alerts(limit=50):
    """Get alerts from database"""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        SELECT timestamp, attack_type, source_ip, details, severity 
        FROM alerts 
        ORDER BY id DESC 
        LIMIT ?
    ''', (limit,))
    alerts = cursor.fetchall()
    conn.close()
    
    return [{
        "timestamp": a[0],
        "attack_type": a[1],
        "source_ip": a[2],
        "details": a[3],
        "severity": a[4]
    } for a in alerts]

def get_stats():
    """Get alert statistics"""
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    # Total alerts
    cursor.execute("SELECT COUNT(*) FROM alerts")
    total = cursor.fetchone()[0]
    
    # By severity
    cursor.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity")
    severity_stats = dict(cursor.fetchall())
    
    # By attack type
    cursor.execute("SELECT attack_type, COUNT(*) FROM alerts GROUP BY attack_type")
    attack_stats = dict(cursor.fetchall())
    
    conn.close()
    
    return {
        "total": total,
        "severity": severity_stats,
        "attacks": attack_stats
    }

@app.route('/')
def dashboard():
    return render_template('index.html')

@app.route('/api/alerts')
def api_alerts():
    return jsonify(get_alerts(100))

@app.route('/api/stats')
def api_stats():
    return jsonify(get_stats())

if __name__ == '__main__':
    print("🛡️ SIEM Dashboard Started")
    print("🌐 Open: http://localhost:5000")
    app.run(debug=True, host='0.0.0.0', port=5000)
