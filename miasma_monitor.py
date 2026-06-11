#!/usr/bin/env python3
# miasma_monitor.py - خادم لمراقبة تفاعلات الطُعم

import json
import sqlite3
import time
from datetime import datetime
from flask import Flask, request, jsonify

app = Flask(__name__)

# إنشاء قاعدة بيانات SQLite للتسجيل
conn = sqlite3.connect('miasma_alerts.db', check_same_thread=False)
cursor = conn.cursor()
cursor.execute('''
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        source_ip TEXT,
        user_agent TEXT,
        payload TEXT
    )
''')
conn.commit()

def log_alert(source_ip, user_agent, payload):
    """تسجيل محاولة تفاعل مع الطُعم"""
    timestamp = datetime.now().isoformat()
    cursor.execute('''
        INSERT INTO alerts (timestamp, source_ip, user_agent, payload)
        VALUES (?, ?, ?, ?)
    ''', (timestamp, source_ip, user_agent, payload))
    conn.commit()
    print(f"\n[!] ALERT: Interaction detected from {source_ip}")
    print(f"    Time: {timestamp}")
    print(f"    User-Agent: {user_agent[:100]}")
    print(f"    Payload: {payload[:200]}")

@app.route('/alert', methods=['POST'])
def alert():
    """نقطة نهاية لاستقبال التنبيهات من الطُعم"""
    data = request.get_json()
    log_alert(
        request.remote_addr,
        request.headers.get('User-Agent', 'Unknown'),
        json.dumps(data)
    )
    return jsonify({"status": "logged"}), 200

@app.route('/alerts', methods=['GET'])
def get_alerts():
    """استعراض جميع التنبيهات المسجلة"""
    cursor.execute('SELECT * FROM alerts ORDER BY id DESC LIMIT 100')
    alerts = cursor.fetchall()
    return jsonify([{
        'id': a[0],
        'timestamp': a[1],
        'source_ip': a[2],
        'user_agent': a[3],
        'payload': a[4]
    } for a in alerts])

if __name__ == '__main__':
    print("""
╔═══════════════════════════════════════════════════════════════╗
║     MIASMA HONEYPOT MONITOR - Waiting for interactions       ║
║     خادم مراقبة الطُعم - جاهز لاصطياد الدودة                 ║
╚═══════════════════════════════════════════════════════════════╝
    """)
    app.run(host='0.0.0.0', port=8080, debug=False)
