import json
import sqlite3
import os
from datetime import datetime
from typing import List, Dict, Any

class StorageManager:
    """Handles JSON file logging and SQLite database storage for Wi-Fi scans."""

    def __init__(self, base_dir: str = "scans", db_name: str = "wifi_pentest.db"):
        self.base_dir = base_dir
        self.db_path = os.path.join(base_dir, db_name)
        self._ensure_dir()
        self._init_db()

    def _ensure_dir(self):
        if not os.path.exists(self.base_dir):
            os.makedirs(self.base_dir, exist_ok=True)

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS access_points (
                    bssid TEXT PRIMARY KEY,
                    ssid TEXT,
                    vendor TEXT,
                    capabilities TEXT,
                    security_summary TEXT,
                    risk_level TEXT,
                    risk_score INTEGER,
                    last_rssi INTEGER,
                    frequency INTEGER,
                    first_seen DATETIME,
                    last_seen DATETIME,
                    scan_count INTEGER DEFAULT 1
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scan_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_time DATETIME,
                    total_aps INTEGER,
                    json_file TEXT
                )
            """)
            conn.commit()

    def save_scan(self, scan_results: List[Dict[str, Any]]) -> str:
        """Saves current scan results to a timestamped JSON file and updates SQLite DB."""
        now = datetime.now()
        timestamp_str = now.strftime("%Y%m%d_%H%M%S")
        json_filename = f"scan_{timestamp_str}.json"
        json_filepath = os.path.join(self.base_dir, json_filename)

        scan_payload = {
            "timestamp": now.isoformat(),
            "total_aps": len(scan_results),
            "access_points": scan_results
        }

        with open(json_filepath, "w", encoding="utf-8") as f:
            json.dump(scan_payload, f, ensure_ascii=False, indent=2)

        # Update SQLite DB
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO scan_logs (scan_time, total_aps, json_file) VALUES (?, ?, ?)",
                (now.isoformat(), len(scan_results), json_filename)
            )

            for ap in scan_results:
                bssid = ap.get("bssid", "").upper()
                if not bssid:
                    continue

                ssid = ap.get("ssid", "")
                vendor = ap.get("vendor", "Unknown")
                caps = ap.get("capabilities", "")
                sec = ap.get("security_analysis", {})
                sec_summary = sec.get("summary", "UNKNOWN")
                risk_level = sec.get("risk_level", "LOW")
                risk_score = sec.get("risk_score", 0)
                rssi = ap.get("rssi", 0)
                freq = ap.get("frequency", 0)

                # Check if BSSID exists
                cursor.execute("SELECT scan_count FROM access_points WHERE bssid = ?", (bssid,))
                row = cursor.fetchone()

                if row:
                    count = row[0] + 1
                    cursor.execute("""
                        UPDATE access_points
                        SET ssid = ?, vendor = ?, capabilities = ?, security_summary = ?,
                            risk_level = ?, risk_score = ?, last_rssi = ?, frequency = ?,
                            last_seen = ?, scan_count = ?
                        WHERE bssid = ?
                    """, (ssid, vendor, caps, sec_summary, risk_level, risk_score, rssi, freq, now.isoformat(), count, bssid))
                else:
                    cursor.execute("""
                        INSERT INTO access_points (
                            bssid, ssid, vendor, capabilities, security_summary,
                            risk_level, risk_score, last_rssi, frequency,
                            first_seen, last_seen, scan_count
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """, (bssid, ssid, vendor, caps, sec_summary, risk_level, risk_score, rssi, freq, now.isoformat(), now.isoformat()))

            conn.commit()

        return json_filepath

    def get_all_stored_aps(self) -> List[Dict[str, Any]]:
        """Retrieves all tracked access points from SQLite database."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM access_points ORDER BY risk_score DESC, last_seen DESC")
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
