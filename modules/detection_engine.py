import sqlite3

DB_FILE = "database/siem.db"

def detect_brute_force():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

           # Check if alert already exists
        cursor.execute("""
            SELECT * FROM alerts
            WHERE ip_address = ? AND alert_type = ?
        """, (ip, "Brute Force Attack"))

        existing_alert = cursor.fetchone()

        if not existing_alert:
            print(f"[ALERT] Brute force detected from {ip}")

            cursor.execute("""
                INSERT INTO alerts (ip_address, alert_type, severity)
                VALUES (?, ?, ?)
            """, (ip, "Brute Force Attack", "High"))

    conn.commit()
    conn.close()
    print("Detection complete!")

if __name__ == "__main__":
    detect_brute_force()
