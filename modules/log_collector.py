import sqlite3
import re

LOG_FILE = "logs/sample_logs.txt"
DB_FILE = "database/siem.db"

def parse_logs():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    with open(LOG_FILE, "r") as file:
        lines = file.readlines()

        for line in lines:
            line = line.strip()

            # Extract IP using regex
            ip_match = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line)

            if ip_match:
                ip_address = ip_match.group()

                if "Failed" in line:
                    event_type = "Failed Login"
                elif "Successful" in line:
                    event_type = "Successful Login"
                else:
                    event_type = "Unknown"

                cursor.execute("""
                    INSERT INTO logs (event_type, ip_address)
                    VALUES (?, ?)
                """, (event_type, ip_address))

    conn.commit()
    conn.close()
    print("Logs inserted successfully!")

if __name__ == "__main__":
    parse_logs()
