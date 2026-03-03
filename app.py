from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3

app = Flask(__name__)
app.secret_key = "supersecretkey"  # Needed for sessions

DB_FILE = "database/siem.db"

# Hardcoded login credentials (for demo)
USERNAME = "admin"
PASSWORD = "password123"

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username == USERNAME and password == PASSWORD:
            session["logged_in"] = True
            return redirect(url_for("home"))
        else:
            return render_template("login.html", error="Invalid Credentials")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def home():
    if not session.get("logged_in"):
        return redirect(url_for("login"))

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM logs")
    logs = cursor.fetchall()

    cursor.execute("SELECT * FROM alerts")
    alerts = cursor.fetchall()

    total_logs = len(logs)
    total_alerts = len(alerts)

    cursor.execute("SELECT COUNT(*) FROM logs WHERE event_type='Failed Login'")
    failed_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM logs WHERE event_type='Successful Login'")
    success_count = cursor.fetchone()[0]

    conn.close()

    return render_template(
        "index.html",
        logs=logs,
        alerts=alerts,
        total_logs=total_logs,
        total_alerts=total_alerts,
        failed_count=failed_count,
        success_count=success_count
    )


if __name__ == "__main__":
    app.run(debug=True)
