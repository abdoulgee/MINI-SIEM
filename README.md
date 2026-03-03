# 🔐 Mini SIEM – Real-Time Log Monitoring & Intrusion Detection System

## 📌 Overview
Mini SIEM is a lightweight Security Information and Event Management (SIEM) system built using Python and Flask.  
It collects logs, detects suspicious activities, generates alerts, and displays them on a secure dashboard.

---

## 🚀 Features

- 📂 Log Ingestion System
- 🛡 Brute Force Detection
- 🚨 Alert Generation with Severity Classification
- 🔐 Authentication System (Login & Logout)
- 📊 Attack Visualization Dashboard
- 🌑 Dark SOC-Style UI
- ⏱ Auto-Refresh Monitoring

---

## 🛠 Tech Stack

- Python
- Flask
- SQLite
- Chart.js
- HTML & CSS

---

## 🧠 How It Works

1. Logs are read and stored in SQLite database.
2. Detection engine analyzes failed login attempts.
3. Alerts are generated if threshold exceeds limit.
4. Dashboard displays logs, alerts, and attack statistics.
5. Login system secures dashboard access.

---

## ⚙️ How To Run

```bash
pip install flask
python app.py
 
## 📷 Screenshots

### 🔐 Login Page
![Login](screenshots/login.png)

### 📊 Dashboard
![Dashboard](screenshots/dashboard.png)

### 🚨 Alerts
![Alerts](screenshots/alerts.png)
