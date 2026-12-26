# 🔐 SecureNetX — Network Vulnerability Scanner & Security Monitoring System

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Framework](https://img.shields.io/badge/Framework-Flask%203.1-black.svg)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/License-Defensive%20Security%20Academic-green.svg)]()
[![Status](https://img.shields.io/badge/Build-Passing-brightgreen.svg)]()

> **BCA Cybersecurity Capstone Project**  
> A centralized, automated, web-based platform for authorized network discovery, vulnerability assessment, continuous posture monitoring, risk prioritization, security recommendations, multi-format reporting, and remediation lifecycle tracking.

---

## 📋 Table of Contents
1. [Project Overview](#-project-overview)
2. [Key Signature Features](#-key-signature-features)
3. [System Architecture](#-system-architecture)
4. [Technology Stack](#-technology-stack)
5. [Security Health Score Formula](#-security-health-score-formula)
6. [Defensive Recommendation Engine](#-defensive-recommendation-engine)
7. [Installation & Quickstart](#-installation--quickstart)
8. [Default Authentication Credentials](#-default-authentication-credentials)
9. [Project Demonstration Guide (Viva / Presentation)](#-project-demonstration-guide)
10. [Safe Scanning Compliance](#-safe-scanning-compliance)

---

## 🎯 Project Overview

Traditional port scanners merely output open port numbers (e.g. `Port 23 Open`) without context or guidance. **SecureNetX** elevates standard network discovery into an enterprise-grade **Defensive Security Operations & Vulnerability Assessment Dashboard**.

Designed for system administrators, security analysts, and computer science students, SecureNetX:
- Discovers active devices across subnets (`127.0.0.1`, `192.168.1.0/28`, ranges, hostnames).
- Probes open ports and extracts service banners, HTTP security headers, and TLS configurations safely.
- Analyzes services against an integrated **Vulnerability & Threat Intelligence Database**.
- Quantifies network posture into an objective **Security Health Score (0–100)**.
- Provides actionable, copy-pasteable **Defensive Recommendations** (commands and configuration edits).
- Tracks vulnerabilities through a complete lifecycle (**Open → In Progress → Fixed**).
- Performs **Baseline Drift Analysis** to flag newly appeared attack surface or resolved weaknesses.
- Generates **Executive PDF Reports** (via ReportLab), **Interactive HTML Reports**, and **CSV Spreadsheets**.
- Schedules automated recurring audits (**Daily, Weekly, Monthly, or Custom Intervals**).
- Dispatches **Email Notifications** via SMTP on scan completion or Critical/High threat discovery.

---

## ⭐ Key Signature Features

| Feature | Description |
| :--- | :--- |
| **❤️ Security Health Score (0–100)** | Real-time security rating (Excellent, Good, Moderate, Poor, Critical Risk) factoring in CVSS severities, open port exposure, and plaintext protocols. |
| **💡 Recommendation Engine** | Never leaves the user hanging. Explains *why* a service is risky and provides exact commands to harden it. |
| **📅 Automated Recurring Scans** | APScheduler background worker for autonomous Daily, Weekly, Monthly, or interval audits. |
| **🔄 Baseline Comparison** | Compares current scans with previous runs to highlight *New*, *Fixed*, and *Unresolved* findings. |
| **📄 Multi-Format Reports** | One-click downloads for executive PDFs (with visual tables and canvas headers), standalone HTMLs, and CSVs. |
| **🖥️ Asset Inventory** | Centralized device tracking showing IP, hostname, OS fingerprint heuristics, first seen, and baseline open ports. |
| **🛠️ Remediation Board** | Interactive status workflow: `Open` 🔴 &rarr; `In Progress` 🟡 &rarr; `Fixed` 🟢. |
| **📧 Automated Notifications** | SMTP integration for scan completion summaries and instant alerts for Critical/High findings. |
| **🛡️ Safe-Scan Mode** | Non-destructive TCP 3-way handshake checks with configurable thread limits and socket timeouts. |
| **👥 Role-Based Access & Audit** | Admin and Analyst user tiers with tamper-evident audit logging for all operations. |

---

## 🏗️ System Architecture

```
                       ┌─────────────────────────────────────────┐
                       │          SecureNetX Web Console         │
                       │    (HTML5 / CSS3 / JS / Chart.js)       │
                       └────────────────────┬────────────────────┘
                                            │
                               ┌────────────▼────────────┐
                               │   Flask REST / Web API  │
                               └────────────┬────────────┘
                                            │
          ┌─────────────────────────────────┼────────────────────────────────┐
          ▼                                 ▼                                ▼
┌──────────────────┐              ┌──────────────────┐             ┌──────────────────┐
│ Network Discovery│              │ Service & Banner │             │  Vulnerability   │
│  & Port Scanner  │              │    Inspection    │             │ Assessment Engine│
└─────────┬────────┘              └─────────┬────────┘             └─────────┬────────┘
          │                                 │                                │
          └─────────────────────────────────┼────────────────────────────────┘
                                            ▼
                                ┌────────────────────────┐
                                │ Health Score Algorithm │
                                └───────────┬────────────┘
                                            │
               ┌────────────────────────────┴────────────────────────────┐
               ▼                                                         ▼
    ┌──────────────────────┐                                  ┌──────────────────────┐
    │   Report Generator   │                                  │ Notification Service │
    │    (PDF, HTML, CSV)  │                                  │     (SMTP Email)     │
    └──────────────────────┘                                  └──────────────────────┘
```

---

## 🛠️ Technology Stack

- **Backend:** Python 3.10+ with Flask 3.1
- **Database:** SQLite 3 (`securenetx.db`) with relational integrity and foreign keys
- **Scanning Engine:** Multi-threaded safe socket connect (`concurrent.futures`), banner grabbing, TLS negotiation
- **Vulnerability Engine:** Custom defensive risk matrix with CVE and CVSS score mappings
- **Scheduler:** APScheduler (Advanced Python Scheduler) `BackgroundScheduler`
- **PDF Generation:** ReportLab 5.0 (Platypus flowables, custom canvas headers, page numbering)
- **Frontend:** HTML5, Modern CSS3 Cyber Theme (Dark Navy / Glassmorphism), FontAwesome 6, Chart.js 4
- **Security:** Werkzeug password hashing (scrypt / pbkdf2), session security, audit trails

---

## ❤️ Security Health Score Formula

The **Security Health Score (0–100)** starts at a perfect 100 points and deducts penalties based on network exposure:

$$\text{Score} = 100 - (\text{Critical} \times 20) - (\text{High} \times 10) - (\text{Medium} \times 4) - (\text{Low} \times 1.5) - (\text{Info} \times 0.5) - \text{Port Exposure} - \text{Risky Protocols}$$

### Rating Tiers
- **90 – 100:** `Excellent` (Green `#10B981`) — Resilient posture, minimal attack surface.
- **75 – 89:** `Good` (Blue `#3B82F6`) — Healthy defense, minor configuration updates needed.
- **50 – 74:** `Moderate` (Yellow `#F59E0B`) — Noticeable exposure; multiple medium/high risks require scheduled remediation.
- **25 – 49:** `Poor` (Orange `#F97316`) — Substantial security deficiencies; high risk of credential compromise.
- **0 – 24:** `Critical Risk` (Red `#EF4444`) — Severe risks detected (e.g., Telnet, unauth DBs, critical CVEs). Immediate lockdown required.

---

## 💡 Defensive Recommendation Engine

SecureNetX bridges the gap between identification and remediation:

| Detected Service / Port | Identified Risk | Severity | Actionable Recommendation |
| :--- | :--- | :--- | :--- |
| **Port 23 (Telnet)** | Cleartext credentials easily sniffed | **Critical** (CVSS 9.8) | Disable Telnet service (`systemctl disable telnet.socket`). Migrate to SSH version 2 with ed25519 keys. |
| **Port 6379 (Redis)** | Unauthenticated in-memory cache | **Critical** (CVSS 9.8) | Bind Redis strictly to `127.0.0.1`, enable `protected-mode yes`, and set strong `requirepass`. |
| **Port 445 (SMB)** | EternalBlue / Ransomware propagation | **High** (CVSS 8.8) | Block TCP 445 at perimeter firewalls. Disable SMBv1 (`Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`) and enforce SMB signing. |
| **Port 3306 (MySQL)** | Direct database attack surface | **High** (CVSS 8.5) | Set `bind-address = 127.0.0.1` in `mysqld.cnf`. Restrict remote access through SSH tunnels or private VPN. |
| **Port 3389 (RDP)** | Automated credential brute-forcing | **High** (CVSS 8.1) | Place RDP behind Remote Desktop Gateway or VPN. Enforce Network Level Authentication (NLA) and account lockouts. |
| **Port 80 (HTTP)** | Unencrypted web traffic | **Medium** (CVSS 5.3) | Issue SSL/TLS certificate (Certbot / Let's Encrypt) and enforce HTTP &rarr; HTTPS 301 redirection. |
| **Web Service (No HSTS)** | Susceptible to SSL-stripping | **Medium** (CVSS 5.4) | Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` header. |

---

## 🚀 Installation & Quickstart

### Prerequisites
- Python 3.10, 3.11, 3.12, 3.13, or 3.14
- Web Browser (Chrome, Firefox, Edge, Safari)

### 1. Clone or Open Project
```bash
git clone <your-github-repo-url>
cd SecureNetX
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Initialize Database & Seed Demo Data
```bash
python database.py
python seed_demo_data.py
```

### 4. Run the Web Server
```bash
python app.py
```

### 5. Access the Web Dashboard
Open your web browser and navigate to:
```
http://127.0.0.1:5000
```

---

## ☁️ Deploying to GitHub & Vercel

SecureNetX includes a Vercel Python serverless entrypoint (`api/index.py`) and routing config (`vercel.json`).

### 1. Push to GitHub
```bash
git init
git add .
git commit -m "Initial commit: SecureNetX ready for Vercel"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo>.git
git push -u origin main
```

### 2. Deploy on Vercel
1. Go to [vercel.com](https://vercel.com) &rarr; **Add New...** &rarr; **Project** and import your GitHub repository.
2. Add an Environment Variable in Vercel Project Settings:
   - `SECRET_KEY`: a strong random secret string for Flask session signing.
3. Click **Deploy**. Vercel automatically installs `requirements.txt` and serves the app via `api/index.py`.

> **Serverless Hosting Notes (Vercel):**
> - On Vercel, the filesystem is read-only outside `/tmp`, so SQLite (`securenetx.db`) and generated reports automatically use `/tmp` and seed demo data on cold start. Data in `/tmp` is ephemeral across serverless cold starts; for persistent production storage, swap SQLite for a managed database (e.g. Postgres/Turso).
> - Background APScheduler cron jobs are disabled in serverless mode, and scans run inline per request.
> - Cloud serverless functions cannot reach private LAN IP ranges (like `192.168.x.x`) inside your local network—use local execution (`python app.py`) to scan internal LAN subnets.

---

## 🔑 Default Authentication Credentials

| Role | Username | Password | Privileges |
| :--- | :--- | :--- | :--- |
| **System Administrator** | `admin` | `admin123` | Full control: launch scans, configure schedules, edit SMTP settings, manage audit logs. |
| **Cybersecurity Analyst** | `analyst` | `analyst123` | Operational access: review scans, change remediation status, download security reports. |

*(Demo login buttons are available on the login page for 1-click credential auto-fill).*

---

## 🎓 Project Demonstration Guide (For Viva & Presentation)

When presenting SecureNetX to examiners or professors:

1. **Dashboard Overview:**
   - Log in as `admin`.
   - Point out the **Security Health Score (85/100 — Good)** radial gauge.
   - Explain how the score is dynamically derived from findings, open ports, and risky protocols.
   - Show the **Severity Doughnut** and **Security Health Score Trend** line chart over consecutive scans.

2. **Launching a Live Safe Scan:**
   - Click **"Launch Scan"**.
   - Input `127.0.0.1` (or local subnet).
   - Select **"Standard Scan"** and click **Start Assessment**.
   - Show how the background thread safely inspects open ports, detects banners, evaluates vulnerability rules, and updates the dashboard asynchronously.

3. **Defensive Recommendations & Remediation Lifecycle:**
   - Navigate to **"Vulnerabilities"**.
   - Filter by `Critical` or `High`.
   - Click on a finding (e.g. MySQL or RDP).
   - Show the examiner the **Defensive Recommendation** and copy-pasteable configuration commands.
   - Change the vulnerability status from **Open &rarr; In Progress &rarr; Fixed** and watch the remediation counter update.

4. **Baseline Drift Comparison:**
   - Navigate to **"Scans & History"** &rarr; select **Scan #3**.
   - Point out the baseline tracker note: `"Comparison with Scan #2: 0 new, 2 fixed, 2 unresolved"`.
   - Explain why baseline comparison is crucial for enterprise vulnerability tracking.

5. **Security Report Generation:**
   - Navigate to **"Security Reports"**.
   - Select a scan and click **"Generate & Download Report"** (choose PDF).
   - Open the generated PDF: show the executive summary table, active host topology, open ports table, vulnerability breakdown, and remediation code blocks.
   - Also show the **Standalone HTML Report** (with print-friendly media styles) and **CSV Export** for SIEM/Excel ingestion.

6. **Scheduled Automation & Audit Compliance:**
   - Navigate to **"Scheduled Scans"** to demonstrate APScheduler automated recurrence (Daily/Weekly/Custom).
   - Navigate to **"Settings & Audit"** to showcase SMTP notification controls and the 50-event tamper-evident security audit log.

---

## 🛡️ Safe Scanning Compliance

SecureNetX is designed strictly for **defensive auditing and authorized security monitoring**:
- Employs standard TCP 3-way handshake connect calls.
- Contains **no offensive exploits, no denial-of-service triggers, and no destructive fuzzing payloads**.
- Enforces strict socket timeouts (0.8s – 1.5s) and concurrency caps to prevent network strain.
- Intended for authorized internal IT networks, academic laboratories, and defensive posture evaluation.

---

*Developed for BCA Cybersecurity Capstone — SecureNetX Project 2026.*
