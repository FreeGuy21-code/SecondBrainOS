# 🧠 SecondBrain OS

> **A fully local, AI-powered privacy and security guardian for Windows.**  
> Monitors every app, intercepts every download, scans every file — and explains everything in plain English. No cloud. No subscriptions. Nothing ever leaves your machine.

---

## 📸 What It Does

SecondBrain OS runs silently in your **Windows system tray** and works across three layers simultaneously:

| Layer | What it does |
|---|---|
| 📥 **Download Interception** | Intercepts every file before you open it, scans it, summarises it with AI |
| 🛡️ **File Threat Scanner** | Watches your folders in real time and detects malware, ransomware, keyloggers |
| 👁️ **App Behaviour Monitor** | Tracks every running app for suspicious file access, network calls, and process spawning |

---

## ✨ Features

- **🧠 AI File Summariser** — Before you open any PDF, Word doc, Excel, or script, SecondBrain reads it and tells you in plain English what it contains
- **🔍 Real-Time Threat Scanner** — Detects ransomware, keyloggers, reverse shells, crypto miners, and obfuscated code using pattern matching + local LLM
- **🐳 Docker Sandbox** — Execute suspicious files safely in an isolated Linux container with no network access, before trusting them
- **👁️ Live App Monitor** — Every running app is continuously watched for sensitive file access, unusual network connections, dangerous child processes, and camera/microphone usage
- **📊 Floating HUD** — Always-on-top overlay showing live stats (apps monitored, threats detected, files scanned) updated every 5 seconds
- **📋 Daily Digest** — Every morning at 9 AM, a plain-English summary of everything SecondBrain caught — threats blocked, risky apps, files scanned
- **🔒 Quarantine System** — Detected threats are moved to a secure quarantine folder with one click
- **⚙️ Persistent Whitelist** — Files you trust are remembered permanently across restarts — you will never be asked about the same safe file twice
- **🤖 100% On-Device AI** — All AI inference runs locally via Ollama (LLaMA 3.2). No internet required, no cloud APIs, no data ever leaves your machine

---

## 🏗️ Architecture

```
SecondBrain OS
│
├── 📥 Download Watcher         → Intercepts new files in Downloads & Desktop
├── 📁 File System Watcher      → Monitors Downloads, Desktop, Documents, Temp
├── 👁️  Privacy Agent            → Scans all running processes every 5 seconds
│
├── 🧠 Core Engine
│   ├── Security Engine         → Pattern scan + Ollama AI classification
│   ├── Content Scanner         → Reads inside PDFs, DOCX, XLSX, archives, images
│   ├── File Summariser         → AI plain-English summary of file contents
│   ├── Sandbox (Docker)        → Isolated Linux container for safe execution
│   └── Daily Digest            → Logs events, fires morning summary at 9 AM
│
├── 🖥️  UI Layer
│   ├── System Tray Icon        → Right-click menu for all features
│   ├── Win32 HUD Overlay       → Floating stats window (bottom-right corner)
│   └── Notifier (Popups)       → Win32 MessageBox alerts with action buttons
│
└── 💾 Local Storage (~/.secondbrain/)
    ├── quarantine/             → Blocked threat files
    ├── whitelist.json          → User-approved files
    ├── scanned_hashes.json     → Hash DB of already-scanned files
    └── digest_log.json         → Event log for daily digest
```

---

## 🛠️ Tech Stack

| Category | Technology |
|---|---|
| Language | Python 3.13 |
| Local AI Runtime | Ollama |
| AI Model | LLaMA 3.2 |
| Sandboxing | Docker |
| Process Monitoring | psutil |
| File Monitoring | Watchdog |
| File Parsing | PyMuPDF, python-docx, openpyxl, python-pptx, Pillow |
| HTTP Client | httpx |
| System Tray | pystray |
| UI / Popups | Win32 API (ctypes) |
| Hardware | AMD Ryzen AI (CPU/NPU via ROCm) |

---

## ⚙️ Prerequisites

Before running SecondBrain OS, make sure you have the following installed:

- **Windows 10/11**
- **Python 3.10+** → [python.org](https://python.org)
- **Ollama** → [ollama.com](https://ollama.com) — pull the model with:
  
```
bash
  ollama pull llama3.2
  
```
- **Docker Desktop** → [docker.com](https://docker.com/products/docker-desktop) — must be running before launch

---

## 📦 Installation

**1. Clone the repository**
```
bash
git clone https://github.com/yourusername/SecondBrainOS.git
cd SecondBrainOS
```

**2. Install Python dependencies**
```
bash
pip install pystray pillow watchdog psutil docker httpx pymupdf python-docx openpyxl python-pptx py7zr
```

**3. Start Ollama and pull the model**
```
bash
ollama serve
ollama pull llama3.2
```

**4. Start Docker Desktop**

Make sure Docker Desktop is running and shows **"Engine running"** in green.

**5. Run SecondBrain OS**
```
bash
cd tray
python main.py
```

Look for the 🧠 icon in your system tray (bottom right). Right-click it for options.

---

## 🚀 Usage

| Action | How |
|---|---|
| View threats | Right-click tray icon → 🔴 File Threats |
| View app privacy report | Right-click tray icon → 🔍 Privacy Alerts |
| View daily digest | Right-click tray icon → 📋 Daily Digest |
| Open quarantine folder | Right-click tray icon → 📁 Open Quarantine |
| View live stats | Look at the floating HUD (bottom-right of screen) |
| Intercept a download | Just download any file — SecondBrain intercepts it automatically |

---

## 📁 Project Structure

```
SecondBrainOS/
└── tray/
    ├── main.py               # Entry point — dependency checks, boot
    ├── tray_app.py           # Core orchestrator — wires everything together
    ├── security_engine.py    # Threat scanner + AI classification
    ├── privacy_agent.py      # Live process monitor + risk scorer
    ├── content_scanner.py    # File content extractor (PDF, DOCX, images etc.)
    ├── file_summarizer.py    # AI plain-English file summariser
    ├── sandbox.py            # Docker sandbox execution
    ├── daily_digest.py       # Daily summary scheduler + logger
    ├── download_watcher.py   # New download interceptor
    ├── watcher.py            # File system event monitor
    ├── notifier.py           # Win32 popup dialogs
    ├── hud.py                # Floating Win32 HUD overlay
    ├── startup.py            # Windows Registry boot registration
    └── assets/
        └── icon.ico          # Tray icon
```

---

## 🔒 Privacy Guarantee

SecondBrain OS is built on a single principle: **your data never leaves your machine.**

- All AI inference runs locally via Ollama
- No telemetry, no analytics, no cloud APIs
- No internet connection required after initial setup
- All logs stored locally at `~/.secondbrain/`

---

## 💰 Cost

₹0 / $0 — Built entirely on free and open-source technologies. No subscriptions, no API keys, no cloud bills.

---

**AMD Slingshot 2026** — National Student Startup Idea Challenge  
Theme: **AI + Cybersecurity & Privacy**

---

Built with ❤️ — 100% local, 100% private, 100% yours.
