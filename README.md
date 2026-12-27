# HoneyWatch 🍯🛡️

![Python](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Core Dependencies](https://img.shields.io/badge/core%20deps-stdlib%20only-4B5563)
![Streamlit](https://img.shields.io/badge/streamlit-1.50%2B-FF4B4B?logo=streamlit&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)
![Status](https://img.shields.io/badge/status-educational%20only-orange)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)

A lightweight, **low-interaction SSH & Telnet honeypot** in Python paired with a
separate, read-only **Streamlit telemetry dashboard**.

The honeypot (`honeypot.py`) imitates an OpenSSH banner and a fake Telnet login
prompt, recording every interaction as safely escaped JSON Lines (`honeypot.jsonl`).
Nobody can log in, and nothing typed by a client is ever executed. The optional
dashboard (`dashboard.py`) runs separately to visualize sessions, credentials,
client banners, and errors without adding any third-party dependencies to the
honeypot core.

> ⚠️ **Educational use only.** See [Safety](#-safety) and [License](#-license) below.

---

## Screenshots

| | |
| --- | --- |
| ![Screenshot 1](screenshots/Screenshot%202026-12-24%20200332.png) | ![Screenshot 2](screenshots/Screenshot%202026-12-24%20200358.png) |
| ![Screenshot 3](screenshots/Screenshot%202026-12-24%20200446.png) | ![Screenshot 4](screenshots/Screenshot%202026-12-24%20200506.png) |
| ![Screenshot 5](screenshots/Screenshot%202026-12-24%20200524.png) | ![Screenshot 6](screenshots/Screenshot%202026-12-24%20200634.png) |
| ![Screenshot 7](screenshots/Screenshot%202026-12-24%20200710.png) | ![Screenshot 8](screenshots/Screenshot%202026-12-24%20200733.png) |

---

## 📁 Project Structure

```text
honeywatch/
├── .streamlit/
│   └── config.toml                # Minimalist light-gray Streamlit theme
├── honeypot.py                    # Core SSH & Telnet honeypot (stdlib only)
├── dashboard.py                   # Read-only Streamlit telemetry dashboard
├── test_honeypot.py               # Async unit tests (IsolatedAsyncioTestCase)
├── requirements-dashboard.txt     # Optional dependencies for dashboard.py only
├── sample_honeypot.jsonl          # 40 synthetic events (RFC 5737 IPs) for previews
├── .gitignore
├── LICENSE                        # MIT License
└── README.md
```

*(Running `honeypot.py` creates `honeypot.jsonl` locally — keep live logs out of Git.)*

---
git clone https://github.com/pahan-hettiarachchi/honeywatch.git
cd honeywatch
---

## ✅ Requirements

- **Core honeypot (`honeypot.py` & tests):** Python **3.8+** — **no third-party packages required**.
- **Dashboard (`dashboard.py` — optional):** Python **3.10+** recommended, plus `streamlit>=1.50.0`, `pandas>=2.2.0`, and `altair>=5.0.0` (listed in `requirements-dashboard.txt`).

---

## 🚀 Quick Start

Use separate terminals so the dashboard, honeypot server, and manual tests can run side by side.

### Terminal 1 — Telemetry Dashboard *(optional)*

```bash
python -m venv .venv
# Windows (PowerShell):
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements-dashboard.txt
streamlit run dashboard.py
```

This opens **`http://localhost:8501`**. If PowerShell blocks `Activate.ps1`, run
`.\.venv\Scripts\python.exe -m streamlit run dashboard.py` directly.

### Terminal 2 — Honeypot Server

No virtual environment is required for `honeypot.py`:

```bash
python3 honeypot.py      # Windows: python honeypot.py
```

It listens on `127.0.0.1` (your machine only): **SSH `2222`**, **Telnet `2323`**.
Press `Ctrl+C` to stop.

**CLI options:**

| Flag | Default | Description |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Address to bind listeners on |
| `--ssh-port` | `2222` | Fake SSH banner port |
| `--telnet-port` | `2323` | Fake Telnet login port |
| `--log` | `honeypot.jsonl` | Output path for JSON Lines log |

---

## 🧪 Try It & Test (Terminal 3)

Never use real usernames or passwords while testing.

### Automated unit tests

`test_honeypot.py` binds ephemeral ports (`0`) and writes to a temporary directory, so
it runs cleanly even while `honeypot.py` is active:

```bash
python3 -m unittest -v   # Windows: python -m unittest -v
```

### Live SSH banner probe

```bash
ssh -p 2222 test@127.0.0.1
```

Fails by design right after banner exchange — the client banner is logged in `honeypot.jsonl`.

### Live Telnet login probe

**macOS / Linux / WSL:**

```bash
nc 127.0.0.1 2323
```

**Windows (PowerShell — `nc` is not built in):**

```powershell
python -c "import socket; s=socket.create_connection(('127.0.0.1',2323)); print(s.recv(1024).decode(),end='',flush=True); s.sendall((input()+'\r\n').encode()); print(s.recv(1024).decode(),end='',flush=True); s.sendall((input()+'\r\n').encode()); print(s.recv(1024).decode()); s.close()"
```

Type any fake username and password when prompted — the server replies `Login incorrect`
and logs the attempt. Click **Refresh data** in the dashboard sidebar to see new events.

---

## 📊 Dashboard Features

`dashboard.py` follows a collector-plus-viewer design: it reads JSONL files in
read-only mode with a minimalist light-gray theme (`.streamlit/config.toml`), keeps
all attacker-supplied strings out of raw HTML, and auto-invalidates its cache whenever
the log file changes.

- **Log source selector:** Switch between live `honeypot.jsonl`, bundled `sample_honeypot.jsonl` (40 synthetic events across 10 RFC 5737 test IPs and `127.0.0.1`), or any custom JSONL path.
- **Interactive filters:** Multi-select by **Service** and **Event type**, plain-text search (`regex=False`, so crafted payloads cannot break filtering), and a **Mask passwords** toggle for safe screenshots and exports.
- **KPI overview:** Total Events, Connections, Unique IPs, Login Attempts, and SSH Banners.
- **Minimalist Altair charts:** Activity Timeline (UTC, auto-bucketed), Service Split donut, Top Source IPs, Top Telnet Usernames, Top Telnet Passwords (hidden when masked), and Top SSH Client Banners.
- **Tabbed inspection views:** **Event Log**, **Credential Pairs** (grouped frequency counts), and **Session Endings** (`TimeoutError`, `ConnectionError`, `ValueError`).
- **One-click exports:** Download filtered results as CSV (`honeywatch-events.csv`) or JSONL (`honeywatch-filtered.jsonl`), honoring the password masking toggle.

---

## 📝 Log Format & Built-In Safeguards

Each event is written as a single JSON line (`json.dumps` escapes quotes and control
characters such as ANSI sequences):

```json
{"time": "2026-12-24T13:21:10.892014+00:00", "service": "telnet", "ip": "127.0.0.1", "port": 62198, "event": "login_attempt", "username": "admin", "password": "123456"}
```

**Recorded event types:** `connect`, `client_banner`, `login_attempt`, `ended`

**Hardcoded collector limits in `honeypot.py`:**

- Fake SSH banner: `SSH-2.0-OpenSSH_8.9p1`
- Per-line idle timeout: `TIMEOUT = 30` seconds
- Input truncation: `MAX_LINE = 256` bytes per field
- Reader buffer limit: `4096` bytes (`ValueError` logged cleanly on oversized lines)
- Concurrency cap: `MAX_CONNECTIONS = 50` simultaneous sessions

---

## 🛡️ Safety

- Deploy **only** on systems you own or have explicit written permission to use.
- If exposing beyond localhost, run inside a dedicated, isolated VM with no personal
  data and under a non-root user. Check your hosting provider's policies first.
- Live logs (`honeypot.jsonl`) contain source IP addresses and typed passwords. Keep
  them private and ensure `.gitignore` excludes `honeypot.jsonl`, `*.jsonl` (except
  `sample_honeypot.jsonl`), `.venv/`, and `__pycache__/`.
- Never enter real passwords when testing.

---

## ⚠️ Limitations

- Does not implement the full SSH protocol, so it cannot capture SSH passwords or shell commands.
- Experienced attackers and scanners can fingerprint it quickly as a low-interaction decoy.
- Log files are appended indefinitely with no built-in rotation.
- For a fuller medium-interaction SSH/Telnet honeypot, see [Cowrie](https://github.com/cowrie/cowrie).

---

## 📄 License

Released under the [MIT License](LICENSE).
````[cite: 11]
