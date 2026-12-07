# AegisNIDS — Easy Run Guide
> Works on any Windows laptop. No IDE, Git, or internet connection required after setup.

---

## Prerequisites

| Requirement | Notes |
|---|---|
| **Python 3.10 or later** | Download from [python.org](https://python.org). During install, check **"Add Python to PATH"**. |
| **CICIDS2017 CSV files** | Place in the project root (e.g. `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`). |
| **Npcap** *(optional)* | Only needed for live packet capture. Download from [npcap.com](https://npcap.com). |

---

## Option A — Double-Click Launchers (Easiest)

Three `.bat` files in the project folder do everything for you.

### First time only
```
Double-click:  1_INSTALL_FIRST_TIME.bat
```
Creates a Python virtual environment and installs all packages from the
local `wheelhouse\` folder. **No internet needed.** Takes 2–5 minutes.

### Every subsequent run

**Terminal 1 — Start the server:**
```
Double-click:  2_START_AEGISNIDS.bat
```
Activates `venv`, opens `http://127.0.0.1:8000` in your browser, and
starts the backend. Leave this window open.

**Terminal 2 — Run demo attacks:**
```
Double-click:  3_RUN_DEMO_ATTACKS.bat
```
Streams 4 random CICIDS2017 attack flows to the running server in blind
mode (the label is hidden until after the model predicts). No Nmap or
administrator privileges needed.

---

## Option B — PowerShell (One-Liners)

Open **Windows PowerShell** in the project folder (Shift + Right-click → "Open PowerShell window here").

### Activate venv + open dashboard + start server — single line
```powershell
.\venv\Scripts\Activate.ps1; Start-Process "http://127.0.0.1:8000"; python run_server.py
```

### CMD equivalent
```cmd
venv\Scripts\activate.bat && start http://127.0.0.1:8000 && python run_server.py
```

### Launch server in a background window, then run the 4-attack blind demo automatically
```powershell
Start-Process powershell -ArgumentList '-NoExit', '-Command', 'cd "' + (Get-Location) + '"; .\venv\Scripts\Activate.ps1; python run_server.py'; Start-Sleep 20; .\venv\Scripts\Activate.ps1; python replay_traffic.py --blind --count 4 --delay 2
```
This opens a separate PowerShell window for the server, waits 20 seconds
for all 8 models to load, then runs the blind demo in the current window.

---

## Option C — Manual Step-by-Step (CMD)

```cmd
cd /d "C:\path\to\cicids"

rem Activate virtual environment
venv\Scripts\activate.bat

rem Open dashboard in browser
start http://127.0.0.1:8000

rem Start server (keep this window open)
python run_server.py
```

In a **second** CMD window:
```cmd
cd /d "C:\path\to\cicids"
venv\Scripts\activate.bat
python replay_traffic.py --blind --count 4 --delay 2
```

---

## Demo Attack Commands

| Command | Description |
|---|---|
| `python replay_traffic.py --blind --count 4 --delay 2` | 4 random attacks, label hidden until model answers |
| `python replay_traffic.py --attack ddos --count 3 --delay 1.5` | Targeted DDoS replay |
| `python replay_traffic.py --attack hulk --count 3 --delay 1.5` | DoS Hulk replay |
| `python replay_traffic.py --attack bot --count 5 --delay 1` | Bot traffic replay |
| `python replay_traffic.py --list` | List all available attack types |

---

## Useful API Endpoints

| Endpoint | Purpose |
|---|---|
| `http://127.0.0.1:8000` | Live SOC Dashboard |
| `http://127.0.0.1:8000/health` | Backend health check (returns JSON) |
| `http://127.0.0.1:8000/api/stats` | Live detection statistics |
| `http://127.0.0.1:8000/api/alerts` | Recent alerts list |
| `http://127.0.0.1:8000/docs` | Interactive API documentation (Swagger) |

Reset the database between demos:
```powershell
Invoke-WebRequest -Uri http://127.0.0.1:8000/api/reset -Method POST
```
Or in CMD:
```cmd
curl -X POST http://127.0.0.1:8000/api/reset
```

---

## Transferring to Another Machine (USB / ZIP)

1. Copy the **entire project folder** to the USB drive or ZIP it.
   The `wheelhouse\` folder (≈1.4 GB) contains every required wheel — no internet needed on the target machine.
2. On the target machine, install **Python 3.10+** from [python.org](https://python.org) with "Add to PATH" checked.
3. Double-click **`1_INSTALL_FIRST_TIME.bat`** — done.

> **Do not** delete `wheelhouse\` or `requirements.txt`. They are required for offline installation.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `python: command not found` | Install Python 3.10+ and check "Add to PATH" |
| `venv\Scripts\activate.bat not found` | Run `1_INSTALL_FIRST_TIME.bat` first |
| Dashboard opens but shows nothing | Wait ~20 s for all 8 models to finish loading |
| `No CSV files found` | Place CICIDS2017 `.csv` files in the project root folder |
| Port 8000 already in use | Kill the other process: `netstat -ano | findstr :8000`, then `taskkill /PID <PID> /F` |
| PowerShell `Activate.ps1` blocked | Run: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
