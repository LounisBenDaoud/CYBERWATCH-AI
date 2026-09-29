# CyberWatch AI

CyberWatch AI is a lab-oriented network intrusion monitoring dashboard. It combines
live packet capture, CICIDS2017-style flow features, a Random Forest classifier,
behavioral detection rules, SQLite event history, and a React dashboard.

> This project is intended for defensive testing on systems and networks you own or
> are authorized to monitor. It is not a replacement for a production IDS.

## Features

- Live IPv4 packet capture with automatic simulated-traffic fallback
- CICIDS2017-aligned machine-learning pipeline
- Behavioral detection for port scans, authentication attacks, web attacks, exploit
  probes, botnet-style beaconing, and denial-of-service patterns
- FastAPI REST API and WebSocket event stream
- SQLite prediction history and summary statistics
- React, Vite, and Tailwind dashboard

Runtime events use these categories:

- `Normal`
- `DoS/DDoS`
- `PortScan`
- `BruteForce`
- `WebAttack`
- `Botnet`
- `Exploit`

## Project Layout

```text
backend/                 FastAPI app, live capture, rules, API, and persistence
data/CICIDS2017/         Local training data (not committed)
frontend/                React dashboard
model/                   Training, evaluation, and preprocessing code
logs/                    Local runtime logs (not committed)
storage/                 Local SQLite state (not committed)
```

## Requirements

- Python 3.11 or newer
- Node.js 18 or newer
- npm
- Administrator/root privileges for live packet capture

## Setup

Run the following commands from the repository root.

### 1. Install the backend

```powershell
python -m venv .venv
& ".\.venv\Scripts\Activate.ps1"
python -m pip install -r backend\requirements.txt
```

### 2. Prepare the dataset and model

Place CICIDS2017 CSV or Parquet exports under `data/CICIDS2017/`, or create a local
sample with the included downloader:

```powershell
python model\download_cicids2017_sample.py
python model\train.py
```

Training creates the following local artifacts, which are intentionally excluded from
Git:

```text
model/threat_model.pkl
model/scaler.pkl
model/label_encoder.pkl
```

Optional evaluation:

```powershell
python model\evaluate.py
```

### 3. Start the backend

For real traffic, open PowerShell as Administrator:

```powershell
$env:CYBERWATCH_CAPTURE_MODE="auto"
python -m uvicorn backend.main:app --reload
```

To bind capture to a particular local IPv4 interface:

```powershell
$env:CYBERWATCH_CAPTURE_MODE="auto"
$env:CYBERWATCH_CAPTURE_INTERFACE="192.168.1.10"
python -m uvicorn backend.main:app --reload
```

For guaranteed demonstration traffic without capture privileges:

```powershell
$env:CYBERWATCH_CAPTURE_MODE="simulate"
python -m uvicorn backend.main:app --reload
```

The backend must be started from the repository root so imports such as
`backend.main` resolve correctly.

### 4. Start the frontend

In a second terminal:

```powershell
cd frontend
npm ci
npm run dev
```

Open:

- Dashboard: <http://127.0.0.1:5173/>
- API: <http://127.0.0.1:8000/>
- Swagger UI: <http://127.0.0.1:8000/docs>
- Capture status: <http://127.0.0.1:8000/capture/status>

The dashboard display interval defaults to 2.5 seconds. To change it before starting
the frontend:

```powershell
$env:VITE_EVENT_DISPLAY_INTERVAL_MS="1500"
npm run dev
```

Values are clamped between 250 and 10,000 milliseconds.

## Capture Configuration

| Variable | Purpose |
|---|---|
| `CYBERWATCH_CAPTURE_MODE=auto` | Attempt live capture and fall back to simulation if unavailable |
| `CYBERWATCH_CAPTURE_MODE=simulate` | Always use generated CICIDS2017-style traffic |
| `CYBERWATCH_CAPTURE_INTERFACE=<IPv4>` | Bind live capture to a specific local IPv4 address |
| `PERFORMANCE_MODE=true` | Reduce capture and processing frequency on constrained systems |

Verify the active mode with:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/capture/status
```

The response should report `"mode": "live"` when raw capture is active.

## Detection Sources

CyberWatch combines two detection sources:

- `MODEL`: Random Forest classification of CICIDS2017-style flow features
- `RULE`: deterministic correlation of high-signal live behaviors

Behavioral rules take priority for the event that triggered them. The original model
classification and confidence remain attached to the WebSocket event for comparison.

| Category | Live behavior |
|---|---|
| `PortScan` | 12 initial TCP SYNs to 12 distinct ports within 10 seconds |
| `BruteForce` | 8 initial connections to ports 21, 22, 23, or 3389 within 30 seconds |
| `WebAttack` | Nikto user agent, suspicious HTTP paths, or a rapid HTTP path sweep |
| `Exploit` | Shellshock or Log4Shell delivery markers in plaintext TCP payloads |
| `Botnet` | Repeated connections to lab C2 ports 4444, 6667, or 6697 |
| `DoS/DDoS` | SYN-rate or packet-rate spikes within a three-second window |

Rules use cooldowns to avoid flooding the dashboard. Payload inspection is limited to
the first 16 KiB of each plaintext packet, and raw payloads are not persisted. HTTPS
paths cannot be inspected without TLS termination.

DHCP bootstrap broadcasts on UDP ports 67/68 involving `0.0.0.0` or
`255.255.255.255` are excluded before inference because they are normal infrastructure
traffic and can otherwise produce low-confidence model false positives.

## API

| Endpoint | Description |
|---|---|
| `POST /predict` | Classify one CICIDS2017-style feature payload |
| `GET /logs` | Return paginated prediction history |
| `GET /stats` | Return counts and average confidence by category |
| `GET /capture/status` | Report the active traffic source and capture interface |
| `WS /ws/feed` | Stream classified live events |

Example prediction request:

```json
{
  "src_ip": "10.0.0.5",
  "dst_ip": "10.0.0.10",
  "protocol": "TCP",
  "features": {
    "Destination Port": 443,
    "Protocol": 6,
    "Flow Duration": 1820000,
    "Total Fwd Packets": 14,
    "Total Backward Packets": 11,
    "Flow Bytes/s": 16842.5
  }
}
```

## Git and Data Hygiene

The repository intentionally excludes:

- Python virtual environments and caches
- Node dependencies and frontend builds
- CICIDS2017 CSV/Parquet files
- Trained model and preprocessing artifacts
- SQLite databases, WAL files, and runtime logs
- Packet captures, local environment files, and private keys
- Local process notes and assistant prompt metadata

These files are local or generated and should not be committed. A fresh clone must
download or supply the dataset and train the model before starting the backend.

## Limitations

- Live features approximate CICFlowMeter output and do not exactly reproduce offline
  CICIDS2017 feature extraction.
- Model confidence is not a substitute for rule evidence or analyst review.
- Encrypted application payloads are not inspected.
- Behavioral thresholds are designed for a controlled lab and require tuning before
  use on larger networks.
