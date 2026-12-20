# CyberWatch AI

CyberWatch AI is a lab-oriented network intrusion monitoring dashboard. It combines
live packet capture, CICIDS2017-style flow features, a Random Forest classifier,
behavioral detection rules, SQLite event history, and a React dashboard.

> This project is intended for defensive testing on systems and networks you own or
> are authorized to monitor. It is not a replacement for a production IDS.

## Features

- Live IPv4 packet capture with explicit capture status and error reporting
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
python -m uvicorn backend.main:app --reload
```

To bind capture to a particular local IPv4 interface:

```powershell
$env:CYBERWATCH_CAPTURE_INTERFACE="192.168.1.10"
python -m uvicorn backend.main:app --reload
```

The dashboard monitors real traffic only. If live capture cannot start, the backend
remains available and reports `unavailable`; the dashboard shows **NET:OFF** and
the capture error. Run with capture privileges and choose the correct interface to
restore monitoring.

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

## Notifications

CyberWatch can push high-severity alerts to a webhook. This is **off by default**:
nothing is sent unless `CYBERWATCH_WEBHOOK_URL` is set in the backend environment.

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `CYBERWATCH_WEBHOOK_URL` | *(unset = disabled)* | HTTP(S) endpoint that receives `POST` requests with JSON bodies |
| `CYBERWATCH_WEBHOOK_FORMAT` | `json` | `json` for the minimal generic payload, `discord` for a Discord-compatible embed message |
| `CYBERWATCH_WEBHOOK_MIN_SEVERITY` | `high` | Minimum severity that triggers a notification (`high` or `medium`) |

Keep webhook secrets in the environment only. Never commit a real webhook URL;
Discord webhook URLs embed an auth token in their path.

### Which alerts are sent

Eligibility is determined by static severity metadata attached to each detection
rule and model category (see `backend/utils/attack_map.py`). `high` severity covers
known-exploit probes, brute force, DoS spikes, and C2 beaconing; scans and web
probes are `medium`. `Normal`/`Benign` traffic has no severity and is never sent.
The model's per-packet confidence score is deliberately **not** used for eligibility:
confidence measures how sure the model is, severity measures how much the behavior
matters. An alert with 1% confidence and `high` severity is still sent; a scan with
99% confidence is not (at the default threshold).

### Delivery semantics

- Events flow through a bounded queue (64 slots). If the notifier falls behind,
  the **oldest** pending events are dropped — capture, inference, logging and the
  dashboard are never blocked or slowed by notification delivery.
- Duplicate alerts (same rule/classification, source and destination within 5
  minutes) are suppressed.
- Deliveries are spaced at least 5 seconds apart; each request times out after
  10 seconds; failed deliveries are retried at most once, and only for transport
  errors or HTTP 5xx (a 4xx is a permanent failure).
- After consecutive failed events, the notifier pauses for 60 seconds instead of
  hammering a dead endpoint.
- TLS certificates are verified with the default trust store. Redirects are
  **not** followed (a redirect could relay the URL's embedded token elsewhere).
- All log lines redact the webhook URL down to `scheme://host/[redacted]` —
  tokens in the path or query never appear in logs. The payload contains only
  metadata (IPs, classification, rule, ATT&CK technique); no packet payloads
  or credentials are included.
- On backend shutdown the worker drains pending events for at most 5 seconds,
  then cancels.

### Testing locally without external delivery

Save this as `receiver.py` and run it:

```python
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

class R(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        print(json.dumps(json.loads(body), indent=2))
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", 8099), R).serve_forever()
```

Then point the backend at it (PowerShell, before starting uvicorn):

```powershell
$env:CYBERWATCH_WEBHOOK_URL = "http://127.0.0.1:8099/hook"
```

Generate an eligible alert in your lab (e.g. a port scan against a monitored
host is `medium` — a SYN-rate spike or brute force pattern is `high`), and the
receiver prints the JSON payload. Only point `CYBERWATCH_WEBHOOK_URL` at a real
external service (e.g. a Discord channel) after verifying the payload content,
and only with explicit authorization.

### Privacy implications

Notification payloads contain source/destination IPs, protocol, classification,
rule id and ATT&CK mapping. Sending these to an external service discloses
information about your network's internal addressing and detected activity to
that service's operator. For lab use, prefer a local receiver.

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
