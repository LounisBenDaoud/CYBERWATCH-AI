# CyberWatch AI

CyberWatch AI is a network intrusion monitoring dashboard built with:

- A React + Tailwind frontend for live monitoring
- A FastAPI backend with REST endpoints, WebSocket streaming, and SQLite logging
- A CICIDS2017-aligned machine learning pipeline for flow-based intrusion detection

The system groups CICIDS2017 labels into these runtime categories:

- `Benign`
- `DoS/DDoS`
- `PortScan`
- `BruteForce`
- `WebAttack`
- `Botnet`
- `Exploit`

## Features

- Live dashboard with threat summary cards, traffic feed, alert log, and confidence chart
- FastAPI backend with `POST /predict`, `GET /logs`, `GET /stats`, and `GET /capture/status`
- WebSocket stream at `GET /ws/feed`
- SQLite persistence for prediction history
- CICIDS2017 training and evaluation pipeline
- Live packet capture that emits CICIDS2017-style flow features
- Automatic fallback to a CICIDS2017-style simulator when live capture is unavailable

## Project Structure

```text
CyberWatch AI/
|-- backend/          FastAPI app, database layer, WebSocket feed, live capture
|-- data/             CICIDS2017 CSVs and legacy data files
|-- docs/             Project notes and supporting documentation
|-- frontend/         React + Vite + Tailwind dashboard
|-- logs/             Runtime log files
|-- model/            Training, preprocessing, evaluation, saved model artifacts
|-- storage/          SQLite database and generated runtime storage
|-- README.md
```

## Requirements

- Python 3.11+ recommended
- Node.js 18+ recommended
- npm
- On Windows, Administrator privileges are recommended for raw-socket live capture

## Dataset Setup

This repo now expects CICIDS2017 training data under:

```text
data/CICIDS2017/
```

You have two supported ways to populate that folder:

- Put the official CICIDS2017 CSV or parquet exports there directly.
- Run `python model\download_cicids2017_sample.py` to build a clean local CSV subset from the
  Hugging Face dataset viewer API.

Important notes:

- The old `NSL-KDD` files are no longer part of the active project dataset path.
- The old saved model artifacts in `model/` are considered stale after this migration.
- The backend will reject stale NSL-KDD-trained artifacts until you retrain on CICIDS2017.

## Quick Start

Open two terminals from the project root.

### 1. Train the CICIDS2017 Model

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
python model\download_cicids2017_sample.py
python model\train.py
```

This will:

- Download a clean CICIDS2017 subset if you use the helper script above
- Load all CICIDS2017 CSV or parquet files under `data/CICIDS2017/`
- Normalize the official labels into the app's grouped threat categories
- Build a deterministic stratified train/test split
- Scale the numeric flow features
- Train a class-balanced `RandomForestClassifier`
- Save `model/threat_model.pkl`, `model/scaler.pkl`, and `model/label_encoder.pkl`

### 2. Evaluate the Model

```powershell
python model\evaluate.py
```

This prints the holdout accuracy and classification report, then saves:

- `model/confusion_matrix.png`

### 3. Start the Backend

Choose one traffic source before starting the backend.

#### Option A: Real live traffic

Use this when you want the dashboard to classify packets captured from your machine's
active network interface.

On Windows, open PowerShell as Administrator first.

```powershell
.\.venv\Scripts\Activate.ps1
$env:CYBERWATCH_CAPTURE_MODE="auto"
uvicorn backend.main:app --reload
```

Optional: bind live capture to a specific local IPv4 address.

```powershell
.\.venv\Scripts\Activate.ps1
$env:CYBERWATCH_CAPTURE_MODE="auto"
$env:CYBERWATCH_CAPTURE_INTERFACE="192.168.1.87"
uvicorn backend.main:app --reload
```

#### Option B: Simulated CICIDS2017-style traffic

Use this when you want guaranteed demo traffic without requiring packet-capture
permissions.

```powershell
.\.venv\Scripts\Activate.ps1
$env:CYBERWATCH_CAPTURE_MODE="simulate"
uvicorn backend.main:app --reload
```

Backend URLs:

- API root: `http://127.0.0.1:8000/`
- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

### 4. Start the Frontend

```powershell
cd frontend
npm install
npm run dev
```

Frontend URL:

- Dashboard: `http://127.0.0.1:5173/`

On this Windows setup, if Vite cannot start because `esbuild` service mode fails
with `spawn EPERM`, `npm run dev` now falls back to serving the current
`frontend/dist/` build at the same URL so the dashboard can still open.

## Live Capture Notes

The backend supports both real live traffic and synthetic flow simulation:

- `CYBERWATCH_CAPTURE_MODE=auto`
  Tries live packet capture first. If capture fails, the backend falls back to the simulator.
- `CYBERWATCH_CAPTURE_MODE=simulate`
  Forces simulated traffic only.

Useful environment variables:

- `CYBERWATCH_CAPTURE_MODE=auto`
- `CYBERWATCH_CAPTURE_MODE=simulate`
- `CYBERWATCH_CAPTURE_INTERFACE=<local IPv4 address>`

Check the active capture mode at:

- `http://127.0.0.1:8000/capture/status`

You should see:

- `"mode": "live"` if real traffic capture is working
- `"mode": "simulated"` if the backend is using generated flow traffic

## Machine Learning Workflow

The active model pipeline is now based on CICIDS2017-style flow features.

The training code lives in:

- `model/preprocess.py`
- `model/train.py`
- `model/evaluate.py`

Included artifacts:

- `model/threat_model.pkl`
- `model/scaler.pkl`
- `model/label_encoder.pkl`
- `model/confusion_matrix.png`

### Feature Contract

The app uses a runtime subset of CICIDS2017-compatible numeric flow features, including:

- destination port and protocol
- flow duration
- forward/backward packet and byte totals
- packet length statistics
- flow and direction-specific IAT statistics
- TCP flag counters
- header-length counters
- initial TCP window sizes
- active and idle timing summaries

Live packet capture computes an approximate version of that feature set from raw packets.
It is much closer to CICIDS2017 than the old NSL-KDD approximation, but it is still an
online approximation rather than the exact original CICFlowMeter export.

## API Overview

### `POST /predict`

Runs a prediction on one CICIDS2017-style feature payload and saves the result to SQLite.

Request shape:

```json
{
  "src_ip": "10.0.0.5",
  "dst_ip": "104.18.32.47",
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

Response shape:

```json
{
  "classification": "WebAttack",
  "confidence": 94.7,
  "timestamp": "2026-03-17T12:42:11"
}
```

### `GET /logs`

Returns paginated prediction history.

Query params:

- `limit`
- `offset`

### `GET /stats`

Returns count and average confidence for each threat category.

### `GET /capture/status`

Returns the current traffic source mode and interface details.

### `WS /ws/feed`

Streams classified flow events in real time for the frontend dashboard.

## Storage

- SQLite database: `storage/cyberwatch_ai.db`
- Frontend production build output: `frontend/dist/`
- Runtime logs: `logs/`
- Project notes: `docs/the process.txt`

## Frontend Stack

- React
- Vite
- Tailwind CSS
- Recharts
- Lucide React

## Backend Stack

- FastAPI
- SQLAlchemy
- SQLite
- scikit-learn
- pandas
- numpy
- joblib
- raw sockets

## Migration Notes

- If you previously ran the NSL-KDD version of this project, retrain before starting the backend.
- If you want a clean post-migration dashboard history, remove `storage/cyberwatch_ai.db` manually.
- The frontend labels, simulator, live capture, and backend API are all aligned to the new CICIDS2017 taxonomy.
