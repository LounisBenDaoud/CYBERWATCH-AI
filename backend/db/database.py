from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import declarative_base

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STORAGE_DIR = PROJECT_ROOT / "storage"
DATABASE_PATH = STORAGE_DIR / "cyberwatch_ai.db"
DATABASE_URL = f"sqlite:///{DATABASE_PATH.as_posix()}"

STORAGE_DIR.mkdir(parents=True, exist_ok=True)

Base = declarative_base()
