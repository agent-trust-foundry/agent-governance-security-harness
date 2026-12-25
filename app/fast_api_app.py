"""FastAPI serving entrypoint for Google ADK runtime (otel_to_cloud=False)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from google.adk.cli.fast_api import get_fast_api_app

from app.config import load_settings


def _ensure_sqlite_wal(db_path: Path) -> None:
    """Enable WAL journaling for resilient concurrent reads on single-host SQLite."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")


def create_fastapi_app():
    settings = load_settings()
    settings.ensure_dirs()
    _ensure_sqlite_wal(settings.sessions_db_path)
    _ensure_sqlite_wal(settings.memory_db_path)

    agents_dir = str(settings.repo_root)
    return get_fast_api_app(
        agents_dir=agents_dir,
        session_service_uri=settings.sessions_db_uri,
        memory_service_uri=settings.memory_db_uri,
        web=False,
        otel_to_cloud=False,  # Cloud-agnostic: export via OTEL_EXPORTER_OTLP_TRACES_ENDPOINT only.
    )


app = create_fastapi_app()
