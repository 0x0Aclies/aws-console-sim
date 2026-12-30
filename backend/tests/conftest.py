from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def sim_env(tmp_path_factory):
    """Spin up an isolated Moto server + temporary SQLite DB for tests."""
    db_dir: Path = tmp_path_factory.mktemp("sim_db")
    db_path = db_dir / "test_sim.db"

    os.environ["MOTO_IAM_LOAD_MANAGED_POLICIES"] = "true"
    os.environ["SIM_SQLITE_PATH"] = str(db_path)
    os.environ["SIM_SEED_BASELINE"] = "false"

    moto_port = _free_port()
    moto_url = f"http://127.0.0.1:{moto_port}"
    os.environ["MOTO_URL"] = moto_url

    from moto.server import ThreadedMotoServer

    server = ThreadedMotoServer(ip_address="127.0.0.1", port=moto_port)
    server.start()

    # Reload config settings after env overrides
    from app.config import settings
    from app.db import init_db

    settings.moto_url = moto_url
    settings.sqlite_path = db_path
    settings.seed_baseline_on_start = False
    init_db()

    yield {"moto_url": moto_url, "db_path": db_path, "moto_port": moto_port}

    server.stop()


@pytest.fixture(autouse=True)
def clean_state(sim_env):
    """Reset Moto and SQLite before every integration test."""
    from app.snapshots import reset_moto
    from app.db import reset_runtime_tables

    reset_moto()
    reset_runtime_tables(keep_snapshots=False)
    yield
