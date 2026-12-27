"""Shared setup for the browser checks: find Chromium, and serve a disposable CTFForge instance.

Run directly to check the prerequisites without starting anything.
"""

from __future__ import annotations

import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path
from typing import Any

HOST = "127.0.0.1"
BROWSERS = ("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome")
DRIVERS = ("/usr/bin/chromedriver",)


def _locate(variable: str, candidates: tuple[str, ...], fix: str) -> str:
    override = os.environ.get(variable)
    for candidate in (override,) if override else candidates:
        if os.access(candidate, os.X_OK) and Path(candidate).is_file():
            return candidate
    raise SystemExit(f"Browser check cannot start: {override or ' or '.join(candidates)} not found.\n    Fix: {fix}")


def find_browser() -> tuple[str, str]:
    """Return (browser, driver) paths, or exit with the command that fixes what is missing."""
    if find_spec("selenium") is None:
        raise SystemExit("Browser check cannot start: Selenium is not installed.\n    Fix: make browser-deps")
    browser = _locate("CTFFORGE_CHROME", BROWSERS, "sudo apt install chromium, or set CTFFORGE_CHROME to its path")
    driver = _locate(
        "CTFFORGE_CHROMEDRIVER", DRIVERS,
        "sudo apt install chromium-driver, or set CTFFORGE_CHROMEDRIVER to its path",
    )
    return browser, driver


@contextmanager
def chromium(profile_root: Path, *, window: str = "1440,1000", downloads: Path | None = None) -> Iterator[Any]:
    """Start headless Chromium with a disposable profile that can reach loopback only."""
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service

    binary, driver = find_browser()
    os.environ.update(
        HOME=str(profile_root), XDG_CONFIG_HOME=str(profile_root / "config"),
        XDG_CACHE_HOME=str(profile_root / "cache"),
        NO_PROXY="localhost,127.0.0.1", no_proxy="localhost,127.0.0.1",
    )
    options = webdriver.ChromeOptions()
    options.binary_location = binary
    for arg in (
        "--headless=new", "--disable-dev-shm-usage", "--disable-background-networking",
        "--disable-sync", "--disable-component-update", "--no-first-run",
        "--no-default-browser-check", "--no-proxy-server", f"--window-size={window}",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
        f"--user-data-dir={profile_root}/profile",
    ):
        options.add_argument(arg)
    if downloads is not None:
        downloads.mkdir(exist_ok=True)
        options.add_experimental_option("prefs", {
            "download.default_directory": str(downloads), "download.prompt_for_download": False,
            "credentials_enable_service": False, "profile.password_manager_enabled": False,
        })
    with webdriver.Chrome(service=Service(driver), options=options) as browser:
        browser.set_page_load_timeout(30)
        yield browser


@dataclass(frozen=True)
class Instance:
    url: str
    root: Path
    app: Any
    passwords: Mapping[str, str]


@contextmanager
def isolated_instance(dist: Path, users: Mapping[str, str]) -> Iterator[Instance]:
    """Serve ``dist`` with a new database, new secrets and synthetic ``{username: role}`` accounts."""
    import httpx
    import uvicorn
    from cryptography.fernet import Fernet

    from app import main
    from app.config import JobBackendType, RunMode, Settings
    from app.core.crypto import hash_password
    from app.db.base import Base
    from app.db.models import User

    if not (dist / "index.html").is_file():
        raise SystemExit(f"No built interface at {dist}. Run: make verify-browser")
    with tempfile.TemporaryDirectory(prefix="ctfforge-browser-") as tmp, socket.socket() as sock:
        root = Path(tmp)
        (root / "frontend").mkdir()
        (root / "frontend/dist").symlink_to(dist, target_is_directory=True)
        original_root, main.PROJECT_ROOT = main.PROJECT_ROOT, root
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        url = f"http://{HOST}:{port}"
        app = main.create_app(Settings(
            _env_file=None, run_mode=RunMode.TEST, job_backend=JobBackendType.INLINE,
            secret_key=secrets.token_urlsafe(48), encryption_keys=[Fernet.generate_key().decode()],
            auth_enabled=True, allow_host_execution=False, cookie_secure=False,
            storage_dir=root / "blobs", workdir_dir=root / "work", database_url=f"sqlite:///{root / 'test.db'}",
            allowed_origins=[url], api_host=HOST, api_port=port,
        ))
        Base.metadata.create_all(app.state.engine)
        passwords = {name: secrets.token_urlsafe(24) for name in users}
        with app.state.session_factory() as db:
            for name, role in users.items():
                db.add(User(username=name, role=role, password_hash=hash_password(passwords[name]), is_active=True))
            db.commit()
        server = uvicorn.Server(uvicorn.Config(app, log_config=None, access_log=False, host=HOST, port=port))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.05)
            assert server.started, "test server did not start"
            with httpx.Client(base_url=url, trust_env=False) as client:
                assert client.get("/api/v1/health").json()["status"] == "ok"
            yield Instance(url=url, root=root, app=app, passwords=passwords)
        finally:
            server.should_exit = True
            worker.join(8)
            main.PROJECT_ROOT = original_root
            assert not worker.is_alive(), "test server did not stop"


if __name__ == "__main__":
    print("Browser check prerequisites found:", *find_browser())
    sys.exit(0)
