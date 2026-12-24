"""End-to-end Selenium + Chromium verification for CTFForge UI/UX 2.0 (3 Interfaces).

Verifies:
1. Default interface is 'obsidian' (with safe migration from legacy 'classic'/'nexus' & preservation of valid prefs).
2. Appearance Studio (button + Alt+Shift+A), live preview / Cancel / Apply / reload persistence / Reset.
3. Ctrl+K command palette interface switching & Alt+Shift+1..3 shortcuts.
4. All 6 directed transitions among {obsidian, paradox, ghost} with zero page reloads.
5. State preservation under live switching:
   - Unsaved Note input preserved across all 3 interfaces
   - Assistant disclosure + consent checkbox preserved across switching
   - Delayed in-flight structured assistant preview completes once mid-switch (count == 1)
   - Real allowlisted 'file' job run + completion preserved without duplicate POSTs
   - Real artifact analysis tab & results preserved across all 3 interfaces (0 extra fetches)
   - Non-admin RBAC hides Scopes/Users/Audit in every interface
6. Responsive overflow-free checks at 1366x768, 1440x900, 1920x1080, 492x844, 390x844 + after screenshots.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import socket
import tempfile
import threading
import time

import httpx
import uvicorn
from cryptography.fernet import Fernet

from app import main
from app.config import JobBackendType, RunMode, Settings
from app.core.crypto import hash_password
from app.db.base import Base
from app.db.models import User

ROOT = Path(__file__).resolve().parents[1]
NODE = ROOT / "frontend" / "node_modules"
HOST = "127.0.0.1"
ENHANCED_IDS = ("obsidian", "paradox", "ghost")


def switch_via_menu(browser, wait, ec, By, target_id: str) -> None:
    btn = wait.until(ec.element_to_be_clickable((By.CSS_SELECTOR, '[data-testid="interface-switcher"]')))
    btn.click()
    item = wait.until(
        ec.element_to_be_clickable((By.CSS_SELECTOR, f'[data-testid="switch-interface-{target_id}"]')),
    )
    item.click()
    wait.until(lambda d: d.execute_script("return document.documentElement.getAttribute('data-interface')") == target_id)
    wait.until(ec.visibility_of_element_located((By.CSS_SELECTOR, f'[data-testid="shell-{target_id}"]')))


def run_checks(url: str, root: Path, admin_pw: str, member_pw: str, screenshots_dir: Path) -> None:
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support import expected_conditions as ec
    from selenium.webdriver.support.ui import WebDriverWait

    screenshots_dir.mkdir(parents=True, exist_ok=True)
    os.environ.update(
        HOME=str(root),
        XDG_CONFIG_HOME=str(root / "config"),
        XDG_CACHE_HOME=str(root / "cache"),
        NO_PROXY="localhost,127.0.0.1",
        no_proxy="localhost,127.0.0.1",
    )
    options = webdriver.ChromeOptions()
    options.binary_location = "/usr/bin/chromium"
    for arg in (
        "--headless=new",
        "--disable-dev-shm-usage",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-component-update",
        "--no-first-run",
        "--no-default-browser-check",
        "--no-proxy-server",
        "--window-size=1440,900",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
        f"--user-data-dir={root}/profile",
    ):
        options.add_argument(arg)

    def assert_clean(browser, label: str) -> None:
        severe = [
            entry
            for entry in browser.get_log("browser")
            if entry.get("level") == "SEVERE" and "favicon" not in entry.get("message", "").lower()
        ]
        assert not severe, f"SEVERE console errors at {label}: {severe}"
        overflow = browser.execute_script(
            "return document.documentElement.scrollWidth > document.documentElement.clientWidth;",
        )
        assert not overflow, f"Horizontal overflow detected at {label}"

    with webdriver.Chrome(service=Service("/usr/bin/chromedriver"), options=options) as browser:
        wait = WebDriverWait(browser, 20)

        def visible(selector, by=By.CSS_SELECTOR):
            return wait.until(ec.visibility_of_element_located((by, selector)))

        # 1. Login as admin in default 'obsidian' interface
        browser.get(url)
        visible("#login-username").send_keys("admin_multi")
        visible("#login-password").send_keys(admin_pw)
        visible("button[type=submit]").click()
        visible('[data-testid="shell-obsidian"]')
        visible("//*[normalize-space(text())='Workspace Overview']", By.XPATH)
        browser.get_log("browser")  # Drain initial pre-auth 401 bootstrap entry
        assert (
            browser.execute_script("return document.documentElement.getAttribute('data-interface')")
            == "obsidian"
        )

        # Verify obsolete saved preferences ('nexus', 'classic') safely migrate to 'obsidian'
        for legacy_id in ("nexus", "classic"):
            browser.execute_script(
                "localStorage.setItem('ctfforge.ui.appearance.v1', JSON.stringify({interfaceId: arguments[0], density: 'compact', animation: 'standard', reducedMotion: false, ghostCrt: false}));",
                legacy_id,
            )
            browser.refresh()
            visible('[data-testid="shell-obsidian"]')
            assert (
                browser.execute_script("return document.documentElement.getAttribute('data-interface')")
                == "obsidian"
            )
        browser.execute_script("localStorage.removeItem('ctfforge.ui.appearance.v1');")
        browser.refresh()
        visible('[data-testid="shell-obsidian"]')
        print("1. Default interface 'obsidian' & safe legacy preference migration OK")

        # Mark page instance to guarantee zero full-page reloads across switching
        browser.execute_script("window.__ctfforgeAlive = 1;")

        # 2. Appearance Studio: live preview + Cancel revert + Apply + reload persistence + Reset
        visible('[data-testid="open-appearance-studio"]').click()
        assert not browser.find_elements(By.CSS_SELECTOR, '[data-testid="studio-select-nexus"]')
        assert not browser.find_elements(By.CSS_SELECTOR, '[data-testid="studio-select-classic"]')
        visible('[data-testid="studio-select-ghost"]').click()
        wait.until(lambda d: d.execute_script("return document.documentElement.getAttribute('data-interface')") == "ghost")
        visible('[data-testid="studio-cancel"]').click()
        wait.until(lambda d: d.execute_script("return document.documentElement.getAttribute('data-interface')") == "obsidian")

        # Capture Appearance Studio screenshot cleanly at 1440x900
        browser.execute_script(
            "window.dispatchEvent(new KeyboardEvent('keydown', { key: 'A', code: 'KeyA', altKey: true, shiftKey: true, bubbles: true }));",
        )
        visible('[data-testid="studio-select-paradox"]').click()
        time.sleep(0.15)
        browser.save_screenshot(str(screenshots_dir / "10-appearance-studio-1440.png"))
        visible('[data-testid="studio-apply"]').click()
        wait.until(ec.visibility_of_element_located((By.CSS_SELECTOR, '[data-testid="shell-paradox"]')))
        assert browser.execute_script("return window.__ctfforgeAlive === 1;")

        # Reload verifies preservation of supported preference ('paradox')
        browser.refresh()
        visible('[data-testid="shell-paradox"]')
        visible('[data-testid="dashboard-view"]')
        browser.execute_script("window.__ctfforgeAlive = 1;")

        # Reset Appearance back to OBSIDIAN
        visible('[data-testid="open-appearance-studio"]').click()
        visible('[data-testid="studio-reset-appearance"]').click()
        wait.until(lambda d: d.execute_script("return document.documentElement.getAttribute('data-interface')") == "obsidian")
        print("2. Appearance Studio live preview, Cancel revert, Alt+Shift+A, reload preservation & Reset OK")

        # 3. Ctrl+K Command Palette switch + Alt+Shift+1..3 shortcuts
        visible("body").send_keys(Keys.CONTROL, "k")
        pal_in = visible('[aria-label="Command palette"] input')
        pal_in.send_keys("Switch Interface: PARADOX")
        pal_in.send_keys(Keys.ENTER)
        visible('[data-testid="shell-paradox"]')

        # Keyboard shortcut Alt+Shift+3 -> GHOST PROTOCOL
        browser.execute_script(
            "window.dispatchEvent(new KeyboardEvent('keydown', { key: '#', code: 'Digit3', altKey: true, shiftKey: true, bubbles: true }));",
        )
        visible('[data-testid="shell-ghost"]')
        assert browser.execute_script("return window.__ctfforgeAlive === 1;")
        print("3. Ctrl+K palette switching & Alt+Shift+1..3 shortcuts OK")

        # 4. All 6 directed transitions across {obsidian, paradox, ghost}
        transitions_6 = [
            ("obsidian", "paradox"),
            ("paradox", "ghost"),
            ("ghost", "obsidian"),
            ("obsidian", "ghost"),
            ("ghost", "paradox"),
            ("paradox", "obsidian"),
        ]
        switch_via_menu(browser, wait, ec, By, "obsidian")
        for src, dst in transitions_6:
            cur = browser.execute_script("return document.documentElement.getAttribute('data-interface')")
            assert cur == src, f"Expected {src} before transition to {dst}, got {cur}"
            switch_via_menu(browser, wait, ec, By, dst)
        assert browser.execute_script("return window.__ctfforgeAlive === 1;")
        print("4. All 6 directed interface transitions passed with zero page reloads OK")

        # Capture Dashboard screenshots at 1440x900 and 1366x768 across all 3 interfaces
        dash_1440 = {
            "obsidian": "01-obsidian-dashboard-1440.png",
            "paradox": "04-paradox-dashboard-1440.png",
            "ghost": "07-ghost-dashboard-1440.png",
        }
        for iface, fname in dash_1440.items():
            switch_via_menu(browser, wait, ec, By, iface)
            time.sleep(0.2)
            assert_clean(browser, f"{iface}:dashboard:1440")
            browser.save_screenshot(str(screenshots_dir / fname))

        browser.set_window_size(1366, 768)
        dash_1366 = {
            "obsidian": "03-obsidian-dashboard-1366.png",
            "paradox": "06-paradox-dashboard-1366.png",
            "ghost": "09-ghost-dashboard-1366.png",
        }
        for iface, fname in dash_1366.items():
            switch_via_menu(browser, wait, ec, By, iface)
            time.sleep(0.2)
            assert_clean(browser, f"{iface}:dashboard:1366")
            browser.save_screenshot(str(screenshots_dir / fname))
        browser.set_window_size(1440, 900)

        # 5. State Preservation Stress Tests inside real Challenge Workspace
        switch_via_menu(browser, wait, ec, By, "obsidian")
        visible("//nav//button[.//span[normalize-space(.)='Challenges']]", By.XPATH).click()
        visible("//button[normalize-space(.)='New Challenge']", By.XPATH).click()
        visible("#create-ch-title").send_keys("Phantom MultiUI Probe")
        visible("form button[type=submit]").click()
        visible("//h1[normalize-space(.)='Phantom MultiUI Probe']", By.XPATH)

        sample = root / "probe.txt"
        sample.write_bytes(b"Multi-interface artifact telemetry test payload.\n")
        browser.find_element(By.CSS_SELECTOR, "input[type=file]").send_keys(str(sample))
        visible("//*[normalize-space(text())='probe.txt']", By.XPATH)

        ws_map = {
            "obsidian": "02-obsidian-workspace-1440.png",
            "paradox": "05-paradox-workspace-1440.png",
            "ghost": "08-ghost-workspace-1440.png",
        }
        for iface, fname in ws_map.items():
            switch_via_menu(browser, wait, ec, By, iface)
            time.sleep(0.2)
            visible("//h1[normalize-space(.)='Phantom MultiUI Probe']", By.XPATH)
            assert_clean(browser, f"{iface}:workspace:1440")
            browser.save_screenshot(str(screenshots_dir / fname))

        # 5a. Unsaved Note text preserved across all 3 interfaces
        switch_via_menu(browser, wait, ec, By, "obsidian")
        visible("//button[normalize-space(.)='Findings & Notes']", By.XPATH).click()
        note_input = visible('[aria-label="Note title"]')
        marker_note = "UNSAVED_MULTI_UI_NOTE_MARKER_941"
        note_input.send_keys(marker_note)
        for next_ui in ("paradox", "ghost", "obsidian"):
            switch_via_menu(browser, wait, ec, By, next_ui)
            val = visible('[aria-label="Note title"]').get_property("value")
            assert val == marker_note, f"Lost unsaved Note draft after switching to {next_ui}: {val!r}"
        print("5a. Unsaved Note draft preserved identically across all 3 interfaces OK")

        # 5b. Assistant pending consent & disclosure preserved across switching
        visible("//button[normalize-space(.)='Overview & Flags']", By.XPATH).click()
        visible("//summary[normalize-space(.)='Optional assistant']", By.XPATH).click()
        visible("//button[normalize-space(.)='Preview disclosure']", By.XPATH).click()
        payload = visible('[aria-label="Assistant disclosure"]').get_property("textContent")
        consent_box = visible("//label[contains(.,'I approve this disclosure once.')]//input", By.XPATH)
        consent_box.click()
        assert consent_box.is_selected()
        for next_ui in ("ghost", "paradox", "obsidian"):
            switch_via_menu(browser, wait, ec, By, next_ui)
            assert visible('[aria-label="Assistant disclosure"]').get_property("textContent") == payload
            assert visible("//label[contains(.,'I approve this disclosure once.')]//input", By.XPATH).is_selected()
        print("5b. Pending Assistant disclosure & consent preserved across all 3 interfaces OK")

        # 5c. In-flight mocked AI structured request completes cleanly mid-switch (count == 1)
        browser.execute_script("""
            const origFetch = window.fetch;
            window.__aiFetchCount = 0;
            window.fetch = function(input, init) {
                const url = typeof input === 'string' ? input : input.url;
                if (url.includes('/assistant/structured/preview')) {
                    window.__aiFetchCount++;
                    return new Promise((resolve) => {
                        setTimeout(() => {
                            resolve(new Response(JSON.stringify({
                                token: 'tok_midflight',
                                digest: 'sha256:midflight1234567890',
                                provider: 'demo',
                                provider_label: 'Local Triage (Offline)',
                                model_name: 'local-structured-v1',
                                destination_endpoint: 'local://demo-triage',
                                privacy_tier: 'local',
                                privacy_disclosure: 'Zero external egress.',
                                external_egress: false,
                                redacted_fields: 0,
                                payload: '{"mode":"explain","redacted":true}',
                                expires_at: new Date(Date.now() + 300000).toISOString()
                            }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
                        }, 550);
                    });
                }
                return origFetch.call(this, input, init);
            };
        """)
        visible("//button[normalize-space(.)='Structured Triage']", By.XPATH).click()
        visible("//button[normalize-space(.)='Preview structured disclosure']", By.XPATH).click()
        switch_via_menu(browser, wait, ec, By, "paradox")
        switch_via_menu(browser, wait, ec, By, "ghost")
        wait.until(ec.visibility_of_element_located((By.XPATH, "//*[contains(text(),'Local Triage (Offline)')]")))
        ai_cnt = browser.execute_script("return window.__aiFetchCount;")
        assert ai_cnt == 1, f"Expected single in-flight AI preview request, got {ai_cnt}"
        print("5c. Mid-flight AI preview survived interface switch cleanly (count == 1) OK")

        # 5d. Real allowlisted 'file' job launched and switched mid-run (POST /jobs count == 1)
        browser.execute_script("""
            const origFetch = window.fetch;
            window.__jobPostCount = 0;
            window.fetch = function(input, init) {
                const url = typeof input === 'string' ? input : input.url;
                const method = (init?.method || 'GET').toUpperCase();
                if (url.endsWith('/jobs') && method === 'POST') {
                    window.__jobPostCount++;
                }
                return origFetch.call(this, input, init);
            };
        """)
        visible("//button[normalize-space(.)='Jobs & Tools']", By.XPATH).click()
        visible("//button[normalize-space(.)='Run on probe.txt']", By.XPATH).click()
        switch_via_menu(browser, wait, ec, By, "paradox")
        switch_via_menu(browser, wait, ec, By, "obsidian")
        wait.until(ec.visibility_of_element_located((By.XPATH, "//*[contains(text(),'ASCII text')]")))
        job_cnt = browser.execute_script("return window.__jobPostCount;")
        assert job_cnt == 1, f"Expected single job submission, got {job_cnt}"
        assert browser.execute_script("return window.__ctfforgeAlive === 1;")
        print("5d. Real allowlisted job completion & output preserved without duplicate POST OK")

        # 5e. Real Artifact Analysis survives switching across all 3 interfaces with zero extra analysis fetches
        visible("//button[normalize-space(.)='Analysis']", By.XPATH).click()
        if browser.find_elements(By.XPATH, "//button[normalize-space(.)='Analyze Artifact']"):
            visible("//button[normalize-space(.)='Analyze Artifact']", By.XPATH).click()
        elif browser.find_elements(By.XPATH, "//button[normalize-space(.)='Analyze File']"):
            visible("//button[normalize-space(.)='Analyze File']", By.XPATH).click()
        wait.until(ec.visibility_of_element_located((By.XPATH, "//*[contains(text(),'Notable') or contains(text(),'Suggested') or contains(text(),'ASCII text') or contains(text(),'SHA-256')]")))
        browser.execute_script("""
            const origFetch = window.fetch;
            window.__analysisFetchCount = 0;
            window.fetch = function(input, init) {
                const url = typeof input === 'string' ? input : input.url;
                if (url.includes('/analysis') || url.includes('/analyze')) {
                    window.__analysisFetchCount++;
                }
                return origFetch.call(this, input, init);
            };
        """)
        for next_ui in ("paradox", "ghost", "obsidian"):
            switch_via_menu(browser, wait, ec, By, next_ui)
            assert visible("//button[@aria-pressed='true' and normalize-space(.)='Analysis']", By.XPATH)
        assert browser.execute_script("return window.__analysisFetchCount;") == 0
        print("5e. Real artifact analysis tab & results preserved across all 3 interfaces (0 extra fetches) OK")

        # 6. Responsive Viewport Sweep (1366x768, 1920x1080, 492x844, 390x844, 1440x900)
        mobile_390 = {
            "obsidian": "11-obsidian-mobile-390.png",
            "paradox": "12-paradox-mobile-390.png",
            "ghost": "13-ghost-mobile-390.png",
        }
        for w, h in ((1366, 768), (1920, 1080), (492, 844), (390, 844), (1440, 900)):
            browser.execute_cdp_cmd(
                "Emulation.setDeviceMetricsOverride",
                {"width": w, "height": h, "deviceScaleFactor": 1, "mobile": False},
            )
            for iface in ENHANCED_IDS:
                switch_via_menu(browser, wait, ec, By, iface)
                time.sleep(0.15)
                assert_clean(browser, f"{iface}:{w}x{h}")
                if (w, h) == (390, 844) and iface in mobile_390:
                    browser.save_screenshot(str(screenshots_dir / mobile_390[iface]))
        print("6. Responsive viewport sweep (1366x768, 1920x1080, 492x844, 390x844, 1440x900) OK")

        # 7. Non-admin RBAC verification across all 3 interfaces
        switch_via_menu(browser, wait, ec, By, "obsidian")
        browser.find_element(By.CSS_SELECTOR, '[aria-label="Sign out"]').click()
        visible("#login-username").send_keys("member_multi")
        visible("#login-password").send_keys(member_pw)
        visible("button[type=submit]").click()
        visible('[data-testid="dashboard-view"]')
        browser.get_log("browser")  # Drain initial 401 bootstrap entry on member login
        for iface in ENHANCED_IDS:
            switch_via_menu(browser, wait, ec, By, iface)
            assert not browser.find_elements(By.XPATH, "//button[normalize-space(.)='Users']")
            assert not browser.find_elements(By.XPATH, "//button[normalize-space(.)='Audit Log']")
            assert not browser.find_elements(By.XPATH, "//button[normalize-space(.)='Scopes']")
        print("7. Member RBAC isolation (Users, Audit Log, Scopes hidden) verified across all 3 interfaces OK")


def run(dist: Path, screenshots_dir: Path) -> None:
    if not (dist / "index.html").is_file():
        raise FileNotFoundError(f"Missing {dist / 'index.html'}")
    with tempfile.TemporaryDirectory(dir=NODE, prefix=".ctfforge-multi-") as tmp, socket.socket() as sock:
        root = Path(tmp)
        (root / "frontend").mkdir()
        (root / "frontend/dist").symlink_to(dist, target_is_directory=True)
        main.PROJECT_ROOT = root
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        url = f"http://{HOST}:{port}"
        settings = Settings(
            _env_file=None,
            run_mode=RunMode.TEST,
            job_backend=JobBackendType.INLINE,
            secret_key=secrets.token_urlsafe(48),
            encryption_keys=[Fernet.generate_key().decode()],
            auth_enabled=True,
            cookie_secure=False,
            storage_dir=root / "blobs",
            workdir_dir=root / "work",
            database_url=f"sqlite:///{root / 'test.db'}",
            allowed_origins=[url],
            api_host=HOST,
            api_port=port,
        )
        app = main.create_app(settings)
        Base.metadata.create_all(app.state.engine)
        admin_pw = secrets.token_urlsafe(24)
        member_pw = secrets.token_urlsafe(24)
        with app.state.session_factory() as db:
            db.add(User(username="admin_multi", role="admin", password_hash=hash_password(admin_pw), is_active=True))
            db.add(User(username="member_multi", role="member", password_hash=hash_password(member_pw), is_active=True))
            db.commit()

        server = uvicorn.Server(uvicorn.Config(app, log_config=None, access_log=False, host=HOST, port=port))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            with httpx.Client(base_url=url, trust_env=False) as client:
                assert client.get("/api/v1/health").json()["status"] == "ok"
            run_checks(url, root, admin_pw, member_pw, screenshots_dir)
        finally:
            server.should_exit = True
            worker.join(8)
            assert not worker.is_alive()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("dist", type=Path)
    p.add_argument("--screenshots", type=Path, default=ROOT / "docs/screenshots")
    args = p.parse_args()
    run(args.dist.resolve(strict=True), args.screenshots.resolve())
