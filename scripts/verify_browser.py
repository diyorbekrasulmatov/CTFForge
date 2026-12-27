"""Optional local Selenium smoke for an isolated Vite build and a fresh test application.

Run it with `make verify-browser`, which creates the isolated build. No browser download or remote driver.
"""

from __future__ import annotations

import argparse
import json
import logging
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
from sqlalchemy import select

from app import main
from app.config import JobBackendType, RunMode, Settings
from app.core.crypto import hash_password
from app.db.base import Base
from app.db.models import Challenge, Finding, Job, User
from browser_support import find_browser

ROOT = Path(__file__).resolve().parents[1]
NODE = ROOT / "frontend" / "node_modules"
HOST = "127.0.0.1"


def browser_checks(url: str, root: Path, password: str, app) -> None:
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support import expected_conditions as ec
    from selenium.webdriver.support.ui import Select
    from selenium.webdriver.support.ui import WebDriverWait

    os.environ.update(HOME=str(root), XDG_CONFIG_HOME=str(root / "config"),
                      XDG_CACHE_HOME=str(root / "cache"), NO_PROXY="localhost,127.0.0.1",
                      no_proxy="localhost,127.0.0.1")
    options = webdriver.ChromeOptions()
    options.binary_location, driver = find_browser()
    downloads = root / "downloads"
    downloads.mkdir()
    for arg in (
        "--headless=new", "--disable-dev-shm-usage", "--disable-background-networking",
        "--disable-sync", "--disable-component-update", "--no-first-run",
        "--no-default-browser-check", "--no-proxy-server", "--window-size=1440,1000",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
        f"--user-data-dir={root}/profile",
    ):
        options.add_argument(arg)
    options.add_experimental_option("prefs", {
        "download.default_directory": str(downloads), "download.prompt_for_download": False,
        "credentials_enable_service": False, "profile.password_manager_enabled": False,
    })
    with webdriver.Chrome(service=Service(driver), options=options) as browser:
        wait = WebDriverWait(browser, 20)

        def visible(selector, by=By.CSS_SELECTOR):
            return wait.until(ec.visibility_of_element_located((by, selector)))

        browser.get(url)
        visible("#login-username").send_keys("local_smoke")
        visible("#login-password").send_keys(password)
        visible("button[type=submit]").click()
        dashboard = "//*[normalize-space(text())='Workspace Overview']"
        visible(dashboard, By.XPATH)
        assert any(c["httpOnly"] and c["sameSite"] == "Strict" for c in browser.get_cookies())
        browser.refresh()
        visible(dashboard, By.XPATH)
        assert not browser.find_elements(By.XPATH, "//nav//button[normalize-space(.)='Users']")
        scopes_nav = "//nav//button[.//span[normalize-space(.)='Scopes']]"
        assert not browser.find_elements(By.XPATH, scopes_nav)
        print("Chromium", browser.capabilities["browserVersion"], "login, Strict HttpOnly and reload OK")

        visible("body").send_keys(Keys.CONTROL, "k")
        visible('[aria-label="Command palette"] input').send_keys(Keys.ESCAPE)
        wait.until(ec.invisibility_of_element_located((By.CSS_SELECTOR, '[aria-label="Command palette"]')))
        visible("//nav//button[normalize-space(.)='Challenges']", By.XPATH).click()
        visible("//button[normalize-space(.)='New Challenge']", By.XPATH).click()
        visible("#create-ch-title").send_keys("Local smoke")
        visible("form button[type=submit]").click()
        visible("//h1[normalize-space(.)='Local smoke']", By.XPATH)
        print("Command palette, Escape and challenge creation OK")

        sample = root / "example.txt"
        sample.write_bytes(b"Synthetic sample for local QA.\n")
        browser.find_element(By.CSS_SELECTOR, "input[type=file]").send_keys(str(sample))
        visible("//*[normalize-space(text())='example.txt']", By.XPATH)
        visible("//button[normalize-space(.)='Download']", By.XPATH).click()
        copy = downloads / sample.name
        wait.until(lambda _: copy.is_file() and copy.read_bytes() == sample.read_bytes())
        print("Upload and byte-for-byte download OK")

        visible("//summary[normalize-space(.)='Optional assistant']", By.XPATH).click()
        visible("//button[normalize-space(.)='Preview disclosure']", By.XPATH).click()
        disclosure = '[aria-label="Assistant disclosure"]'
        payload = visible(disclosure).get_property("textContent")
        assert payload == '{"has_files":true,"has_findings":false,"mode":"explain"}'
        send = visible("//button[normalize-space(.)='Request suggestion']", By.XPATH)
        assert not send.is_enabled()
        visible("//label[contains(.,'I approve this disclosure once.')]//input", By.XPATH).click()
        send.click()
        visible("//*[@role='status' and normalize-space(.)='Proposal pending']", By.XPATH)
        assert not browser.find_elements(By.CSS_SELECTOR, '[aria-label="Assistant disclosure"]')
        visible("//button[normalize-space(.)='Session proposals']", By.XPATH).click()
        visible("//button[starts-with(normalize-space(.),'Inspect file metadata') or starts-with(normalize-space(.),'Review captured') or starts-with(normalize-space(.),'Review existing')]", By.XPATH).click()
        visible("//button[normalize-space(.)='Approve suggestion']", By.XPATH).click()
        visible("//*[@role='status' and normalize-space(.)='Proposal approved']", By.XPATH)
        preview_button_assistant = "//button[normalize-space(.)='Preview disclosure']"
        checkbox = "//label[contains(.,'I approve this disclosure once.')]//input"
        submit = "//button[normalize-space(.)='Request suggestion']"
        visible(preview_button_assistant, By.XPATH).click()
        visible(checkbox, By.XPATH).click()
        assistant_window = browser.current_window_handle
        browser.switch_to.new_window("tab")
        browser.close()
        browser.switch_to.window(assistant_window)
        wait.until(ec.invisibility_of_element_located((By.CSS_SELECTOR, disclosure)))
        visible(preview_button_assistant, By.XPATH).click()
        assert not visible(submit, By.XPATH).is_enabled()
        visible(checkbox, By.XPATH).click()
        visible(submit, By.XPATH).click()
        visible("//button[normalize-space(.)='Reject suggestion']", By.XPATH).click()
        visible("//*[@role='status' and normalize-space(.)='Proposal rejected']", By.XPATH)
        # Advance the browser clock to the last second of a fresh five-minute preview.
        browser.execute_script("window.realNow = Date.now; Date.now = () => window.realNow() + 299000")
        visible(preview_button_assistant, By.XPATH).click()
        visible("//*[@role='alert' and contains(., 'Preview expired')]", By.XPATH)
        assert not browser.find_elements(By.CSS_SELECTOR, disclosure)
        assert not browser.find_elements(By.XPATH, submit)
        browser.execute_script("Date.now = window.realNow; delete window.realNow")
        print("Assistant exact disclosure, consent, hidden-tab reset, expiry and human decisions OK")

        # A terminal fixture exercises the native EventSource path without launching a job.
        with app.state.session_factory() as db:
            challenge = db.scalars(select(Challenge)).one()
            job = Job(challenge_id=challenge.id, tool_id="file", status="succeeded",
                      exit_code=0, stdout_preview="sample complete\n")
            db.add(job)
            db.commit()
            stream_path = f"/api/v1/jobs/{job.id}/stream"
        browser.set_script_timeout(10)
        for _ in range(2):
            seen = browser.execute_async_script("""
                const [path, finish] = arguments;
                const stream = new EventSource(path);
                const events = [];
                const stop = () => {stream.close(); finish(events);};
                stream.addEventListener("status", () => events.push("status"));
                stream.addEventListener("output", e => {
                  if (JSON.parse(e.data).chunk.trim() === "sample complete") events.push("output");
                });
                stream.addEventListener("done", () => {events.push("done"); stop();});
                stream.onerror = stop;
            """, stream_path)
            assert seen == ["status", "output", "done"]
        print("EventSource replay, explicit close and reopen OK")

        # Fail each initial request once. All retries run against the real
        # loopback API. A successful retry must leave unrelated failures visible.
        browser.execute_script("""
            const once = new Set(["/api/v1/crypto/catalog", "/api/v1/challenges",
                                  "/api/v1/challenges/" + arguments[0]]);
            const original = window.fetch;
            window.fetch = function(input, init) {
                const url = new URL(input instanceof Request ? input.url : input, location.href);
                const method = init?.method ?? input?.method ?? "GET";
                if (url.origin === location.origin && method === "GET" && once.delete(url.pathname)) {
                    if (!once.size) window.fetch = original;
                    return Promise.resolve(new Response('{"error":{"message":"Temporary failure"}}',
                        { status: 503, headers: { "Content-Type": "application/json" } }));
                }
                return original.call(window, input, init);
            };
        """, str(challenge.id))
        visible("//button[normalize-space(.)='Open in Crypto Lab']", By.XPATH).click()
        retries = [f'[aria-label="Retry loading the {subject}"]'
                   for subject in ("Crypto Lab catalog", "bound challenge", "challenge list")]
        for index, retry in enumerate(retries):
            for outstanding in retries[index:]:
                assert visible(outstanding).is_enabled()
            visible(retry).click()
            wait.until(ec.invisibility_of_element_located((By.CSS_SELECTOR, retry)))
            picker = visible('[aria-label="Bound challenge"]')
            assert picker.get_property("value") == str(challenge.id)
            if index >= 1:
                assert "Local smoke" in picker.find_element(By.CSS_SELECTOR, "option:checked").text
        assert not browser.find_elements(By.CSS_SELECTOR, '[aria-label^="Retry loading the "]')
        print("Crypto Lab simultaneous failures, independent retries and retained selection OK")

        # Local Web Lab parsers should not submit the source or call the app.
        visible("//nav//button[.//span[normalize-space(.)='Web Security']]", By.XPATH).click()
        visible("//h1[normalize-space(.)='Web Security Lab']", By.XPATH)
        assert browser.execute_script("""
            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(new File(["sample"], "local.txt", {type: "text/plain"}));
            return ["dragover", "drop"].every(type =>
                !document.body.dispatchEvent(new DragEvent(type, {
                    bubbles: true, cancelable: true, dataTransfer
                })));
        """)
        print("Web Lab outside file drop prevented")
        browser.execute_script("""
            const original = window.fetch;
            window.inspectionRequests = 0;
            window.beginInspection = () => {
                window.inspectionRequests = 0;
                window.fetch = (...args) => {
                    window.inspectionRequests++;
                    return original.apply(window, args);
                };
            };
            window.beginInspection();
            window.endInspection = () => { window.fetch = original; };
        """)
        for mode, summary in (("Raw HTTP", "HTTP response"), ("HAR", "HAR 1.2"),
                              ("JWT", "Unverified JWT"), ("Source", "1 source pattern match ")):
            visible(f"//button[normalize-space(.)='{mode}']", By.XPATH).click()
            visible("//button[normalize-space(.)='Try example']", By.XPATH).click()
            visible(f"//*[@role='status' and contains(.,'{summary}')]", By.XPATH)
            if mode == "Source":
                visible("//*[normalize-space(.)='Route declaration']", By.XPATH)
            print("Example OK", mode)
        visible("//button[normalize-space(.)='Raw HTTP']", By.XPATH).click()
        local = root / "message.txt"
        sentinel = "withheld_input_marker"
        local.write_text("HTTP/1.1 200 OK\r\nX-Example: " + sentinel + "\r\n\r\n")
        browser.find_element(By.CSS_SELECTOR, '[aria-label="Local input file"]').send_keys(str(local))
        visible("//*[@role='status' and contains(.,'HTTP response')]", By.XPATH)
        assert sentinel not in visible("body").text
        assert browser.execute_script("window.endInspection(); return window.inspectionRequests;") == 0
        print("Local inspection completed without application requests")
        visible("//button[starts-with(@aria-label,'Preview finding for Content-Security-Policy')]", By.XPATH).click()
        preview = visible("dialog pre").text
        assert sentinel not in preview
        with app.state.session_factory() as db:
            assert db.scalar(select(Finding.id)) is None
        picker = visible("#finding-target")
        wait.until(lambda _: len(Select(picker).options) > 1)
        Select(picker).select_by_value(str(challenge.id))
        visible("//button[normalize-space(.)='Save finding']", By.XPATH).click()
        visible("//dialog//*[@role='status' and contains(.,'Finding saved')]", By.XPATH)
        expected = json.loads(preview)
        with app.state.session_factory() as db:
            finding = db.scalars(select(Finding)).one()
            assert finding.challenge_id == challenge.id
            assert all(getattr(finding, key) == value for key, value in expected.items())
        visible("//dialog//button[normalize-space(.)='Close']", By.XPATH).click()
        visible("//button[normalize-space(.)='Clear']", By.XPATH).click()
        assert not browser.find_elements(By.CSS_SELECTOR, '[aria-label^="Preview finding for "]')
        print("Web Lab examples, offline file, disclosure preview, saved evidence and reset OK")

        visible("//nav//button[.//span[normalize-space(.)='Binary Analysis']]", By.XPATH).click()
        visible("//h1[normalize-space(.)='Binary Analysis Lab']", By.XPATH)
        browser.execute_script("window.beginInspection()")
        visible("//button[normalize-space(.)='Try example']", By.XPATH).click()
        visible("//*[@role='status' and contains(.,'Example') and contains(.,'ELF')]", By.XPATH)
        preview_button = "//button[normalize-space(.)='Preview finding']"
        assert not browser.find_elements(By.XPATH, preview_button)
        file_input = browser.find_element(By.CSS_SELECTOR, '[aria-label="Local binary file"]')
        file_input.send_keys(str(local))
        visible("//*[@role='alert' and contains(.,'Unsupported')]", By.XPATH)
        assert not browser.find_elements(By.CSS_SELECTOR, "dl")
        # Header-only synthetic fixture, no program segments or instructions.
        fixture = bytearray(64)
        fixture[:7] = bytes([127, 69, 76, 70, 2, 1, 1])
        fixture[16], fixture[18], fixture[20], fixture[52] = 1, 62, 1, 64
        binary = root / (sentinel + ".bin")
        binary.write_bytes(fixture + sentinel.encode())
        file_input.send_keys(str(binary))
        visible("//*[@role='status' and contains(.,'ELF') and contains(.,'64-bit')]", By.XPATH)
        assert sentinel not in visible("body").text
        assert browser.execute_script("window.endInspection(); return window.inspectionRequests;") == 0
        visible(preview_button, By.XPATH).click()
        preview = visible("dialog pre").text
        assert sentinel not in preview and '"binary"' in preview
        visible("//dialog//button[normalize-space(.)='Close']", By.XPATH).click()
        with app.state.session_factory() as db:
            assert db.scalar(select(Finding.id).where(Finding.category == "binary")) is None
        # Simulate a stalled save without transmitting it. Accelerate the real abort timer.
        visible(preview_button, By.XPATH).click()
        picker = visible("#finding-target")
        wait.until(lambda _: len(Select(picker).options) > 1)
        Select(picker).select_by_value(str(challenge.id))
        browser.execute_script("""
            const original = window.fetch;
            const timer = AbortSignal.timeout;
            window.stalledPosts = 0;
            AbortSignal.timeout = ms => {
                window.saveDeadline = ms;
                return timer.call(AbortSignal, 100);
            };
            window.fetch = (path, opts) => {
                if (opts?.method !== "POST") return original(path, opts);
                window.stalledPosts++;
                return new Promise((resolve, reject) => {
                    opts.signal?.addEventListener("abort", () => reject(new Error("timeout")));
                });
            };
            window.endStall = () => { window.fetch = original; AbortSignal.timeout = timer; };
        """)
        visible("//button[normalize-space(.)='Save finding']", By.XPATH).click()
        visible("//dialog//*[@role='alert' and contains(.,'could not be confirmed')]", By.XPATH)
        assert browser.execute_script("endStall(); return [stalledPosts, saveDeadline]") == [1, 15000]
        assert not browser.find_elements(By.XPATH, "//dialog//button[normalize-space(.)='Save finding']")
        visible("//dialog//button[normalize-space(.)='Close']", By.XPATH).click()
        print("Stalled evidence save bounded without automatic retry")
        visible(preview_button, By.XPATH).click()
        picker = visible("#finding-target")
        wait.until(lambda _: len(Select(picker).options) > 1)
        Select(picker).select_by_value(str(challenge.id))
        visible("//button[normalize-space(.)='Save finding']", By.XPATH).click()
        visible("//dialog//*[@role='status' and contains(.,'Finding saved')]", By.XPATH)
        with app.state.session_factory() as db:
            saved = db.scalars(select(Finding).where(Finding.category == "binary")).one()
            assert saved.challenge_id == challenge.id and saved.file_id is None
            assert all(getattr(saved, key) == value for key, value in json.loads(preview).items())
        visible("//dialog//button[normalize-space(.)='Close']", By.XPATH).click()
        visible("//button[normalize-space(.)='Clear']", By.XPATH).click()
        assert not browser.find_elements(By.XPATH, preview_button)
        print("Binary Lab example, rejection, local file, withheld input, cancel, evidence and clear OK")

        # Phase 9 & 10: Knowledge Base, Investigation Graph, Safe Scripts, Global Search & Shortcuts
        visible("//nav//button[.//span[normalize-space(.)='Knowledge Base']]", By.XPATH).click()
        visible("//h1[normalize-space(.)='Knowledge Base']", By.XPATH)
        assert browser.find_element(By.CSS_SELECTOR, "a[href='#main-content']") is not None
        assert browser.find_element(By.CSS_SELECTOR, "nav button[aria-current='page']") is not None
        visible("//button[@role='tab' and contains(.,'Techniques')]", By.XPATH).click()
        visible("input[placeholder*='Wiener']").send_keys("Wiener RSA Check")
        visible("//button[normalize-space(.)='Save Technique']", By.XPATH).click()
        visible("//*[normalize-space(.)='Technique saved to Knowledge Base.']", By.XPATH)
        visible("//button[@role='tab' and contains(.,'Tool Presets')]", By.XPATH).click()
        visible("input[placeholder*='UTF-16LE']").send_keys("Strings Hex Preset")
        visible("//button[normalize-space(.)='Save Tool Preset']", By.XPATH).click()
        visible("//*[normalize-space(.)='Typed offline tool preset saved.']", By.XPATH)
        visible("//button[@role='tab' and contains(.,'Search & Stats')]", By.XPATH).click()
        kb_input = visible("input[aria-label='Knowledge Base full-text search']")
        kb_input.send_keys("Wiener")
        visible("//button[normalize-space(.)='Search KB']", By.XPATH).click()
        visible("//*[contains(.,'Wiener RSA Check')]", By.XPATH)
        # Global Command Palette live search & Keyboard Shortcuts modal
        visible("button[aria-label='Keyboard shortcuts']").click()
        visible("[role='dialog'][aria-label='Keyboard shortcuts']")
        visible("button[aria-label='Close keyboard shortcuts']").click()
        visible("//header//button[contains(.,'Search or jump to command')]", By.XPATH).click()
        pal_input = visible("[role='dialog'][aria-label='Command palette'] input[role='combobox']")
        pal_input.send_keys("Wiener")
        visible("//*[@role='listbox']//*[@role='option']//*[contains(.,'Wiener RSA Check')]", By.XPATH)
        pal_input.send_keys(Keys.ESCAPE)
        print("Knowledge Base FTS5 search, techniques, presets, global Ctrl+K search and shortcuts OK")

        visible("//nav//button[normalize-space(.)='Challenges']", By.XPATH).click()
        visible("//button[.//span[normalize-space(.)='Local smoke']]", By.XPATH).click()
        visible("//button[normalize-space(.)='Investigation Graph']", By.XPATH).click()
        visible("svg[role='group'][aria-label*='investigation']")
        visible("//button[normalize-space(.)='Link']", By.XPATH).click()
        visible("//span[normalize-space(.)='Wiener RSA Check']", By.XPATH)
        visible("//button[normalize-space(.)='Safe Scripts']", By.XPATH).click()
        visible("input[placeholder*='XOR Key Helper']").send_keys("Hash Check Helper")
        visible("//button[normalize-space(.)='Validate & Save Draft']", By.XPATH).click()
        visible("//*[contains(.,'saved as unapproved draft')]", By.XPATH)
        visible("//button[normalize-space(.)='Approve Hash']", By.XPATH).click()
        visible("//*[contains(.,'Approved exact SHA-256')]", By.XPATH)
        visible("//button[normalize-space(.)='Run Offline']", By.XPATH).click()
        visible("//*[normalize-space(.)='Execution Result']", By.XPATH)
        visible("//pre[contains(.,'e3b0c44298fc')]", By.XPATH)
        print("Investigation Graph DAG, technique linking, and hash-bound Safe Script execution OK")
        visible("//button[normalize-space(.)='Overview & Flags']", By.XPATH).click()
        visible("//summary[normalize-space(.)='Optional assistant']", By.XPATH).click()
        visible("//button[normalize-space(.)='Session proposals']", By.XPATH).click()
        visible("//span[normalize-space(.)='approved']", By.XPATH)
        first_tab = browser.current_window_handle
        browser.execute_script("window.open(location.href, '_blank', 'popup,width=720,height=600')")
        wait.until(lambda driver: len(driver.window_handles) == 2)
        browser.switch_to.window(next(handle for handle in browser.window_handles if handle != first_tab))
        visible(dashboard, By.XPATH)
        assert browser.execute_script("""
            return !document.hidden && !opener.document.hidden &&
                Array.from(opener.document.querySelectorAll("details[open] span"))
                    .some(el => el.textContent === "approved")
        """)
        visible('[aria-label="Sign out"]').click()
        visible("#login-username")
        assert not any(c["httpOnly"] for c in browser.get_cookies())
        wait.until(lambda driver: driver.execute_script(
            "return !!opener.document.querySelector('#login-username') && !opener.document.querySelector('details[open]')"
        ))
        browser.switch_to.window(first_tab)
        visible("#login-username")
        print("Logout cleared assistant history in the other visible window without user navigation")

        # Grant the disposable account admin access only after the member session has ended.
        with app.state.session_factory() as db:
            account = db.scalars(select(User).where(User.username == "local_smoke")).one()
            account.role = "admin"
            db.commit()
        visible("#login-username").send_keys("local_smoke")
        visible("#login-password").send_keys(password)
        visible("button[type=submit]").click()
        peer = next(handle for handle in browser.window_handles if handle != first_tab)
        browser.switch_to.window(peer)
        visible(dashboard, By.XPATH)
        browser.close()
        browser.switch_to.window(first_tab)
        visible("//nav//button[.//span[normalize-space(.)='Settings']]", By.XPATH).click()
        profile = visible("//label[contains(.,'Mock provider profile')]//select", By.XPATH)
        Select(profile).select_by_value("openai")
        field = visible("//label[contains(.,'Provider credential')]//input", By.XPATH)
        assert field.get_attribute("type") == "password"
        visible("//p[normalize-space(.)='No credential on file.']", By.XPATH)
        field.send_keys(secrets.token_urlsafe(24))
        visible("//button[normalize-space(.)='Save credential']", By.XPATH).click()
        visible("//p[normalize-space(.)='Credential on file.']", By.XPATH)
        assert field.get_property("value") == ""
        visible("//button[normalize-space(.)='Clear stored credential']", By.XPATH).click()
        visible("//p[normalize-space(.)='No credential on file.']", By.XPATH)
        print("Cross-window login and admin mock provider credential store and clear OK")
        visible(scopes_nav, By.XPATH).click()
        visible("//h1[normalize-space(.)='Authorization scopes']", By.XPATH)
        visible("//*[normalize-space(.)='Network disabled']", By.XPATH)
        wait.until(ec.element_to_be_clickable((By.ID, "scope-target"))).send_keys("192.0.2.1")
        create = visible("//button[normalize-space(.)='Create scope']", By.XPATH)
        assert not create.is_enabled()
        visible("#scope-http_headers").click()
        visible("#scope-confirm").click()
        assert create.is_enabled()
        # Background this tab and restore it. Any pending disclosure must be cleared.
        scope_tab = browser.current_window_handle
        browser.switch_to.new_window("tab")
        browser.close()
        browser.switch_to.window(scope_tab)
        wait.until(lambda _: visible("#scope-target").get_property("value") == "")
        wait.until(ec.element_to_be_clickable((By.ID, "scope-target"))).send_keys("192.0.2.1")
        assert not visible("#scope-confirm").is_selected()
        visible("#scope-http_headers").click()
        visible("#scope-confirm").click()
        visible("#scope-pcap_summary").click()
        assert not create.is_enabled() and not visible("#scope-confirm").is_selected()
        visible("#scope-confirm").click()
        create.click()
        visible("//li[.//span[normalize-space(.)='192.0.2.1']]//*[normalize-space(.)='active']", By.XPATH)
        visible("//button[normalize-space(.)='Revoke']", By.XPATH).click()
        visible("//li[.//span[normalize-space(.)='192.0.2.1']]//*[normalize-space(.)='revoked']", By.XPATH)
        assert not browser.find_elements(By.XPATH, "//button[normalize-space(.)='Revoke']")
        visible("//button[normalize-space(.)='Open Web Lab']", By.XPATH).click()
        visible("//h1[normalize-space(.)='Web Security Lab']", By.XPATH)
        assert "192.0.2.1" not in visible("body").text
        visible(scopes_nav, By.XPATH).click()
        visible("//li[.//span[normalize-space(.)='192.0.2.1']]//*[normalize-space(.)='revoked']", By.XPATH)
        with app.state.session_factory() as db:
            account = db.scalars(select(User).where(User.username == "local_smoke")).one()
            account.role = "member"
            db.commit()
        visible("//button[normalize-space(.)='Refresh']", By.XPATH).click()
        visible(dashboard, By.XPATH)
        assert not browser.find_elements(By.XPATH, scopes_nav)
        assert "192.0.2.1" not in visible("body").text
        visible('[aria-label="Sign out"]').click()
        visible("#login-username")
        print("Offline scopes, explicit confirmation, revocation, lab handoff and demotion OK")


def passwordless_browser_checks(url: str, root: Path, handoff_uri: str, handoff_file: Path) -> None:
    from selenium import webdriver
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as ec
    from selenium.webdriver.support.ui import WebDriverWait

    os.environ.update(HOME=str(root), XDG_CONFIG_HOME=str(root / "config"),
                      XDG_CACHE_HOME=str(root / "cache"), NO_PROXY="localhost,127.0.0.1",
                      no_proxy="localhost,127.0.0.1")
    options = webdriver.ChromeOptions()
    options.binary_location, driver = find_browser()
    for arg in (
        "--headless=new", "--disable-dev-shm-usage", "--disable-background-networking",
        "--disable-sync", "--disable-component-update", "--no-first-run",
        "--no-default-browser-check", "--no-proxy-server", "--window-size=1440,1000",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
        f"--user-data-dir={root}/profile-local",
    ):
        options.add_argument(arg)
    with webdriver.Chrome(service=Service(driver), options=options) as browser:
        wait = WebDriverWait(browser, 20)

        def visible(selector, by=By.CSS_SELECTOR):
            return wait.until(ec.visibility_of_element_located((by, selector)))

        # Opening direct HTTP root without capability shows Local Session Disconnected (no silent auto-session)
        browser.get(url)
        visible("//h1[normalize-space(.)='Local Session Disconnected']", By.XPATH)
        assert not browser.find_elements(By.CSS_SELECTOR, "#login-username")

        # Opening launcher-owned file:// handoff auto-submits POST, receives 303 + SameSite=Strict cookie, lands on Dashboard
        browser.get(handoff_uri)
        dashboard = "//*[normalize-space(text())='Workspace Overview']"
        visible(dashboard, By.XPATH)
        assert not handoff_file.exists()
        assert not browser.find_elements(By.CSS_SELECTOR, "#login-username")
        assert any(c["httpOnly"] and c["sameSite"] == "Strict" for c in browser.get_cookies())
        visible("//*[normalize-space(text())='LOCAL · NO AUTH']", By.XPATH)
        visible("//*[normalize-space(text())='Local Mode · CSRF Enforced']", By.XPATH)

        # Create a challenge, reload page, and confirm persistence
        visible("//nav//button[normalize-space(.)='Challenges']", By.XPATH).click()
        visible("//button[normalize-space(.)='New Challenge']", By.XPATH).click()
        visible("#create-ch-title").send_keys("Passwordless smoke")
        visible("form button[type=submit]").click()
        visible("//h1[normalize-space(.)='Passwordless smoke']", By.XPATH)
        browser.refresh()
        visible(dashboard, By.XPATH)
        visible("//nav//button[normalize-space(.)='Challenges']", By.XPATH).click()
        visible("//*[normalize-space(text())='Passwordless smoke']", By.XPATH)

        # Reset local session -> disconnected card (no login form, no infinite reconnect loop)
        visible('[aria-label="Reset local session"]').click()
        visible("//h1[normalize-space(.)='Local Session Disconnected']", By.XPATH)
        time.sleep(0.5)
        assert not browser.find_elements(By.CSS_SELECTOR, "#login-username")
        visible("//h1[normalize-space(.)='Local Session Disconnected']", By.XPATH)

        # Reconnect -> back on Dashboard with fresh cookie
        visible("//button[normalize-space(.)='Reconnect to Mission Control']", By.XPATH).click()
        visible(dashboard, By.XPATH)
        assert any(c["httpOnly"] and c["sameSite"] == "Strict" for c in browser.get_cookies())
        print("Passwordless direct dashboard, badges, reload, disconnect and reconnect OK")


def run_passwordless(dist: Path) -> None:
    with tempfile.TemporaryDirectory(dir=NODE, prefix=".ctfforge-smoke-local-") as tmp, socket.socket() as sock:
        root = Path(tmp)
        (root / "frontend").mkdir()
        (root / "frontend/dist").symlink_to(dist, target_is_directory=True)
        main.PROJECT_ROOT = root
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        assert port not in (3000, 5173, 8000, 9001)
        url = f"http://{HOST}:{port}"
        settings = Settings(
            _env_file=None, run_mode=RunMode.DEV_LOCAL, job_backend=JobBackendType.INLINE,
            secret_key=secrets.token_urlsafe(48), encryption_keys=[Fernet.generate_key().decode()],
            auth_enabled=False, cookie_secure=False, storage_dir=root / "blobs",
            workdir_dir=root / "work", database_url=f"sqlite:///{root / 'local.db'}",
            allowed_origins=[url, f"http://localhost:{port}"], api_host=HOST, api_port=port,
        )
        app = main.create_app(settings)
        Base.metadata.create_all(app.state.engine)
        with app.state.session_factory() as db:
            db.add(User(username="admin", role="admin",
                        password_hash=hash_password(secrets.token_urlsafe(32)), is_active=True))
            db.commit()
        server = uvicorn.Server(uvicorn.Config(
            app, log_config=None, access_log=False, host=HOST, port=port,
        ))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            with httpx.Client(base_url=url, trust_env=False) as client:
                h = client.get("/api/v1/health").json()
                assert h["status"] == "ok" and h["auth_enabled"] is False
                assert client.get("/api/v1/auth/me").status_code == 401
                assert client.post("/api/v1/auth/local-session", json={}).status_code == 403
                assert client.get("/").status_code == 200
            ptr = root / "work" / "local_bootstrap" / f"latest_handoff_{port}.name"
            handoff_file = (root / "work" / "local_bootstrap" / ptr.read_text(encoding="utf-8").strip()).resolve()
            assert handoff_file.is_file()
            passwordless_browser_checks(url, root, handoff_file.as_uri(), handoff_file)
        finally:
            server.should_exit = True
            worker.join(8)
            assert not worker.is_alive()
            print("Passwordless server stopped")


def run(dist: Path) -> None:
    if not __debug__:
        raise RuntimeError("Verification requires assertions")
    if (dist.name != "dist" or dist.parent.parent != NODE or
            not dist.parent.name.startswith(".ctfforge-verify-") or
            not (dist / "index.html").is_file() or any(p.is_symlink() for p in dist.rglob("*"))):
        raise SystemExit(
            f"{dist} is not an isolated verification build. Run: make verify-browser\n"
            f"(it builds {NODE.relative_to(ROOT)}/.ctfforge-verify-*/dist and removes it afterwards)"
        )
    with tempfile.TemporaryDirectory(dir=NODE, prefix=".ctfforge-smoke-") as tmp, socket.socket() as sock:
        root = Path(tmp)
        (root / "frontend").mkdir()
        (root / "frontend/dist").symlink_to(dist, target_is_directory=True)
        main.PROJECT_ROOT = root
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
        assert port not in (3000, 5173, 8000, 9001)
        url = f"http://{HOST}:{port}"
        settings = Settings(
            _env_file=None, run_mode=RunMode.TEST, job_backend=JobBackendType.INLINE,
            secret_key=secrets.token_urlsafe(48), encryption_keys=[Fernet.generate_key().decode()],
            auth_enabled=True, cookie_secure=False, storage_dir=root / "blobs",
            workdir_dir=root / "work", database_url=f"sqlite:///{root / 'test.db'}",
            allowed_origins=[url], api_host=HOST, api_port=port,
        )
        app = main.create_app(settings)
        Base.metadata.create_all(app.state.engine)
        password = secrets.token_urlsafe(32)
        with app.state.session_factory() as db:
            db.add(User(username="local_smoke", role="member",
                        password_hash=hash_password(password), is_active=True))
            db.commit()
        server = uvicorn.Server(uvicorn.Config(
            app, log_config=None, access_log=False, host=HOST, port=port,
        ))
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
                assert client.get("/api/v1/auth/me").status_code == 401
                assert client.get("/").status_code == 200
            print("Health, anonymous access and SPA OK")
            browser_checks(url, root, password, app)
        finally:
            server.should_exit = True
            worker.join(8)
            assert not worker.is_alive()
            print("Server stopped")
    run_passwordless(dist)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    try:
        run(args.dist.resolve(strict=True))
    except Exception as exc:
        # Driver exceptions may contain sensitive request data.
        import traceback
        lines = [frame.lineno for frame in traceback.extract_tb(exc.__traceback__)
                 if frame.filename == __file__]
        print(f"Browser verification failed ({type(exc).__name__}) at script lines {lines}")
        raise SystemExit(1) from None
