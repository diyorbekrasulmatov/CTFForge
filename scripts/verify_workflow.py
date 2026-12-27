"""One complete investigation through the real interface, from upload to downloaded report.

Signs in, creates a challenge, uploads a benign text file, reads its analysis, runs one sandboxed tool,
records a finding linked to that file, checks the link in the graph, confirms a synthetic flag and downloads the default report.
Everything is synthetic and disposable. Run it with `make verify-browser`.
"""

from __future__ import annotations

import argparse
import hashlib
import secrets
from pathlib import Path

from browser_support import Instance, chromium, isolated_instance

USER = "workflow_check"
CHALLENGE = "Synthetic workflow check"
LINKED = "Marker line found in evidence.txt"
UNLINKED = "Control finding without a file"
MASK = "CTF{***REDACTED***}"
HIGHLIGHT = "#67E8F9"


def run_workflow(instance: Instance, screenshots: Path | None) -> None:
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as ec
    from selenium.webdriver.support.ui import Select, WebDriverWait

    from app.db.models import ChallengeFile, Finding, Flag, Writeup
    from sqlalchemy import select

    # A new value every run, so an old file or a hard-coded string can never satisfy the checks.
    marker = f"CTF{{synthetic_marker_{secrets.token_hex(8)}}}"
    evidence = instance.root / "evidence.txt"
    evidence.write_text(f"Synthetic service log.\nstatus=ok\ntoken={marker}\nend of log\n", encoding="utf-8")
    sha256 = hashlib.sha256(evidence.read_bytes()).hexdigest()
    downloads = instance.root / "downloads"

    with chromium(instance.root, downloads=downloads) as browser:
        wait = WebDriverWait(browser, 20)

        def visible(selector: str, by: str = By.CSS_SELECTOR):
            return wait.until(ec.visibility_of_element_located((by, selector)))

        def xpath(expression: str):
            return visible(expression, By.XPATH)

        def button(label: str):
            return wait.until(ec.element_to_be_clickable((By.XPATH, f"//button[normalize-space(.)='{label}']")))

        def page_text() -> str:
            return browser.find_element(By.TAG_NAME, "body").text

        def capture(name: str) -> None:
            if screenshots is not None:
                browser.save_screenshot(str(screenshots / f"{name}.png"))

        browser.get(instance.url)
        visible("#login-username").send_keys(USER)
        visible("#login-password").send_keys(instance.passwords[USER])
        visible("button[type=submit]").click()
        xpath("//*[normalize-space(text())='Workspace Overview']")
        capture("01-dashboard")
        print("1. Signed in with a password OK")

        xpath("//nav//button[normalize-space(.)='Challenges']").click()
        button("New Challenge").click()
        visible("#create-ch-title").send_keys(CHALLENGE)
        visible("form button[type=submit]").click()
        xpath(f"//h1[normalize-space(.)='{CHALLENGE}']")
        browser.find_element(By.CSS_SELECTOR, "input[type=file]").send_keys(str(evidence))
        xpath("//*[normalize-space(text())='evidence.txt']")
        print("2. Challenge created and file uploaded OK")

        button("Analysis").click()
        xpath(f"//*[normalize-space(text())='{sha256}']")
        xpath("//*[normalize-space(text())='text/plain']")
        assert marker not in page_text(), "analysis shows the flag in plain text"
        capture("02-analysis")
        print("3. Analysis shows the file's real SHA-256 and type OK")

        button("Jobs & Tools").click()
        button("Run on evidence.txt").click()
        xpath("//*[contains(text(),'ASCII text')]")
        print("4. Sandboxed 'file' job ran on the uploaded file OK")

        button("Overview & Flags").click()
        xpath(f"//*[normalize-space(text())='{MASK}']")
        assert marker not in page_text(), "flag candidate is not masked"
        button("Confirm").click()
        xpath("//*[contains(@class,'ui-badge') and translate(normalize-space(.),'confirmed','CONFIRMED')='CONFIRMED']")
        print("5. Flag candidate stayed masked and was confirmed OK")

        button("Findings & Notes").click()
        for title, link_file in ((LINKED, True), (UNLINKED, False)):
            # The form is locked while the previous finding is being recorded.
            field = (By.CSS_SELECTOR, '[aria-label="Finding title"]')
            wait.until(ec.element_to_be_clickable(field)).send_keys(title)
            if link_file:
                options = Select(visible('[aria-label="Finding linked file"]'))
                options.select_by_visible_text(f"evidence.txt ({evidence.stat().st_size} B)")
            button("Record Finding").click()
            xpath(f"//span[normalize-space(.)='{title}']")
        capture("03-findings")
        print("6. Findings recorded, one linked to the file OK")

        button("Investigation Graph").click()
        file_node = visible('g[aria-label="file: evidence.txt"]')

        def highlighted_evidence_links() -> int:
            return browser.execute_script(
                "return [...document.querySelectorAll('svg path')].filter(p => p.querySelector('title')"
                "?.textContent === 'evidenced_by' && p.getAttribute('stroke') === arguments[0]).length;", HIGHLIGHT,
            )

        # Selecting a finding highlights what it depends on. Only the linked finding may light up the file.
        for title, related in ((LINKED, True), (UNLINKED, False)):
            node = visible(f'g[aria-label="finding: {title}"]')
            browser.execute_script("arguments[0].dispatchEvent(new MouseEvent('click', {bubbles: true}));", node)
            wait.until(lambda _, node=node: node.get_attribute("aria-pressed") == "true")
            opacity = float(browser.execute_script("return arguments[0].style.opacity;", file_node))
            assert (opacity == 1.0) is related, f"{title}: file node opacity {opacity}"
            assert highlighted_evidence_links() == int(related), f"{title}: wrong evidence links"
            if related:
                capture("04-graph")
        print("7. Graph links the file to the right finding only OK")

        # Saved writeups are stored as typed, so this is where a report without redaction would leak.
        button("Writeup & Report").click()
        visible('[placeholder="Writeup title"]').send_keys("Synthetic solution")
        visible('[placeholder="Final solution narrative (Markdown)..."]').send_keys(f"The token was {marker} in line 3.")
        button("Save Writeup").click()
        xpath("//*[contains(@class,'ui-badge') and normalize-space(.)='Saved']")

        with instance.app.state.session_factory() as db:
            stored_file = db.scalar(select(ChallengeFile))
            by_title = {finding.title: finding for finding in db.scalars(select(Finding))}
            assert by_title[LINKED].file_id == stored_file.id
            assert by_title[UNLINKED].file_id is None
            assert db.scalar(select(Flag.status)) == "confirmed"
            assert marker in db.scalar(select(Writeup.content_markdown)), "marker must be stored for step 8 to mean anything"

        xpath("//nav//button[normalize-space(.)='Reports']").click()
        button("Generate Solved Export").click()
        xpath("//*[normalize-space(text())='FLAGS REDACTED']")
        capture("05-report")
        button("Download .md").click()
        report_path = downloads / "ctfforge-solved-writeups.md"
        wait.until(lambda _: report_path.is_file() and report_path.stat().st_size > 0)
        report = report_path.read_text(encoding="utf-8")
        assert f"# {CHALLENGE}" in report and LINKED in report and UNLINKED in report
        assert "evidence.txt" in report and sha256 in report
        assert "The token was" in report and MASK in report
        assert marker not in report, "default report leaked the confirmed flag"
        assert marker not in page_text(), "report preview leaked the confirmed flag"
        print("8. Downloaded report has the findings and hides the flag OK")

        # Positive control: with the one-time opt-in the same marker appears, so step 8 can really fail.
        xpath("//label[contains(.,'Include confirmed flags')]//input").click()
        button("Generate Solved Export").click()
        xpath("//*[normalize-space(text())='FLAGS INCLUDED']")
        assert marker in page_text()
        print("9. Opt-in export shows the flag, so the redaction check is meaningful OK")

        xpath("//nav//button[normalize-space(.)='Tool Registry']").click()
        assert visible('[data-testid="tool-state-file"]').text == "READY"
        history = [line.text for line in browser.find_elements(By.XPATH, "//div[starts-with(normalize-space(.),'last successful job:')]")]
        assert len(history) == 11 and sum("none yet" not in line for line in history) == 1, history
        capture("06-tools")
        print("10. Tool Registry shows a successful job only for the tool that ran OK")

        severe = [entry["message"] for entry in browser.get_log("browser")
                  if entry["level"] == "SEVERE" and "/auth/me" not in entry["message"]]
        assert not severe, f"browser console errors: {severe}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path, help="built interface to test")
    parser.add_argument("--screenshots", type=Path, help="save one screenshot per step in this folder")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Run without -O: these checks are assertions")
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
        args.screenshots = args.screenshots.resolve()
    with isolated_instance(args.dist.resolve(), {USER: "member"}) as running:
        run_workflow(running, args.screenshots)
    print("Workflow verified")
