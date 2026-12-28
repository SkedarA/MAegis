"""Run python -m desktop.check_discovery after building the desktop UI on Windows."""
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from playwright.sync_api import expect, sync_playwright

from desktop.launch import EMAIL, HOST, NODE, PYTHON, ROOT, port, serve


def run_worker(retry):
    import asyncio
    from unittest.mock import AsyncMock
    from app import worker as w

    if not retry:
        with w.SessionLocal() as db:
            brand = w.live_brands(db, w.get_settings().tenant_id)[0]
            assert brand.keywords == ["tracking"]
            asyncio.run(w.scan_saved(db, brand))

    for source in (
        w.URLScanConnector, w.PhishingReports, w.PhishingArmy, w.NewlyDetected,
        w.RomaniaSnapshot, w.CertPolska, w.PhishTank, w.URLScanTitles, w.HostedCT, w.DailyCT,
    ):
        source.fetch = AsyncMock(return_value=([], {}))
    ct = w.CertificateTransparencyConnector
    observation = ct.observation(ct.name, "novaparcel-tracking.test", {"id": 12})
    ct.fetch = AsyncMock(return_value=([observation], {})) if retry else AsyncMock(side_effect=TimeoutError())
    if not retry:
        asyncio.run(w.poll_live_sources())

    # Stop at the worker's first sleep after each pass.
    w.wait_for_scan = AsyncMock(side_effect=asyncio.CancelledError)
    for daily in ((False,) if retry else (True, False)):
        try:
            asyncio.run(w.desktop_certificates(daily=daily, initial_only=not daily))
        except asyncio.CancelledError:
            pass


def check():
    os.chdir(ROOT)
    with tempfile.TemporaryDirectory(dir="work") as d, ExitStack() as stack:
        folder = Path(d).resolve()
        api_port = port()
        api = f"http://{HOST}:{api_port}"
        web = f"http://{HOST}:{port()}"
        env = {k:v for k, v in os.environ.items() if not k.startswith("MAEGIS_")}
        env.update(MAEGIS_API_KEY=secrets.token_hex(32),
            MAEGIS_DESKTOP = "true",
            MAEGIS_DESKTOP_MONITOR = "true",
            MAEGIS_DEMO = "false",
            MAEGIS_ENVIRONMENT = "production",
            MAEGIS_TENANT_ID = "maegis-desktop",
            MAEGIS_OWNER_EMAIL = EMAIL,
            MAEGIS_OWNER_PASSWORD = secrets.token_hex(32),
            MAEGIS_API_URL = api,
            MAEGIS_CONSOLE_ORIGIN = web,
            MAEGIS_DATABASE_URL = "sqlite:///"+(folder / "test.sqlite").as_posix(),
            PYTHONPATH = str(ROOT/"services/api"))
        subprocess.run([PYTHON, "-m", "alembic", "-c", "services/api/alembic.ini", "upgrade", "head"], env=env, check=True)
        stack.enter_context(serve([PYTHON, "-m", "uvicorn", "app.main:app", "--host", HOST, "--port", api_port], env, api+"/api/v1/health", 200))
        stack.enter_context(serve([NODE, "node_modules/vinext/dist/cli.js", "start", "--hostname", HOST, "--port", web.split(":")[-1]], env, web, 401))
        pw = stack.enter_context(sync_playwright())
        browser = pw.chromium.launch(channel="chrome", headless=True, chromium_sandbox=True)
        stack.callback(browser.close)
        page = browser.new_page(http_credentials={"username":EMAIL, "password":env["MAEGIS_OWNER_PASSWORD"], "origin":web})
        page.set_default_timeout(12000)
        page.goto(web+"/projects")
        page.get_by_text("+ New project", exact=True).click()
        page.get_by_label("Project name", exact=True).fill("NovaParcel")
        page.get_by_label("Official domains", exact=True).fill("novaparcel.test")
        page.get_by_role("button", name="+ tracking").click()
        page.get_by_role("button", name="Start monitoring").click()
        page.locator(".scan-progress").wait_for()
        subprocess.run([PYTHON, "-m", "desktop.check_discovery", "initial"], env=env, check=True)
        retry = page.get_by_role("button", name="Retry incomplete checks")
        retry.wait_for()
        expect(page.locator(".project-count")).to_contain_text("0 open")
        expect(page.locator(".scan-progress")).to_contain_text("Certificate history · partial")
        page.set_viewport_size({"width":1440, "height":920})
        page.screenshot(path="work/initial-scan-retry.png")
        retry.click()
        expect(page.locator(".scan-progress")).to_contain_text("Certificate history · queued")
        expect(page.locator(".scan-progress")).to_contain_text("Public reports · complete")
        expect(page.locator(".scan-progress")).to_contain_text("Daily CT · complete")
        expect(page.locator(".scan-progress")).to_contain_text("Saved domains · complete")
        subprocess.run([PYTHON, "-m", "desktop.check_discovery", "retry"], env=env, check=True)
        expect(page.locator(".scan-progress")).to_contain_text("Certificate history · complete", timeout=12000)
        expect(retry).to_have_count(0)
        expect(page.locator(".scan-progress")).to_contain_text("4 of 4 finished", timeout=12000)
        expect(page.locator(".project-count")).to_contain_text("1 open")
        for width in [1440, 918, 390]:
            page.set_viewport_size({"width":width, "height":920})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.screenshot(path=f"work/initial-scan-{width}.png")
        page.locator(".project-open").click()
        expect(page.locator(".incident-link")).to_have_count(1)
        print("Isolated project created, 4 stages complete, queue verified")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        check()
    elif sys.argv[1] in ("initial", "retry") and os.environ.get("MAEGIS_DATABASE_URL", "").endswith("/test.sqlite"):
        run_worker(sys.argv[1] == "retry")
    else:
        raise SystemExit("Expected an isolated discovery test database")
