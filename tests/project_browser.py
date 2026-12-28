"""Run from the repo root after pnpm build. Uses a disposable DB and no worker."""
import os
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from secrets import token_hex

import httpx
from playwright.sync_api import expect, sync_playwright


def local_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


@contextmanager
def serve(command, env, url):
    process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL)
    try:
        for _ in range(75):
            if process.poll() is not None:
                raise RuntimeError(f"Service exited while starting {url}")
            try:
                httpx.get(url, timeout=2, trust_env=False)
                break
            except httpx.HTTPError:
                time.sleep(0.2)
        else:
            raise RuntimeError(f"Timed out starting {url}")
        yield
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(10)


def exercise(page, url, restart_api, deliver_fixture):
    def button(name):
        return page.get_by_role("button", name=name, exact=True)

    def field(name):
        return page.get_by_label(name, exact=True)

    def row(name):
        return page.locator("article.project-row").filter(has_text=name)

    page.goto(url + "/projects")
    sidebar = page.locator(".sidebar")
    for width, height in [(1360, 920), (918, 1261), (870, 690)]:
        page.set_viewport_size({"width": width, "height": height})
        expect(sidebar.locator("nav:visible [aria-current=page]")).to_have_text("Projects")
        for label in sidebar.locator("nav:visible .nav-item > span").all():
            expect(label).to_be_visible()
            assert label.evaluate("el => el.offsetWidth > 0 && el.scrollWidth <= el.clientWidth + 1")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 390, "height": 844})
    sidebar.locator(".mobile-menu summary").click()
    expect(sidebar.locator("nav:visible [aria-current=page]")).to_have_text("Projects")
    for path in sidebar.locator(".mobile-menu nav svg path").all():
        assert path.evaluate("p => getComputedStyle(p).display !== 'none'")
    page.keyboard.press("Escape")
    expect(sidebar.locator("nav:visible")).to_have_count(0)
    page.set_viewport_size({"width": 1360, "height": 920})
    for index in range(3):
        title = f"Example {index}"
        domains = "\n".join(f"example{index}{n}.test" for n in range(10))
        button("+ New project").wait_for()
        started = time.monotonic()
        button("+ New project").click()
        field("Project name").fill(title)
        field("Official domains").fill(domains)
        page.get_by_text("10 unique domains").wait_for()
        if index == 0:
            page.get_by_role("combobox", name="Check interval").select_option("60")
            page.get_by_role("combobox", name="Inbox alerts").select_option("on")
        expect(button("Start monitoring")).to_be_disabled()
        page.get_by_role("checkbox").check()
        button("Start monitoring").click()
        row(title).get_by_text("Check queued").wait_for()
        elapsed = time.monotonic() - started
        print(f"{title} queued with ten domains in {elapsed:.2f}s")
        assert elapsed < 60

    row("Example 1").get_by_text("Edit scope").click()
    field("Official domains").fill("edited.test, Example11.test., edited.test")
    page.get_by_text("edited.test · duplicate").wait_for()
    page.get_by_role("checkbox").check()
    button("Save changes").click()
    row("Example 1").get_by_text("edited.test").wait_for()
    row("Example 1").get_by_text("Pause", exact=True).click()
    row("Example 1").get_by_text("paused", exact=True).wait_for()
    row("Example 0").get_by_text("active", exact=True).wait_for()
    row("Example 1").get_by_text("Save as template").click()
    field("Template name").fill("Standard")
    page.get_by_role("checkbox").check()
    button("Save template").click()
    page.get_by_text("1 saved template").wait_for()
    button("+ New project").click()
    expect(field("Protected name")).to_have_value("Example 1")
    expect(field("Official domains")).to_have_value("")
    button("Close editor").click()

    row("Example 0").get_by_text("Open queue").click()
    page.get_by_role("heading", name="Example 0").wait_for()
    button("+ Analyze domain").click()
    field("Domain or URL").fill("synthetic-login.test")
    button("Queue analysis").click()
    field("Select synthetic-login.test").wait_for()
    button("+ Analyze domain").click()
    field("Domain or URL").fill("second.test")
    button("Queue analysis").click()
    field("Select second.test").check()
    field("Select synthetic-login.test").check()
    field("Investigation title").fill("Grouped review")
    button("Create investigation").click()
    page.get_by_role("heading", name="Grouped review").wait_for()
    expect(page.locator(".case-member")).to_have_count(2)
    button("Assign to me").click()
    button("Unassign").wait_for()
    field("Investigation note").fill("First review note")
    button("Add note").click()
    page.get_by_text("First review note").wait_for()
    page.get_by_role("combobox", name="Investigation severity").select_option("high")
    field("Decision rationale").fill("Group reviewed independently")
    button("Close investigation").click()
    button("Reopen investigation").wait_for()
    with page.expect_download() as downloaded:
        page.get_by_text("Download report").click()
    import json
    report = json.loads(downloaded.value.path().read_text(encoding="utf-8"))
    assert report["investigation"]["count"] == 2
    first_case = page.url
    restart_api()
    page.reload()
    page.get_by_text("First review note").wait_for()
    expect(page.get_by_role("combobox", name="Investigation severity")).to_have_value("high")
    expect(page.locator(".review-reason")).to_have_text("Group reviewed independently")
    page.get_by_text("Example 0 investigations").click()
    button("+ New investigation").click()
    page.get_by_label("Suspicious domain or URL").fill("third.test")
    page.get_by_label("Initial note").fill("Independent issue")
    button("Open investigation").click()
    page.get_by_role("heading", name="third.test").wait_for()
    page.get_by_text("Independent issue").wait_for()
    page.get_by_text("Example 0 investigations").click()
    expect(page.locator(".directory-row")).to_have_count(2)
    button("+ New investigation").click()
    page.get_by_label("Suspicious domain or URL").fill("https://third.test/path")
    page.get_by_text("Matching open investigation").wait_for()
    button("Cancel").click()
    field("Search investigations").fill("second.test")
    expect(page.locator(".directory-row")).to_have_count(1)
    page.locator(".directory-row").first.click()
    expect(page).to_have_url(first_case)
    field("Decision rationale").fill("More review required")
    button("Reopen investigation").click()
    button("Close investigation").wait_for()
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1360, "height": 920})
    page.get_by_text("Project queue").click()
    link = page.locator(".incident-link").first
    link.wait_for()
    page.goto(url + link.get_attribute("href"))
    page.get_by_text("Example 0", exact=True).first.wait_for()
    page.locator(".project-switch summary").click()
    field("Search projects").fill("edited.test")
    field("Search projects").press("Enter")
    page.get_by_role("heading", name="Example 1").wait_for()
    expect(page.locator(".incident-link")).to_have_count(0)

    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(url + "/projects")
    row("Example 0").wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    with page.expect_download() as exported:
        row("Example 0").get_by_text("Export CSV").click()
    assert "synthetic-login.test" in exported.value.path().read_text(encoding="utf-8-sig")
    row("Example 0").get_by_text("Duplicate settings").click()
    expect(field("Official domains")).to_have_value("")
    expect(field("Protected name")).to_have_value("Example 0")
    field("Project name").fill("Copy")
    field("Official domains").fill("copy.test")
    page.get_by_role("checkbox").check()
    button("Start monitoring").click()
    row("Copy").get_by_text("0 open", exact=True).wait_for()
    deliver_fixture()
    page.goto(url + "/discovery")
    button("Retry job").click()
    page.get_by_text("No failed enrichment jobs.").wait_for()
    page.goto(url + "/inbox")
    page.get_by_text("2 unread").wait_for()
    button("Mark read").first.click()
    page.get_by_text("1 unread").wait_for()
    page.locator(".mobile-menu summary").click()
    page.locator(".mobile-menu").get_by_text("Investigations").click()
    expect(page.locator(".directory-row")).to_have_count(2)

    page.goto(url + "/projects")
    page.locator("article.project-row").filter(
        has=page.get_by_role("link", name="Example 0", exact=True)
    ).get_by_text("Observed domains").click()
    page.get_by_text("103 unique domains", exact=False).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.get_by_role("button", name="Needs review 2").click()
    expect(page.locator(".observed-row")).to_have_count(2)
    field("Search observed domains").fill("example0login")
    match = page.locator(".observed-row")
    expect(match).to_have_count(1)
    match.get_by_text("Why this result?").click()
    match.get_by_text("Matched risk terms include login").wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1360, "height": 920})
    page.route("**/observations?after=*", lambda route: route.fulfill(status=503, json={"error": "Test outage"}))
    button("Recheck").click()
    page.get_by_text("Recheck incomplete.", exact=False).wait_for()
    page.unroute("**/observations?after=*")
    button("Recheck").click()
    page.get_by_text("103 unique domains", exact=False).wait_for()
    field("Search observed domains").fill("example0login")
    button("Queue analysis").click()
    page.wait_for_url("**/incidents/*")
    page.go_back()
    page.get_by_role("button", name="With finding 1").click()
    page.get_by_text("View finding", exact=False).wait_for()

    page.goto(url + "/investigations")
    page.get_by_text("Published disputes", exact=False).click()
    expect(page.locator(".dispute-row")).to_have_count(12)
    expect(page.locator(".dispute-details a")).to_have_attribute("href", "https://www.wipo.int/amc/en/domains/decisions/text/2011/dro2011-0010.html")
    expect(page.locator(".outcome-alert")).to_have_count(5)
    button("Romania").click()
    expect(page.locator(".dispute-row")).to_have_count(5)
    expect(page.locator(".outcome-alert")).to_have_count(1)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    field("Test keywords on these decisions").fill("")
    button("Run replay").click()
    expect(page.locator(".outcome-alert")).to_have_count(0)
    field("Search published cases").fill("LEGO")
    expect(page.locator(".dispute-row")).to_have_count(2)
    expect(page.locator(".dispute-details a")).to_have_attribute("href", "https://www.wipo.int/amc/en/domains/decisions/text/2011/dro2011-0010.html")


def main():
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        api_port = local_port()
        web_port = local_port()
        while web_port == api_port:
            web_port = local_port()
        url = "http://127.0.0.1:" + web_port
        api = "http://127.0.0.1:" + api_port
        env = dict(
            os.environ, MAEGIS_ENVIRONMENT="production", MAEGIS_DEMO="false",
            MAEGIS_OWNER_EMAIL="owner@example.test", MAEGIS_API_KEY=token_hex(25),
            MAEGIS_OWNER_PASSWORD=token_hex(22), MAEGIS_API_URL=api, MAEGIS_CONSOLE_ORIGIN=url,
            MAEGIS_DATABASE_URL="sqlite:///" + str(Path(directory).resolve() / "db.sqlite"),
        )
        subprocess.run([sys.executable, "-m", "alembic", "-c", "services/api/alembic.ini",
                        "upgrade", "head"], env=env, check=True)
        # On Windows, terminate the server itself, not the venv launcher process.
        python = sys._base_executable if os.name == "nt" else sys.executable
        env["PYTHONPATH"] = os.pathsep.join([str(Path("services/api").resolve()), sysconfig.get_path("purelib")])
        backend = stack.enter_context(ExitStack())

        def restart_api():
            backend.close()
            backend.enter_context(serve([python, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
                                         "--port", api_port], env, api + "/api/v1/health"))

        restart_api()
        stack.enter_context(serve(["node", "node_modules/vinext/dist/cli.js", "start", "--hostname",
                                   "127.0.0.1", "--port", web_port], env, url))
        assert httpx.get(url, trust_env=False).status_code == 401
        pw = stack.enter_context(sync_playwright())
        browser = pw.chromium.launch(channel=os.getenv("PLAYWRIGHT_CHANNEL", "chrome"), headless=True)
        stack.callback(browser.close)
        page = browser.new_page(http_credentials={"username": env["MAEGIS_OWNER_EMAIL"],
                                                  "password": env["MAEGIS_OWNER_PASSWORD"]})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        def deliver_fixture():
            subprocess.run([sys.executable, "-c", """
from sqlalchemy import select
from app.database import SessionLocal
from app.config import get_settings
from app.inbox import deliver_inbox
from app.models import BackgroundJob, Incident, Severity, Observation, ProtectedBrand

with SessionLocal() as db:
    brand = db.scalar(select(ProtectedBrand).where(ProtectedBrand.name == "Example 0").order_by(ProtectedBrand.created_at))
    for host in ["example0login.test", "example0.test", "login.example00.test"] + [f"neutral{i}.test" for i in range(100)]:
        db.add(Observation(tenant_id=brand.tenant_id, brand_id=brand.id, source="fixture", domain=host,
                           raw_hash="a" * 64, raw_payload={}))
    db.scalar(select(Incident)).severity = Severity.HIGH
    job = db.scalar(select(BackgroundJob))
    job.status, job.attempts = "failed", 3
    deliver_inbox(db, get_settings().tenant_id)
"""], env=env, check=True)

        exercise(page, url, restart_api, deliver_fixture)
        assert not errors, errors
        print("Project browser checks passed")


if __name__ == "__main__":
    main()
