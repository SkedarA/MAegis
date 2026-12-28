"""Start a private MAegis session on Windows. The browser owns the server lifetime."""
from contextlib import ExitStack, contextmanager
import ctypes
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
import traceback

import httpx
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
PYTHON = Path(sys.executable).with_name("python.exe")
NODE = shutil.which("node") or str(Path.home() / ".cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe")
EMAIL = "owner@desktop.local"
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return str(sock.getsockname()[1])


@contextmanager
def serve(command, env, url, expected):
    process = subprocess.Popen(command, env=env, creationflags=HIDDEN, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
    try:
        with httpx.Client(timeout=2, trust_env=False) as client:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f"Unable to start {command[0]}")
                try:
                    if client.get(url).status_code == expected:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(.15)
            else:
                raise RuntimeError(f"Local service did not start at {url}")
        yield
    finally:
        if process.poll() is None:
            process.terminate()
        process.wait(10)


class MonitorStartupError(RuntimeError):
    pass


def monitor_key(path):
    try:
        key = path.read_text(encoding="ascii").strip()
        if key:
            return key
    except (FileNotFoundError, PermissionError):
        pass

    # Explorer and the installer may have different views of LocalAppData.
    # Only use the local Docker Desktop API container, never a remote context.
    locations = [
        Path(os.environ["LOCALAPPDATA"]) / "Programs/DockerDesktop/resources/bin/docker.exe",
        Path(os.environ["ProgramFiles"]) / "Docker/Docker/resources/bin/docker.exe",
    ]
    for item in locations:
        try:
            if item.is_file():
                docker = str(item)
                break
        except PermissionError:
            continue
    else:
        docker = shutil.which("docker.exe")
    if not docker:
        raise MonitorStartupError("The monitoring key is missing and Docker Desktop could not be located.")

    def local_docker(*args):
        return subprocess.run([docker, "--context", "desktop-linux", *args], check=True,
                              capture_output=True, timeout=12, creationflags=HIDDEN).stdout.decode("ascii").strip()

    try:
        container = local_docker("ps", "--no-trunc", "--filter", "label=com.docker.compose.project=maegis-desktop",
                                 "--filter", "label=com.docker.compose.service=api", "--format", "{{.ID}}")
        if len(container) != 64 or not all(c in "0123456789abcdef" for c in container):
            raise MonitorStartupError("Start the MAegis API container in Docker Desktop and reopen MAegis.")
        if local_docker("port", container, "8000/tcp") != "127.0.0.1:3186":
            raise MonitorStartupError("The MAegis API is not bound to the expected local port 3186.")
        key = local_docker("exec", container, "printenv", "MAEGIS_API_KEY")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise MonitorStartupError("Could not retrieve the monitoring key from the local MAegis API container.") from None
    if len(key) != 64 or not all(c in "0123456789abcdef" for c in key):
        raise MonitorStartupError("The local MAegis API container has an invalid monitoring key.")
    return key


def session(folder, test=False):
    key_path = folder / "monitor.key"
    monitor = not test and ("--monitor-folder" in sys.argv or key_path.is_file()
                            or (folder / "docker-volume-ready").exists())
    api_port = "3186" if monitor else port()
    api = f"http://{HOST}:{api_port}"
    env = {k:v for k,v in os.environ.items() if not k.startswith("MAEGIS_")}
    env.update(MAEGIS_ENVIRONMENT="production", MAEGIS_DESKTOP="true", MAEGIS_DEMO="false",
               MAEGIS_TENANT_ID="maegis-desktop", MAEGIS_OWNER_EMAIL=EMAIL,
               MAEGIS_API_KEY=secrets.token_hex(32), MAEGIS_OWNER_PASSWORD=secrets.token_hex(32),
               MAEGIS_API_URL=api, MAEGIS_DATABASE_URL="sqlite:///" + str(folder / "workspace.sqlite"),
               PYTHONPATH=os.pathsep.join([str(ROOT / "services/api"), sysconfig.get_path("purelib")]))
    if monitor:
        env["MAEGIS_API_KEY"] = monitor_key(key_path)
        with httpx.Client(timeout=2, trust_env=False) as client:
            for _ in range(10):
                try:
                    client.get(api+"/api/v1/health").raise_for_status()
                    break
                except httpx.HTTPError:
                    time.sleep(1)
            else:
                raise MonitorStartupError("Start Docker Desktop and the maegis-desktop services.")
    else:
        subprocess.run([PYTHON, "-m", "alembic", "-c", "services/api/alembic.ini", "upgrade", "head"],
                   env=env, creationflags=HIDDEN, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with ExitStack() as stack:
        if not monitor:
            stack.enter_context(serve([Path(sys._base_executable).with_name("python.exe"), "-m", "uvicorn",
                                   "app.main:app", "--host", HOST, "--port", api_port], env, api+"/api/v1/health", 200))
        web_port = port()
        web = f"http://{HOST}:{web_port}"
        env["MAEGIS_CONSOLE_ORIGIN"] = web
        stack.enter_context(serve([NODE, "node_modules/vinext/dist/cli.js", "start", "--hostname", HOST,
                                   "--port", web_port], env, web, 401))
        with httpx.Client(base_url=api+"/api/v1/", trust_env=False,
                          headers={"X-API-Key":env["MAEGIS_API_KEY"],"X-User-Email":EMAIL}) as client:
            projects = client.get("projects").raise_for_status().json()
            if not projects.get("desktop") or bool(projects.get("monitor")) != monitor:
                raise RuntimeError("Unexpected desktop workspace mode")
            seed = not monitor and not (folder/"initialized").exists()
            for name in ("Superbet", "NetBet", "Betano"):
                if seed and not any(row["protected_name"] == name for row in projects["projects"]):
                    client.post("projects", json=dict(name=name, protected_name=name, status="paused", market="RO",
                                official_domains=[name.lower()+".ro"],
                                keywords=["casino","cazino","games","pariuri","bonus","romania"])).raise_for_status()
            (folder/"initialized").touch()

        pw = stack.enter_context(sync_playwright())
        browser = pw.chromium.launch(channel="chrome", headless=bool(test), chromium_sandbox=True)
        stack.callback(browser.close)
        context = browser.new_context(no_viewport=True, http_credentials={
            "username":EMAIL, "password":env["MAEGIS_OWNER_PASSWORD"], "origin":web})
        page = context.new_page()
        page.set_default_timeout(10000)
        page.goto(web + ("/incidents" if monitor else "/projects"))
        if monitor:
            expect(page.locator("h1")).to_have_text("Incidents", timeout=15000)
            expect(page.locator(".operational-banner")).to_contain_text("Last queue refresh", timeout=15000)
            expect(page.locator(".operational-banner")).not_to_contain_text("pending", timeout=20000)
            expect(page.locator(".operational-banner")).not_to_contain_text("Local review")
        else:
            page.get_by_text("Check domains", exact=True).first.wait_for(timeout=15000)
        if not test:
            (folder/"last-launch.txt").write_text(str(os.getpid()), encoding="ascii")
        if test:
            row = page.locator("article.project-row").filter(has_text="Superbet")
            if test == 1:
                row.get_by_text("Edit scope").click()
                selector = page.get_by_label("Country or region")
                expect(selector).to_have_value("RO")
                selector.select_option("GB")
                page.get_by_text("Save local project", exact=True).click()
            expect(row.locator(".market-label")).to_contain_text("United Kingdom")
            row.get_by_text("Check domains").click()
            if test == 1:
                page.locator(".domain-import textarea").fill("https://superbet-login.test/private?token=hidden-value\nsuperbet-login.test\nsuperbet.ro")
                page.get_by_text("Check and save",exact=True).click()
                page.get_by_text("1 duplicates skipped",exact=False).wait_for()
                expect(page.locator(".observed-row")).to_have_count(2)
                page.get_by_label("Filter by signal").select_option("Account access")
                expect(page.locator(".observed-row")).to_have_count(1)
                page.get_by_text("Create finding",exact=True).click()
                page.wait_for_url("**/incidents/*")
                page.locator(".finding-workspace").wait_for()
                for width in (1440, 918, 390):
                    page.set_viewport_size({"width":width, "height":920})
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
                    if "--preview-case" in sys.argv:
                        page.screenshot(path=f"work/incident-{width}.png")
                page.set_viewport_size({"width":1280, "height":900})
                page.get_by_role("button", name="Assign to me").click()
                page.get_by_role("button", name="Assigned to you").wait_for()
                page.get_by_label("New analyst note").fill("Synthetic case note")
                page.get_by_role("button", name="Add note").click()
                page.locator(".notes-list").get_by_text("Synthetic case note").wait_for()
                page.get_by_label("Rationale").fill("Synthetic review decision")
                page.get_by_role("button", name="Save decision").click()
                page.get_by_text("Decision saved and audited.").wait_for()
                page.reload()
                expect(page.locator(".finding-meta .status")).to_have_text("Investigating")
                expect(page.locator(".notes-list")).to_contain_text("Synthetic case note")
                with page.expect_navigation(url="**/investigations?case=*"):
                    page.get_by_role("button", name="Start investigation").click()
                page.locator(".review-heading").wait_for()

                def check_layout(name):
                    for width in (1440, 918, 390):
                        page.set_viewport_size({"width":width, "height":920})
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (name, width)
                        if "--preview-case" in sys.argv:
                            page.screenshot(path=f"work/{name}-{width}.png")
                    page.set_viewport_size({"width":1280, "height":900})

                check_layout("investigation")
                page.get_by_role("button", name="Assign to me").click()
                page.get_by_role("button", name="Unassign").wait_for()
                page.get_by_label("Investigation note").fill("Synthetic timeline note")
                page.get_by_role("button", name="Add note").click()
                expect(page.locator(".review-history")).to_contain_text("Synthetic timeline note")
                page.get_by_label("Investigation severity").select_option("high")
                for action, expected in (("Save decision", "Decision saved"), ("Close investigation", "Investigation closed"),
                                         ("Reopen investigation", "Investigation reopened")):
                    page.get_by_label("Decision rationale").fill("Test review for " + action)
                    page.get_by_role("button", name=action, exact=True).click()
                    expect(page.locator(".decision-card .case-feedback")).to_have_text(expected)
                page.emulate_media(media="print")
                expect(page.locator(".review-heading")).to_be_visible()
                expect(page.locator(".decision-card textarea")).to_be_hidden()
                expect(page.locator(".review-history")).to_contain_text("Synthetic timeline note")
                page.emulate_media(media="screen")
                page.locator(".review-heading a").first.click()
                page.locator("a.directory-row").first.wait_for()
                check_layout("investigations")
                page.get_by_role("button", name="+ New investigation").click()
                expect(page.get_by_label("Suspicious domain or URL")).to_be_visible()
                page.get_by_role("button", name="Cancel", exact=True).click()
                page.get_by_label("Search investigations").fill("unmatched-query")
                expect(page.locator("a.directory-row")).to_have_count(0)
                page.get_by_role("button", name="Clear filters").click()
                expect(page.locator("a.directory-row")).to_have_count(1)
                page.locator(".dot-closed").click()
                expect(page.locator("a.directory-row")).to_have_count(0)
                page.get_by_label("Case status").select_option("open")
                page.locator("a.directory-row").first.click()
                page.locator(".case-member a").first.click()
                page.locator(".finding-nav a.secondary-button").click()
                page.locator("#incidents").wait_for()
                expect(page.locator(".incident-link")).to_have_count(1)
                page.locator(".sidebar a[href='/discovery']:visible").click()
                page.locator(".source-directory").wait_for()
                check_layout("discovery")
                page.locator(".sidebar a[href='/incidents']:visible").click()
                expect(page.locator(".incident-link")).to_have_count(1)
                page.locator(".sidebar a[href='/']:visible").first.click()
                page.locator(".metrics-grid").wait_for()
                page.locator(".sidebar a[href='/incidents']:visible").click()
                expect(page.locator("h1")).to_have_text("Incidents")
                expect(page.locator(".metrics-grid")).to_have_count(0)
                expect(page.locator(".sidebar a[aria-current=page]:visible")).to_contain_text("Incidents")
                page.get_by_label("Search incidents").fill("no-match.invalid")
                page.get_by_role("button", name="Clear filters").click()
                expect(page.locator(".incident-link")).to_have_count(1)
            else:
                expect(page.locator(".observed-row")).to_have_count(2)
                page.get_by_text("View finding",exact=False).wait_for()
                assert b"hidden-value" not in (folder/"workspace.sqlite").read_bytes()
            return
        while browser.is_connected() and context.pages:
            try:
                context.pages[0].wait_for_event("close", timeout=0)
            except Exception:
                if browser.is_connected() and context.pages:
                    raise


if __name__ == "__main__":
    os.chdir(ROOT)
    if "--test" in sys.argv:
        with tempfile.TemporaryDirectory(dir="work") as d:
            for attempt in (1, 2):
                session(Path(d).resolve(), attempt)
                print("Verified launch", attempt)
    else:
        folder = (Path(sys.argv[sys.argv.index("--monitor-folder") + 1]) if "--monitor-folder" in sys.argv
                  else Path(os.environ["LOCALAPPDATA"]) / "MAegis")
        folder.mkdir(parents=True, exist_ok=True)
        try:
            import msvcrt
            with (folder/"session.lock").open("a+b") as lock:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError:
                    ctypes.windll.user32.MessageBoxW(0, "MAegis is already running. Check your Chrome windows.", "MAegis", 64)
                else:
                    session(folder)
        except Exception as exc:
            (folder/"startup.log").write_text(traceback.format_exc(), encoding="utf-8")
            reason = str(exc) if isinstance(exc, MonitorStartupError) else "Could not run MAegis."
            ctypes.windll.user32.MessageBoxW(0, f"{reason} See {folder / 'startup.log'}", "MAegis", 16)
