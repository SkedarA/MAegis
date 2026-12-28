"""Enable Docker monitoring once, preserving the original desktop database."""
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys

import httpx

ROOT = Path(__file__).resolve().parent
folder = Path(os.environ["LOCALAPPDATA"]) / "MAegis"
data = folder / "monitor"
key = folder / "monitor.key"
compose = ["docker", "compose", "-f", str(ROOT / "compose.yaml")]


def start():
    source = folder / "workspace.sqlite"
    if not source.exists():
        raise RuntimeError("Run the desktop launcher once before enabling monitoring")
    data.mkdir(exist_ok=True)
    target = data / source.name
    if not target.exists():
        if key.exists():
            raise RuntimeError("Monitoring database missing. Restore the backup before restarting.")
        temporary = target.with_suffix(".tmp")
        with sqlite3.connect(source.as_uri()+"?mode=ro", uri=True) as original, sqlite3.connect(temporary) as copy:
            original.backup(copy)
        copy.close()
        original.close()
        temporary.rename(target)
    pending = folder / "monitor.pending"
    if not key.exists() and not pending.exists():
        pending.write_text(secrets.token_hex(32), encoding="ascii")
    token = (key if key.exists() else pending).read_text(encoding="ascii").strip()
    env = dict(os.environ, MAEGIS_API_KEY=token)
    marker = folder / "docker-volume-ready"
    if not marker.exists():
        subprocess.run([*compose, "build", "api"], env=env, check=True)
        seed = """
from pathlib import Path
import sys, sqlite3, os
path = Path('/data/workspace.sqlite')
os.chown(path.parent, 10001, 10001)
if not path.exists():
    tmp = path.with_suffix('.import')
    tmp.write_bytes(sys.stdin.buffer.read())
    with sqlite3.connect(tmp) as db:
        assert db.execute('pragma integrity_check').fetchone()[0] == 'ok'
    db.close()
    os.chown(tmp, 10001, 10001)
    tmp.rename(path)
"""
        subprocess.run([*compose, "run", "--rm", "-T", "--no-deps", "--user", "0:0", "api",
                        "python", "-c", seed], env=env, input=target.read_bytes(), check=True)
    subprocess.run([*compose, "up", "-d", "--wait", "--build"], env=env, check=True)
    if not marker.exists():
        headers = {"X-API-Key": token, "X-User-Email": "owner@desktop.local"}
        with httpx.Client(base_url="http://127.0.0.1:3186/api/v1/", headers=headers, trust_env=False) as client:
            portfolio = client.get("projects").raise_for_status().json()
            if not portfolio.get("monitor"):
                raise RuntimeError("Unexpected local service")
            with sqlite3.connect(target) as db:
                expected = {r[0] for r in db.execute("select id from projects where tenant_id='maegis-desktop'")}
            if not expected.issubset({r["id"] for r in portfolio["projects"]}):
                raise RuntimeError("Docker workspace does not match the desktop projects")
            for row in portfolio["projects"]:
                brand = row["protected_name"].lower()
                if (brand in {"superbet", "netbet", "betano"} and row["status"] == "paused"
                        and row["name"] == row["protected_name"] and row["official_domains"] == [brand+".ro"]):
                    body = {k: row[k] for k in ("name", "protected_name", "keywords", "official_domains")}
                    client.put("projects/"+row["id"], json=dict(body, status="active")).raise_for_status()
                    print("Enabled", row["name"])
        if not key.exists():
            pending.rename(key)
        marker.touch()


if __name__ == "__main__":
    import msvcrt
    with (folder / "session.lock").open("a+b") as lock:
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            sys.exit("Close the desktop window first.")
        start()
