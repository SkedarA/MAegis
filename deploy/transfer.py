"""Portable, private MAegis SQLite backup and empty-volume restore. Python 3.10+."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

TABLES = ("projects", "protected_brands", "observations", "incidents", "investigations",
          "investigation_findings", "source_connectors", "audit_events")
INDEX = re.compile(r"(?:catalog|\d{4}-\d\d(?:-\d\d)?)\.json")


def verify(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("Invalid SQLite snapshot")
        if db.execute("SELECT DISTINCT tenant_id FROM projects").fetchall() != [("maegis-desktop",)]:
            raise ValueError("Expected a single populated desktop monitoring workspace")
        return {table: db.execute("SELECT count(*) FROM " + table).fetchone()[0] for table in TABLES}
    finally:
        db.close()


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def export(data, index, output):
    with tempfile.TemporaryDirectory() as work:
        snapshot = Path(work) / "workspace.sqlite"
        source = sqlite3.connect((data / snapshot.name).resolve().as_uri() + "?mode=ro", uri=True)
        copy = sqlite3.connect(snapshot)
        try:
            source.backup(copy)
        finally:
            copy.close()
            source.close()
        counts = verify(snapshot)
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
            archive.write(snapshot, snapshot.name)
            archive.writestr("manifest.json", json.dumps(dict(version=1, counts=counts, sha256=digest(snapshot))))
            for path in index.glob("*.json"):
                if INDEX.fullmatch(path.name) and not path.is_symlink():
                    archive.write(path, "osim/" + path.name)
        print(counts, file=sys.stderr)


def restore(data, index, source):
    if any(data.iterdir()) or any(index.iterdir()):
        raise ValueError("Refusing to overwrite an existing workspace or trademark index")
    with tempfile.TemporaryDirectory(dir=data) as staging:
        path = Path(staging) / "workspace.sqlite"
        with zipfile.ZipFile(source) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            with archive.open(path.name) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            if (manifest["version"] != 1 or manifest["sha256"] != digest(path)
                    or verify(path) != manifest["counts"]):
                raise ValueError("Snapshot verification failed")
            for item in archive.namelist():
                if item in ("manifest.json", path.name):
                    continue
                if not item.startswith("osim/") or not INDEX.fullmatch(item[5:]):
                    raise ValueError("Unexpected archive member")
                raw = archive.read(item)
                json.loads(raw)
                (Path(staging) / item[5:]).write_bytes(raw)
        for doc in Path(staging).glob("*.json"):
            with doc.open("rb") as src, (index / doc.name).open("xb") as dst:
                shutil.copyfileobj(src, dst)
        os.link(path, data / path.name)
        print("Verified restore", manifest["counts"])


def container(action):
    os.umask(0o077)
    data, index = Path("/data"), Path("/osim")
    if action == "export":
        export(data, index, sys.stdout.buffer)
    else:
        with tempfile.TemporaryFile() as payload:
            shutil.copyfileobj(sys.stdin.buffer, payload)
            payload.seek(0)
            restore(data, index, payload)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["export", "restore"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("--server", action="store_true", help="Export from server volumes")
    args = parser.parse_args()
    server = args.server or args.action == "restore"
    project = "maegis-server" if server else "maegis-desktop"
    image = "maegis-server-monitor:local" if server else "maegis-monitor:local"
    if args.action == "restore":
        running = subprocess.check_output(["docker", "ps", "-q", "--filter",
                                           "label=com.docker.compose.project=maegis-server"])
        if running.strip():
            parser.error("Stop the server stack before restoring")
    cmd = ["docker", "run", "--rm", "-i", "--network", "none", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges"]
    for volume, target in [("workspace", "/data"), ("trademarks", "/osim")]:
        name = project + "_" + volume
        subprocess.run(["docker", "volume", "inspect", name], check=True, stdout=subprocess.DEVNULL)
        cmd += ["-v", name + ":" + target + (":ro" if args.action == "export" else "")]
    cmd += ["-v", str(Path(__file__).resolve()) + ":/transfer.py:ro",
            image, "python", "/transfer.py", "--container", args.action]
    if args.action == "export":
        os.umask(0o077)
        args.archive.parent.mkdir(parents=True, exist_ok=True)
        if args.archive.exists():
            parser.error("Choose a new backup filename")
        partial = args.archive.with_name(args.archive.name + ".partial")
        with partial.open("xb") as out:
            subprocess.run(cmd, check=True, stdout=out)
        partial.rename(args.archive)
    else:
        with args.archive.open("rb") as src:
            subprocess.run(cmd, check=True, stdin=src)
    print("SHA256", digest(args.archive))


if __name__ == "__main__":
    if sys.argv[1:] in (["--container", "export"], ["--container", "restore"]):
        container(sys.argv[2])
    else:
        main()
