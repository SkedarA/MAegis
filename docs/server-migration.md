# Start a private MAegis server

This setup creates a new single-owner workspace on Linux. It starts with zero projects. It does not import projects, incidents, assignments, source checkpoints or credentials from another installation.

## Install

Use a fresh host with local storage, Git, Python 3.10+, Docker Engine and Docker Compose v2.24.4 or newer. Use a user with Docker access. Allow incoming SSH access and keep the console and API off the public network.

```sh
git clone --branch migration/desktop-to-server https://github.com/SkedarA/MAegis.git
cd MAegis
sh deploy/server.sh init
sh deploy/server.sh build api web
sh deploy/server.sh up -d --no-build --wait --wait-timeout 240
sh deploy/server.sh ps
```

After the pull request merges you can clone main instead. The init step creates a private .env.server with a random password and service key. Store the generated password securely. The default login is owner@desktop.local. You can set your own email in .env.server before first startup. Never commit that file.

The Compose project uses dedicated maegis-server volumes. Existing server volumes persist across restarts. For an empty installation, use a fresh server or check for existing maegis-server volumes before startup. Do not remove existing data to initialize a new workspace.

## Connect

From your workstation, replace USER@HOST and keep this tunnel open while using the console.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:3080:127.0.0.1:3080 USER@HOST
```

Open [the private console](http://127.0.0.1:3080) and sign in using the owner email and password. Keep this exact origin for write requests.

Under **Projects**, verify that the list is empty. Choose **New project**, enter the protected name, market and official domains, then start monitoring when ready. Each project can contain several investigations. Check the worker heartbeat in Discovery. The independent public trademark index builds in the background and can take several hours. It does not enroll brands.

## Maintenance

Keep a protected, off-host copy of backups, the matching Git revision and the server credentials. The backup archive is unencrypted and must stay outside GitHub. From the repository root, run

```sh
python3 deploy/transfer.py export --server "backups/server-$(date -u +%Y%m%dT%H%M%SZ).zip"
```

To test recovery on a separate fresh host, check out the matching release, initialize credentials, build the images, and run `sh deploy/server.sh create --no-build api` before first startup. Compare the archive digest to the original. Run `python3 deploy/transfer.py restore PATH_TO_BACKUP` and review the reported counts. Start only the console and API with `sh deploy/server.sh up -d --no-build --wait web` until ready. Restore rejects populated volumes.

For upgrades, record the old revision, stop writes and take a backup. Check out the tested revision, rebuild with `sh deploy/server.sh build api web` and run `sh deploy/server.sh up -d --no-build --wait`. Stop services with `sh deploy/server.sh stop`. Never use `down -v` on a real stack. If an upgrade fails after a schema change, restore the matching pre-upgrade backup on an isolated host before switching traffic.

This single-host setup uses SQLite and the monitoring worker. The separate PostgreSQL deployment is independent.
