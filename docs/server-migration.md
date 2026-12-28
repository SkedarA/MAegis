# Move a Docker desktop workspace to a private Linux server

Use GitHub for the application and a separate SSH transfer for the private workspace. This path preserves the single-owner desktop monitoring mode, SQLite history, connector checkpoints, investigations and OSIM index. The PostgreSQL deployment in compose.production.yml is a separate installation. It will not import this workspace.

## 1. Prepare the server before downtime

Use one Linux host with local disk, Docker Engine, Docker Compose v2.24.4 or newer, Git, Python 3.10+ and SSH. Allow room for the archive, the uncompressed database, a staging copy and future growth. Use a user with Docker access. Keep incoming access restricted to SSH. Do not expose the database, port 3080 or the API publicly.

Clone the submitted branch. After it merges, a checkout of the merged main revision works as well. Use read-only GitHub access for the server.

```sh
git clone --branch migration/desktop-to-server https://github.com/SkedarA/MAegis.git
cd MAegis
git rev-parse HEAD
sh deploy/server.sh init
sh deploy/server.sh build api web
sh deploy/server.sh create --no-build api
mkdir -p ~/maegis-transfer
chmod 700 ~/maegis-transfer
```

The init command creates a private .env.server once. Keep the existing owner identity owner@desktop.local and store the generated password securely. The API key and password are new. Optional EUIPO credentials can go in this file. Keep the tenant and volume names unchanged. The API refuses to start without a restored database.

## 2. Export the final copy on Windows

Close the desktop app. Start Docker Desktop if needed. Run from this checkout in PowerShell with Python 3.10+. Stop all three MAegis containers before the final snapshot so neither copy changes while you verify it. Use a new backup name each time. Substitute your SSH destination for USER@HOST.

```powershell
docker stop maegis-desktop-discovery-1 maegis-desktop-trademarks-1 maegis-desktop-api-1
python deploy/transfer.py export backups/cutover.zip
scp backups/cutover.zip USER@HOST:maegis-transfer/cutover.zip
```

The export uses the local desktop image and its named volumes, not the older standalone desktop file. It prints row counts and a SHA-256 digest. The archive is private and unencrypted at rest. Restrict its permissions, use encrypted storage and never attach it to a GitHub issue or commit. Keep the original desktop volumes intact.

## 3. Restore and verify before resuming monitoring

Run on the server from the repository root. Compare the digest against the Windows export before restoring. Stop if it differs.

```sh
chmod 600 ~/maegis-transfer/cutover.zip
sha256sum ~/maegis-transfer/cutover.zip
python3 deploy/transfer.py restore ~/maegis-transfer/cutover.zip
sh deploy/server.sh up -d --no-build --wait web
sh deploy/server.sh ps
```

Restore checks SQLite integrity, foreign keys, tenant, row counts and snapshot digest. It refuses to overwrite either volume. If a rehearsal or interrupted restore left data, inspect it and preserve the original before retrying on fresh volumes. Compare restored counts with the export.

From Windows, keep this tunnel open while using the console.

```powershell
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:3080:127.0.0.1:3080 USER@HOST
```

Open [the private console](http://127.0.0.1:3080) in a browser and sign in using the owner email and generated password. Keep this exact origin for write requests. Check every project, status, saved incident and investigation count, campaign filters, and a Romanian trademark lookup. A stale worker warning is expected until the next step.

## 4. Cut over

Keep desktop monitoring stopped. Start the server workers only after verifying the data.

```sh
sh deploy/server.sh up -d --no-build --wait --wait-timeout 240
sh deploy/server.sh ps
sh deploy/server.sh logs --tail 30 discovery trademarks
```

Check the Discovery heartbeat, source updates and OSIM index progress. Only one installation should collect at a time. Leave the desktop shortcut closed after migration.

## Backups, updates and rollback

For routine server snapshots use a unique filename. The backup uses SQLite's online backup API. For a final transfer or update, stop writes first.

```sh
python3 deploy/transfer.py export --server "backups/server-$(date -u +%Y%m%dT%H%M%SZ).zip"
```

Keep a protected off-host copy, the matching Git revision and .env.server separately. Before upgrades, record the old revision and test restoration on an isolated host. Rebuild with `sh deploy/server.sh build api web` and start with `sh deploy/server.sh up -d --no-build --wait`. Never use `down -v` on a real stack.

If verification fails before new writes, run `sh deploy/server.sh stop` and restart the original desktop containers with `docker start maegis-desktop-api-1 maegis-desktop-discovery-1 maegis-desktop-trademarks-1`. After new writes, preserve a server snapshot first and reconcile changes before switching back. The two databases do not synchronize.
