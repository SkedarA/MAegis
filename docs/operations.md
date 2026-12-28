# Operations

## Monitoring status

Use the console's Discovery view to check worker status, last completed cycle and individual connector results. A recent heartbeat can still be degraded. The overview keeps the last successful queue refresh time and marks cached data as stale during an outage. Reference cases require an explicit standalone demo.

The worker health check exits unsuccessfully for stale or degraded workers. Inspect the logs and restart a stuck process after investigating the cause. The restart policy handles process exits. URLhaus and queued page capture are unavailable in this release.

## Connector health

A failed poll marks a connector degraded and preserves its last successful timestamp. If failures persist, pause that connector and retain the checkpoint. Manual submissions and triage remain available when the API is healthy.

## Evidence handling

Store raw evidence and generated artifacts outside the database when they become large. Retain their SHA-256 hashes, source, collection time, and object key in PostgreSQL. Do not silently replace evidence; add a new version.

## Incident response

Rotate API/feed credentials after suspected exposure, disable live capture, preserve audit logs, and record administrative actions as a dedicated internal incident. Never delete disputed evidence during investigation.
