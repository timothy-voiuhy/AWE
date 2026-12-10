# Project transfers and database backups

Both the web interface and Electron desktop use the same authenticated APIs.
Restart the backend (or restart AWE desktop) after installing these changes.

## Actions in the interface

- **Dashboard options (⋮):** Import project and Export project.
- **Project → Target options (⋮):** Export the current project.
- **Database → Database options (⋮):** Export database backup and Import database backup.

Select a `.awe.zip` archive to upload and validate it. Import shows its date,
project or database names, collection/document counts, and project file count.
Cancel discards the staged upload. Imports that complete consume their upload;
select the archive again to import another copy.

Project import creates a new ID and optionally a new name. It never replaces an
existing project. It transfers project-local files (including notes, scope,
settings, evidence, transcripts, artifacts, and chats), the project's MongoDB
collections and indexes, and explicitly project-tagged HTTP/WebSocket/SSE captures.
References to the source project and its directory are remapped, including
capture links, WebSocket frame connections, and SSE event connections. Imported SSE
streams stay closed and are not reconnected. Run records remain historical;
interactive connections and pending/approved AI actions are not resumed.

AI provider keys, global vault files, browser profiles/cookies, and files outside
the project directory are not included. Unattributed traffic from external devices
is excluded because it cannot be assigned unambiguously to a portable project.
Archives can still contain credentials in project sessions or recorded requests;
store and share them as sensitive data. Symbolic links must be removed from a
project before export; exports do not follow links outside the project.

Database export supports one selected non-system database or **All AWE databases**
(names beginning with `awe_`). Documents retain BSON types, including ObjectIds,
binary values, dates, and decimals. Normal collection options and indexes are
preserved; views and time-series collections are rejected with an explicit error.
Database backups contain database records, not filesystem project directories.
Use project transfers to move projects between different workspace paths: project
database names are derived from their paths. Database restore uses the original
database names recorded in its archive.

## Restore behavior

If any destination database exists, restore requires selecting **Replace these
existing databases** and typing **RESTORE**. Replacement restores the complete
collection set for each included database; collections absent from the backup
are removed. Other databases are not affected.

Stop active runs and interactive sessions before exporting or restoring; the API
rejects these operations while known jobs or interactive sessions are active.
Pause browser/capture activity before exporting for a consistent backup. Export
is a logical collection-by-collection backup, not an oplog or point-in-time
snapshot of a busy MongoDB deployment.

For database restore, the backend pauses the AWE proxy, disconnects its active
streams, and drains HTTP/WebSocket/SSE capture writes. It stages every collection and
its indexes, moves existing collections to a recovery namespace, then installs
the staged collections. On a failure, it rolls back renamed collections. If
rollback itself cannot complete, or a lost MongoDB connection leaves a rename
acknowledgement uncertain, recovery databases and a local `recovery.json` journal
are retained. The error identifies them for inspection. Do not delete them before
recovery; the journal records original, staged, and recovery collection names.

MongoDB standalone deployments cannot make this entire multi-collection operation
atomic. Stop any external writers too. The Mongo account needs permission to
read selected databases, create staging/recovery databases, and rename collections
across those namespaces. Capture is resumed after the operation; reconnect browser
tabs to establish fresh streams. Desktop closing is blocked while an import or
restore is active. After restoring an older project database, restarting AWE also
refreshes in-memory historical job/session state.

## Archive and API

Version 1 archives are ZIP files with a JSON manifest, SHA-256 checksums, project
files, and streamed BSON collection members. Import rejects unsafe paths, symbolic
links, encrypted ZIP members, duplicate members, checksum failures, malformed BSON,
unsupported versions, and system/recovery database names before live data changes.

- `GET /api/v1/projects/{id}/export`
- `GET /api/v1/database/backup?database=all` (or a selected database name)
- `POST /api/v1/backups/inspect` — multipart `upload`; returns preview and token
- `GET /api/v1/backups/{token}` — refresh preview and current conflicts
- `DELETE /api/v1/backups/{token}` — discard staged upload
- `POST /api/v1/projects/import` — `{token, name}`
- `POST /api/v1/database/restore` — `{token, replace, confirmation}`
- `GET /api/v1/backups/status` — active import/restore status

Authentication and existing CSRF protection apply. Desktop runtime capability
protection applies as it does to other desktop API calls. Archives/downloads use
workspace-local temporary storage under `.awe-transfers`; completed transfers are
cleaned up and unclaimed staging directories expire after 24 hours. Recovery
journals are excluded from expiry and cannot be discarded through the API. An
operating-system lock prevents concurrent transfers across backend processes
sharing a workspace.

Defaults: `AWE_BACKUP_MAX_UPLOAD_BYTES=1073741824` (1 GiB compressed),
`AWE_BACKUP_MAX_UNPACKED_BYTES=4294967296` (4 GiB unpacked), and 50,000 archive
members. Increase the size settings explicitly for larger projects. Allow space
for the archive, validated data, staging database, and project import working copy.
Very large transfers may also need a larger upload limit at the reverse proxy.

## Verification

```sh
PYTHONPATH=awe-backend:src awe-backend/.venv/bin/python -m pytest awe-backend/tests/test_backups.py
node awe-desktop/tests/backup-smoke.cjs
```

The tests use isolated MongoDB containers and temporary workspaces. They never
restore over an existing user database. They cover portable project/file/BSON
round trips, index preservation, unsafe/corrupt archives, replacement approval,
rollback on injected failure, capture maintenance, authentication/CSRF, and the
actual three-dot menu download/upload flows in Electron.
