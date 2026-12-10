# AWE Backend

Per-project Tor testing mode is documented in [Tor traffic routing](../awe-frontend/src/docs/tor-routing.md). It is optional, starts through project settings, and excludes image pulls and builds.

The web API and application-service boundary for AWE.

Agent integrations, browser automation, the **MCP & agents** control page,
portable skills, and the long-term extension/deployment contract are documented
in [AWE MCP ecosystem](MCP.md).

Project SSE capture, live requests, per-event decisions, and agent tools are
documented in [Server-sent events](../awe-frontend/src/docs/sse.md).

## Source layout

`awe_backend/api.py` composes the feature routers in `awe_backend/routes/`.
Add endpoints to the corresponding feature module (projects, results, reports,
traffic, browser, Docker, AI, or terminal). Shared dependency factories live in
`routes/dependencies.py`; `api.py` re-exports them for dependency overrides.
Graph construction and transform catalog helpers live in `network_builder.py`
and `transform_catalog.py`, with graph endpoints and job coordination in `graph.py`.
Route modules import shared helpers directly and do not import the API composer.

## Run locally

```bash
./run.sh --reload
```

`run.sh` creates an isolated `.venv` when necessary, installs the backend only
when `pyproject.toml` changed or required imports are missing, and starts the
API and MCP on `127.0.0.1:33153`. It also checks MongoDB and, for the default local URI,
starts a persistent `awe-mongo-local` Docker container when necessary. Override
its defaults with `AWE_BACKEND_HOST`,
`AWE_BACKEND_PORT`, or `AWE_BACKEND_VENV`. Additional arguments are forwarded
to Uvicorn.

To validate dependencies without starting the server:

```bash
AWE_BACKEND_CHECK_ONLY=1 ./run.sh
```

## Manual setup

```bash
python -m venv .venv
.venv/bin/pip install -e '.[dev]'
AWE_SECRET_KEY='a-long-random-secret' \
AWE_WORKSPACE_DIR=/path/to/projects \
.venv/bin/uvicorn awe_backend.main:app --reload --port 33153
```

For local development the backend uses fixed port `33153`; the frontend uses
port `4000`. OpenAPI is available at `http://localhost:33153/api/v1/docs`, and
MCP at `http://127.0.0.1:33153/api/v1/mcp`. Desktop uses the same default port;
set `AWE_DESKTOP_PORT` to explicitly choose a different fixed desktop port.

Authentication is enabled by default. Set `AWE_SECURE_COOKIES=true` whenever
the backend is served over HTTPS. `AWE_AUTH_ENABLED=false` is intended only for
isolated development and automated tests.

On first launch, open the frontend and create the local administrator account.
The Argon2 password hash is stored in `~/.config/awe/auth.json`. For automated
deployments, `AWE_ADMIN_PASSWORD_HASH` can still provide a pre-generated hash.

## Project transfers and backups

Use the three-dot options menus on the dashboard, project workspace, and Database
page. See [BACKUPS.md](BACKUPS.md) for archive contents, restore behavior, limits,
and API documentation.

Project notebooks use project-local Markdown files with stable note IDs, links,
revisions, and recoverable trash. See [the notebook guide](../awe-frontend/src/docs/project-notebook.md).

## Proxy console

Open **Proxy** in the main navigation (`/proxy`) to manage the shared proxy
without opening a project. The console provides:

- Listener status, the client address, CA certificate download, and live counters
  for active connections, observed HTTP requests, stored captures, queued writes,
  pending interceptions, dropped captures, and storage failures.
- **Activity**: the latest 200 stored HTTP exchanges across projects and external
  devices, project filtering, and request/response inspection using the shared
  message viewer. Full messages load only when selected. JWT analysis and Decoder
  handoffs work here as well as in project workspaces.
- **Intercept queue**: enable or disable HTTP interception, inspect waiting
  requests, forward their original headers/body, or drop them. Disabling
  interception forwards waiting requests unchanged; the existing five-minute
  auto-forward timeout still applies.
- **Controls**: enable capture for HTTP and WebSocket traffic, configure host
  regular expressions for capture and interception, and choose log verbosity.
  Capture filters govern storage independently of project scope. A capture filter
  list containing `.` matches all hosts; an empty capture list stores no traffic.
  An empty interception filter list matches all hosts. Filters use Python regular
  expressions. Invalid updates leave the current configuration unchanged.
- **Logs**: searchable runtime events with level filtering, pause/follow controls,
  and copy/download of the visible entries. INFO includes HTTP activity. The
  service retains up to 2,000 entries; the view retains the latest 1,000 loaded
  entries. URL credentials, queries, and fragments are redacted in console logs.
  These are runtime logs, not a persistent archive.

**Pause traffic** disconnects active HTTP/WebSocket streams and rejects new
connections with HTTP 503 while leaving the control service available. **Resume
traffic** accepts connections again. Restore maintenance remains independent of
this user control. Runtime settings, counters, and logs reset when the proxy
restarts. Stored traffic remains in MongoDB and is still browsable while the
proxy is offline; the console automatically reconnects to status and logs.

The new `/api/v1/proxy/status`, `/settings`, `/logs`, `/activity`, and `/pending`
endpoints use the application's existing authentication and CSRF protections.
Control RPC runs in FastAPI's threadpool so Desktop's proxy and API can share an
asyncio loop. Existing deployments must restart the proxy to enable the new
control commands; the console reports an unavailable/outdated service clearly.

### Transform execution

Project automation runs through Transforms and composite transforms. The standalone
Pipeline catalog, runner, and `/pipelines` and `/projects/{id}/pipeline-runs` APIs
have been removed. Historical session listing, stored results, tool logs, and
session deletion remain under the Results APIs. `ScanSession` responses expose
`source_key` and `name`, accepting historical `pipeline_key` and `pipeline_name`
fields when reading stored sessions. No existing result or session data is deleted.

### Application crawler

Project crawler APIs are under `/api/v1/projects/{project_id}/crawler`. They provide durable crawl runs, pause/resume/cancel, application states, discovery edges, captured requests, diagnostics, API imports, persona authentication, a visual login recorder, exports and comparisons. All crawler traffic requires AWE's managed proxy. Browser crawling uses system Chromium or `python -m playwright install chromium`; `AWE_CRAWLER_BROWSER_EXECUTABLE` overrides detection. Keep the AWE secret key when moving project journals. See [crawler operation, research and tested limits](../awe-frontend/src/docs/crawler.md).

Crawls and login recorders execute in supervised Python subprocesses, with results saved incrementally and available through the existing API while they run. Defaults allow two active workers at lower priority and restrict their process trees to one background CPU on Linux/Windows where affinity is supported. Configure `AWE_CRAWLER_MAX_WORKERS`, `AWE_CRAWLER_WORKER_CPU_CORES`, `AWE_CRAWLER_WORKER_NICE` and `AWE_CRAWLER_WORKER_SHUTDOWN_SECONDS` in the backend environment. `psutil` is included in the backend dependencies for process identity, resource policy and descendant cleanup. Restart the backend after upgrading. Worker loss preserves the journal and marks interrupted writes for explicit retry.
