# AWE MCP ecosystem

AWE exposes its application services to agents over Streamable HTTP at
`/api/v1/mcp`, with a local `awe-mcp` stdio bridge. Open **MCP & agents** in
the application sidebar (`/integrations`) to configure it. The protocol
endpoint is **off by default**. Its setting persists across backend restarts.

This is an integration with the running AWE instance, not a second tool runner.
Calls pass through the same API middleware, validation, stores, project scope,
outbound routing, revision checks, and job managers used by the application.

## Operator setup

1. Install the updated backend dependencies, for example
   `AWE_BACKEND_CHECK_ONLY=1 ./run.sh` from `awe-backend`.
2. Restart AWE. Native browser automation also requires restarting the desktop
   application so its private Electron bridge is available.
3. Open **MCP & agents**. Select allowed hosts/origins and a call timeout if
   the defaults do not match your deployment, then turn the server on.
4. Create an agent credential. Choose modules, individual projects or all
   projects, and independent `read`, `write`, `execute`, and `admin` permissions.
   Enable shared/global operations only when the agent needs those services.
5. Save the returned secret in the client's secret configuration. AWE returns
   it once and stores only its SHA-256 digest. Expiry defaults to 30 days;
   credentials can be revoked immediately from the control page.
6. Copy the client-specific configuration from the page. Choose Codex or
   Claude Code HTTP configuration, or their local stdio equivalents.

Use **Edit** on an active credential to change its name, modules, projects,
permissions, or shared/global access. The token and expiration stay unchanged.
Changes apply to subsequent requests and disconnect that credential's open
interactive channels. Refresh discovery or reconnect clients that cache their
tool lists. Concurrent edits are rejected until the current credential is
reloaded. Expired and revoked credentials cannot be edited or reactivated.
Credential management requires an authenticated user session and CSRF protection;
agents cannot edit their own grants through MCP.

The control page remains available while the MCP endpoint is off. Turning
off refuses new agent requests and detaches interactive channels. A submitted
crawler/transform/terminal job retains its own lifecycle; turning off the
integration is not a substitute for explicitly cancelling a job.

`AWE_MCP_ENABLED=false` is an operator-level hard disable that the UI cannot
override. Persistent configuration and credential data live at
`<workspace>/.awe-mcp/access.sqlite3` by default; desktop instances use their
workspace's `.awe-desktop/mcp/access.sqlite3`. `AWE_MCP_STORE_PATH` overrides
this location. Keep this state private, durable, and outside public web roots.

## Client connections

For HTTP, set `AWE_MCP_TOKEN` in the client environment and use the endpoint
shown by the control page. For example, Codex's `config.toml` entry is:

```toml
[mcp_servers.awe]
url = "http://127.0.0.1:33153/api/v1/mcp"
bearer_token_env_var = "AWE_MCP_TOKEN"
```

Claude Code's `.mcp.json` equivalent is:

```json
{
  "mcpServers": {
    "awe": {
      "type": "http",
      "url": "http://127.0.0.1:33153/api/v1/mcp",
      "headers": { "Authorization": "Bearer ${AWE_MCP_TOKEN}" }
    }
  }
}
```

Desktop and local source development use the fixed backend port **33153**;
desktop binds only to `127.0.0.1`. The desktop control page advertises that
backend address directly, even when its development UI runs on a different
port. Saved agent configurations therefore survive AWE restarts.

If the port is occupied, desktop startup reports an error instead of choosing
another port. Close the application holding it, or explicitly set
`AWE_DESKTOP_PORT` to another fixed port before launching desktop. For the
standalone `run.sh` launcher, use `AWE_BACKEND_PORT` and update the frontend
proxy target through `AWE_DESKTOP_BACKEND`. Update agent configurations after
an intentional port change. The `awe-mcp` CLI defaults to the address above;
`--url` or `AWE_MCP_URL` can select a different deployment.

Use the actual URL displayed by the control page for hosted deployments,
whose external address is controlled by the reverse proxy. Remote deployments
should terminate HTTPS at a trusted reverse proxy and configure explicit host
and browser-origin allowlists. CLI/IDE clients usually send no Origin header.
Persisted browser origins also govern MCP CORS preflight responses.

For clients requiring stdio, install the backend package and run:

```sh
/absolute/path/to/awe-backend/.venv/bin/awe-mcp \
  --url http://127.0.0.1:33153/api/v1/mcp stdio
```

Provide the secret through `AWE_MCP_TOKEN`, or `--token-file` pointing to a
private file. The CLI does not accept secrets as command-line arguments.
Stdio carries protocol messages only; diagnostics go to stderr. The bridge
requires the AWE instance to stay running. It forwards tools, resources,
resource templates, prompts, pagination, and structured results.

The integration uses the official Python MCP SDK 2.x. Tests exercise modern
`2026-07-28` HTTP, legacy initialization, and a real subprocess stdio bridge.
Authentication currently uses owner-provisioned bearer credentials. AWE does
not advertise an OAuth authorization server or browser OAuth login flow.

Client setup references: [Codex MCP](https://developers.openai.com/codex/mcp),
[Claude Code MCP](https://code.claude.com/docs/en/mcp).

## Discovery and module coverage

Start with `awe.catalog.projects`, then `awe.catalog.search`. Read
`awe://catalog` for a compact directory and `awe://modules/{module}` for a
module's complete contract. `awe.catalog.describe` returns an operation's
current schema. Lists are paginated with credential-bound signed cursors.

The current catalog contains 250 HTTP operations, seven interactive endpoints,
and 36 module identities. The compatibility fixture records their exact
names, paths, scopes, permissions, and schema hashes. Coverage includes:

| Area | Modules |
| --- | --- |
| Investigation | Projects/scope, Testing Flow, notebook, models, investigation graph, results, evidence, reports |
| Testing | Repeater, Intruder, interception, captured/live WebSockets, SSE history/live requests/event decisions, browser automation, crawler/login workflows, JWT, GraphQL, Decoder, Comparer |
| Execution | Transforms/pipelines, Docker tools/images/containers, Docker terminals, SSH profiles, interactive sessions, PoCs, run events/artifacts |
| Management | Shared proxy, vault, AI conversations/settings, catalog organization, transform coverage, backups/project transfers, routing, project settings, service/database status |

Decoder, Comparer, JWT inspection/signing, and GraphQL execution have typed
server-side counterparts for the browser workbenches. GUI layout, selection,
editor drafts, and operating-system dialogs remain UI state; the catalog
advertises service operations rather than pretending these are headless APIs.

Account login/setup/logout and MCP credential/configuration administration are
deliberately excluded from agent tools. They remain on the authenticated
control plane. A credential cannot mint itself broader access.

Tool arguments use three named groups, omitting groups the schema does not use:

```json
{
  "path": { "project_id": "<selected-project-id>" },
  "body": { "title": "Investigation", "content": "Observed evidence..." }
}
```

For example, this is input to `awe.notebook.create_note`. Follow the live
schema rather than inferring field names. Existing note/model revisions,
Testing Flow status enums, transform input types, preflight, and approval
fields keep their application semantics. A tool's `isError` and structured
status identify failures; mutation timeouts do not authorize blind retries.

## Agent skills and prompts

Every module advertises `awe://skills/{module}/SKILL.md`. The bootstrap skill
is `awe://skills/awe/SKILL.md`. Module workflow prompts are also available as
`awe.{module}.workflow`, with an optional selected project ID.

The control page downloads individual skills or an entire ZIP. Agents can
call `awe.skills.export` for a bundle filtered to their grant. Each package
contains valid Agent Skills frontmatter, a module-specific workflow, and a
`references/capabilities.json` snapshot. Skills direct agents back to live
discovery when the snapshot differs. They carry no credentials or implicit
permission to run additional work.

Install selected packages explicitly with the CLI:

```sh
awe-mcp --url "$AWE_MCP_URL" skills --client codex \
  --modules awe notebook models testing-flow browser
awe-mcp --url "$AWE_MCP_URL" skills --client claude \
  --modules awe notebook models testing-flow browser
```

The defaults are `~/.agents/skills` for Codex and `~/.claude/skills` for
Claude. Use `--destination` for project skills or older client layouts,
or `--output awe-skills.zip` to save the bundle without installing it.
Installation validates archive paths and size and refuses to overwrite an
existing skill. No client configuration is silently changed.
See [Codex skill locations](https://developers.openai.com/codex/skills) and
[Claude skill locations](https://code.claude.com/docs/en/skills).

## Browser automation and sessions

Use `awe.browser.agent_capabilities` and `agent_list_sessions` first. The
`agent_*` operations automatically select the native desktop browser when
running in Electron and the visible Chromium/VNC browser on the server.

The desktop bridge controls actual AWE tabs and their existing profiles,
cookies, proxy, certificates, extensions, and routing. A named context such
as `research` shares cookies with other tabs in that context and project.
The bridge binds only to loopback and authenticates the backend with a private
runtime credential; it exposes typed commands, not arbitrary JavaScript or
unrestricted DevTools access. Browser pages do not receive that credential.

On the server, automation attaches to the same Chromium process through a
private loopback CDP endpoint. It does not launch a replacement browser or
copy its cookies into another context. Server profiles are per visible
session and are removed when that session closes.

Typical workflow:

1. Select or create an agent session; retain its session ID.
2. Navigate, then take a snapshot. Snapshots contain visible text and bounded
   interactive elements with generated references.
3. Click, fill, type, press keys, select, check/uncheck, hover, scroll, or use
   back/forward/reload. Prefer a returned reference and `expected_url` over
   a broad selector. Refresh snapshots after page changes.
4. Retrieve screenshots or current-page cookies when needed. Screenshots up
   to 1 MiB also appear as MCP image content; the original is a private output.
5. Close only the selected session when requested. Desktop context cookies
   persist independently of a tab's lifetime.

As in AWE's existing browser UI, navigation may leave project scope. The
result reports `in_scope`; browsing does not expand project scope or permit
Repeater, crawler, transform, or other execution against those hosts. Browser
read access can expose authenticated page content and session cookies, so
grant it deliberately. Native file dialogs and other OS UI still require
the user; they are not represented as completed agent operations.

## Files, resources, and long-running work

Multipart file fields accept `{filename, content_base64, media_type?}` under
`body`. Filenames cannot contain path separators. Downloads, exports, and
large JSON responses return a private `awe://results/{id}` manifest instead
of being silently truncated. The manifest records MIME type, size, SHA-256,
and expiry. `awe.files.read` retrieves Base64 chunks by byte offset.

```sh
awe-mcp --url "$AWE_MCP_URL" download awe://results/<id> --output export.zip
```

The helper checks final size and checksum and refuses to overwrite files.
Defaults: 16 MiB requests, 128 KiB inline results, 64 MiB maximum response,
256 MiB retained output per credential, 64 KiB chunks, and one-hour retention.
Larger application exports must use the UI or an appropriately configured
deployment. Limits are advertised; an oversized response returns an error.

Async transforms, Docker operations, crawler runs and sessions retain their
existing job/run IDs, persisted outputs, polling, events, artifacts, and
cancellation operations. A request timeout/disconnect does not prove that an
underlying mutation was rolled back. Inspect state before retrying.

Interactive WebSocket endpoints use `awe.channels.open/send/receive/close`.
Leases are credential-owned, bounded to four per credential and sixteen per
process, and expire after five idle minutes. Input/output queues and frame
sizes are bounded. Revocation and disabling MCP detach leases. A lease is
ephemeral across process restarts; durable transcripts belong to AWE runs.

## Architecture and extension contract

`mcp/catalog.py` compiles OpenAPI schemas and WebSocket routes into one
registry. HTTP tools, read-only resource templates, module resources, skill
bundles, prompts, and UI discovery all derive from this registry. There is no
arbitrary URL/method executor. `mcp/broker.py` validates the selected operation
and grant before dispatching through AWE's ASGI stack. The control plane uses
session authentication and CSRF; the agent plane requires a machine
credential on every request, including development configurations.

When adding a module:

1. Implement its service API and tests, then include its router normally.
2. Register a stable module identity and useful workflow in `MODULES`.
3. Review read/write/execute/admin classification and whether the operation
   touches project, global, or stateless data. Global proxy interception and
   AI messages that may read shared traffic require global access even when
   their URLs contain a project ID.
4. Use the operation's `openapi_extra["x-awe-mcp"]` to explicitly override
   `name`, `module`, `permission`, `global_only`, or `stateless` (only for
   operations without project ownership). To exclude an operation,
   set `enabled: false` and a concrete `reason`. Unknown modules, duplicate
   names, invalid names, and missing exclusion reasons fail catalog creation.
5. Preserve published names and schemas. Existing aliases require deliberate
   compatibility handling; do not silently rename tools during route refactors.
6. Review and regenerate the contract fixture, then run protocol, module,
   authorization, and UI tests:

```sh
PYTHONPATH=awe-backend:src awe-backend/.venv/bin/awe-mcp catalog \
  --output awe-backend/tests/fixtures/mcp-capabilities-v1.json
PYTHONPATH=awe-backend:src awe-backend/.venv/bin/python -m pytest \
  awe-backend/tests/test_mcp.py awe-backend/tests/test_mcp_transports.py
```

The fixture is a compatibility review gate, not permission to accept a
breaking change. Version the catalog when intentionally changing its contract.
Prefer additive fields and aliases; retain deprecated names through a
documented migration window. Revalidate the pinned SDK range before upgrades.

## Deployment boundaries and long-term roadmap

The supported starting topology is one AWE backend process per workspace.
SQLite/WAL provides durable grants/configuration/audit, and retained results
use private disk files. Interactive channels and visible browser connections
belong to that process. Tool audit rows record identity, operation, selected
project, status, duration, and request ID; payloads and outputs are excluded. Audit
retention defaults to 90 days (`AWE_MCP_AUDIT_RETENTION_DAYS`). Expired output
files are cleaned by the integration worker as well as on resource access.

Before horizontal scaling, move grants/configuration/audit to a shared
transactional store, retained files to private object storage with lifecycle
rules, and interactive ownership to a routed lease service. Distribute
revocation/configuration events before claiming immediate cluster-wide
shutdown. Reuse AWE's durable jobs rather than tying execution to MCP sessions.

The next production milestones are explicit rather than implied capabilities:

| Milestone | Acceptance requirement |
| --- | --- |
| Federated authentication | OAuth 2.1 resource-server integration with an existing identity provider, audience checks, protected-resource discovery, and tested grant mapping; no homemade OAuth provider |
| Multi-user policy | User/group project membership and module grants enforced in the underlying services as well as MCP; scoped approval records and retention controls |
| Fleet operations | Shared stores, distributed quotas, revocation propagation, routed browser/channel ownership, metrics and redacted operational tracing |
| Distribution | Signed/reproducible skill bundles, release provenance, supported client matrix, upgrade/deprecation policy, and optional native client plugin packages |
| Browser expansion | Provider conformance for frames, uploads/downloads, dialogs and context administration while preserving the same visible browser and project profiles |
| Protocol evolution | Adopt additional MCP extensions only after SDK/client compatibility and restart/cancellation behavior are tested; continue advertising honest capabilities |

Protocol and SDK references: [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28),
[official Python SDK](https://github.com/modelcontextprotocol/python-sdk),
[SDK ASGI lifecycle](https://github.com/modelcontextprotocol/python-sdk/blob/main/docs/run/asgi.md).

## Validation commands

The control-page Playwright test uses an isolated API fixture. Browser provider
tests use temporary profiles and local fixture pages. Native browser smoke:

```sh
cd awe-desktop
xvfb-run -a node tests/browser-agent-smoke.cjs
ELECTRON_RUN_AS_NODE=1 node_modules/electron/dist/electron --test tests/*.test.cjs
node scripts/check.cjs
```

The bundled Electron Node runtime is used above because the system Node 22.22.0
build in the development environment lacks its internal brace-expansion module
for `node --test`. This does not affect the desktop application runtime.
