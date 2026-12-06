# Per-project Tor traffic routing

Open a project's **Settings → Traffic routing** to choose its default. Onion buttons in the browser, Repeater, Intruder, JWT, GraphQL, WebSockets, SSH/TCP workspaces, and Docker images override that default. Purple means Tor; gray means direct. Click to toggle, or Shift-click to inherit the default again. AWE prepares a small Linux container and waits for Tor to bootstrap when a default or override first needs it. Other projects keep their own settings. The sidebar badge describes the project default, not every tab's route.

First use builds the shared gateway image if it is missing. Each project needing Tor gets its own gateway and persistent Tor state. Turning off the project default preserves explicit tab/tool choices; the gateway stops when no default or override needs it. No VM, host-wide proxy, or host firewall changes are required. Docker must use Linux containers and support network administration inside the gateway container; unsupported setups fail with a setup error.

## Fine-grained choices

Each Repeater request tab and browser tab has an independent onion button. Redirect continuations keep the same Repeater tab's route. JWT and GraphQL have their own controls, even though GraphQL uses the Repeater HTTP service internally. On a global JWT/GraphQL page, select a testing project first. Intruder jobs capture their workspace's route and cannot switch routes mid-run. WebSocket text and binary traffic goes through AWE's backend bridge.

In Docker Manager, select the project and use the onion beside an image. Tool launches, composite stages, and container terminals using that image inherit its image-specific setting. The image name/tag is the stable key, so a rebuild retains the choice. JWT's dedicated workbench uses its JWT control; a general Docker launch uses the image control. Image pulls/builds always use the normal Docker connection.

Desktop browser tabs in the same named session use separate network/storage profiles for Tor and direct traffic. Switching a tab reopens that tab without changing the other tabs' proxies. Cookies, site storage, and login state are separate between the two profiles. Remote browser tabs already have separate profiles; reload pages after changing their route. Closing browser or Repeater tabs removes their transient overrides.

## Coverage

Tor mode covers the embedded desktop and remote browsers through AWE's interception proxy, including HTTP, HTTPS, SSE, and WebSockets. It also covers Repeater redirects, Intruder runs and jobs, WebSocket testing, project JWT scans, SSH/TCP sessions, Docker tool runs, composite transforms, and Docker terminals attached to the project.

In Docker Manager, choose **Project for image routing and new terminals** before opening a terminal. Its tab records **Tor** or **Direct**. An existing terminal keeps the project and routing it was created with. A terminal opened with **No project — direct connection** uses the ordinary connection.

Image pulls, image builds, database connections, AWE's interface, and AI provider requests retain their ordinary networking. Commands executed on a remote SSH server use that server's network; Tor protects AWE's connection to the server.

## Switching and recovery

Stop affected tool runs, Docker terminals, and SSH/TCP/listener sessions before changing their modes. Requests in the affected Repeater tab or Intruder/WebSocket workspace must finish or be cancelled/disconnected. Other scopes can continue using their own routes. Changing the project default retains the broader idle requirement. The API returns a conflict rather than relabelling an existing direct connection as Tor traffic.

A mode change first blocks the affected route, closes its proxy connections/pool where applicable, and activates the selection. Browser transport shutdown has a deadline and aborts stalled TLS connections; desktop routing uses the in-process proxy directly, avoiding control-socket timeouts being reported as an unavailable proxy. A failed setup blocks that route until retry or an explicit direct selection. Other explicit direct scopes keep working during a Tor outage. `.awe-routing.json` persists defaults and overrides; startup verifies the gateway and refreshes its address.

If Docker or the gateway restarts, existing tool namespaces may lose connectivity. Stop those tools, reconnect Tor in project settings, and reopen them. When the default is direct but overrides use Tor, use **Reconnect Tor for overrides**. Gateway logs are available in Docker Manager. Project exports retain reusable feature/image choices, remove live endpoints and transient tab IDs, and require Tor reconnection before Tor traffic resumes. Direct choices remain usable.

## Protocol limits

Tor transports TCP streams. UDP, QUIC, ICMP/ping, raw packet scans, and inbound callback listeners are unavailable. Direct IPv6 egress from tool containers is blocked. AWE's Tor DNS listener supports A, AAAA, and PTR lookups; tools which require arbitrary DNS record types need a Tor-compatible TCP resolver path. AWE currently refuses `dnsx`, `shuffledns`, and `naabu` runs in Tor mode.

Nmap runs require flags including `-sT -Pn --unprivileged`. SYN, UDP, OS detection, and other raw scans are rejected. Custom tools inherit the firewall, but their protocols or filesystem assumptions may still be incompatible. Expect additional latency, exit-policy restrictions, and occasional destination blocks; reduce concurrency for Tor testing.

This feature routes testing connections through Tor. The embedded Chromium browser retains its normal cookies, extensions, and browser identity; it does not acquire Tor Browser's fingerprinting protections.

## External proxy clients

Per-project routing needs an explicit project identity; captured scope matches do not select an outbound route. Embedded browsers add the identity automatically. For an external browser, set its proxy username to `<configured-proxy-username>/<project-id>` and use the configured proxy password. If the proxy has no configured username, use the project ID as its proxy username. This works for HTTPS CONNECT as well as plain HTTP. A client able to set proxy headers can instead send `X-AWE-Project-ID: <project-id>`; AWE removes it before forwarding to the target. Unmarked external proxy connections retain the proxy's ordinary routing.

## Implementation and configuration

`src/egress/policy.py` is the shared routing policy. `src/egress/containers.py` supplies the same namespace options to batch tools, interactive tools, Docker terminals, JWT scans, and the legacy container manager. Backend request context is propagated into Intruder worker threads. The proxy chooses separate HTTP pools for Tor connections and uses the same SOCKS route for WebSocket sockets. SOCKS destination names are resolved through Tor, and environment proxy bypass variables cannot bypass that route.

`dockerfiles/tor` contains Tor and namespace-local firewall rules. Tool TCP is redirected to Tor's transparent listener; DNS is redirected to its DNS listener. Other egress is dropped. Tools run in separate PID/mount namespaces as UID 0 with no network or identity-changing capabilities and with no-new-privileges. Only filesystem capabilities needed to retain output files are restored. Only the Tor process's reserved UID can make ordinary outbound connections. Tool containers cannot change the firewall or assume that UID.

Use AWE's existing single backend worker deployment, as required by its session managers. Docker Desktop uses a loopback-only published SOCKS port; a containerized backend and proxy use their shared Docker network. The proxy mounts the project workspace read-only to read routing decisions. The gateway's control port and Tor state are private to its container.

| Setting | Default | Purpose |
| --- | --- | --- |
| `AWE_TOR_GATEWAY_IMAGE` | `awe/tor-gateway:1` | Shared gateway image, built on first use if missing |
| `AWE_TOR_MEMORY_LIMIT` | `256m` | Memory ceiling per running project gateway |
| `AWE_TOR_BOOTSTRAP_TIMEOUT` | `120` | Seconds to wait for Tor after starting the gateway |
| `AWE_TOR_DOCKER_NETWORK` | Automatic | Network shared by the containerized backend and proxy |

To prepare the image ahead of time, run `docker build -t awe/tor-gateway:1 dockerfiles/tor`. Rebuild it with current base/system packages as part of AWE updates. Existing gateways retain their image until recreated; stop affected project tools before replacing a gateway. `AWE_BROWSER_PROXY_ENABLED` must remain enabled for Tor mode.

Validation commands from the repository root:

```sh
PYTHONPATH=awe-backend:src awe-backend/.venv/bin/python -m pytest awe-backend/tests/test_traffic_routing.py
AWE_TEST_TOR=1 PYTHONPATH=awe-backend:src awe-backend/.venv/bin/python -m pytest awe-backend/tests/test_tor_docker.py
```

The opt-in Docker test uses an isolated temporary project and removes its own containers and Tor volume. It verifies a Tor exit for SOCKS requests and unconfigured tool HTTPS/DNS, output retention, inability to assume Tor's UID, UDP blocking, and failure after gateway shutdown. The frontend flow is covered by `e2e/traffic-routing.spec.ts` with mocked service responses.
