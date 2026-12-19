---
title: Crawler
summary: Crawl architecture, research, capability coverage, and verification.
order: 37
---

# Application crawler

Research checked on 2026-12-06. This document is the implementation and verification contract; a comparison of documented features is not a measured claim of superiority over another product.

## Research and design decisions

| Source | Relevant approach | AWE implementation target |
| --- | --- | --- |
| [Burp crawling](https://portswigger.net/burp/documentation/scanner/crawling) | Browser navigation, content/state identification, replayable paths | Record DOM states and transitions, replay action sequences, preserve separate authentication personas |
| [Burp crawl settings](https://portswigger.net/burp/documentation/scanner/scan-configurations/crawl-settings) | Depth, request/time/location budgets, form inputs, browser resources | Explicit budgets, scope, excluded actions, input overrides, readable skip reasons |
| [Burp recorded authentication](https://portswigger.net/burp/documentation/scanner/authenticated-scanning/recorded-login-best-practice) | Login actions and session status checks | Declarative replayable login actions, credentials/storage state, authentication assertions and bounded recovery |
| [Burp API formats](https://portswigger.net/burp/documentation/scanner/api-scanning-faq) | OpenAPI/Swagger, Postman, SOAP, GraphQL | Import definitions and expose generated operations as crawl candidates; validate discovery separately from executing writes |
| [Katana](https://docs.projectdiscovery.io/opensource/katana/usage) | HTTP/browser discovery, JavaScript endpoints, forms, scope, known files | Parse rendered and raw content, capture fetch/XHR, discover robots/sitemaps/scripts and form inputs |
| [ZAP AJAX Spider](https://www.zaproxy.org/docs/desktop/addons/ajax-spider/options/) | Event-based exploration, limits, strict scope and allowed resources | Reproducible click/form paths, state deduplication and per-request scope enforcement |
| [Crawljax](https://github.com/crawljax/crawljax/blob/master/README.md) | Dynamic DOM state-flow graph | Content fingerprints with input values and volatile tokens excluded; preserve distinct reachable states |
| [Scrapy jobs](https://doc.scrapy.org/en/latest/topics/jobs.html) | Persistent frontier, deduplication and resumability | Transactional SQLite queue and crawl records, recovery after interruption, explicit lifecycle controls |
| [Crawlee scaling](https://crawlee.dev/python/docs/guides/scaling-crawlers) | Concurrency and request-rate budgets | Bounded workers, shared rate limiter, retry/backoff and explicit stop reasons |
| [Crawlee sessions](https://crawlee.dev/python/docs/concepts/session-management) | Consistent cookies, identity and recovery | Isolated browser contexts/personas, encrypted storage and bounded reauthentication |
| [Playwright networking](https://playwright.dev/python/docs/network) and [service workers](https://playwright.dev/python/docs/service-workers) | Network observation and interception | Inspect all context traffic, block service workers that can bypass interception, use AWE's managed proxy |

## Implementation sequence

1. Define validated crawl options, scope rules, URL/request identity, persistent queue/state/edge/network storage and encrypted private settings. Add store and discovery tests first.
2. Implement HTTP and Chromium engines, scope every request/redirect, enforce shared budgets, retry transient reads, discover links/forms/scripts and API definitions, explore DOM events with replayable paths, and maintain authentication/session state.
3. Add lifecycle/API integration, project routing and Tor controls, proxy traffic attribution, backend startup/shutdown recovery, backup protection, durable run outputs, exports and cross-run comparisons.
4. Build the project Crawler workbench: launch/configuration, progress, pages/endpoints/states/paths, exclusions/errors, request/response dialogs, authentication setup, pause/resume/cancel and exports.
5. Verify on controlled local applications: static links, SPA-only navigation, shadow DOM/frames, CSRF forms, expiring sessions, multiple personas, redirects/scope escapes, API definitions, duplicate/calendar traps, throttling, budgets, pause/restart/resume and failures. Run browser UI checks and document the measured coverage and remaining limits.

## Operating assumptions

Crawling identifies application structure and requests; it is not a replacement for AWE's vulnerability-testing tools. GET-style discovery is the default. Form submissions, arbitrary writes, uploads and destructive actions are separate explicit options. Scope restrictions apply to browser subresources as well as navigation, except hosts explicitly allowed for dependencies. External identity-provider hosts must be explicitly configured. CAPTCHA and interactive hardware challenges require a user-established session; the crawler must report these blockers rather than pretend to pass them.

Saved settings, diagnostics, and exports retain original values, including credentials and browser storage. Inspect saved settings from **Crawl options**. Saved work must survive a backend restart; a resumed crawl must preserve its frontier and explain any action that cannot be safely replayed. Tor routes fail closed and cannot change during an active crawl.

## Using the crawler

Open a project and select **Crawler → New crawl**. Start URLs must match the current project scope. Hybrid mode uses Chromium to explore pages and HTTP discovery for scripts, structured documents and generated API requests; HTTP mode is available without Chromium. Browser mode also uses HTTP for non-page discovery. There is one active crawl or login recorder per project and at most four across the application.

Set request, time, depth and rate limits before starting. Defaults are 5 requests per second, 5,000 requests, 1,000 states, depth 8 and 30 minutes. Advanced JSON accepts all validated options in `crawler/models.py`, including worker count, response size, frontier size, maximum states per URL, parameter/path variants, custom click selectors, dependency hosts, excluded patterns and input values. Each persona's stateful paths execute serially to avoid racing forms and session cookies; different personas can run concurrently.

The workbench shows application states, paths/exclusions, network transactions, the persistent frontier and diagnostics. Results are saved as they arrive and refreshed every two seconds during execution, with a final refresh when the run stops. Records use 20-row pages with independent scrolling. Select a state to inspect its replay path or optional screenshot; select a network request to open request/response dialogs and send it to Repeater. Captures are also attributed to the project in AWE's proxy, HTTP History and Site Map. Site Map's **Crawl from here** opens configuration with the selected URL.

The Network protocol column reports the connection observed by the crawl client. AWE can use a different protocol upstream; inspect the native proxy response for the upstream HTTP/3 indication. Browser QUIC is disabled so requests continue through AWE's managed interception proxy.

Pause preserves the frontier and encrypted sessions. Resume can add request, time, state and storage allowances; it retries failed reads. Cancelling ends the run. After a backend interruption, running crawls become **interrupted**, ready for explicit resume. An interrupted write is marked **uncertain** and is not automatically retried: resume exposes a separate checkbox because the server may already have completed it. Completed states and request identities survive restart. Paths containing form submissions can submit again when replayed to explore subsequent states; enable submissions only where that behavior is appropriate.

The crawler's Tor icon selects its routing independently. An active crawl holds the routing scope and prevents a route switch until it stops. Proxy failure does not fall back to a direct connection. Project backup/restore is blocked while crawling or recording a login.

## Background workers and responsiveness

Every crawl runs in a supervised Python subprocess. HTTP parsing, API expansion, browser automation, the local proxy connector and journal writes run in that worker; the API process handles commands and serves saved results. Visual login recording also uses its own worker. This keeps crawler CPU work off the API event loop and separates worker failures from the application. Browser crawling continues to use a separate Chromium runtime; this change does not attach crawls to embedded desktop tabs.

Workers persist results directly into the encrypted crawl journal. A private pipe carries startup configuration, control commands and small progress messages; full crawl responses are fetched from the journal on demand. Credentials are not placed in command arguments or temporary worker configuration files. Journal writes use SQLite transactions that serialize writers across processes, including schema upgrades and frontier limits. Existing journals migrate automatically.

These backend environment settings apply to new workers; they are not per-crawl Advanced JSON options:

| Setting | Default | Effect |
| --- | --- | --- |
| `AWE_CRAWLER_MAX_WORKERS` | `2` | Maximum simultaneous crawls/login recorders, with one active operation per project. |
| `AWE_CRAWLER_WORKER_CPU_CORES` | `1` | Restricts workers and inherited browser children to the same background CPU set on systems supporting CPU affinity. `0` disables affinity restrictions. |
| `AWE_CRAWLER_WORKER_NICE` | `10` | Lower scheduling priority on Unix; a positive value selects below-normal priority on Windows. |
| `AWE_CRAWLER_WORKER_SHUTDOWN_SECONDS` | `10` | Grace period before forced worker/browser cleanup. |

Linux and Windows can apply CPU affinity when permitted; macOS uses scheduling priority without an affinity restriction. The core setting is not a percentage quota or a memory/I/O limit. On a single-core system, the application and workers still share that core. Ordinary per-crawl request rate, concurrency, state and time budgets continue to apply.

Pause and cancel request graceful cleanup and preserve saved results; a stuck worker is force-stopped with its tracked browser descendants. Losing the backend's private pipe also stops the worker, with a separate shutdown watchdog. After a crash, saved reads can resume and interrupted writes remain **uncertain** until explicitly retried. Startup recovery verifies worker PID identity before cleaning up leftovers, so a recycled PID is not treated as an old worker. The backend retains the routing lease until worker cleanup finishes.

## Authentication and API definitions

Use **Authentication → Record login in browser** to open a private, proxied Chromium preview. Click the image to pick a selector, then fill fields, click controls or send keys. Frame names/URLs and `index:1` selectors are supported through the frame field. Add a login success selector, then save. The persona receives replay actions and its cookie/localStorage/IndexedDB/sessionStorage snapshot. The recorder expires after ten minutes or one minute idle, and its temporary journal is deleted when it closes.

Personas JSON also accepts AWE `session_id` values, custom headers/query parameters, Playwright `storage_state`, username/password login configuration or an explicit `steps` array. Saved AWE sessions import both headers and parameters. Login steps can use `{{username}}`, `{{password}}` and `{{totp}}`; TOTP secrets are standard base32, six digits, 30 seconds. Configure `success_selector`, `logged_out_selector`, `check_url` and `check_text` to assert login and detect expiry. Recovery is bounded by `max_reauth`. HTTP mode supports ordinary password forms with refreshed hidden fields and status checks; interactive workflows require Chromium. External identity-provider hosts must be explicitly allowed.

Import OpenAPI 3/Swagger 2 JSON or YAML, Postman collections, embedded-schema WSDL or GraphQL introspection JSON. Each import has a base URL / GraphQL endpoint field. Local OpenAPI references, parameter examples, JSON/form request bodies, nested Postman folders and variables, WSDL operation envelopes and simple embedded XSD values produce concrete candidates. GraphQL introspection produces query samples with arguments and bounded object selections; mutations remain subject to write/destructive settings. Imported requests cannot override AWE routing, proxy or Host headers.

Credentials, configuration, request bodies, replay data and session snapshots are encrypted with the AWE secret key in the project's `.awe-crawler/crawls.sqlite3`. Searchable URL/status metadata and enabled screenshots are stored as ordinary project data. Preserve `AWE_SECRET_KEY` to reopen private crawl data after migration. Defaults retain response bodies up to 2 MiB. Storage limits include the project journal and saved screenshots; oversize responses are flagged/truncated. Service workers are blocked so they cannot bypass the interception guard.

Export JSON, JSONL, HAR or unique URLs from **Crawl options**. Exports retain original URLs, headers, credentials, settings, replay steps, and form values. Bodies are included by default; clear **Include bodies in exports** to omit them. Exported data can contain application secrets. Cross-run comparison reports added/removed endpoints and status/body changes per persona index; use the same persona order for meaningful comparisons. Body changes are byte comparisons, so dynamic response tokens can appear as changes.

## Runtime installation

The backend dependencies include Playwright, Beautiful Soup and defusedxml. Docker's backend image already supplies system Chromium. For a source installation, install the backend package and run:

```sh
python -m playwright install chromium
```

Use `python -m playwright install --with-deps chromium` if the host also needs browser system libraries. `AWE_CRAWLER_BROWSER_EXECUTABLE` selects an explicit Chromium executable. Otherwise AWE checks system Chromium/Chrome and Playwright's browser installation. Desktop runtime preparation now downloads a bundled Playwright Chromium and the packaged runtime sets `PLAYWRIGHT_BROWSERS_PATH`; the full desktop installer was not built during crawler verification. Restart an existing backend/desktop process after installing these changes. Keep AWE's proxy enabled and available.

## Verified coverage

The controlled test application runs on loopback; these checks do not crawl third-party targets.

Worker verification on 2026-12-06: all 29 crawler tests passed (20 core/engine/API checks and nine subprocess/journal checks), plus 42 backup/routing regression tests. The final crawler UI rerun passed all seven cases, and the production frontend build passed. Linux process identity, inherited affinity/priority and Chromium cleanup were exercised directly; native Windows/macOS worker behavior was not tested in this run.

| Test group | Evidence |
| --- | --- |
| Core discovery/storage | URL/scope normalization and encoded path checks, duplicate/volatile request identities, persisted variant traps, encrypted private configuration, queue recovery, OpenAPI/Postman/WSDL generation and GraphQL query generation |
| HTTP engine | Links, redirects, external-scope redirects blocked, exclusions, robots/sitemaps, generated API endpoints, write defaults, authenticated password forms, fresh single-use CSRF fields, request limits, interrupted reads and saved-frontier resume |
| Real Chromium | Click-only fetch/endpoints, open shadow roots, iframe actions/states, separate anonymous/member cookies, authenticated pages, CSRF form submission, login-expiry detection and bounded recovery |
| Real proxy/API | HTTP and Chromium through an authenticated AWE proxy, project/source attribution, routing markers stripped before origin requests, visual login recording/replay, authenticated/CSRF-protected API, pagination/search, project isolation, complete exports, pause/restart/resume and budget extension |
| Frontend | Launch/persona/API-import submission, visual login recorder integration, 20-row pagination, request dialogs, resume controls, and independent scroll at 1440×900, 1024×600 and 390×844 |
| Worker execution | Separate process identity, live result/API access, inherited Linux CPU affinity and priority, pause/cancel/shutdown, worker/browser crash cleanup, parent-pipe loss, backend death, explicit retry of interrupted writes, and concurrent journal migration/updates. |
| Existing features | Earlier coverage: 82 backend regression tests passed for proxy console, routing, backups and real HTTP/2/HTTP/3; 15 browser checks passed across crawler, proxy console, testing flow and routing. The worker change additionally passed the 42 backup/routing checks noted above. |

Run backend crawler checks from the repository root:

```sh
PYTHONPATH=src:awe-backend awe-backend/.venv/bin/python -m pytest awe-backend/tests/test_crawler_core.py awe-backend/tests/test_crawler_engine.py awe-backend/tests/test_crawler_api.py -q
# Worker supervision and process-safe journal integration:
PYTHONPATH=src:awe-backend awe-backend/.venv/bin/python -m pytest awe-backend/tests/test_crawler_process.py -q
```

From `awe-frontend`, run `E2E_BASE_URL=http://127.0.0.1:4317 npx playwright test e2e/crawler.spec.ts` against a local Vite server. The fixtures mock the management API; real browser/network behavior is tested separately by the backend integration suite.

## Practical limits

This is a working AWE crawler with measured local coverage, not a measured claim of complete Burp parity or superior coverage. No comparative benchmark against Burp was run. Generated examples cannot infer every application's business-valid input. Remote OpenAPI/XSD references, arbitrary Postman scripts/auth handshakes and automatic CAPTCHA/hardware MFA are not implemented; supply flattened definitions and an established session where needed. WSDL generation covers simple embedded-schema SOAP envelopes, not every SOAP binding, WS-Security or attachment profile. GraphQL samples have bounded nesting and may need application-specific scalar/input values. JavaScript discovery extracts URL/call literals and rendered traffic; it is not whole-program static analysis.

Closed shadow roots and cross-origin frames outside allowed scope are not explored. Long-lived WebSockets are inventoried by default; relaying them requires write permission and records up to 100 messages. SSE bodies are not buffered. Service-worker-dependent/offline-only applications need a different capture workflow. Browser snapshots deduplicate structural content, which can collapse semantically different states with identical markup. Export comparisons are snapshots rather than automatic incremental scheduling. Large-site endurance, full packaged-desktop distribution and a live Tor exit crawl were not benchmarked here.
