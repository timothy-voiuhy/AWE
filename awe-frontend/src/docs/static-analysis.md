---
title: Static analysis
summary: Passive capture analysis, evidence review, controls, coverage and extension points.
order: 45
---
# Static analysis

Open **Static analysis** in the project navigation. The backend slowly analyzes existing and newly captured in-scope HTTP traffic, including captures made over HTTP/1, HTTP/2 and HTTP/3. Processing starts with the backend, independently of whether this page is open. It generates no target traffic, executes no captured JavaScript, fetches no scripts or source maps, and does not validate credentials or exploitability.

The **Technologies** category records passive technology/version fingerprints. **Static analysis options → Technology providers** lists the built-in passive detector, technology-producing transforms and saved outputs from custom providers. Entry-point service networks consume these observations together with captured request relationships. See [Automatic service discovery](?doc=service-discovery) for the shared provider contract and graph behavior.

A small orange dot glows at the top-left of the navigation item when the current project has new discoveries. On the first successful load, existing observations establish a quiet baseline. Opening Static analysis acknowledges later discoveries and clears the dot; it stays cleared when you leave, reload, restart the app or switch projects. A newly discovered observation makes it glow again, including discoveries since your saved acknowledgment while the app was closed. Repeated occurrences of an already known observation do not create a fresh alert. Acknowledgments are specific to the signed-in user, project and feature and synchronize across browser tabs. The indicator includes inventory leads, rather than only confirmed vulnerabilities. Reduced-motion preferences disable the pulse while retaining the orange indicator.

## Observations

| Category | What is recorded | Interpretation |
| --- | --- | --- |
| Reflections | Captured query, JSON and form input found in response text, with encoding and lexical context | An observed reflection; it does not establish XSS or executable injection. |
| URL-taking inputs | Destination-shaped fields and URL values in captured requests | A possible server-side destination input; a name or value does not prove a server-side fetch or SSRF. |
| JavaScript | URL literals and templates, fetch/axios URLs and methods, query and request field names, URLSearchParams access, local browser-source-to-HTML/code-sink leads | Offline syntax-tree inventory and low-confidence flow leads. Reachability and runtime behavior are unverified. Client-side URL control is not SSRF. |
| Endpoints & parameters | Observed request field names, HTML links/forms/controls and operations in captured OpenAPI documents | Discovery leads, including marked out-of-scope references; references are never followed. |
| Disclosures | Provider-token/credential candidates with captured values, private-key markers, stack traces, private IPv4 addresses, source-map references and captured source-map metadata | Review sensitivity and context. Token validity and referenced resources are not tested. |
| Configuration | Missing cookie attributes and selected CORS header combinations | Contextual observations, not automatic vulnerability declarations. |

Every observation has a rule ID, confidence, severity, source capture, decoded-text location, bounded excerpt and details. The inspector opens the original request in Site Map. HTML context is bounded lexical classification; offsets refer to the decoded body, not network bytes. Request-input inventory uses a synthetic field-name section rather than pretending to have a raw-body offset.

Select a row to pin it. New captures and list refreshes do not change the inspected observation or overwrite unsaved notes. Results and the inspector scroll independently; filters, pagination, selection and scroll positions survive navigation. Mark observations reviewed or dismissed and add notes. **Save to evidence** creates or updates a project evidence record; it does not automatically convert a candidate into a verified vulnerability. An evidence record is a saved snapshot—save again to refresh it after further review.

## Processing and controls

The default delay is **1,000 ms** between analyzed captures, with one fair worker shared across projects. The worker reads MongoDB in capture-ID order and persists its cursor and observations in the project's `.awe-static-analysis.sqlite3`. Backend restarts resume from that checkpoint. Empty queues poll at a reduced rate. MongoDB failures appear in the page and retry automatically without advancing the cursor. A failed analysis is counted and checkpointed so a malformed capture cannot permanently block later traffic.

Both project ownership and current scope must match. Explicitly tagged out-of-scope traffic is excluded; traffic tagged to another project is excluded even when its host matches. Unassigned traffic must match scope. Domain, wildcard, hostname-regex and URL-prefix rules use the proxy's shared scope matcher, with exclusions first. Scope changes reset the analysis generation and immediately hide previous-generation observations. In-flight results from an older generation are rejected. Scope errors never widen analysis.

Use **Pause/Resume** without losing progress. In **Analysis settings**, adjust the delay, body limit and enabled rules. Changing rules or body limits starts a fresh pass. **Re-analyze saved traffic** restarts from the oldest capture while retaining matching review statuses and notes; it preserves the current pause state. Stable IDs deduplicate observations across captures. Counts represent distinct captures within the current analysis generation, rather than repeated snippets. New generations reset counts when observations are rediscovered.

**Clear and pause** removes saved analysis and stops processing while retaining captured traffic. **Export observations** exports the selected category/type as JSON, including evidence and analyst notes; search, status and confidence filters do not narrow that export. It includes no complete captured bodies or authentication headers. Captured values, including credentials, query strings and cookie excerpts, are retained as observed. Treat exports as project data.

Project backups use SQLite's consistent backup API. On import, evidence capture IDs are remapped, observations without portable source captures are omitted, and analysis is paused. Resume starts a fresh pass so imported historical counts are not counted twice. Matching review identities survive reprocessing when the AWE secret key is unchanged. Saved evidence records are also portable through the existing project backup flow.

## Coverage limits

- Each message body defaults to **512 KiB**, configurable from 16 KiB to 2 MiB. Binary/unsupported bodies and capture truncation are reported as partial coverage.
- At most **200 observations per capture**, **20 evidence samples per observation**, and **10,000 stored observations per project**, including retained prior-generation records. The page reports omitted observations when storage capacity is exhausted. Export and clear saved analysis to free capacity.
- JavaScript uses tree-sitter with a 250 ms native parse budget, bounded depth/node traversal, and a soft 3-second capture budget. At most 10 inline scripts are analyzed. Malformed syntax and exhausted limits are reported; “complete” means the configured rules completed their bounded pass, not that the application has no vulnerabilities.
- Flow tracing is local and conservative. It handles direct assignments and aliases, selected browser sources, recognized HTML/code sinks and a recognized DOMPurify call. It is not a path-sensitive, interprocedural, framework-aware or cross-file taint engine. Downloads, external dependencies, event-driven behavior, WebSocket/SSE messages, WebAssembly and runtime-generated code are not analyzed.
- Credential rules use token shapes and assignment heuristics; they have false positives and false negatives. Public source-map references are only references; embedded source files are counted rather than separately executed or fully analyzed. Missing security headers are not exhaustively classified.
- Incremental processing assumes captures receive increasing MongoDB ObjectIds when inserted. Use **Re-analyze saved traffic** after importing older IDs or editing existing captures. Deleted raw captures may leave historical observations whose source link can no longer resolve.

Processed, partial, skipped and failed counts are generation-specific. Partial counts overlap processed/failed counts. The latest capture warnings and connection errors are visible above results. Paused analysis produces no new observations. Review and evidence data remain available while paused.

## Development

The module lives in `awe_backend/static_analysis`, its API in `routes/static_analysis.py`, and the client in `features/static-analysis`. Add rule metadata in `models.RULES` and a pure, bounded detector in `engine.REGISTRY`; the JavaScript rule uses its dedicated parser. Emit through `Context.emit` to share IDs and evidence bounds. Increment `models.VERSION` when rule behavior changes and existing captures should be reprocessed. A detector must never create target requests or evaluate captured content.

The existing MCP integration also advertises module `static-analysis`, with its generated skill and typed project-scoped operations. Read operations require read permission, controls and reviews require write permission, and clearing observations requires admin permission. Machine grants still restrict project access.

Run the four `test_static_analysis_{engine,store,api,manager}.py` suites. Set `AWE_ANALYSIS_TEST_MONGO_URI` to exercise the manager against a real MongoDB server; integration tests use a uniquely named temporary database and remove only that database. `test_static_analysis_backup.py` uses a dedicated test MongoDB container. Browser behavior is covered by `e2e/static-analysis.spec.ts`.

The design draws on [ZAP's passive scanner scope and resource controls](https://www.zaproxy.org/docs/desktop/addons/passive-scanner/options/scanner/), [Burp's distinction between passive auditing and static JavaScript analysis](https://portswigger.net/burp/documentation/scanner/auditing), and [LinkFinder's JavaScript endpoint-discovery workflow](https://github.com/GerbenJavado/LinkFinder). JavaScript parsing uses the maintained [tree-sitter JavaScript grammar](https://github.com/tree-sitter/tree-sitter-javascript). These references inform the design; AWE does not claim feature parity with those products.
