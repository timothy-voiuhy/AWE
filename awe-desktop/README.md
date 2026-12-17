# AWE desktop development

Electron runs the existing React application and local Python services. The
Browser page uses native Chromium tabs. The web deployment retains its existing
browser/VNC implementation and does not depend on Electron.

## Run

Prerequisites: Node.js 22+, Python 3.11+, Go 1.24+, and a running Docker engine configured
for Linux containers. Install the backend's development dependencies once:

```sh
python3 -m venv awe-backend/.venv
# Windows: awe-backend\.venv\Scripts\python.exe instead
 awe-backend/.venv/bin/python -m pip install -e './awe-backend[dev]'
npm ci --prefix awe-frontend
npm ci --prefix awe-desktop
npm run dev --prefix awe-desktop
```

The launcher uses `awe-backend/.venv` when available. Set `AWE_DESKTOP_PYTHON`
to override it. No packaging command runs during development. The window has no application
menu bar. Press **F11** to toggle fullscreen and **F12** to toggle developer
tools for the focused AWE view or browser tab.

The backend and MCP endpoint use the stable loopback port **33153** in both
development and packaged desktop: `http://127.0.0.1:33153/api/v1/mcp`.
Agent configurations keep working across restarts. Development's frontend
port can vary; **MCP & agents** advertises the fixed backend address directly.
If the port is occupied, startup shows an error and does not pick another
port. Close the application using it, or explicitly choose another fixed
port with `AWE_DESKTOP_PORT` and update your agent configurations. Separate
desktop instances need distinct configured ports.

First launch asks for a workspace. Choose an existing workspace directory or an
empty folder on the desired drive. Its `.awe-desktop` directory contains runtime
configuration, account state, browser profiles, tab metadata, logs, and default
download destinations. Keep that directory private: browser sessions contain
login cookies. Session-cookie snapshots use OS-backed encryption when available,
with private-file storage as the fallback; persistent cookies also use Chromium
profile storage. Snapshot restoration preserves cookies already in the profile
and skips entries Chromium rejects, so a stale cookie cannot block restored tabs.
Reset a named browser session from the Browser page to clear it.

Sitemap expansion, selection, and filter preferences are saved per project in
`.awe-desktop/ui-preferences.json`. These settings survive application restarts,
including development launches that use a different localhost port. The web
application keeps the same preferences in browser storage.

`AWE_DESKTOP_WORKSPACE` bypasses the folder picker for development/tests.
`AWE_DESKTOP_MONGO_URI` connects to an existing database instead of creating a
separate labeled `awe-desktop-*` MongoDB container and named volume. Set this
explicitly when adopting existing projects so their database records remain
available. Keep existing workspace paths unchanged; database naming depends on
those paths. `AWE_DESKTOP_AUTH_FILE` can reuse an existing AWE account file. Set
`AWE_DESKTOP_VAULT_DIR` to an existing vault directory and
`AWE_DESKTOP_SECRET_KEY` to its original installation secret when reusing
encrypted vault data; otherwise desktop generates its own persistent secret.

The launcher follows the active Docker context. If Docker Desktop needs a
different bind-mount path, set `AWE_DESKTOP_DOCKER_WORKSPACE` to the daemon-visible
workspace path. Windows/macOS file sharing must include the chosen workspace.
PTY helpers target the Docker daemon CPU architecture.

The launcher starts only its services, never reconfigures Docker storage, and
leaves MongoDB volumes and unrelated containers intact when closing. Runtime
failures show an error with a restart action and a path to `runtime.log`.

Tabs within a named session share cookies. Different projects and session names
use separate persistent profiles. Restored URLs load when activated.

Request/response tools share one message viewer across History, Site Map,
Repeater, Intruder, Intercept, and WebSocket payloads. Pretty mode detects the
body's content type (JSON, HTML, XML, JavaScript, or CSS) and formats only the
body; the HTTP start line and headers stay unchanged. Raw mode and raw
copy/download actions preserve the original message. Editable pretty previews
require **Apply formatted body** before changing the request. Search, line
numbers, wrapping, and syntax colors are shared across these tools. Hover or
right-click a detected JWT to open the JWT analyzer with that exact token;
decoded hover claims do not verify its signature.
Highlight text and right-click **Decode** to open the Decoder with that exact
selection. The shared menu also offers **Copy selection** and **Select all**.

WebSocket frames start collapsed and load their payload editor when opened.
Use **Collapse all** to compact the list and **Use payload** to copy a complete
text/binary frame into the live composer. Selecting a captured connection fills
the live URL without connecting automatically. New captures keep the original
WebSocket scheme, port, path, and query; older captures show an editable address
inferred from the project. Manual session frames remain visible after disconnect.

The address bar accepts domains without a scheme and adds HTTPS automatically.
Localhost and IP addresses default to HTTP; explicit HTTP/HTTPS URLs keep their
scheme. The **+** button opens a blank tab and focuses the address bar.

**Session storage** in the Browser options menu opens Chromium's Application
inspector in a separate window for the current tab. Expand **Local storage**,
**Session storage**, or **Cookies** and
select the site to add, edit, or delete entries. IndexedDB, cache storage, service
workers, and site-data clearing are available in the same window. This uses the
tab's current profile, including the default session; session storage belongs to
the inspected tab.

Open **Browser options → Extensions** to install extensions for all projects
and browser sessions. Paste a Chrome Web Store link or ID, browse the Web Store,
or choose an unpacked folder or ZIP/CRX file. Review the requested permissions
in the install prompt. Local extensions are copied into the workspace, so
removing the original download does not break restoration.

Enabled extensions load again when the session opens after restarting AWE.
Pinned extension actions appear in the browser toolbar; click one to open its
popup or invoke its action on the active tab. Click outside a popup or press
Escape to dismiss it. The manager also provides options,
pin/unpin, enable/disable, reload, and removal. Reload an already-open site after
installing or enabling an extension so its content scripts can run. Installed
extensions load in existing and newly created projects, named sessions, and Tor
profiles. Enable/disable, pin/unpin and removal apply across the application.
Cookies, extension storage, permissions and background workers stay isolated in
each project/session/routing profile. Existing session catalogs are migrated
automatically to the shared library without moving their packages or changing
unpacked extension IDs. The shared catalog is saved under
`browser-extensions/catalog.json` in AWE's desktop data directory.
Extension-initiated downloads use the session's regular save dialog and preserve
the requested filename. This supports Wappalyzer's CSV export as well as its
technology-detection popup.

Chrome compatibility uses `electron-chrome-extensions` alongside Electron's
native APIs. It does not provide every Chrome API; extensions depending on
unsupported APIs can still fail. Chrome Web Store downloads require internet
access. Reloading an extension reloads the managed copy; to install a newer local
build or store package, remove the old copy and install the new one.

Electron may log unknown `cookies` or `downloads` permissions even though AWE's
adapters provide these APIs. A Manifest V3 extension containing both background
scripts and a service worker also produces a warning about the legacy scripts;
its service worker is used. These warnings alone do not indicate installation
failure. Extension runtime errors are separate and can still affect detection
or other features. Large unpacked extensions copy asynchronously so the manager
stays responsive during installation.

Browser traffic goes through the AWE interception proxy, retaining project attribution.
The browser can visit any HTTP or HTTPS site, including sites outside project
scope. Visiting a site does not add it to scope. Scope filters and the scope checks in other tools continue
to use the project's saved rules. Proxy capture and interception rules still apply.
Target content has no preload bridge or Node.js access. App login, CSRF, and a
per-launch capability protect the local services. Proxy CA trust is scoped to
browser profiles; operating-system trust settings are not changed.

## Development checks

```sh
npm run check --prefix awe-desktop
npm test --prefix awe-desktop
npm run build --prefix awe-frontend
PYTHONPATH=awe-backend:src awe-backend/.venv/bin/python -m pytest awe-backend/tests/test_browser_proxy.py
node awe-desktop/tests/development-smoke.cjs
npm run test:mcp-port --prefix awe-desktop
npm run test:extensions --prefix awe-desktop
npm run test:extension-projects --prefix awe-desktop
# Also download and exercise the official Wappalyzer store package:
AWE_TEST_WEB_STORE=1 npm run test:extensions --prefix awe-desktop
# Exercise a previously downloaded Wappalyzer package without a store download:
AWE_TEST_WAPPALYZER_PATH=/path/to/wappalyzer npm run test:extensions --prefix awe-desktop
```

The smoke test uses an isolated temporary workspace and a local page fixture,
opens the actual Electron app, exercises project setup and native browser tabs,
and removes only the MongoDB container/volume it created. A desktop display is
required. It does not package the application.

The MCP port smoke test starts isolated real desktop sidecars twice, checks
that a saved MCP credential still works at the same address after restart,
and verifies the launcher's error for an occupied port. Docker is required;
it needs no display. Use `AWE_DESKTOP_PORT` to choose a fixed test port when
another AWE instance is running.

The extension smoke test uses a separate temporary workspace and local website
with the real desktop UI. It does not require Docker or a backend. Build the
frontend first. On a headless Linux host, prefix it with `xvfb-run -a`; the test
requires Chromium's sandbox for Manifest V3 worker preloads.

## Packaging: configured, execution deferred

**Installers and bundled runtimes have not been built or verified.** The manual
`.github/workflows/desktop-packaging.yml` workflow defines native builds for
Linux, Windows and macOS on x64 and ARM64. Routine CI only runs development checks.

When packaging is explicitly requested later:

```sh
npm run runtime:prepare --prefix awe-desktop
npm run package --prefix awe-desktop -- --x64
# Or --arm64 on the matching native build host.
AWE_PACKAGED_BINARY=/path/to/AWE npm run smoke:packaged --prefix awe-desktop
```

Provisioning downloads checksummed standalone CPython 3.12, records its exact
release/asset/digest in `runtime-lock.json`, installs backend dependencies, and
records resolved versions. Set `AWE_PYTHON_RELEASE` to reproduce a selected
standalone release. Python licenses and installed dependency metadata are kept.
Staging includes shared sources/resources and builds Linux amd64/arm64 PTY
helpers with Go 1.24+. Distribution outputs are AppImage/deb, NSIS, and DMG/ZIP.
Electron-builder's standard `CSC_LINK`, `CSC_KEY_PASSWORD`, Apple signing and
notarization environment options provide signing hooks; keep credentials out of
source. No release publishing or automatic updates are configured.

Deferred TODOs:

- Run provisioning and installer builds on all six native targets.
- Verify platform dependencies, first-run behavior, Docker Desktop path sharing,
  signed application permissions, licenses, and installed app startup.
- Supply release signing/notarization credentials when distribution is required.
- Verify generated artifact checksums and perform installed upgrade/data-preservation tests.
- Validate Windows/macOS and ARM64 runtime behavior on their native runners.

Upgrade manually by replacing application binaries while keeping workspace data.

The Application Crawler uses a separate guarded Chromium runtime. `npm run runtime:prepare` installs Playwright Chromium into `runtime/browsers`; packaged backend launches use that directory. Source development can use system Chromium or a Playwright installation in the backend Python environment. See [crawler documentation](../awe-frontend/src/docs/crawler.md) for authentication recording and crawl controls.
