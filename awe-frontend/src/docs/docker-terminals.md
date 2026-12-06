---
title: Docker tool terminals
summary: Real interactive shells, multiple tool containers, persistent transcripts, and reconnection.
order: 45
---
# Docker tool terminals

Open **Docker → Images** and click the terminal icon beside Build/Rebuild or Pull/Repull. An installed-image card in the inventory has the same action. Missing images must be built or pulled first. Starting a terminal creates a separate container and opens **Docker → Terminals** immediately, with startup feedback while the shell is prepared. This is independent of a project and of Launch tool's guided execution form.

Each click starts a new container. Open several tools, switch between their tabs, and rename terminals through the console's three-dot menu. Arrow keys, Home, and End navigate the focused tab list. Leaving the page detaches the views; it does not stop the containers. Previously viewed consoles remain mounted while switching terminal tabs, and reopening the workspace replays the selected terminal's saved output. Unselected consoles load when first selected.

## Terminal behavior

The console uses xterm.js connected to a real Linux pseudo-terminal. It supports interactive input, command history and completion provided by the shell, ANSI colors and cursor controls, Unicode, full-screen applications and alternate screens, mouse protocols, bracketed paste, terminal resizing, Ctrl+C to interrupt, and Ctrl+D to exit a shell. Click the terminal to focus it. Use the terminal's own scrollbar for scrollback; Fit recalculates its dimensions.

AWE starts Bash when available, otherwise sh/ash. A shell-less image gets a static BusyBox shell from the official `busybox:1.37.0-musl` image. That helper image is pulled on first use if necessary; the tool image is not rebuilt. Its original binaries and image environment remain available. The interactive shell runs as root inside its container. The image entrypoint is replaced with the PTY supervisor, so a tool requiring an entrypoint initialization script may need that script run manually.

The menu provides Copy selection, Paste, Clear screen, Download transcript, Rename terminal, New terminal from this image, and Stop container. Paste also works with the normal browser/OS paste shortcut while the terminal is focused. Copy only selected text; the transcript download retains the original terminal bytes and escape sequences.

A terminal can be viewed in more than one AWE window. One attachment has input control; others are read-only until Take control is selected. Network interruptions reconnect automatically and resume from the last received transcript position. Authentication expiry requires signing in again.

## Containers and files

`/output` is a dedicated persistent host mount for each terminal. Put reports and other files you want to retain there. Stop container stops and removes that terminal's container, retaining its transcript and `/output` files. Changes elsewhere in the container's writable filesystem are discarded when it is removed. Closing a stopped terminal through its menu explicitly deletes its stored transcript and `/output` files too. New terminal from this image starts a fresh container.

The backend can restart without restarting the shell or rerunning the user's command: the PTY supervisor runs as the container's main process. AWE reconnects to owned running containers on startup. Host shutdown, an external Docker stop/removal, or expiry of the configured idle timeout can end a process. Ended terminals retain their transcripts until explicitly closed.

Terminal data is stored under the AWE workspace in `.awe-docker-terminals/<terminal-id>`. It is global workspace state and is not part of a project export. Only the terminal's `/output` directory is mounted into the tool container; AWE does not mount the workspace, host root, or Docker socket into it. Management checks the terminal ID and workspace ownership labels before controlling or removing a container.

## Configuration and development

The default limit is 16 simultaneous global Docker terminals, configurable with `AWE_DOCKER_TERMINAL_MAX_SESSIONS`. `AWE_SESSION_IDLE_SECONDS` controls shell idle expiry (one hour by default), and `AWE_RUN_LOG_MAX_BYTES` caps each transcript (100 MiB by default). When recording reaches that cap, the UI indicates the limit; start a fresh terminal for further recorded output. `AWE_DOCKER_TERMINAL_SHELL_IMAGE` changes the BusyBox helper image; use a statically linked Linux BusyBox build for the Docker daemon's architecture.

A native development backend uses the configured `AWE_PTY_RUNNER_PATH`, or builds the helper on demand with Go into its workspace cache. The desktop development runtime rebuilds the helper when its source changes. Containerized backends include it in the existing backend image. Configure `AWE_DOCKER_WORKSPACE_DIR` to the matching host workspace when the backend itself runs in Docker; this is needed for bind mounts to reference the host path. Docker contexts accessed through a remote daemon likewise require a workspace path that the daemon can mount.

Run the backend as a single application worker, as with AWE's existing session and execution managers. No terminal network ports are published. PTY control uses a persistent Docker exec channel and a private Unix socket inside the container; output is recorded as binary-safe JSONL and streamed over the authenticated, same-origin WebSocket.

Validation: `PYTHONPATH=awe-backend:src AWE_TEST_DOCKER=1 awe-backend/.venv/bin/pytest awe-backend/tests/test_docker_terminals.py` covers storage, access control, lifecycle, multiple real Docker shells, resize, interrupts, restart recovery, and a shell-less image. The real Docker tests use fixture containers and an isolated workspace. The browser suite `e2e/docker-terminals.spec.ts` requires `E2E_DOCKER_TERMINALS_REAL=1` and the isolated fixture backend; it must not target a user's normal workspace.
