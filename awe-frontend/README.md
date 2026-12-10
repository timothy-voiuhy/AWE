# AWE Frontend

React and TypeScript web client for AWE.

```bash
npm install
npm run dev
```

The frontend runs at `http://localhost:4000`. The Vite development server
proxies `/api` to the backend at `http://127.0.0.1:33153`.

## Repeater redirects

Repeater stops at redirects by default. **Follow redirect** sends the prepared
next request; **Drop redirect** keeps the response and sends nothing further.
Dropping does not undo requests that have already been sent.

Use **Tab options → Automatically follow redirects** to follow a chain in one
send. The redirect limit defaults to 10 and can be set from 1 to 20. These choices
and the inspected exchange are saved with each tab. A stopped chain can continue
after its limit is raised, without resending earlier requests.

The **Redirect chain** selector shows each response. Expand **Sent request** to
inspect the actual request for that exchange. **Load request** copies it into the
editor for editing; it does not send it.

Cookies carry across manual and automatic steps according to their domain, path,
and Secure attributes. Redirects apply the appropriate method/body handling;
Authorization, Proxy-Authorization, X-API-Key, and X-Auth-Token headers are removed
when the origin changes. Every destination must
remain in project scope. Loops, invalid destinations, exhausted limits, and later
network failures preserve the last response for inspection. Response bodies and
the accumulated response history are bounded to keep large chains manageable.

## Browser E2E test

The Playwright suite runs against the local Docker Compose stack. From the
repository root, start the app with `docker compose up -d --build`. Install the
frontend dependencies and Chromium once, then run the browser test:

```bash
cd awe-frontend
npm ci
npx playwright install chromium
npm run test:e2e
```

The suite reads the ignored `../.env.e2e.local` file. Set `E2E_BASE_URL`
(default `http://localhost:4000`), `E2E_USERNAME`, and `E2E_PASSWORD` there.
The backend accepts that separate account when `AWE_E2E_USERNAME` and
`AWE_E2E_PASSWORD_HASH` are set in the ignored root `.env` file. Generate the
hash with `PYTHONPATH=awe-backend awe-backend/.venv/bin/python -m awe_backend.password`;
keep the password and hash out of Git. The test account
has the same access as the owner account, so use it only for trusted E2E runs.

## Encoder / Decoder workbench

Open **Decoder** in the main navigation (`/decoder`) for the shared, project-independent
transformation workbench. Request/response Decode actions open this same global
workspace. Inputs and recipes are not sent to the backend. Legacy project Decoder
URLs remain available to recover previously saved project-specific buffers.

- Up to eight named buffers, with duplicate/close/restore and shared global storage.
  Input, recipe, output view, and wrapping survive navigation and reloads. The
  output is recomputed from the saved input and recipe. The main Decoder workspace is shared across projects; legacy project URLs retain
  their older isolated storage for compatibility. If browser storage is full or unavailable, the
  workbench reports that it is retaining work for the current app session only;
  export a workspace to retain it across restarts.
- Recipes support up to 32 ordered steps. Enable, disable, duplicate, reorder, or
  repeat each step up to ten times. Presets include double URL / Base64 encoding
  and decoding, URL → Base64, and Base64 ↔ gzip chains. Undo/redo retains the last
  20 edits for the current buffer, grouping rapid input edits together.
- Supported operations include Base64, Base64url, RFC 4648 Base32, UTF-16 LE/BE, decimal bytes, data URIs, percent and form
  encoding, hex, binary, HTML entities, Unicode/JavaScript escapes, JSON strings,
  JSON formatting, gzip/zlib, SHA-1/256/384/512, XOR, ROT13, and text cleanup.
  JSON formatting preserves duplicate keys and numeric source values. The HTML
  named entity table is generated from Python's standard `html.entities.html5`
  table and requires complete, semicolon-terminated entities.
- Input can be UTF-8 text, hex bytes, or Base64 bytes. Each recipe stage retains
  bytes, including invalid UTF-8. Select the output's text/hex/Base64 view; binary
  output falls back to hex instead of silently replacing bytes. Download exports
  original output bytes, while Copy exports the selected representation.
- Smart Decode searches alternative contextual decoding chains and ranks up to
  eight distinct results. Fast targets a 250 ms budget, 96 states, 256 attempts,
  12 layers, and 2 MiB operation inputs; Deep targets 1.5 seconds, 320 states, 1,000 attempts,
  24 layers, and 8 MiB operation inputs. Budgets are checked between operations; a running
  operation can finish after the target time. The existing 15-second worker
  deadline and Cancel still apply. Memory/work/beam limits also constrain search.
  Exact-byte duplicate detection prevents cycles and repeated work. Noisy or
  failed paths are pruned, and structured/readable results rank above remaining
  encoded envelopes. Existing meaningful input is retained unless there is a
  clear improvement. Form/percent interpretations and other alternatives remain
  available in **Auto decode candidates**, with exact replayable recipes. Scores
  are ranking heuristics, not confidence probabilities. Use **Use recipe** on an
  alternative to apply it without altering the input. Search time, states,
  attempts, duplicates, and reached limits are shown in Inspection.
  Speculative ROT13/reversal is admitted only when it exposes a plausible
  encoding envelope. Search does not try irreversible hashes or arbitrary
  destructive text edits. Input suggestions can also replace the recipe with a
  single explicit decoder.
- The inspection table shows byte counts, durations, and previews. Select any
  enabled stage to inspect its exact output. A failed operation stops the recipe;
  later steps do not run. Select an earlier stage to inspect/export its result.
- Import text/binary files, import/export operation-only recipes, save named
  recipes, or import/export complete workspaces. Workspace exports include the
  input buffers; recipe exports contain operations only. Incoming selections from
  request/response viewers use a fresh Base64-decode recipe and can be undone.

Transformations run in a dedicated Web Worker, with a 250 ms live-edit debounce,
manual run/cancel, an 8 MiB per-stage limit, and a 15-second run deadline. Streaming
decompression checks the output limit before accumulating chunks. Hashing uses
Web Crypto and requires a secure context (HTTPS or localhost).

Validation covers engine vectors, malformed encodings, Unicode/binary round
trips, decompression limits, persistent buffers, project isolation, navigation,
reloads, recipes, raw downloads, imports, and storage failures. Run the unit suite
with `npm test -- --run tests/decoder.test.ts tests/auto-decode.test.ts` and browser checks with
`npm run test:e2e -- e2e/decoder.spec.ts`.

AWE Desktop additionally saves Decoder workspaces as private, atomically replaced
files under `.awe-desktop/decoder-workspaces/`. Its IPC allows only the trusted
application frame, separates projects, serializes concurrent writes, and flushes
pending saves on normal shutdown. This keeps buffers independent of Desktop's
changing localhost port. Desktop save errors are surfaced with browser/export
fallbacks. Restart an already-running Desktop instance to load this new bridge.

For the isolated native restart test, build the frontend, then run
`xvfb-run -a npm run test:decoder --prefix awe-desktop` from the repository root
(on Linux). It uses temporary data and a fixture server, without launching or
restarting the user's AWE instance.

## Comparer workbench

Open **Comparer** in the main navigation (`/comparer`). Old project Comparer URLs
redirect here while preserving incoming selections. Up to eight named comparisons
share one global workspace, with duplicate/close/restore, undo/redo, swap, file
loading, and input/workspace exports. Browser storage retains navigation/reload
state. Desktop additionally uses private, atomic files under
`.awe-desktop/comparer-workspaces/`, independent of its changing localhost port;
normal shutdown flushes outstanding saves. Restart Desktop once to load the new
Comparer bridge. Storage failures are explicit and retain an in-session copy.

Text comparison aligns insertions and deletions using [jsdiff](https://github.com/kpdecker/jsdiff),
with word/code-point inline highlights, split/unified views, line numbers,
unchanged-region folding, context controls, filtering, pagination, and previous/
next change navigation (`Alt+↑` / `Alt+↓`). Case, whitespace, and line-ending
normalization apply only to comparison views; source inputs are unchanged.

JSON mode preserves exact numeric literals, recognizes equivalent string escapes,
compares object keys independently of order when selected, and provides a JSON
Pointer change table. Arrays compare by index. Exclude volatile paths using one
JSON Pointer per line, with `*` matching a single segment. Duplicate keys and
excessive depth are rejected in structured mode; use Text for exact source.
JSON values remain exact even when Text-mode case/whitespace preferences are set.

HTTP mode normalizes header-name case and header ordering, retains duplicate
header-value ordering, and supports ignored header names. Optional JSON formatting
applies only to the body. Choose Text to examine the original HTTP representation.

Bytes mode accepts text, hex, Base64, and imported binary files without replacing
invalid UTF-8. It shows hex/ASCII at absolute byte offsets, highlights changes,
filters to changed byte rows, and navigates changed ranges. Insertions shift later
offsets in this view. Byte-change counts remain exact; navigation is capped at the
first 20,000 ranges. The viewer pages 160 rows at a time.

Use **Compare as original / modified** in request/response viewer options for the
full raw message, or in a text selection's context menu for the exact selection.
Only that side of the active comparison is replaced. Inputs never appear in URLs.

**Download raw unified patch** compares the original text bytes independently of
normalization or structured display rules. Reports include settings, counts,
structural field changes, and notices; workspace exports explicitly include inputs.
All transformations run locally in a Web Worker. Each input is limited to 2 MiB;
line/structural result limits, edit-distance/time limits, and a 10-second worker
deadline prevent unbounded work. A complexity-limit error does not substitute an
approximate comparison.

Run `npm test -- --run tests/comparer.test.ts` for engine checks and
`npm run test:e2e -- e2e/comparer.spec.ts` for browser workflows. After building,
`xvfb-run -a npm run test:comparer --prefix awe-desktop` from the repository root
checks native persistence across two isolated Electron launches.
