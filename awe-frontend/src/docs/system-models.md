# System models

Open **Models** inside a project to draw your understanding of the target: architecture, authentication, data movement, trust boundaries, attack hypotheses, and parts you still need to investigate. Models are separate from Network's observed-asset graph. A drawn service is an assessment, not an automatically discovered or verified asset.

## Working on a model

Create a blank canvas or start with System architecture, Authentication flow, Attack path, or Data flow. Use the Shapes panel for actors, services, stores, external systems, trust boundaries, and hypotheses. The canvas also supports text, connectors, freehand drawing, raster images, grouping, alignment, frames, and a reusable shape library. Double-click a shape to edit its label. Ctrl+Z and Shift+Ctrl+Z undo and redo; Fit brings the whole drawing into view.

Select a component and open Details to record confidence (assumed, observed, verified), testing status, risk, and assumptions/testing notes. Links lets you insert or attach references to project notes, evidence, captured requests, and investigation assets. Open linked record follows the reference into its AWE view. References use the current project when generating navigation links.

Use Model details in the model's three-dot menu for its title, folder, description, tags, and pin. Files supports folders, collections, search, pinned models, templates, and trash. Save as template makes a separate reusable diagram; creating from a saved template makes an independent copy. The last active model and its saved canvas viewport reopen when you return.

Review lists components and their assessment labels. Publish review to notebook creates a real notebook note containing a PNG of the current diagram, a component review table, and a link to the editable source. The labels describe the tester's judgment; publishing does not run a verification.

## Saving and recovery

Changes autosave after a short pause. Ctrl+S or Save now saves immediately. Server writes are atomic and use revision checks so one session cannot silently replace another session's work. A failed save leaves an actionable error with retry, download draft, save as new model, and reload saved options.

Recovery drafts use IndexedDB in a web browser. AWE Desktop stores drafts in the workspace's `.awe-desktop/model-drafts` directory, independently of its changing development server port. Reopening an unsaved model recovers the draft; if its base revision is stale, save a copy or reload the saved version. Reload saved explicitly discards the local draft. For a browser, keep using the same origin/profile to access IndexedDB recovery.

Version history previews prior drawings and restores a chosen snapshot while preserving the current version in history. Up to 30 prior snapshots, with a 200 MiB history budget per model, are retained. Move to trash is recoverable; open Trash and restore the diagram. There is no permanent-delete action in this release.

## Transfers and storage

The workspace three-dot menu imports AWE editable JSON (`.awe-model.json`) and Excalidraw (`.excalidraw`) scenes. A model's menu exports AWE editable JSON, native Excalidraw, PNG, or SVG. AWE JSON preserves model metadata and AWE annotations; PNG/SVG are presentation exports. Draw.io XML is not a supported import format.

Project export/import includes `.awe-models`, embedded images, shape libraries, history, and trash, and remaps project/capture references with the rest of the archive. Desktop recovery drafts are local workspace state and are not part of project exports. Current documents are stored under each project in `.awe-models/diagrams/<id>.json`; titles/folders are metadata, not filesystem paths.

Limits: 200 models including trash, 100 MiB for current project model documents, 10 MiB per scene, 10,000 drawing elements, 100 embedded images, and 5 MiB per image. Images must be embedded PNG, JPEG, GIF, or WebP. Embedded websites/iframes and remote image URLs are not supported. Models are saved project documents; live multi-user cursor collaboration is outside this release.

## Implementation and validation

The canvas uses the [Excalidraw React SDK](https://plus.excalidraw.com/docs/sdk/excalidraw/installation). Fonts are copied from the installed package by Vite and served locally, so drawing and image export do not depend on a hosted editor or font CDN. The web/server application remains available; desktop adds filesystem-backed recovery through its authenticated IPC bridge.

Run backend model tests with `PYTHONPATH=awe-backend:src awe-backend/.venv/bin/pytest awe-backend/tests/test_models.py`. Project portability has a real MongoDB backup test in `test_backups.py`. The frontend browser suite `e2e/models.spec.ts` runs with `E2E_MODELS_REAL=1` against an isolated backend with authentication disabled and its frontend proxy configured; it creates only fixture projects. Desktop recovery tests run with `npm --prefix awe-desktop test`. No packaging is needed for development.
