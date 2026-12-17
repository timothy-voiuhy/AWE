---
title: Web Research Lab proposal
summary: Proposed capture, JavaScript-analysis and browser-diagnostics workspace.
order: 49
---
# Web Research Lab

Status: research and proposed architecture. The primary workflow is awaiting clarification; this document does not describe a shipped module.

## Research basis

Reviewed on 2026-12-16:

- [web-re-toolkit](https://github.com/proofofbots/web-re-toolkit): useful organizational ideas include immutable captures, research manifests, script inspection, version comparisons and reproducible artifacts. Its anti-bot solvers are outside this proposal. The repository declares an MIT license; attribution would be required if source code were incorporated. No source has been incorporated.
- [Anti-detect browser tools technical comparison](https://github.com/pim97/anti-detect-browser-tools-tech-comparison): useful ideas include comparing browser architectures and documenting the evidence behind individual claims. Its authors distinguish source verification from vendor/community reports and explicitly state that no independent head-to-head anti-bot benchmark was run. It is a research reference, not a browser driver or a benchmark result to import as established fact.

The combined proposal is a project-local research workspace with its own navigation entry. It organizes artifacts, explains captured client code and compares real browser capabilities. It does not introduce challenge solving, protection bypass, fingerprint spoofing or automation concealment.

## User workflows

1. Create several named research cases within a project, with descriptions, tags and analyst notes.
2. Add an existing captured script or HTTP exchange from History/Sitemap, paste source, or upload a bounded file. Preserve the original bytes and their provenance. Importing a URL from a capture never fetches the URL again.
3. Inspect JavaScript through a source viewer, searchable syntax inventory, string/import references, browser API references and existing endpoint/parameter analysis. Report parse errors and incomplete coverage beside results. Captured code is not executed.
4. Compare two artifacts or browser snapshots. Show raw differences separately from differences under explicit normalization. Never label a formatting change as proof of runtime equivalence.
5. Collect a diagnostic snapshot from an existing, selected AWE browser session using a fixed collector: browser/provider version, language, time zone, viewport and supported browser features. Record collection time and context. Provide the same schema for desktop and managed-browser sessions. Collection observes actual values and does not modify them.
6. Annotate specific artifact locations, pin useful comparisons and promote a research result to existing project evidence or a chosen service network.
7. Export/import a portable research case, retaining original artifacts, analysis version, hashes, notes and provenance. Retain cases in project backups. Expose the same functionality through typed API/MCP operations.

## Existing AWE integration

- Reuse the JavaScript tree-sitter dependencies and bounded static-analysis logic in `awe_backend/static_analysis/javascript.py`; keep interactive research jobs separate from the background capture cursor and triage state.
- Reuse the source editor and existing Decoder/Comparer workflows. Provide explicit handoffs with artifact references instead of duplicating their transformation engines.
- Subscribe a research action to the shared selection registry for History/Sitemap. Validate capture ownership on the backend and preserve source IDs, timestamps, truncation flags and content encoding.
- Extend the existing typed browser-agent bridge with a fixed diagnostic command. Use the same visible AWE session, project ownership checks and routing context. Do not expose arbitrary JavaScript evaluation or arbitrary CDP methods as a new module capability.
- Use the evidence store and service-network ingestion contract for explicit analyst promotion. Research records remain independent of service membership and project testing scope.
- Add a `web-research` MCP module with project grants and read/write/admin separation. Include portable skill instructions, bounded responses and revision conflict behavior.

## Proposed persistence and contracts

Use project-local transactional storage for case metadata, artifacts, annotations, saved comparisons and analysis records. Store immutable source artifacts by SHA-256, with bounded content reads. Metadata lists must not include full source bodies.

Core records:

- **Case:** ID, project ID, name, description, tags, revision, creation/update times.
- **Artifact:** ID, case ID, kind, display name, immutable content hash, byte length, encoding, capture/import provenance, source URL when applicable and truncation/coverage metadata.
- **Analysis:** artifact hash, engine/version, status, bounded results, warnings, elapsed time and completion time. Cache only against matching source hash and engine/options.
- **Annotation:** artifact ID/hash, original source location, text, revision and timestamps.
- **Browser snapshot:** case/artifact linkage, provider and browser version, measured fields, context/URL, collection time and evidence classification.
- **Comparison:** two immutable artifact references, explicit comparison options, bounded diff and a clear completeness indicator.

Case metadata edits and annotation updates require an expected revision. Artifact addition and analysis scheduling are idempotent against stable source identifiers. Concurrent additions must merge without replacing notes. Deletion affects only the selected research case and its unreferenced artifacts.

Initial proposed limits: 2 MiB per source artifact, paginated metadata/results, bounded diff output and a separate archive limit. Confirm exact limits against existing capture and backup behavior during implementation. Parsing and expensive comparisons need cancellation, a worker/process budget and an explicit partial result on budget exhaustion. Large source files must not freeze the UI.

Proposed route families under `/api/v1/projects/{project_id}/web-research`:

- `/cases`: list, create, read, revise, duplicate and delete cases.
- `/cases/{case_id}/artifacts`: add source/upload, import a saved capture, list metadata and retrieve bounded original content.
- `/cases/{case_id}/analysis`: start/read/cancel bounded analysis and inspect paginated findings.
- `/cases/{case_id}/comparisons`: create and inspect explicit artifact comparisons.
- `/cases/{case_id}/browser-snapshots`: record fixed diagnostics for an owned AWE browser session.
- `/cases/{case_id}/annotations`: create and revise source-linked analyst notes.
- `/cases/{case_id}/evidence` and `/service-network`: explicit promotion into existing AWE records.
- `/cases/{case_id}/export` and `/import`: versioned portable documents.

## Interface

Use a searchable case list and a case workspace with artifacts, analysis, comparisons, diagnostics and notes. Keep artifact selection and controls fixed while source/results scroll independently. Restore selection, pagination and scroll positions using the navigation-state infrastructure. Keep source viewers lazy and render long inventories with pagination or virtualization.

Each result must distinguish directly measured values, static inference, analyst claims and third-party reports. External tool information needs a source URL and verification date; unsupported compatibility or bypass success rates are not research evidence.

## Verification and delivery order

1. Case/artifact storage, ownership, revisions, immutable hashes and bounded imports, with API tests for conflicts and cross-project rejection.
2. Offline JavaScript inspection and comparisons, tested on local benign fixtures, malformed input, Unicode offsets, large inputs and resource budgets. Assert no captured source execution or outbound requests.
3. Fixed browser diagnostics for desktop and managed sessions, tested against a local fixture page, including unsupported fields and closed-session errors.
4. Case workspace and shared selection actions, with browser tests for independent scrolling, reload persistence and importing existing captures without refetching targets.
5. Evidence/service-network promotion, MCP permission tests, portable round trips and backup integration.
6. TypeScript, lint, production build and relevant UI regressions. Record what was actually measured separately from third-party documentation.
