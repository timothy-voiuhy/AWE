---
title: Collaborator
summary: Import, correlate and review provider interaction evidence.
order: 46
---
# Collaborator

Open **Collaborator** in a project. The inbox stores existing out-of-band observations supplied by an analyst or authenticated adapter. It includes DNS, HTTP, HTTPS, SMTP, TLS and other event categories. An imported interaction is provider-reported evidence and requires contextual review; it does not establish a vulnerability by itself.

This implementation is an interaction inbox. It does not include a public DNS/HTTP/SMTP receiver, remote provider polling, callback-address generation, payload insertion, or automated probing. Provider registration stores a name and description, without running a tool or contacting a remote service.

## Workflow

1. Use **Collaborator options → Register provider** for a custom source, or use **Manual imports**.
2. Choose **Register reference**. Enter the provider's existing external reference exactly, a label, and optional source endpoint, captured request, service network and notes. The same reference can exist under different providers.
3. Choose **Import interactions** and select a provider. Paste a normalized event batch or open a JSON file. An authenticated adapter can submit the same document through API/MCP.
4. Select an interaction to inspect original evidence, timestamps, provider attribution and source links. Save review notes, explicitly assign/unassign a reference, or **Save to evidence**.

History, Sitemap and Results context menus offer **Link Collaborator reference…**, which opens registration with the source prefilled. Browser and Repeater options offer the same action using the current loaded URL or request draft, without sending a request.

The protocol categories remain stationary while the result table and inspector scroll separately. Paging, selection and scroll position survive navigation. Arriving imports do not switch the selected interaction or overwrite unsaved review notes. A concurrent edit produces a revision conflict; use the reload control after preserving your draft.

The orange nav indicator uses the existing activity acknowledgement system. The initial successful status read establishes a baseline, so reopening AWE does not mark old imports as new. Later imports notify while the page is closed; opening the page acknowledges them. Review changes and duplicate imports do not generate activity.

## Adapter contract

Read `GET /api/v1/projects/{project_id}/collaborator/capabilities` for the event schema. Register a provider through `POST .../collaborator/providers`, then submit this format to `POST .../collaborator/providers/{provider_id}/interactions`:

```json
{
  "format": "awe-collaborator-events",
  "version": 1,
  "events": [
    {
      "external_id": "provider-event-001",
      "external_reference": "existing-reference-001",
      "protocol": "dns",
      "occurred_at": "2026-12-18T10:00:00Z",
      "remote_address": "192.0.2.20",
      "summary": "Imported DNS observation",
      "request": "Original query evidence",
      "response": "Original response evidence",
      "details": {"source_file": "provider-export.json"}
    }
  ]
}
```

Adapters normalize their own exports into this contract. No vendor-specific encrypted session credentials or provider code is loaded by AWE. Provider/event IDs are case-sensitive and stable: retrying identical data is a no-op. Reusing an external ID with different data rejects the **whole batch**, including earlier new rows in that batch. Disabled providers reject new imports while retaining their history.

Required event fields are `external_id`, `protocol` and timezone-aware `occurred_at`. Optional external references match exactly inside the selected provider. There is no hostname, substring, IP or time-based inference. A later reference registration links existing matching unassigned events. An explicit analyst assignment or unlink is retained. Provider names at import time are kept with the event, even if renamed later. Original request/response whitespace is preserved and displayed as text.

Limits: 200 events and 4 MiB of encoded JSON per batch; 64 KiB per event; 32,768 request characters; 16,384 response characters; 100 providers; 1,000 references; 10,000 interactions and 64 MiB of normalized event JSON per project. The byte counter accounts for imported event JSON; review and indexing metadata add filesystem overhead. Exceeding capacity rejects the entire batch and does not silently evict evidence.

## Attribution, scope and evidence

Source endpoints are stored as entered, including their query strings. Only HTTP(S) URLs without credentials are accepted. Captured-request links must identify an explicitly project-owned capture. Service links must identify a service network in the same project. These are analyst-supplied associations and do not expand project testing scope or add inferred graph nodes.

Evidence promotion copies the event, its current review, provider identity and reference source links into project Evidence. Repeating the action refreshes the same evidence record. Deleting an inbox event or pruning imports retains previously saved Evidence.

## Retention, export and backups

The default retention period is 90 days, configurable from 1–3,650 days. Eligibility is based on **receipt/import time**, so an old observation imported today is retained for the full period. There is no automatic deletion. **Retention settings → Prune expired imports** explicitly removes eligible records after confirmation. Individual deletion also requires confirmation and a current revision. References and providers remain available.

**Export current page** downloads the current filters/page, up to 50 interactions, including original evidence, provider metadata, reference links and review notes. The API supports up to 200 per page. This review export has format `awe-collaborator-export`; it is not an ingestion batch. Use a project backup for a complete, restorable inbox. The SQLite backup is consistent during imports; restoring a project remaps included capture IDs and clears unavailable capture links while retaining raw observations and review notes.

## API and MCP

All routes live under `/api/v1/projects/{project_id}/collaborator`. Standard AWE session/CSRF protection applies. Custom adapters can use the existing project-scoped MCP token flow instead of storing browser session cookies.

- Read: capabilities, status, providers, correlations, paged interactions, individual interaction, and filtered export.
- Write: provider registration/settings, reference registration/source links, batch ingestion, review and evidence promotion.
- Admin: individual event deletion and expired-record pruning.

The `collaborator` MCP module advertises generated typed tools and a workflow skill. For example, `awe.collaborator.import_interactions` accepts `path: {project_id, provider_id}` and `body` containing the event batch. `awe.collaborator.interactions` accepts filters under `query`. An integration needs access to the selected project and module; importing data requires `write`, without an execution grant.
