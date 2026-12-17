---
title: Service networks
summary: Separate service graphs with manual membership, saved evidence and analysis inputs.
order: 48
---
# Service networks

Open **Network → Service networks** to create separate graphs for identity, billing, customer APIs or other services within a project. A host or technology may appear in several services. The original project overview remains available in the graph's investigation selector.

For automatic construction, use **Mark as service entry point…** from Browser options, Repeater tab options or a Results/History/Sitemap selection menu. The graph then follows saved request relationships and can include passive technology observations and tool-provider outputs. Entry-point URLs can also be entered in the network editor. See [Automatic service discovery and technology providers](?doc=service-discovery) for attribution, limits and the extensible output contract.

## Create and populate a service

Choose **New service network**, enter a name and add one host per line. Inputs accept hostnames, IP addresses, HTTP(S) URLs and explicit wildcard suffixes. A URL contributes its hostname, so `https://login.example.test/oauth` includes that host rather than just `/oauth`. `*.identity.example.test` matches subdomains; add `identity.example.test` separately to include the apex. Exact hosts appear even before discovery has produced records for them.

Membership settings control how existing evidence appears:

- **Follow project discoveries** includes matching saved project inventory whenever the graph loads. This reads existing evidence and does not start discovery.
- **Include related ports, endpoints and technologies** follows evidence relationships for the selected service assets. Shared technologies do not pull unrelated services into the graph.
- **Include matching passive-analysis observations** reads existing observations for matching hosts, preserving their capture references. Dismissed observations are omitted. The analysis module's own scope and processing settings still apply.

With discovery following disabled, the graph uses its explicit hosts, saved records and optional matching analysis observations. Disabling related evidence limits automatic expansion; records explicitly saved to the service remain available.

From **Results**, **History** or **Sitemap**, select records and choose **Add to service network…** in the shared action menu. Choose an existing network or create one in the picker. From any graph, select nodes and use **Network options → Add selected to service network…** to copy their evidence and connections.

The graph's existing manual node and relationship controls work within each service. **Remove selected from this service** records an exclusion so discovery does not immediately add it back. **Restore excluded service items** clears those exclusions. These actions do not remove evidence from other graphs or from the project inventory.

## Analysis and tool outputs

Selection tool dialogs include a **Destination network** selector. Choose the service that should receive the output. Transform availability, approval and execution behavior remain controlled by the existing tool workflow.

Integrations can also submit saved analysis results directly:

```http
POST /api/v1/projects/{project_id}/service-networks/{network_id}/ingest
Content-Type: application/json

{
  "source": "inventory-analysis",
  "source_id": "identity-import-001",
  "hosts": ["login.example.test"],
  "entities": [
    {"external_id": "gateway", "kind": "component", "label": "Identity gateway"},
    {"external_id": "engine", "kind": "tech", "label": "nginx"}
  ],
  "relationships": [
    {"source_id": "$service", "target_id": "gateway", "kind": "contains"},
    {"source_id": "gateway", "target_id": "engine", "kind": "uses_tech"}
  ]
}
```

Use the normal authenticated API session. Stable `source`, `source_id` and `external_id` values make retries merge into the same records. Provenance records the source and record identifiers; subsequent input merges data without replacing analyst identity fields. Relationship endpoints can reference external IDs from the batch, existing graph IDs or `$service` for the root. Batches allow up to 1,000 entities, 5,000 relationships and 1,000 hosts, with a 10 MiB JSON limit. The Network MCP module exposes service management and ingestion under the same project grants.

## Saved state and portability

Each network keeps its own layout, node positions, display preferences, magnifier settings and saved records. Membership updates and incoming batches merge atomically; stale metadata edits report a conflict and offer a reload.

Catalog actions provide **Duplicate**, **Export**, **Import** and **Delete**. Duplicate copies the saved definition, owned records and preferences; discovery rules continue to follow the same project evidence. Export captures the current service graph in a versioned JSON document, including provenance and preferences. If an evidence source is unavailable, the graph still shows its saved records, but export asks you to retry when sources recover. Import creates a new service in the current project. Portable documents allow up to 5,000 nodes, 20,000 relationships and 10 MiB. Project backups also retain service networks.

Service membership is an organizational view. Adding a host never changes the project's authorized testing scope. Importing a network preserves evidence references, but references to captures from another project may not resolve there. Deleting a service removes its own saved graph; it leaves the other service graphs and project evidence intact.
