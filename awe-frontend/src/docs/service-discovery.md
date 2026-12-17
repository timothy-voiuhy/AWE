---
title: Automatic service discovery and technology providers
summary: Build service graphs from entry points, captured relationships and extensible technology outputs.
order: 50
---
# Automatic service discovery

Choose **Mark as service entry point…** from the shared Results/History/Sitemap context menu, Browser options, or Repeater tab options. Select an existing service network or create one. The browser action uses the loaded address, and Repeater uses the current structured or raw request URL; marking an entry point does not navigate or send the request.

You can also enter entry-point URLs directly when creating or editing a service network. A network can have several entry points. Paths beneath an entry point are included by default: `/account` includes `/account/profile`, but does not include `/accounting`. Scheme, hostname and port distinguish origins. Query values and fragments remain evidence, but do not define separate service membership.

The initial indexing pass reads metadata for up to 2,000 recent saved captures belonging to the project and its scope. The passive worker processes the rest with its durable cursor and adds richer source references and technology detections. Metadata indexing does not advance that cursor. Background processing must be enabled for continuous enrichment; pausing Static analysis preserves the existing graph.

## What creates a relationship

- A captured request with a full referrer links the referring endpoint to the requested endpoint.
- Initiator URL metadata can be used when a capture contains it. The proxy does not currently provide a browser initiator ID for every request.
- Captured redirect responses link the response endpoint to the declared redirect destination.
- Resource references in captured HTML and literal API references in captured JavaScript can add declared-reference nodes. Disable **Include declared resource and API references** to omit these.

The graph distinguishes observed endpoints from unobserved references and shows separate counts. A reference is not evidence that a request actually happened. Origin-only headers cannot attribute traffic to a particular application path; they do not attach arbitrary requests to a path-specific entry point. Requests without a captured relationship remain unattributed. Shared technology nodes do not join unrelated services.

Discovery does not crawl, fetch dependencies or launch tools. Referenced external hosts can appear as unobserved dependencies; their presence never expands testing authorization. Static analysis continues to process only in-scope captures. Referrer and source relationships describe browser-visible evidence, not otherwise-hidden calls between backend services.

Use graph removal/exclusion and restore controls to curate automatic membership. Excluding an endpoint prevents traversal through it. Display preferences and manual evidence remain independent for each service. A traversal is bounded to 1,500 endpoint identities, 4,000 captured relationships and the configured depth (8 by default, adjustable to 20). The graph reports partial coverage when those bounds are reached. The renderer retains its separate large-graph display limits.

## Passive technology detection

The **Technologies** category in Static analysis shows signature-based observations from saved response headers, cookies, HTML metadata and script references. The included AWE-authored pack uses a Wappalyzer-style pattern format and includes version extraction, confidence, exclusions and implied technologies. It is not the complete upstream Wappalyzer dataset. No external signature data or GPL source is bundled.

Detection is bounded by body size, capture-analysis time and per-pattern matching time. A partial result includes coverage warnings. Runtime JavaScript variables, live DOM inspection and DNS lookups are outside this passive detector. Missing a technology is not evidence that it is absent. Versions and implications remain observations requiring review.

Detected technologies attach to matching endpoints in a service graph. For entry-point networks, automatic observations are selected by the reachable endpoints, so a different application on the same host is not included solely because it shares that host. An explicit host rule still intentionally includes matching host evidence.

## Technology providers and custom tools

Open **Static analysis options → Technology providers** to inspect the passive pack, registered technology transforms and saved tool outputs. The existing custom Docker tool and transform registration workflow remains available. Register `tech` or `technology` as an output type to advertise a technology provider. Existing httpx/WhatWeb `technologies` arrays and typed technology parser results are adapted to the same observation format.

All providers use these fields:

| Field | Meaning |
| --- | --- |
| `name` | Technology or product name |
| `version` | Observed version, or an empty string |
| `url` | HTTP(S) endpoint the observation describes |
| `categories` | Optional technology categories |
| `confidence` | Provider confidence from 0 to 1 |
| `evidence` | Bounded provider evidence objects |
| `source`, `source_id` | Batch-level provider and stable run/import identifiers |

Tool registration does not run it automatically. Its existing preflight and execution approval apply. The passive analyzer runs as part of background capture processing. An integration can submit output from a tool that has already run without executing anything through AWE:

```http
POST /api/v1/projects/{project_id}/static-analysis/technology-outputs
Content-Type: application/json

{
  "source": "my-inventory-parser",
  "source_id": "import-001",
  "observations": [
    {
      "name": "nginx",
      "version": "1.24.0",
      "url": "https://portal.example.test/account",
      "categories": ["Web servers"],
      "confidence": 0.9,
      "evidence": [{"field": "response.headers.server", "value": "nginx/1.24.0"}]
    }
  ]
}
```

Use the normal authenticated session. Batches accept up to 1,000 observations and 10 MiB; retained provider output is bounded to 10,000 records per project. Stable source/run/technology/version/endpoint values make retries idempotent. Tool output is retained separately from the background-analysis cursor.

Custom Python parsers can register the `technology` result category and return the shared model:

```python
from containers.results.models import TechnologyResult

def parse(output_dir):
    # Read this tool's saved output and convert its findings.
    return [TechnologyResult(
        name="nginx",
        version="1.24.0",
        url="https://portal.example.test/account",
        categories=["Web servers"],
        confidence=0.9,
    )]
```

Declare `output_types: ["technology"]` in the custom tool metadata. The resulting records appear in **Results → Technologies** and can feed service graphs. Their deduplication key includes the endpoint, product and version. Existing parsers using the architecture-result category remain compatible; they can return an `OSINTResult` such as:

```python
OSINTResult(
    result_type="technology",
    value="nginx",
    related_host="portal.example.test",
    metadata={
        "input": "https://portal.example.test/account",
        "version": "1.24.0",
        "confidence": 0.9,
        "categories": ["Web servers"],
    },
)
```

The graph groups a technology by origin, normalized name and version, combining provider provenance without treating confidence values as independently verified probabilities. Different reported versions remain distinct. Source-linked capture evidence and user exclusions are preserved.

## MCP and portability

The Network MCP module exposes entry-point marking. The Static analysis module exposes provider discovery, paginated tool outputs and bounded ingestion. These use normal project grants and read/write permissions; output ingestion does not require tool-execution permission.

Service definitions and exported graph snapshots retain entry-point settings. Project backups include saved relationship facts and provider outputs in the analysis database. Capture references are remapped on import, and imported analysis remains paused until resumed. A portable service JSON document is a graph snapshot and definition; it does not contain the project's complete capture index.
