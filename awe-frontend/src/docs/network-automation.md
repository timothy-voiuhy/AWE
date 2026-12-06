---
title: Network Automation
summary: How Docker tools, graph tools, normal transforms, and composite transforms fit together.
order: 10
---

# Network Automation

AWE web has two layers of automation:

- **Tools** describe something Docker can run.
- **Transforms** describe how tool output becomes graph entities and relationships.

Open **Docker** from the main navigation beside Projects, Vault, and Database to
manage shared containers, images, and custom tool definitions. These controls work
without an open project. In **Launch tool**, choose the project that will own its
output and graph results; project tool-run history remains in its workspace.

Use **Transforms** in the project navigation to run graph actions, chain tools, and manage reusable Docker tools. Switch to **Tools** to inspect registered tools. The shared three-dot menu contains custom tool creation, PoC registration, composite transforms, and run history.

## Execution and existing history

Transforms is the project automation workspace for individual graph actions and
composite transforms. The standalone Pipeline module, templates, runner, and
execution APIs have been removed. Existing `/pipeline` and `/network/transforms`
bookmarks redirect to `/transforms`; transform catalog filters are retained.

Historical scan sessions and their results remain available in **Results**. No
stored results or sessions are deleted. Session APIs now expose `source_key` and
`name`; older MongoDB `pipeline_key` and `pipeline_name` fields are read through
compatibility aliases. Historical logs remain readable through the session
`tool-runs` API. Old pipeline sessions cannot be resumed or rerun; define the
required steps as a composite transform for new work.

Dashboard active-run counts, backup checks, and desktop exit checks use the shared
transform execution system. The AI assistant no longer offers pipeline execution;
saved approvals for removed execution actions are rejected with guidance to use
Transforms. Restart AWE Desktop after upgrading to reload its backend and exit
checks.

## The Objects

### Organize the catalog

Open **Manage categories** from the Transforms three-dot menu to create, rename,
or nest categories. In **Placement**, select tools or transforms and choose their
destination. Each catalog card also offers **Move category**. Built-in tools,
custom tools, PoCs, and composite transforms can all be organized this way.

Tools and their graph transforms share a placement across projects. Composite
transform placement belongs to its project. Categories persist across restarts;
their names do not change output entity types, parsers, or execution approvals.
PoC sources initially appear under **Exploits**. Search includes the full category
path and expands matching branches.

Deleting a category moves its items into its parent (or Uncategorized), and keeps
its child categories at the deleted category's former level. Uncategorized is the
fallback and cannot be deleted. Empty categories remain available in the manager.

### Catalog objects

| Object | Created from | Purpose |
| --- | --- | --- |
| Docker tool | Docker Manager or Transforms | Runs one command in one Docker image. |
| Graph tool | Docker tool with graph contracts | Makes a Docker tool eligible for graph automation. |
| Normal transform | One graph-enabled Docker tool | Runs one tool against one selected graph entity. |
| Composite transform | Staged transform definition | Runs multiple tools and tunnels output between stages. |

## Custom Docker Tool

A custom Docker tool needs enough information for AWE to build or pull an image and run a command.

Required fields:

- `key`: stable lowercase identifier, for example `my_scanner`.
- `display_name`: human-readable name.
- `image`: Docker image tag.
- `command_template`: command that writes output into `/output`.
- `param_specs`: fields shown to the user before launch.
- `Dockerfile`: used when the image is built locally.
- `parser.py`: converts files in `/output` into typed results.

Minimal command pattern:

```text
scanner -u {url} -o /output/results.json
```

The command should write all parseable files under `/output`. The parser receives the host-side output directory and returns result objects or dictionaries.

## Graph Tool

A graph tool is a Docker tool with graph contracts.

Required graph fields:

- `input_types`: graph entity kinds the tool can accept, such as `domain`, `subdomain`, `url`, `ip`.
- `output_types`: graph entity kinds the parser produces, such as `subdomain`, `endpoint`, `tech`, `vuln`.
- `relationship_types`: relationships that connect selected input entities to output entities.
- `execution_mode`: `passive`, `safe_active`, `active`, or `high_risk`.

When a Docker tool has valid graph contracts and a parser, it appears as a **normal transform** automatically.

Example graph contract:

```json
{
  "input_types": ["domain", "subdomain"],
  "output_types": ["endpoint"],
  "relationship_types": ["has_endpoint"],
  "execution_mode": "safe_active"
}
```

## Normal Transform

A normal transform wraps one graph-enabled Docker tool.

Flow:

```text
selected graph entity -> tool parameters -> Docker tool -> parser -> graph ingest
```

Use a normal transform when:

- One tool is enough.
- The parser output should be ingested directly.
- There is no intermediate handoff between tools.

Examples:

- `httpx`: selected `domain` or `subdomain` -> live URL, port, tech data.
- `dnsx`: selected `domain` or `subdomain` -> DNS records and IPs.
- `nuclei`: selected `url` or `endpoint` -> vulnerability findings.

## Composite Transform

A composite transform is a staged tool chain.

Flow:

```text
selected graph entity
  -> stage 1 tools
  -> dedupe parsed values
  -> stage 2 tools using previous output as /input/input.txt
  -> final parser output
  -> graph ingest
```

Use a composite transform when:

- Several tools should contribute to one graph action.
- Intermediate output should not clutter the visible graph.
- A later tool should receive previous output as an input list.
- The final output should be the only result ingested.

## Multi-Tool Tunneling

For a stage with `input_source: previous`, AWE writes the deduped values from the previous stage to:

```text
/input/input.txt
```

Tools that support an input list should expose a parameter like `input_file` and use it in their command.

Example:

```text
httpx -l /input/input.txt -o /output/httpx_results.txt -status-code -title -tech-detect -silent -json
```

## Live Subdomain Enumeration

The built-in **Enumerate subdomains** transform is composite.

It is designed as:

```text
Stage 1: subfinder, assetfinder, amass, ctl
Stage 2: httpx using previous stage output
Final output: live subdomain graph entities
```

This means passive enumeration can collect broadly, but the graph receives only subdomains proven live by the probing stage. Provenance still records which tools contributed to each result.

## Choosing Where To Work

Use **Docker Manager** when you need broad Docker image and custom tool management.

Use the **Tools** catalog and the custom tool dialog on **Transforms** to make a tool graph-capable:

- defining input/output entity types,
- defining relationships,
- setting execution mode,
- creating a parser that returns graph-ready results.

Use **Transforms** when you are focused on graph behavior:

- running a normal transform,
- creating a composite transform,
- chaining several tools,
- controlling which stage output becomes visible graph data.

## Parser Guidelines

Parsers should return stable, typed records. Dictionaries are acceptable, but they need enough fields for graph ingestion.

Common fields:

| Output type | Useful fields |
| --- | --- |
| `subdomain` | `domain`, `value`, `sources`, `live` |
| `url` | `url`, `status_code`, `title`, `technologies` |
| `endpoint` | `url`, `method`, `parameters` |
| `ip` | `host`, `ip`, `value` |
| `vuln` | `name`, `template_id`, `severity`, `url` |

For deduplication, result models should expose a stable `key` when possible.

## Safety Modes

| Mode | Meaning |
| --- | --- |
| `passive` | Uses third-party or local data sources without touching the target directly. |
| `safe_active` | Sends limited target traffic such as HTTP probing. |
| `active` | Performs direct scanning, crawling, fuzzing, or enumeration. |
| `high_risk` | May be noisy, intrusive, or destructive if misconfigured. |

Active and high-risk work should require explicit user approval.
