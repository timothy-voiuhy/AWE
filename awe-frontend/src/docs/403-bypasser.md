---
title: 403 bypasser
summary: Access-denial probe families, Docker execution, graph transforms, and differential evidence.
order: 58
---
# 403 bypasser

`awe_403_bypass` is AWE's access-denial differential scanner. It is available as
**403 bypasser** in Docker tools and as `docker:awe_403_bypass` in Transforms.
Select URL, endpoint, domain, or subdomain entities (or a preceding tool's output), select the transform, configure the request,
and run it through AWE's normal active-tool workflow. Findings enter Results
and the graph as vulnerability entities with `has_finding` relationships.
The normal container runner applies the project's selected direct/Tor route.

## Lists and tool chaining

The bypasser consumes AWE's mounted `/input/input.txt` handoff automatically.
It accepts newline-separated HTTP(S) URLs or hostnames, httpx JSONL, Katana JSONL,
and JSON arrays. It normalizes and deduplicates targets while preserving path/query
case. Bare hostnames use HTTPS unless **Scheme for bare hostnames** is set to HTTP.
Use full URLs when an upstream HTTP probe has already established the scheme.

In Transforms, choose the preceding run under **Input** to send all compatible
output entities. Every target gets its own blocked baselines, random not-found
control, repeat checks, request budget, finding identifiers, and report. A public
target is marked `not_applicable`; it does not stop the rest of the batch. Failed
targets also retain their own reports while later targets continue.

For adaptive inputs, select **403 bypasser workflow**
(`composite:probe_403_bypass`). It preserves all known URLs, probes only the
remaining bare hosts with httpx, and passes the combined URL list into the bypasser.
If all inputs already have URLs, the discovery container is skipped and its image
is not required by the selected-input preflight. The bypasser's own verification
baselines still run for every target.

| Input | Handling |
| --- | --- |
| Raw domains, subdomains, or host/IP lists | Discover HTTP URLs for hosts without known URLs. |
| Enumerate subdomains output with an httpx final stage | Reuse every URL in the subdomain's `urls` metadata, preserving HTTP/HTTPS, paths, and custom ports. |
| httpx URLs or JSONL records | Use supplied URLs directly. |
| Crawler endpoints or Katana JSONL | Use exact endpoint URLs directly. |
| Mixed raw hosts and known URLs | Reuse URLs, probe only unknown hosts, and deduplicate known host aliases. |

The direct **403 bypasser** also accepts all these list formats. Its bare-host
fallback uses the configured default scheme; choose the workflow when discovery
of unknown hosts is needed. To test discovered paths rather than
only host roots, run Katana/GoSpider first and choose its endpoint output as the
bypasser's input, or add the bypasser after that crawler in a composite transform.
The bypasser validates actual baseline statuses before attempting mutations;
an upstream 403 status is a hint, not a substitute for its own controls.

Mounted input takes precedence over the single **Denied URL** field. Outside a
handoff, use **Target URLs / hostnames** for an inline list or **Target list in
container** for a mounted file. The single URL field remains supported.

Batch defaults are 200 targets, 4096 total requests, 600 seconds overall, and 500
findings, in addition to each target's individual limits. Limits never silently
drop targets: the aggregate report records planned/processed/rejected counts and
marks an interrupted or limited batch incomplete. Logs show per-target progress
without printing target URLs or private context values.

The root `403-bypass-report.json` is a schema-2 aggregate with distinct evidence
IDs and a per-target summary. Individual schema-1 reports and JSONL evidence live
under `targets/<target-id>/`. Both aggregate and per-target files are collected as
run artifacts, including inside a composite run. Findings retain each target URL
and link to the matching source URL/host entity in the graph.

## Credentials across targets

The shared **Request context** applies only to **Origin allowed to receive the
shared request context**, which defaults to the selected single URL's origin.
Other origins are anonymous unless explicitly configured in **Per-origin request
contexts**. Custom secret header probes are also restricted to the shared context
origin. An inline/file-only run with private shared settings requires that origin
to be specified. Credentials never carry automatically to every subdomain.

```json
{
  "https://app.lab.example": {"headers": {"Authorization": "Bearer APP_SESSION"}},
  "https://api.lab.example": {"headers": {"Authorization": "Bearer API_SESSION"}}
}
```

Use exact origins, including a non-default port. Context values stay in secret
configuration and out of command lines, stored public parameters, logs, and reports.

The implementation is independent Python code inspired by the path, header,
method, and HTTP-version strategies in
[PortSwigger's 403Bypasser](https://github.com/PortSwigger/403-bypasser/blob/main/403Bypasser.py).
It does not require Burp, Jython, downloaded payload files, or third-party Python packages.

## Probe families

| Family | Checks |
| --- | --- |
| `paths` | Slash, dot-segment, semicolon, suffix, case, and per-segment token insertion variants; optional additional tokens. |
| `encodings` | Percent/double encoding, encoded letters and separators, backslashes, and encoded suffixes. Raw request targets are preserved. |
| `headers` | Loopback client-IP hints, Forwarded, forwarded host/protocol/port, Host variants, and paired forwarding hints. Connections remain pinned to the selected origin. |
| `rewrite` | X-Original-URL, X-Rewrite-URL, X-Original-URI, and X-Forwarded-Uri against both the original path and a root carrier. |
| `methods` | HEAD, OPTIONS, TRACE, and method override headers. Empty POST and POST overrides require the state-change option. |
| `protocol` | HTTP/1.0, minimal-header HTTP/1.0, and HTTP/1.0 without Host. |
| `query` | Alternate query delimiters/suffixes and a cache-buster while preserving the existing query. |

Use `all` or a comma-separated subset in **Probe families**. Scheduling interleaves
families, deduplicates equivalent probes, and counts every control/repeat request
against the same budget. Payload counts depend on the selected path and options.
Additional header probes accept a secret JSON array of up to 32 header objects,
with up to 16 headers each. Use `{path}` to substitute the selected path; the
negative control substitutes its random sibling instead. Example:

```json
[{"X-Research-Rewrite":"{path}"},{"X-Research-Trusted":"127.0.0.1"}]
```

Framing/proxy-credential mutations are rejected, and state-changing method
override values require the state-change option.

## Target and request context

Start with a denied HTTP(S) URL. Default blocked statuses are `401,403`; explicitly
include `404` or `405` when reviewing a resource that uses those responses to hide
access. A baseline outside the configured statuses produces `not_applicable`.

The optional secret request context accepts `headers`, `method`, and `body`, or
a `raw_request` field containing a captured HTTP request. Example:

```json
{"headers":{"Authorization":"Bearer RESEARCH_SESSION","Cookie":"session=RESEARCH_COOKIE"}}
```

The selected target URL always wins over a captured path, including when chaining
the transform from another selected entity. Host, connection/framing headers, and
Accept-Encoding are rebuilt by the transport. Captured absolute URLs must remain
on the selected origin. Request and response bodies are omitted from reports
for size considerations. URL paths, query parameters, and header values remain in evidence,
so treat artifacts as private if the application contains sensitive data.

An optional **Private response marker** can establish that expected private content
was returned. Use a distinctive 8–256 character string from the resource, not a
generic word such as “admin”. The report retains its hash, never the marker itself.

## Detection and evidence

The scanner first repeats the blocked baseline and requests a random sibling
not-found resource. A successful content response is then checked against a
mutated not-found control, repeated, and followed by another blocked baseline.
Login forms, reflected paths, wildcard responses, empty method responses, and
redirect status changes do not establish access. Redirects are never followed.

- `candidate`: stable content differs from denial/not-found controls, but resource identity and authorization impact need review.
- `verified_behavior`: the private marker appears in repeated mutated responses and is absent from the blocked/negative controls. Application-policy and impact review still applies.

Each finding references the seven control/probe records and a deterministic probe
identifier for replay with the original target and private context. Artifacts are
`403-bypass-report.json` and `403-bypass-evidence.jsonl`; they include statuses,
body hashes/sizes, timings, HTTP versions, header names, coverage, and stop reasons.

### Request tracing

Open **Tool runs**, select the run, then open **Requests** to inspect recorded
transport requests, including baselines, controls, repeats, and failed attempts.
Search by URL, method, status, purpose, or request ID, then expand a request to
see its request line, ordered headers, timestamp, delivery state, and response
timing. Batch reports retain target-specific request IDs; composite runs can
contain multiple selectable reports. The report can also be downloaded.

Traces preserve the escaped path and HTTP version. Query parameters, header values,
and body information are shown. Generated Host, Content-Length, and
Connection values are included. Body size and hash remain available. A send failure
is marked as delivery uncertain because some bytes may already have reached the
server. A completed send does not establish that the server processed it.

Tracing is included automatically in the existing report and JSONL evidence
artifacts. During a batch, reports become available as targets finish; use
**Refresh requests** to collect the latest files. Older reports display their
existing metadata without reconstructing missing request details. Rebuild the
403 bypasser image to capture traces in new runs.

Per-target defaults: 128 total requests, 180 seconds overall, 5 seconds per request,
0.1 seconds between requests, 1 MiB per response, and 20 findings. The form exposes
bounded overrides. A budget-limited run is explicitly incomplete. A 429/503 probe
stops the run. Transport/truncation failures remain visible and cannot verify a finding.

## Standalone and Docker

```sh
python dockerfiles/forbidden_bypass/cli.py --url https://lab.example/private --families all --output ./bypass-output
python dockerfiles/forbidden_bypass/cli.py --input-file ./discovered-urls.txt --output ./bypass-output
docker build -f dockerfiles/Dockerfile.forbidden_bypass -t awe/403-bypasser:1 dockerfiles
docker run --rm -v "$PWD/bypass-output:/output" awe/403-bypasser:1 --url https://lab.example/private
docker run --rm -v "$PWD/discovered-urls.txt:/input/input.txt:ro" -v "$PWD/bypass-output:/output" awe/403-bypasser:1 --input-file /input/input.txt
```

For credentials, markers, or sensitive URLs, pass a JSON configuration through the
`AWE_403_BYPASS_CONFIG` environment variable instead of command-line arguments.
AWE's tool/transform adapter does this automatically. Stored run parameters retain their original values for inspection.

HTTP/2/3 comparisons, ambiguous request framing, credential guessing, redirect-driven
exploration of unlisted origins, and automated exploitation after a successful bypass are
outside this tool. No result claims exhaustive access-control coverage.

## Verification

`awe-backend/tests/test_forbidden_bypass.py` covers every family against a local
HTTP fixture, protected/false-positive cases, request budgets, secret handling,
Docker execution through the production runner, parsing, and graph ingestion.
Set `AWE_TEST_DOCKER=1` to include the real Docker checks after building the image.
`awe-backend/tests/test_forbidden_bypass_batch.py` also exercises list formats,
credential isolation, batch limits, correct graph parents, and a real
adaptive discovery → bypasser composite with Results and artifact persistence,
including URL-only runs that never launch httpx and mixed runs that probe only
the remaining hosts. `test_adaptive_bypass_inputs.py` checks enumeration metadata,
custom ports, input-aware preflight, and checkpoint/resume behavior.
