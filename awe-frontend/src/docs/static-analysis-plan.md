# Static analysis implementation plan

Build a passive, project-scoped analysis service over already-captured HTTP messages. The module makes no target requests, executes no downloaded scripts, and performs no callback verification.

1. Background processing: durable SQLite state per project, incremental capture-ID cursor, bounded analysis budgets and a single fair, throttled worker. Support pause/resume, re-analysis, restart recovery, bounded retention, errors and coverage counters. Re-evaluate saved scope before processing and reset the scan generation when scope/rules change. Keep the proxy capture path independent of analysis.
2. Rule registry: versioned, independent detectors for contextual reflections, URL-taking request inputs, JavaScript endpoints/parameters and local source-to-sink leads, HTML/API discovery, exposed credentials, source-map/debug references and disclosure/configuration observations. Use tree-sitter for JavaScript syntax and retain explicit analysis limitations. Treat candidates as observations with confidence, not verified exploits.
3. Evidence: bounded original-value snippets and exact message locations, stable deduplication, capture references, occurrence counts, analyst review/dismissal and notes. Preserve analyst decisions through reprocessing. Keep captured values visible in findings and exports. Never persist full request/response bodies in this module.
4. API and UI: dedicated Static analysis navigation entry; persistent category/filter/selection/scroll state; live status and coverage, pause/resume/reprocess/settings controls, paginated searchable results, expandable evidence, capture/Sitemap links, manual promotion to evidence and safe JSON export. Re-check scope and project ownership on reads and writes.
5. Validation: controlled captures for rule positives/negatives, malformed/minified JavaScript, encoding and limits, no-network guarantees, scope exclusions/isolation, checkpoint recovery, deduplication and analyst state, real Mongo-backed integration if available, API/auth and browser workflows.

Research references:
- ZAP passive queue controls: https://www.zaproxy.org/docs/desktop/addons/passive-scanner/options/scanner/
- Burp passive/static JavaScript phases and confidence limits: https://portswigger.net/burp/documentation/scanner/auditing
- LinkFinder endpoint/parameter extraction: https://github.com/GerbenJavado/LinkFinder
- Tree-sitter JavaScript/JSX grammar: https://github.com/tree-sitter/tree-sitter-javascript

Use built-in rules and the maintained parser rather than running network-capable scanners on captured traffic. Rule registration is an extension point for future local analyzers.
