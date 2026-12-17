---
title: Service networks implementation plan
summary: Independent service graphs with curated membership and evidence-driven updates.
order: 47
---
# Service networks

A project overview remains the complete discovered graph. A service network is a named, independently saved graph for one application or business service, such as authentication, billing or customer APIs. Hosts and technologies may belong to several networks. Membership does not change the project's testing scope or execute tools.

## Data and membership

Extend investigation records with an explicit service-network kind, description, tags and validated membership settings. Reuse investigation-local entities, relationships and display preferences so existing graph editing, layouts, magnification and tool-result ingestion remain available. Legacy investigations keep their current behaviour.

Membership combines chosen hosts (exact names, IP addresses or explicit wildcard suffixes), selected existing entities and network-owned manual/tool records. Optional related-evidence expansion adds their ports, endpoints, technologies and findings. Expansion follows outgoing evidence links and stops at shared technology nodes and unrelated hosts; the project target never pulls the whole inventory into a service graph. Exclusions override automatic membership. Exact hosts without discoveries still appear as saved seeds.

Persist creation, metadata, membership and ingestion atomically under the project store lock. Metadata edits use revision checks. Ingestion merges into the latest record and uses stable source identifiers, preserving provenance and analyst identity fields. Deleting a network removes only its own records. Project backups continue carrying the investigation store.

## Ways to populate a network

1. Enter hosts and add graph nodes/relationships manually.
2. Add selected project graph entities, preserving evidence and their connections.
3. Subscribe an action to the existing Results, History and Sitemap selection registry.
4. Select a service network as the destination for existing transforms; outputs stay attached to it.
5. Accept bounded, typed node/relationship batches through an idempotent ingestion API for analysis integrations.
6. Export/import a portable network document containing the current graph and membership settings.

## Interface

Add a Service networks entry beneath Network. Provide a searchable catalog with create, edit, duplicate, export/import and delete controls. Open each network in the existing graph workspace through a stable investigation link. Show its name and membership controls, support adding graph selections to another service network, and keep independent layout preferences. New networks must never replace the project's default overview.

## Verification

Backend tests cover legacy compatibility, service isolation, shared technologies without cross-service expansion, wildcard/URL/IP normalisation, exact-host seeds, exclusions, evolving discovery data, manual and tool ingestion, deduplication, revision conflicts, concurrent writes, project isolation and portable documents. API tests mock evidence sources and never contact project targets. Browser tests cover multiple networks, graph switching, membership editing, selection actions, transform destinations, export/import and persistence. Re-run existing graph performance and selection regressions, TypeScript, lint and the production build.
