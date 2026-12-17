# Collection selections and actions

Results, HTTP History and Sitemap use `features/selection`. Pages adapt their records into `SelectionItem` objects, pass them to `useCollectionSelection`, and render its toolbar, checkboxes, triggers and row handlers. Tool-specific imports and menus do not belong in collection pages.

Selections belong to a project, surface and filter scope. Click selects one item, Ctrl/Cmd-click toggles, Shift-click selects a range, and checkboxes toggle items. Ctrl/Cmd+A selects the listed collection; Escape clears it. Right-clicking a selected item preserves the batch; right-clicking another item selects that item. Shift+F10 opens its menu. Space toggles a focused table row. Filter changes and deleted rows clear/prune selection. Sitemap collection selection is independent of the inspected request; “Select listed” includes endpoints in collapsed branches of the filtered tree. The maximum selection is 1,000 items; selecting more shows a message without truncation.

Menus snapshot the selection. Navigation, removed targets or changed target metadata invalidate an open menu. Existing menus provide browser opening, request handoff, clipboard, evidence, review and removal actions according to the selected records. Bulk writes run with at most four requests in flight and report partial failures.

## Register a Docker tool action

Declare `selection_actions` in the tool's existing `source_metadata`:

```python
source_metadata={
    'selection_actions': [{
        'id': 'check-access',
        'label': 'Check access…',
        'transform_id': 'composite:my_access_workflow',
        'kinds': ['url', 'endpoint', 'domain', 'subdomain', 'ip'],
        'multiple': True,
        'featured': False,
    }],
}
```

The shared provider reads the tool catalog and subscribes these actions automatically. IDs are namespaced by tool. `featured` places an action directly in the main menu; all tool actions appear under the searchable **Run tool…** view. Prefer a small number of featured actions. `multiple` defaults to false. Unsupported kinds or cardinality disable an action with an explanatory tooltip; mixed selections are never partially executed. Remove a catalog registration to unsubscribe it.

The generic dialog uses the transform's parameter schema, shows the unique target list, checks images/parsers, exposes the existing image build/pull controls, requests active-execution approval, starts the transform, and provides status, cancellation and a link to the run workspace. Routing fields (`url`, `host`, `domain`, `endpoint`, `targets`, `input_file`) come from the selection rather than editable single-target fields. Tools must support the existing transform seed/list handoff contract for batch input. Specialized actions can instead subscribe with custom execution logic.

## Register an application action

```ts
import { selectionActions } from '../selection/registry'
import { selectionTargets } from '../selection/model'

const unsubscribe = selectionActions.register({
  id: 'my-extension:copy-hosts',
  label: 'Copy hostnames',
  group: 'copy',
  kinds: ['url'],
  multiple: true,
  available: context => context.items.length <= 100 || 'Select up to 100 items',
  execute: async context => {
    const hosts = selectionTargets(context, ['url']).map(target => new URL(target.value).hostname)
    await navigator.clipboard.writeText([...new Set(hosts)].join('\n'))
  },
})
// Call unsubscribe() when the feature/extension unloads.
```

`surfaces` can limit registration to particular collections. `available` returns true, false (hidden), or a disabled reason. Actions are ordered by group then `order` then ID. Group order is open, send, copy, tools, review, danger. Execution rechecks eligibility and registration ownership; predicate failures disable only that action. Duplicate IDs fail explicitly. This is a trusted application extension interface, not a sandbox for arbitrary third-party JavaScript.

## Target execution contract

`POST /projects/{project_id}/selection/preflight` takes `{transform_id, targets}`. `POST /projects/{project_id}/selection/transforms` also accepts `parameters`, `approved`, and optional `investigation_id`. Both use the same target validation and input-aware preflight. Each target has `kind`, `value`, `surface`, `source_id`. Source references record provenance; they do not grant authority to modify source records.

Target kinds are checked against the transform's declared inputs. HTTP URLs reject embedded credentials and preserve scheme, port, path and query case. Host targets reject paths, credentials and command-like values. Other typed values use the transform contract. The whole request is rejected if any target is incompatible. Limits are 1,000 submitted targets, 8,192 characters per value and 16,384 per source reference. Normalized duplicates merge their provenance. Selection inputs are atomically upserted into the project’s “Selection actions” investigation, preserving analyst edits, then passed through the standard transform runner and its Results/graph/evidence ingestion. Explicit investigations must belong to the project. Store instances share a per-project process lock, consistent with the current single-process local JSON investigation store.

Items preserve their semantic kind: a subdomain remains a subdomain even when URLs are known. `selectionTargets(context, acceptedKinds)` projects the compatible input for the action: URL-capable tools receive known URLs; hostname-only tools receive the original host. Eligibility uses the same projection.

Adapters keep known `data.urls` (including HTTP and HTTPS/custom ports). Bare hosts remain bare for tools; the 403 workflow probes only hosts without known URLs. Selection snapshots never include captured request headers, cookies or bodies. “Send to Repeater/Intruder” fetches the selected request detail when invoked. Tool request context starts empty and can be configured explicitly in the launch dialog.

Results opens Live HTTP Hosts by default, including when that category is empty.
