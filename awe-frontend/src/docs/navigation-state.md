# Navigation state

`features/navigation` restores scroll position when routes unmount and mount again. It does not keep hidden pages, network polling or browser views alive. State is held in memory with a bounded `sessionStorage` fallback, isolated by signed-in user, project and view. It survives navigation and refresh within a browser tab. Storage failures fall back to memory.

`RouteContent` captures nested scroll roots automatically, including tables, lists and trees. It restores both axes after asynchronous content arrives and follows subsequent layout changes while restoration is pending. User scrolling takes priority. Positions are clamped when an explicitly ready dataset becomes shorter. Explicit Sitemap reveal links retain priority over saved positions. Dialogs, code editors and canvases retain their own interaction behavior.

Use `data-view-scroll` for a stable identity when a scroll container is reused for different datasets:

```tsx
<div
  data-view-scroll={JSON.stringify(['records', projectId, category, search, page])}
  data-view-ready={records.isSuccess}
>
  <table>...</table>
</div>
```

New filter/page identities start at the top; revisiting an identity restores its own position. Containers without annotations use a structural selector. Annotations are preferable when markup or sibling ordering changes. `data-view-scroll="ignore"` opts out, for example for a live log that intentionally follows new output. Tool-run history uses one shared scroll identity across individual run URLs.

For filters, tabs, pagination and inspected record IDs, use `useNavigationState`:

```ts
const [selectedId, setSelectedId] = useNavigationState(
  JSON.stringify(['records', projectId, 'selected']),
  '',
)
```

This hook reads a changed key immediately, so switching projects cannot briefly expose or overwrite the previous project's selection. Functional setters work, and saves happen before navigation can unmount the caller. Save IDs and view settings rather than request/response objects. Temporary dialogs and execution approval remain transient.

The shared collection selection hook persists selected IDs and the Shift-selection anchor. Pass its `ready` argument when records are asynchronous:

```ts
useCollectionSelection(projectId, 'records', items, filterScope, query.isSuccess)
```

While data is pending, saved selection is retained. Once the dataset is ready, removed or hidden IDs are pruned; explicit filter changes clear batch selection as before. Pages with scope-dependent filters should also wait for the scope/project queries. Results starts on Live HTTP Hosts on a fresh view and remembers a subsequently chosen category when the user returns.

## Discovery indicators

Static analysis, WebSockets and SSE use a shared, pulsing orange dot at the top-left of their navigation items. The indicators poll project-scoped, read-only data while other pages are open; traffic checks request only one connection, not frames or event bodies. Opening the associated page acknowledges the discovery and clears its dot. A new static observation or a new captured WebSocket/SSE connection lights the corresponding dot again. Existing connections and recurring occurrences of known observations do not keep re-alerting. Visiting one feature does not acknowledge the others.

Acknowledgments are stored separately in bounded `localStorage`, scoped to the signed-in user, project and feature. They survive app restarts and synchronize across browser tabs. With no saved marker, the first successful response establishes a quiet baseline, including when it contains existing traffic or observations. Later discoveries light the dot; new activity since a saved acknowledgment can also light it after restarting. Pending or failed requests never establish a baseline, and unavailable status hides the indicator. Storage failures fall back to memory. Reduced-motion preferences retain a steady orange dot. Add a new `NavActivityKind` and activity source in `NavActivityIndicator.tsx`, then set the navigation item's `activity` field to subscribe another feature.
