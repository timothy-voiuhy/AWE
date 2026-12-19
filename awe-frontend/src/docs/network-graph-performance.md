---
title: Network graph performance
summary: Responsive large graph rendering, layout controls, resource limits and verification.
order: 46
---
# Large network graphs

The graph canvas stays within the viewport. Its inspector scrolls independently; a long relationship list cannot stretch the canvas or move the graph below the screen. Mobile retains a canvas above a bounded, scrollable inspector. Resize observation updates the renderer when the window, sidebar or workspace size changes.

An overview shows up to **350 matching entities** and **1,200 links between those entities**. Connecting links are retained before extra parallel links fill the budget, and explicitly highlighted path links take priority. Counts distinguish shown links from the full investigation. These are display limits: records are retained and remain available through search, type filters, focus, neighbor expansion, the inspector and investigation JSON export.

Graph construction uses small batches with a paint/input opportunity between them. An immediate grid preview requires no physics calculation. Optional layout refinement runs in a separate worker with a **five-second deadline**. **Stop layout**, dragging, panning, zooming or changing views cancels pending refinement. If refinement is unavailable or times out, the current preview remains usable. Saved analyst positions load directly, and unchanged refreshes preserve the renderer, positions and viewport.

Live refreshes update the existing canvas. Record ordering, last-seen timestamps and other metadata do not recreate it. Large overviews retain their displayed node/link window as activity reorders the inventory; selection can bring another node into that window. Real additions, removals, renamed labels and changed links are applied in place. Existing nodes, selection, pan and zoom stay put. New nodes appear in reserved rows below the existing graph; use **Fit graph** to include them in the viewport or **Auto layout** to rearrange the full view. Search and focus can fit the requested subset. Pending layout work is cancelled before it can apply obsolete positions to a refreshed graph.

Preview and refined layouts reserve space for each node and its full label box, including padding and selection borders. Native layouts use numeric proxy boxes in the worker; a bounded collision pass separates remaining overlaps after every layout and orientation change, including coincident points. Label space stays reserved when labels are hidden, so changing label visibility preserves positions. Canvas labels use a single line with ellipsis; full entity values remain available in the inspector.

**Smart zoom** checks label placement after zoom, pan, dragging, selection, hover and resize. Hovered and selected nodes take priority over ordinary labels. Labels try the bottom, top and sides; labels without room are hidden until space becomes available. Updates are coalesced to one animation frame, and unchanged labels do not receive new styles. This preserves saved or manually arranged positions. To separate overlapping nodes in an older saved layout, use **Network options → Auto layout**. **Always show** deliberately displays all labels, so manually crowding nodes together can still overlap labels in that mode.

Large overviews use inexpensive link geometry and initialize with a pixel ratio of one. Curved-link controls become available in smaller focused or filtered views. Minimap work is coalesced to at most one update per 100 ms and uses only the bounded rendered topology. Inspector relationships are paged at 100 rows; identity candidates are paged at 50. Metadata serialization is skipped when search is empty, and search text updates are deferred to keep typing responsive. Automatic graph refresh pauses during construction; large inventories otherwise poll every 15 seconds, with explicit transform completion still invalidating the graph immediately.

The underlying API still returns the investigation inventory. Very large inventories may require server-side projection or paging in future; the current limits bound visualization work rather than claiming unlimited payload capacity.

## Cursor magnifier

Open **Network options → Display & relationships** and enable **Cursor magnifier**. Choose **2×, 3×, 4× or 6×** magnification. A source rectangle follows the mouse or pen, and an offset rectangle shows that part of the graph enlarged. The lens flips near canvas edges, hides when the pointer leaves, and lets clicks, dragging, selection, panning and wheel zoom pass through. Touch gestures continue to operate the graph normally.

The lens leaves the main viewport and analyst positions unchanged. Its node labels use readable text with collision avoidance, including names hidden by smart zoom in the overview. **Hide labels** also hides node names in the lens. The toggle and magnification persist with investigation display preferences, saved views and view undo/redo; **Reset view** disables the lens.

Rendering uses a small vector canvas capped at a pixel ratio of two, with cached node/edge geometry from the bounded displayed graph. Pointer updates use animation frames at up to 30 FPS, with adaptive throttling. Style changes refresh only affected cached elements. Large overviews avoid expensive whole-graph edge-hover highlighting while the magnifier is enabled. Disabling the lens removes its event listeners and pending work. Graph queries also skip deep comparison of the entire inventory on refresh; renderer signatures still preserve an unchanged canvas.

## Verification

`tests/graph-performance.test.ts` covers edge budgets, retained connectivity, deterministic previews, numeric validation, cancellation and worker deadlines. `tests/graph-spacing.test.ts` checks label footprints, dense and coincident clusters, deterministic separation, label priorities and collision avoidance. `e2e/graph-performance.spec.ts` exercises a 919-entity/1,352-link fixture, a 10,000-entity dense fixture, timeout recovery, saved positions, drag/save/refresh stability and layout modes. Browser checks use rendered node/label bounds to detect overlaps, including long labels, orientation changes and saved positions. Timing checks disable tracing and video capture so the recorder does not introduce its own UI pauses. An optional `AWE_GRAPH_FIXTURE_FILE` points to a local graph-bundle JSON replay; no target requests are made by these tests. `AWE_GRAPH_PROFILE=1` also records a diagnostic CPU profile.

The implementation follows [Cytoscape's performance guidance](https://js.cytoscape.org/#performance) while keeping expensive layout calculations outside the renderer's thread.
