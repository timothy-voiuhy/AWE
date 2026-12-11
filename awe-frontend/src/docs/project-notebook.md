---
title: Project notebook
summary: Organize project research in linked Markdown notes, with autosave, templates, and recoverable history.
order: 45
---
# Project notebook

Open **Overview → Notes** in a project. Each project has its own notebook, independent
of the global Vault. Existing `notes.md` content becomes a **Project notes** document
on first access. Its original file remains untouched as a migration copy.

## Writing and organization

Create multiple notes and nested folders from the file explorer or the three-dot
menus. Drag a note onto a folder to move it, or use **Rename or move**. Folder
renames move their notes and update known links. Folder deletion moves its notes
to Trash; restoring a conflicting filename requires choosing another name.

Notes open in tabs. The notebook remembers open tabs, the active note, expanded
folders, view mode, and the details panel. Pin notes for quick access, use tags
such as `research` or `finding/auth`, and add aliases for alternate link names.
Properties support text, numbers, checkboxes, dates, and simple lists.

The Markdown editor includes syntax highlighting, undo/redo, formatting commands,
find/replace, lists, code blocks, and `[[` link completion. Choose **Edit**, **Read**,
or **Split**. Task checkboxes are interactive in the preview. The outline navigates
to headings in either the source or rendered note. Raw HTML is not executed.

- `Ctrl/Cmd+O`: quick switcher; type and press Enter to open a note.
- `Ctrl/Cmd+P`: notebook commands.
- `Ctrl/Cmd+Shift+F`: notebook search.
- `Ctrl/Cmd+S`: save now.
- `Ctrl/Cmd+B` and `Ctrl/Cmd+I`: bold and italic in the editor.
- `Ctrl/Cmd+F`: find inside the Markdown editor.

## Links and discovery

Use `[[Note title]]`, `[[Folder/Note title]]`, `[[Alias]]`, and
`[[Folder/Note#Heading|Display text]]`. Markdown links such as
`[Related note](../Research/Scope.md)` work too. Missing links open a prefilled new
note dialog. Code examples remain literal, including unfinished fenced blocks.

The details panel shows incoming backlinks and outgoing links. Renaming or moving
a note rewrites recognized references while preserving display labels and heading
anchors. Duplicate titles should use folder-qualified links. Embedded wikilinks
show a linked-note excerpt with an action to open the complete note.

**Graph** displays note connections with pan, zoom, fit, and click-to-open. It uses
the current collection/search and displays at most 250 matching notes. Its note
list provides a keyboard-accessible alternative to the canvas.

Search matches names, paths, content, tags, and properties. It supports quoted
phrases, multiple terms (AND), exclusions such as `-draft`, and these operators:

| Example | Meaning |
| --- | --- |
| `tag:research` | Match a tag |
| `path:"Research/Web"` | Match a note path |
| `file:session` | Match a filename |
| `content:"cookie scope"` | Match note content |

This is a defined search subset; Obsidian regex, OR groups, and property-query
expressions are extension points.

## Templates, attachments, and transfers

Create a note from a blank, finding, checklist, meeting, or daily-log template.
**Save as template** makes a reusable copy. Templates can live in any folder;
the explicit template flag determines which notes appear in the template picker.
`{{title}}`, `{{date}}`, `{{time}}`, and `{{project}}` expand in template content and
text properties. Today's note is idempotent and uses a `Daily/YYYY-MM-DD.md` path
based on the client's local date.

Attach files using the editor action, paste, or drag and drop. Images render in
preview; other files get download links. Moving a note or creating one from a
template adjusts recognized relative attachment paths.

Choose **Notebook options → Manage attachments** to review and permanently delete
an attachment. AWE lists referencing notes, including notes in Trash, and checks
that the file has not changed since its details were loaded. Remove the links
first, or explicitly allow deletion while references remain. Deletion leaves
note content and revision history unchanged; those links will stop working.
The file and its index entry are removed together, with recovery for interrupted
writes. MCP exposes `awe.notebook.attachment_metadata` for review and
`awe.notebook.delete_attachment` with the file revision; deletion requires `admin`.

Import UTF-8 Markdown files, including YAML or JSON frontmatter, or import `.json` documents. Imports create
new notes at the notebook root and avoid overwriting names; move them afterward
as needed. Export one Markdown note or the complete notebook ZIP. The ZIP contains
active notes, templates, folders, and their attachments, excluding Trash and
revision history. Use a full **project export** to transfer the complete notebook,
including Trash and history. Database backups contain MongoDB data and do not
replace filesystem project backups.

## Swagger, OpenAPI, and JSON

Paste a valid JSON object or array into the note editor. AWE formats it with two-space
indentation and inserts a fenced `json` code block. Pasting inside an existing code
block keeps that block instead of nesting another fence. JSON code blocks have
syntax highlighting in the source editor.

For JSON already in a note, select the JSON text or place the cursor inside its
code block, then choose **Format JSON** in the editor toolbar. If you select a JSON
attachment link, this action opens the attached document in a formatted viewer.
With one linked JSON document, it also works with the cursor elsewhere in the note.
When several documents are linked, select the intended link. Invalid JSON shows a
message and stays unchanged. Formatting preserves numeric literals (including IDs
larger than JavaScript's safe integer range), string escapes, and duplicate keys.

Use **Notebook options → Import Markdown or JSON** to import a Swagger/OpenAPI
`.json` file directly. Small documents become formatted code blocks. If formatted
JSON would exceed the note's size limit, paste/import saves a JSON attachment and
inserts a link instead. JSON imports and attachments support up to 20 MiB, including
the formatted output. The original clipboard/file remains available if the upload
fails; wait for the attachment link and the note's **Saved** status before leaving.

Open a JSON attachment's link in the note preview, or use Format JSON on its link,
to open a named tab alongside your notes. You can keep multiple JSON documents open
and navigate to other AWE pages without closing them. Returning to Notes restores
the selected tab and its reading position. Opening the same attachment again
selects its existing tab. The viewer
has syntax highlighting, folding, find (`Ctrl/Cmd+F`), a **Pretty print JSON** action,
and **Download JSON**. Choose **Edit JSON** to modify the document, then **Save JSON**
(or `Ctrl/Cmd+S`) to persist changes to the same attachment. All its note links keep
working. **Cancel editing** discards the draft after confirmation. Read-only
formatting affects only the display; formatting while editing becomes part of the
changes you can save.

JSON edits require an explicit save. Invalid JSON and files over 20 MiB are rejected
without replacing the saved document. Concurrent changes are rejected too; use
**Download draft** to keep your edits, or **Reload saved** to discard them and read
the latest version. Browser-local recovery drafts survive navigation or a reload.
Closing a JSON tab keeps its recovery draft and leaves the attachment in place;
reopening the attachment restores unsaved edits. Cancel editing or Reload saved
asks before discarding edits. Saved edits update the
attachment file included in notebook/project exports; download a copy first if you
want to keep the captured original separately. Markdown exports retain attachment
links; export the whole notebook ZIP to include the attached JSON files.

## Save and recovery behavior

Edits autosave after a short pause. Save status and failures are visible in the
editor. Browser-local IndexedDB keeps recovery drafts until the server confirms
a save. If storage is unavailable or a note changed in another editor, the draft
remains available. A stale revision is rejected rather than overwriting another
saved version. Use **Save edits as new note** to preserve a conflicting draft, or
explicitly reload the saved version.

The server writes files atomically and uses a write-ahead recovery journal for
multi-file mutations. Interrupted mutations recover the previous files and index
on the next notebook access. **Version history** keeps up to 100 earlier snapshots
per note; restoring one creates a new revision. Trash is recoverable, and notes
in Trash or marked as templates are omitted from generated report note sections.

Markdown lives under `<project>/notes/`; `.awe-notebook/` contains stable IDs,
metadata, history, Trash, and recovery state. Note properties are written as JSON
frontmatter, which Obsidian supports as a YAML-compatible form. Refresh reads
external edits to tracked note content/properties. Import externally added files;
external file renames are not automatically reconciled with the note ID index.

Limits: 2,000 notes including Trash, 50 MiB of current Markdown, 500,000 content
characters and a 1 MB serialized file per note, 20 MiB per attachment, and 500
attachments per notebook. History and attachments require additional disk space.

## Research and implementation plan

The design follows Obsidian's documented core workflows:

- [File explorer](https://obsidian.md/help/plugins/file-explorer): files, folders,
  note operations, and organization.
- [Internal links](https://obsidian.md/help/links) and
  [Backlinks](https://obsidian.md/help/plugins/backlinks): linked project knowledge
  and navigation between related notes.
- [Properties](https://obsidian.md/help/properties) and
  [Search](https://obsidian.md/help/plugins/search): structured organization and
  discovery.
- [Editing views](https://obsidian.md/help/edit-and-read): Markdown editing and
  reading workflows.
- [Templates](https://obsidian.md/help/plugins/templates),
  [Daily notes](https://obsidian.md/help/plugins/daily-notes), and
  [Graph view](https://obsidian.md/help/plugins/graph): reusable capture workflows
  and connection discovery.

The implementation proceeds through project-local storage and migration, linked
note APIs, the editor and file explorer, organization/discovery, recovery and
transfer integration, and real API/browser verification. Tests cover those
contracts, including filesystem failure rollback, interrupted recovery, project
isolation, CSRF, and concurrent-edit preservation.

This module uses a Markdown source editor with separate reading/split views.
Inline Live Preview, Canvas/Bases, community plugins, and cross-device Sync remain
future extensions; they are not required to read the notebook's Markdown files.
