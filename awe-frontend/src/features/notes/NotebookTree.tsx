import { OptionsMenu } from '../../components/OptionsMenu'
import type { NoteSummary } from './client'

export function NotebookTree({ notes, folders, expanded, setExpanded, onOpen, selected, onFolderAction, onNoteAction, onMove, flat = false }: {
  notes: NoteSummary[]; folders: string[]; expanded: string[]; setExpanded: (next: string[]) => void
  onOpen: (id: string) => void; selected: string
  onFolderAction: (action: 'create-note' | 'create-folder' | 'rename' | 'trash' | 'search', folder: string) => void
  onNoteAction: (action: 'rename' | 'duplicate' | 'trash' | 'restore', note: NoteSummary) => void
  onMove: (id: string, folder: string) => void; flat?: boolean
}) {
  function noteRow(note: NoteSummary) {
    return <div className={`note-tree-note ${selected === note.id ? 'selected' : ''}`} key={note.id}><button draggable={!note.deleted_at} onDragStart={event => event.dataTransfer.setData('application/awe-note', note.id)} onClick={() => onOpen(note.id)} title={note.path}><span aria-hidden="true">{note.is_template ? '▧' : '▤'}</span><span><b>{note.title}</b>{flat && <><small>{note.folder || 'Notebook'}</small><small className="note-search-excerpt">{note.excerpt}</small></>}</span>{note.pinned && <i title="Pinned">☆</i>}</button><OptionsMenu floating label={`Options for ${note.title}`}>{note.deleted_at ? <button onClick={() => onNoteAction('restore', note)}>Restore note</button> : <><button onClick={() => onNoteAction('rename', note)}>Rename or move</button><button onClick={() => onNoteAction('duplicate', note)}>Duplicate note</button><button className="danger" onClick={() => onNoteAction('trash', note)}>Move to trash</button></>}</OptionsMenu></div>
  }
  function folderRow(path: string) {
    const open = expanded.includes(path)
    const children = folders.filter(folder => folder.split('/').slice(0, -1).join('/') === path)
    return <div className="note-tree-folder" key={path} onDragOver={event => { if (event.dataTransfer.types.includes('application/awe-note')) event.preventDefault() }} onDrop={event => { const id = event.dataTransfer.getData('application/awe-note'); if (id) { event.preventDefault(); event.stopPropagation(); onMove(id, path) } }}><div className="note-folder-row"><button aria-expanded={open} aria-label={`Folder ${path}`} onClick={() => setExpanded(open ? expanded.filter(item => item !== path) : [...expanded, path])}><span aria-hidden="true">{open ? '▾' : '▸'} ▱</span><b>{path.split('/').pop()}</b><small>{notes.filter(note => note.folder === path || note.folder.startsWith(path + '/')).length}</small></button><OptionsMenu floating label={`Folder options for ${path}`}><button onClick={() => onFolderAction('create-note', path)}>New note here</button><button onClick={() => onFolderAction('create-folder', path)}>New subfolder</button><button onClick={() => onFolderAction('search', path)}>Search in folder</button><button onClick={() => onFolderAction('rename', path)}>Rename or move folder</button><button className="danger" onClick={() => onFolderAction('trash', path)}>Move folder to trash</button></OptionsMenu></div>{open && <div className="note-folder-children">{children.map(folderRow)}{notes.filter(note => note.folder === path).map(noteRow)}</div>}</div>
  }
  return <div className="notebook-file-tree" aria-label="Notebook files" onDragOver={event => { if (event.dataTransfer.types.includes('application/awe-note')) event.preventDefault() }} onDrop={event => { const id = event.dataTransfer.getData('application/awe-note'); if (id) { event.preventDefault(); onMove(id, '') } }}>{flat ? notes.map(noteRow) : <>{folders.filter(path => !path.includes('/')).map(folderRow)}{notes.filter(note => !note.folder).map(noteRow)}</>}{!notes.length && <p className="note-tree-empty">No notes in this view.</p>}</div>
}
