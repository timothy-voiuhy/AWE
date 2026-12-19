import { uiFonts, useAppSettings } from '../settings/preferences'
import { ExecutionPreflight, useExecutionPreflight } from '../operations/ExecutionPreflight'
import { useDeferredValue, useEffect, useMemo, useRef, useState, type MouseEvent as ReactMouseEvent } from 'react'
import cytoscape, { type Core } from 'cytoscape'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams, useSearchParams } from 'react-router-dom'

import { api, type GraphBundle, type GraphEntity, type GraphRelationship } from '../../api/client'
import { OptionsMenu } from '../../components/OptionsMenu'
import { Spinner } from '../../components/Spinner'
import { boundedRelationships, edgeRenderData, graphRenderSignatures, MAX_RENDER_EDGES, MAX_RENDER_NODES, nodeRenderData, previewPositions, stableNodeWindow, validPosition, type LayoutMode, type LayoutResult } from './graphPerformance'
import { startGraphLayout } from './graphLayout'
import { collisionFreeLabels, type LabelSide } from './graphSpacing'
import { GraphMagnifier } from './GraphMagnifier'
import { MAGNIFIER_SCALES } from './magnifierGeometry'
import { ServiceNetworkEditor } from './ServiceNetworkEditor'
import { ServiceNetworkPicker } from './ServiceNetworkPicker'
import { serviceNetworksApi, serviceNetworksKey, type ServiceNetwork } from './serviceNetworksApi'
import './graph-performance.css'

const palette: Record<string, string> = {
  target: '#89b4fa', service: '#f5c2e7', observation: '#fab387', domain: '#74c7ec', subdomain: '#74c7ec', url: '#a6e3a1', endpoint: '#a6e3a1',
  ip: '#cba6f7', port: '#cba6f7', technology: '#f9e2af', tech: '#f9e2af', vulnerability: '#f38ba8', vuln: '#f38ba8',
  parameter: '#fab387', param: '#fab387', osint: '#f5c2e7', custom: '#bac2de',
  platform: '#89dceb', component: '#94e2d5', misconfiguration: '#fab387', cloud_asset: '#cba6f7',
  cloudflare_zone: '#89b4fa', dns_record: '#74c7ec', cluster: '#a6e3a1', workload: '#a6e3a1',
  container_image: '#f9e2af', identity_provider: '#f5c2e7', oidc_endpoint: '#a6e3a1', secret: '#f38ba8',
}
type TouchLabel = { text: string; x: number; y: number }
type SelectionSet = { name: string; ids: string[]; updatedAt: string }
type EdgeCurve = 'bezier' | 'straight' | 'taxi'
type LabelPolicy = 'smart' | 'all' | 'none'
type RelationshipGrouping = 'all' | 'pairs'
type ViewSnapshot = {
  query: string
  kind: string
  focusId: string
  focusDepth: number
  graphOrientation: 'portrait' | 'landscape'
  layoutMode: LayoutMode
  edgeCurve: EdgeCurve
  showArrows: boolean
  showEdgeLabels: boolean
  labelPolicy: LabelPolicy
  relationshipGrouping: RelationshipGrouping
  visibleRelationshipKinds: string[] | null
  selectedIds: string[]
  neighborhoodOnly: boolean
  componentOnly: boolean
  analysisDepth: number
  magnifierEnabled?: boolean
  magnifierScale?: number
}
type SavedView = { name: string; snapshot: ViewSnapshot; updatedAt: string }
const defaultGraphView = {
  layoutMode: 'force' as LayoutMode, edgeCurve: 'bezier' as EdgeCurve, showArrows: false, showEdgeLabels: false,
  labelPolicy: 'smart' as LabelPolicy, relationshipGrouping: 'all' as RelationshipGrouping, visibleRelationshipKinds: null as string[] | null,
  graphOrientation: 'portrait' as 'portrait' | 'landscape', magnifierEnabled: false, magnifierScale: 3,
}
function restoreGraphView(stored?: Partial<typeof defaultGraphView>) {
  const view = { ...defaultGraphView }
  if (!stored) return view
  if (['force', 'hierarchy', 'radial', 'concentric', 'timeline'].includes(String(stored.layoutMode))) view.layoutMode = stored.layoutMode!
  if (['bezier', 'straight', 'taxi'].includes(String(stored.edgeCurve))) view.edgeCurve = stored.edgeCurve!
  if (typeof stored.showArrows === 'boolean') view.showArrows = stored.showArrows
  if (typeof stored.showEdgeLabels === 'boolean') view.showEdgeLabels = stored.showEdgeLabels
  if (['smart', 'all', 'none'].includes(String(stored.labelPolicy))) view.labelPolicy = stored.labelPolicy!
  if (stored.relationshipGrouping === 'all' || stored.relationshipGrouping === 'pairs') view.relationshipGrouping = stored.relationshipGrouping
  if (stored.visibleRelationshipKinds === null || Array.isArray(stored.visibleRelationshipKinds) && stored.visibleRelationshipKinds.every(value => typeof value === 'string')) view.visibleRelationshipKinds = stored.visibleRelationshipKinds
  if (stored.graphOrientation === 'portrait' || stored.graphOrientation === 'landscape') view.graphOrientation = stored.graphOrientation
  if (typeof stored.magnifierEnabled === 'boolean') view.magnifierEnabled = stored.magnifierEnabled
  if (MAGNIFIER_SCALES.some(scale => scale === stored.magnifierScale)) view.magnifierScale = stored.magnifierScale!
  return view
}

function color(kind: string) { return palette[kind] || '#bac2de' }
function isTouchViewport() { return window.matchMedia('(pointer: coarse)').matches || window.innerWidth <= 900 }
function mergeGraphBundles(base: GraphBundle, extra: GraphBundle): GraphBundle {
  const entities = new Map(base.entities.map(entity => [entity.id, entity]))
  extra.entities.forEach(entity => entities.set(entity.id, entity))
  const relationships = new Map(base.relationships.map(edge => [edge.id, edge]))
  extra.relationships.forEach(edge => relationships.set(edge.id, edge))
  return { ...base, entities: [...entities.values()], relationships: [...relationships.values()] }
}
function graphAdjacency(graph: GraphBundle) {
  const adjacency = new Map<string, Set<string>>()
  graph.entities.forEach(entity => adjacency.set(entity.id, new Set()))
  graph.relationships.forEach(edge => {
    adjacency.get(edge.source_id)?.add(edge.target_id)
    adjacency.get(edge.target_id)?.add(edge.source_id)
  })
  return adjacency
}

export function NetworkGraphPage() {
  const { projectId = '' } = useParams()
  return <ProjectNetworkGraph key={projectId} />
}
function ProjectNetworkGraph() {
  const appPreferences = useAppSettings()
  const graphFont = uiFonts[appPreferences.appearance.uiFont]
  const { projectId = '' } = useParams()
  const [linkParams, setLinkParams] = useSearchParams()
  const linkedEntity = linkParams.get('entity') || '', linkedInvestigation = linkParams.get('investigation') || ''
  const queryClient = useQueryClient()
  const cyRef = useRef<Core | null>(null)
  const canvasSnapshotRef = useRef<{ graphKey: string; layoutKey: string; positions: Record<string, { x: number; y: number }>; settled: boolean; zoom: number; pan: { x: number; y: number } } | null>(null)
  const requestLayoutRef = useRef<(() => void) | null>(null)
  const cancelLayoutRef = useRef<(() => void) | null>(null)
  const syncGraphRef = useRef<(() => void) | null>(null)
  const renderWindowRef = useRef<{ key: string; nodes: string[]; edges: string[] }>({ key: '', nodes: [], edges: [] })
  const [layoutStatus, setLayoutStatus] = useState<'ready' | 'running' | 'fallback'>('ready')
  const [relationshipPage, setRelationshipPage] = useState(1)
  const [identityPage, setIdentityPage] = useState(1)
  const [paintProgress, setPaintProgress] = useState<{ done: number; total: number } | null>(null)
  const [paintRevision, setPaintRevision] = useState(0)
  const hostRef = useRef<HTMLDivElement>(null)
  const minimapRef = useRef<HTMLCanvasElement>(null)
  const [investigationId, setInvestigationId] = useState(linkedInvestigation)
  const [networkEditor, setNetworkEditor] = useState<'new' | 'edit' | null>(null)
  const [networkSelection, setNetworkSelection] = useState<{ investigationId: string; entityIds: string[] } | null>(null)
  const [selectedId, setSelectedId] = useState(linkedEntity)
  const [focusId, setFocusId] = useState(linkedEntity)
  const [focusDepth, setFocusDepth] = useState(1)
  const [graphExpanded, setGraphExpanded] = useState(false)
  const [graphOrientation, setGraphOrientation] = useState<'portrait' | 'landscape'>('portrait')
  const [supplementalGraph, setSupplementalGraph] = useState<GraphBundle | null>(null)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [pathNodeIds, setPathNodeIds] = useState<string[]>([])
  const [pathEdgeIds, setPathEdgeIds] = useState<string[]>([])
  const [lassoMode, setLassoMode] = useState(false)
  const [selectionMenuOpen, setSelectionMenuOpen] = useState(false)
  const [selectionSetName, setSelectionSetName] = useState('')
  const [selectionSets, setSelectionSets] = useState<SelectionSet[]>([])
  const [neighborhoodOnly, setNeighborhoodOnly] = useState(false)
  const [componentOnly, setComponentOnly] = useState(false)
  const [analysisDepth, setAnalysisDepth] = useState(1)
  const [layoutMode, setLayoutMode] = useState<LayoutMode>('force')
  const [visibleRelationshipKinds, setVisibleRelationshipKinds] = useState<string[] | null>(null)
  const [edgeCurve, setEdgeCurve] = useState<EdgeCurve>('bezier')
  const [showArrows, setShowArrows] = useState(false)
  const [showEdgeLabels, setShowEdgeLabels] = useState(false)
  const [labelPolicy, setLabelPolicy] = useState<LabelPolicy>('smart')
  const [magnifierEnabled, setMagnifierEnabled] = useState(false)
  const [magnifierScale, setMagnifierScale] = useState(3)
  const magnifierEnabledRef = useRef(magnifierEnabled)
  magnifierEnabledRef.current = magnifierEnabled
  const [relationshipGrouping, setRelationshipGrouping] = useState<RelationshipGrouping>('all')
  const [displayMenuOpen, setDisplayMenuOpen] = useState(false)
  const [viewsMenuOpen, setViewsMenuOpen] = useState(false)
  const [savedViewName, setSavedViewName] = useState('')
  const [savedViews, setSavedViews] = useState<SavedView[]>([])
  const [historyAvailable, setHistoryAvailable] = useState({ undo: false, redo: false })
  const [mobileInspectorOpen, setMobileInspectorOpen] = useState(false)
  const [mobileMenuId, setMobileMenuId] = useState('')
  const [mobileTouchNodeId, setMobileTouchNodeId] = useState('')
  const [touchLabel, setTouchLabel] = useState<TouchLabel | null>(null)
  const [query, setQuery] = useState('')
  const deferredQuery = useDeferredValue(query)
  const [kind, setKind] = useState('')
  const [selectedTransform, setSelectedTransform] = useState('')
  const [transformInputSelection, setTransformInputSelection] = useState('')
  const [transformParameters, setTransformParameters] = useState<Record<string, string>>({})
  const [transformJobId, setTransformJobId] = useState('')
  const [aliasValues, setAliasValues] = useState<string[]>([])
  const [aliasDraft, setAliasDraft] = useState('')
  const [confidenceDraft, setConfidenceDraft] = useState('1')
  const [evidenceNote, setEvidenceNote] = useState('')
  const [notice, setNotice] = useState('')
  const [entityDraft, setEntityDraft] = useState({ kind: 'custom', label: '', value: '' })
  const [relationshipDraft, setRelationshipDraft] = useState({ source_id: '', target_id: '', kind: 'linked_to', label: '' })
  const selectedIdRef = useRef('')
  const selectionSetsReadyRef = useRef(false)
  const preferencesHydratedRef = useRef(false)
  const preferenceRevisionRef = useRef(0)
  const historyCurrentRef = useRef<ViewSnapshot | null>(null)
  const historyPastRef = useRef<ViewSnapshot[]>([])
  const historyFutureRef = useRef<ViewSnapshot[]>([])
  const historySkipKeyRef = useRef('')
  const skipPreferencePersistRef = useRef(false)

  const investigations = useQuery({ queryKey: ['projects', projectId, 'investigations'], queryFn: () => api.listInvestigations(projectId) })
  useEffect(() => {
    selectedIdRef.current = selectedId
  }, [selectedId])

  useEffect(() => {
    setInvestigationId(current => linkedInvestigation || investigations.data?.find(item => item.id === current && item.kind !== 'service')?.id
      || investigations.data?.find(item => item.kind !== 'service')?.id || investigations.data?.[0]?.id || '')
  }, [investigations.data, linkedInvestigation])
  useEffect(() => {
    setSelectedId(linkedEntity); setSelectedIds(linkedEntity ? [linkedEntity] : []); setFocusId(linkedEntity)
  }, [linkedInvestigation, linkedEntity])
  useEffect(() => {
    setSupplementalGraph(null)
    setPathNodeIds([])
    setPathEdgeIds([])
  }, [focusId])
  useEffect(() => {
    setSelectedIds(linkedEntity && (!linkedInvestigation || linkedInvestigation === investigationId) ? [linkedEntity] : [])
    setNeighborhoodOnly(false)
    setComponentOnly(false)
    setSelectionMenuOpen(false)
    setDisplayMenuOpen(false)
    setViewsMenuOpen(false)
    setNetworkEditor(null); setNetworkSelection(null)
    setMagnifierEnabled(false)
    setMagnifierScale(3)
    setLayoutMode('force'); setEdgeCurve('bezier'); setShowArrows(false); setShowEdgeLabels(false); setLabelPolicy('smart')
    setRelationshipGrouping('all'); setVisibleRelationshipKinds(null); setGraphOrientation('portrait')
    preferencesHydratedRef.current = false
    preferenceRevisionRef.current = 0
    historyCurrentRef.current = null
    historyPastRef.current = []
    historyFutureRef.current = []
    historySkipKeyRef.current = ''
    setHistoryAvailable({ undo: false, redo: false })
    skipPreferencePersistRef.current = false
  }, [investigationId, linkedEntity, linkedInvestigation])
  const selectionSetsKey = `awe:graph-selection-sets:${projectId}:${investigationId}`
  useEffect(() => {
    selectionSetsReadyRef.current = false
    if (!investigationId) { setSelectionSets([]); return }
    try {
      const stored = window.localStorage.getItem(selectionSetsKey)
      const parsed = stored ? JSON.parse(stored) as SelectionSet[] : []
      setSelectionSets(Array.isArray(parsed) ? parsed.filter(item => item && typeof item.name === 'string' && Array.isArray(item.ids)) : [])
    } catch {
      setSelectionSets([])
    } finally {
      selectionSetsReadyRef.current = true
    }
  }, [selectionSetsKey, investigationId])
  useEffect(() => {
    if (!selectionSetsReadyRef.current || !investigationId) return
    window.localStorage.setItem(selectionSetsKey, JSON.stringify(selectionSets))
  }, [selectionSets, selectionSetsKey, investigationId])
  const savedViewsKey = `awe:graph-saved-views:${projectId}:${investigationId}`
  useEffect(() => {
    if (!investigationId) { setSavedViews([]); return }
    try {
      const stored = window.localStorage.getItem(savedViewsKey)
      const parsed = stored ? JSON.parse(stored) as SavedView[] : []
      setSavedViews(Array.isArray(parsed) ? parsed.filter(item => item && typeof item.name === 'string' && item.snapshot) : [])
    } catch {
      setSavedViews([])
    }
  }, [savedViewsKey, investigationId])
  useEffect(() => {
    if (investigationId) window.localStorage.setItem(savedViewsKey, JSON.stringify(savedViews))
  }, [savedViews, savedViewsKey, investigationId])
  // Canvas content signatures retain an unchanged renderer. Deep-comparing the
  // full inventory on every poll can itself stall dense investigations.
  const graph = useQuery({ queryKey: ['projects', projectId, 'investigation-graph', investigationId, focusId, focusDepth], queryFn: () => api.getInvestigationGraph(projectId, investigationId, { focus_id: focusId || undefined, depth: focusDepth, limit: focusId ? 500 : undefined }), enabled: !!investigationId, structuralSharing: false, refetchInterval: current => paintProgress ? false : (current.state.data?.entities.length || 0) > MAX_RENDER_NODES ? 15000 : 5000 })
  const graphView = useMemo(() => graph.data && supplementalGraph ? mergeGraphBundles(graph.data, supplementalGraph) : graph.data, [graph.data, supplementalGraph])
  const serviceNetwork = graphView?.investigation.kind === 'service' ? graphView.investigation as ServiceNetwork : undefined
  const investigationChoices = graphView && !investigations.data?.some(item => item.id === graphView.investigation.id)
    ? [graphView.investigation, ...(investigations.data || [])] : investigations.data || []
  const selectedServiceIds = useMemo(() => {
    const selected = new Set([...selectedIds, selectedId]), roots = new Set(graphView?.investigation.root_ids || [])
    return graphView?.entities.filter(entity => selected.has(entity.id) && !roots.has(entity.id) && entity.kind !== 'target').map(entity => entity.id) || []
  }, [graphView, selectedIds, selectedId])
  useEffect(() => {
    if (graphView?.investigation.id === investigationId) preferenceRevisionRef.current = Math.max(preferenceRevisionRef.current, graphView.investigation.revision)
  }, [graphView?.investigation.id, graphView?.investigation.revision, investigationId])
  const viewSnapshot = useMemo<ViewSnapshot>(() => ({ query, kind, focusId, focusDepth, graphOrientation, layoutMode, edgeCurve, showArrows, showEdgeLabels, labelPolicy, relationshipGrouping, visibleRelationshipKinds, selectedIds, neighborhoodOnly, componentOnly, analysisDepth, magnifierEnabled, magnifierScale }), [query, kind, focusId, focusDepth, graphOrientation, layoutMode, edgeCurve, showArrows, showEdgeLabels, labelPolicy, relationshipGrouping, visibleRelationshipKinds, selectedIds, neighborhoodOnly, componentOnly, analysisDepth, magnifierEnabled, magnifierScale])
  const viewSnapshotKey = JSON.stringify(viewSnapshot)
  const viewPreferences = useMemo(() => ({ layoutMode, edgeCurve, showArrows, showEdgeLabels, labelPolicy, relationshipGrouping, visibleRelationshipKinds, graphOrientation, magnifierEnabled, magnifierScale }), [layoutMode, edgeCurve, showArrows, showEdgeLabels, labelPolicy, relationshipGrouping, visibleRelationshipKinds, graphOrientation, magnifierEnabled, magnifierScale])
  const graphViewRef = useRef(graphView)
  const viewPreferencesRef = useRef(viewPreferences)
  const lassoModeRef = useRef(lassoMode)
  graphViewRef.current = graphView
  viewPreferencesRef.current = viewPreferences
  lassoModeRef.current = lassoMode
  useEffect(() => {
    if (!graphView || preferencesHydratedRef.current || graphView.investigation.id !== investigationId) return
    const stored = restoreGraphView(graphView.investigation.preferences?.view as Partial<typeof defaultGraphView> | undefined)
    setLayoutMode(stored.layoutMode); setEdgeCurve(stored.edgeCurve); setShowArrows(stored.showArrows); setShowEdgeLabels(stored.showEdgeLabels)
    setLabelPolicy(stored.labelPolicy); setRelationshipGrouping(stored.relationshipGrouping); setVisibleRelationshipKinds(stored.visibleRelationshipKinds)
    setGraphOrientation(stored.graphOrientation); setMagnifierEnabled(stored.magnifierEnabled); setMagnifierScale(stored.magnifierScale)
    lastPersistedPreferenceKeyRef.current = JSON.stringify(stored)
    preferenceRevisionRef.current = graphView.investigation.revision
    preferencesHydratedRef.current = true
    skipPreferencePersistRef.current = true
  }, [graphView, investigationId, viewPreferences])
  const preferenceKey = JSON.stringify(viewPreferences)
  const lastPersistedPreferenceKeyRef = useRef('')
  const preferenceSaveTimerRef = useRef<number | undefined>(undefined)
  useEffect(() => {
    if (!preferencesHydratedRef.current || !graphView || graphView.investigation.id !== investigationId) return
    if (skipPreferencePersistRef.current) { skipPreferencePersistRef.current = false; return }
    if (lastPersistedPreferenceKeyRef.current === preferenceKey) return
    if (preferenceSaveTimerRef.current) window.clearTimeout(preferenceSaveTimerRef.current)
    preferenceSaveTimerRef.current = window.setTimeout(() => {
      void api.saveGraphPreferences(projectId, investigationId, { preferences: { ...(graphView.investigation.preferences || {}), view: viewPreferences }, revision: preferenceRevisionRef.current || graphView.investigation.revision }).then(saved => {
        queryClient.setQueriesData<GraphBundle>({ queryKey: ['projects', projectId, 'investigation-graph', saved.id] }, current => current && current.investigation.revision <= saved.revision ? { ...current, investigation: saved, revision: saved.revision } : current)
        if (graphViewRef.current?.investigation.id !== saved.id) return
        preferenceRevisionRef.current = saved.revision
        lastPersistedPreferenceKeyRef.current = preferenceKey
      }).catch(() => { if (graphViewRef.current?.investigation.id === investigationId) setNotice('Could not persist graph display preferences; the current view is still active.') })
    }, 350)
    return () => { if (preferenceSaveTimerRef.current) window.clearTimeout(preferenceSaveTimerRef.current) }
  }, [projectId, investigationId, graphView, preferenceKey, viewPreferences, queryClient])
  useEffect(() => {
    if (!preferencesHydratedRef.current) return
    if (!historyCurrentRef.current) {
      historyCurrentRef.current = viewSnapshot
      setHistoryAvailable({ undo: false, redo: false })
      return
    }
    if (historySkipKeyRef.current === viewSnapshotKey) {
      historySkipKeyRef.current = ''
      historyCurrentRef.current = viewSnapshot
      setHistoryAvailable({ undo: historyPastRef.current.length > 0, redo: historyFutureRef.current.length > 0 })
      return
    }
    if (JSON.stringify(historyCurrentRef.current) === viewSnapshotKey) return
    historyPastRef.current = [...historyPastRef.current.slice(-49), historyCurrentRef.current]
    historyCurrentRef.current = viewSnapshot
    historyFutureRef.current = []
    setHistoryAvailable({ undo: true, redo: false })
  }, [viewSnapshot, viewSnapshotKey])
  const transforms = useQuery({ queryKey: ['projects', projectId, 'transforms'], queryFn: () => api.listGraphTransforms(projectId) })
  const activeTransform = transforms.data?.find(item => item.id === selectedTransform)
  const transformJobs = useQuery({ queryKey: ['projects', projectId, 'transform-jobs'], queryFn: () => api.listGraphTransformJobs(projectId), enabled: !!investigationId, refetchInterval: query => query.state.data?.some(item => ['queued', 'running', 'approval_required'].includes(item.status)) ? 1000 : 5000 })
  const transformJob = useQuery({ queryKey: ['projects', projectId, 'transform-job', transformJobId], queryFn: () => api.getGraphTransform(projectId, transformJobId), enabled: !!transformJobId, refetchInterval: query => ['queued', 'running'].includes(query.state.data?.status || '') ? 1000 : false })
  const selected = graphView?.entities.find(item => item.id === selectedId) || graphView?.entities[0]
  const completedTransformOutputs = useMemo(() => {
    const byJob = new Map<string, GraphEntity[]>()
    for (const entity of graphView?.entities || []) {
      const jobs = new Set(entity.provenance.map(source => source.transform_job_id).filter((id): id is string => typeof id === 'string' && Boolean(id)))
      for (const id of jobs) { const items = byJob.get(id) || []; items.push(entity); byJob.set(id, items) }
    }
    const manifests = new Map(transforms.data?.map(item => [item.id, item]))
    return (transformJobs.data || []).filter(job => job.status === 'completed' && job.investigation_id === investigationId)
      .map(job => ({ job, manifest: manifests.get(job.transform_id), entities: byJob.get(job.id) || [] })).filter(output => output.entities.length)
  }, [graphView?.entities, investigationId, transformJobs.data, transforms.data])
  const compatibleTransformOutputs = useMemo(() => activeTransform ? completedTransformOutputs
    .map(output => ({ ...output, entities: output.entities.filter(entity => activeTransform.input_types.includes(entity.kind)) }))
    .filter(output => output.entities.length) : [], [activeTransform, completedTransformOutputs])
  const runnableTransforms = useMemo(() => (transforms.data || []).filter(transform =>
    Boolean(selected && transform.input_types.includes(selected.kind))
    || completedTransformOutputs.some(output => output.entities.some(entity => transform.input_types.includes(entity.kind)))
  ), [completedTransformOutputs, selected, transforms.data])
  const transformInput = useMemo(() => {
    if (transformInputSelection.startsWith('job:')) {
      const output = compatibleTransformOutputs.find(item => item.job.id === transformInputSelection.slice(4))
      return output ? { entityIds: output.entities.map(entity => entity.id), sourceJobId: output.job.id } : null
    }
    if (transformInputSelection.startsWith('entity:') && selected?.id === transformInputSelection.slice(7) && activeTransform?.input_types.includes(selected.kind)) {
      return { entityIds: [selected.id], sourceJobId: '' }
    }
    return null
  }, [activeTransform, compatibleTransformOutputs, selected, transformInputSelection])
  useEffect(() => {
    if (!activeTransform) { setTransformInputSelection(''); return }
    const selectedValue = selected && activeTransform.input_types.includes(selected.kind) ? `entity:${selected.id}` : ''
    const outputValue = compatibleTransformOutputs.find(output => `job:${output.job.id}` === transformInputSelection)
    if ((selectedValue && transformInputSelection === selectedValue) || outputValue) return
    if (selectedValue) setTransformInputSelection(selectedValue)
    else if (compatibleTransformOutputs[0]) setTransformInputSelection(`job:${compatibleTransformOutputs[0].job.id}`)
    else setTransformInputSelection('')
  }, [activeTransform, compatibleTransformOutputs, selected, transformInputSelection])
  const selectedEvidence = useQuery({ queryKey: ['projects', projectId, 'evidence', 'entity', selected?.id], queryFn: () => api.listEvidence(projectId, { entity_id: selected!.id }), enabled: Boolean(selected?.id), refetchInterval: 5000 })
  useEffect(() => {
    setAliasValues(selected?.aliases || [])
    setAliasDraft('')
    setConfidenceDraft(String(selected?.confidence ?? 1))
    setEvidenceNote('')
    setRelationshipPage(1)
    setIdentityPage(1)
    // Only a new selection resets drafts; polling must preserve in-progress edits.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.id])
  const identityEntities = graphView?.entities
  const identityCandidates = useMemo(() => {
    if (!identityEntities) return []
    const groups = new Map<string, GraphEntity[]>()
    identityEntities.forEach(entity => {
      const normalized = (entity.value || entity.label).toLowerCase().trim().replace(/^https?:\/\//, '').replace(/\/$/, '')
      if (!normalized) return
      const key = `${entity.kind}:${normalized}`
      const group = groups.get(key) || []; group.push(entity); groups.set(key, group)
    })
    return [...groups.values()].filter(group => group.length > 1).map(group => ({ key: `${group[0].kind}:${group[0].value || group[0].label}`, entities: group }))
  }, [identityEntities])
  const selectedIdentityPeers = useMemo(() => identityCandidates.find(group => group.entities.some(entity => entity.id === selected?.id))?.entities.filter(entity => entity.id !== selected?.id) || [], [identityCandidates, selected?.id])
  const identityPages = Math.max(1, Math.ceil(selectedIdentityPeers.length / 50))
  const currentIdentityPage = Math.min(identityPage, identityPages)
  const relationshipKinds = useMemo(() => [...new Set((graphView?.relationships || []).map(edge => edge.kind))].sort(), [graphView?.relationships])
  const visibleRelationships = useMemo(() => (graphView?.relationships || []).filter(edge => !visibleRelationshipKinds || visibleRelationshipKinds.includes(edge.kind)), [graphView?.relationships, visibleRelationshipKinds])
  const displayRelationships = useMemo(() => {
    if (relationshipGrouping === 'all' || pathEdgeIds.length) return visibleRelationships
    const groups = new Map<string, GraphRelationship[]>()
    visibleRelationships.forEach(edge => {
      const endpoints = [edge.source_id, edge.target_id].sort()
      const key = `${endpoints[0]}:${endpoints[1]}`
      const group = groups.get(key) || []; group.push(edge); groups.set(key, group)
    })
    return [...groups.values()].map(group => {
      if (group.length === 1) return group[0]
      const first = group[0]
      return { ...first, id: `bundle:${first.source_id}:${first.target_id}`, kind: 'bundle', label: `${group.length} relationships`, data: { ...first.data, bundled_count: group.length, bundled_kinds: group.map(edge => edge.kind) } }
    })
  }, [visibleRelationships, relationshipGrouping, pathEdgeIds.length])
  const analysisEntityIds = useMemo(() => {
    if (!graphView || !selectedIds.length || (!neighborhoodOnly && !componentOnly)) return null
    const adjacency = graphAdjacency(graphView)
    const included = new Set(selectedIds.filter(id => adjacency.has(id)))
    if (componentOnly) {
      const queue = [...included]
      for (let index = 0; index < queue.length; index++) {
        const current = queue[index]
        for (const next of adjacency.get(current) || []) {
          if (included.has(next)) continue
          included.add(next); queue.push(next)
        }
      }
      return included
    }
    let frontier = [...included]
    for (let depth = 0; depth < analysisDepth; depth += 1) {
      const nextFrontier: string[] = []
      frontier.forEach(id => (adjacency.get(id) || new Set()).forEach(next => {
        if (included.has(next)) return
        included.add(next); nextFrontier.push(next)
      }))
      frontier = nextFrontier
      if (!frontier.length) break
    }
    return included
  }, [graphView, selectedIds, neighborhoodOnly, componentOnly, analysisDepth])
  const filteredEntities = useMemo(() => {
    const search = deferredQuery.toLowerCase()
    return (graphView?.entities || []).filter(item => {
      if (kind && item.kind !== kind || analysisEntityIds && !analysisEntityIds.has(item.id)) return false
      // Large metadata blobs need no serialization when the search box is empty.
      return !search || `${item.label} ${item.value} ${item.kind}`.toLowerCase().includes(search) || JSON.stringify(item.data).toLowerCase().includes(search)
    })
  }, [graphView?.entities, deferredQuery, kind, analysisEntityIds])
  const viewportKey = JSON.stringify([projectId, investigationId, deferredQuery, kind, focusId, focusDepth, neighborhoodOnly, componentOnly, analysisDepth, neighborhoodOnly || componentOnly ? selectedIds : []])
  const visibleEntities = useMemo(() => stableNodeWindow(filteredEntities, renderWindowRef.current.key === viewportKey ? renderWindowRef.current.nodes : [], selectedId), [filteredEntities, selectedId, viewportKey])
  const renderedRelationships = useMemo(() => boundedRelationships(displayRelationships, new Set(visibleEntities.map(item => item.id)), pathEdgeIds, MAX_RENDER_EDGES,
    renderWindowRef.current.key === viewportKey ? renderWindowRef.current.edges : []), [visibleEntities, displayRelationships, pathEdgeIds, viewportKey])
  const signatures = useMemo(() => graphRenderSignatures(visibleEntities, renderedRelationships.edges), [visibleEntities, renderedRelationships.edges])
  const renderSignature = signatures.nodes, relationshipSignature = signatures.edges
  useEffect(() => { renderWindowRef.current = { key: viewportKey, nodes: visibleEntities.map(item => item.id), edges: renderedRelationships.edges.map(item => item.id) } }, [viewportKey, visibleEntities, renderedRelationships.edges])
  const visibleEntitiesRef = useRef(visibleEntities)
  const displayRelationshipsRef = useRef(renderedRelationships.edges)
  visibleEntitiesRef.current = visibleEntities
  displayRelationshipsRef.current = renderedRelationships.edges
  const renderStateRef = useRef({ renderSignature, relationshipSignature, viewportKey })
  renderStateRef.current = { renderSignature, relationshipSignature, viewportKey }
  const hasGraph = Boolean(graphView)
  const rendererKey = JSON.stringify([projectId, investigationId, hasGraph, graphOrientation, layoutMode, edgeCurve, showArrows, showEdgeLabels, labelPolicy, graphFont])

  useEffect(() => {
    const currentGraph = graphViewRef.current
    if (!hostRef.current || !currentGraph) return
    const initStartedAt = performance.now()
    let visibleEntities = visibleEntitiesRef.current
    let displayRelationships = displayRelationshipsRef.current
    let applied = renderStateRef.current
    const previous = canvasSnapshotRef.current
    let graphKey = `${projectId}:${investigationId}:${applied.renderSignature}`
    const layoutKey = `${layoutMode}:${graphOrientation}`
    const sameInvestigation = Boolean(previous?.graphKey.startsWith(`${projectId}:${investigationId}:`))
    const sameLayout = sameInvestigation && previous?.layoutKey === layoutKey
    const oldPositions = sameLayout ? previous!.positions : {}
    const oldViewport = sameLayout && previous?.graphKey === graphKey ? { zoom: previous.zoom, pan: previous.pan } : null
    const savedPositions = (!sameInvestigation || sameLayout ? currentGraph.investigation.preferences?.positions : undefined) as Record<string, { x: number; y: number }> | undefined
    const preview = previewPositions(visibleEntities, layoutMode, graphOrientation)
    const retained = visibleEntities.filter(entity => validPosition(oldPositions[entity.id]) || validPosition(savedPositions?.[entity.id]))
    const hasSavedPositions = visibleEntities.some(entity => validPosition(savedPositions?.[entity.id]))
    let settled = Boolean(sameLayout && previous?.settled || hasSavedPositions)
    const existingBottom = retained.reduce((bottom, entity) => Math.max(bottom, (oldPositions[entity.id] || savedPositions?.[entity.id])?.y || 0), 0)
    let elements: cytoscape.ElementDefinition[] = [
      ...visibleEntities.map(entity => ({ data: { ...nodeRenderData(entity), color: color(entity.kind) },
        position: validPosition(oldPositions[entity.id]) ? oldPositions[entity.id] : validPosition(savedPositions?.[entity.id]) ? savedPositions![entity.id]
          : { x: preview[entity.id].x, y: preview[entity.id].y + (retained.length ? existingBottom + 120 : 0) } })),
      ...displayRelationships.map(edge => ({ data: edgeRenderData(edge) })),
    ]
    let large = visibleEntities.length > 150 || displayRelationships.length > 500
    const coreStartedAt = performance.now()
    const cy = cytoscape({ container: hostRef.current, elements: [], pixelRatio: large ? 1 : 'auto', hideEdgesOnViewport: large, boxSelectionEnabled: lassoModeRef.current, selectionType: 'additive', style: [
      { selector: 'node', style: { 'background-color': 'data(color)', label: labelPolicy === 'all' ? 'data(label)' : '', color: '#cdd6f4', 'font-size': '10px', 'font-family': graphFont, 'text-wrap': 'ellipsis', 'text-max-width': '120px', 'text-valign': 'bottom', 'text-halign': 'center', 'text-margin-y': '6px', 'text-margin-x': 0, 'text-background-color': '#11111b', 'text-background-opacity': 0.86, 'text-background-padding': '3px', 'text-border-width': 1, 'text-border-color': '#313244', width: 20, height: 20, 'border-width': 1.5, 'border-color': '#313244' } as unknown as cytoscape.Css.Node },
      { selector: 'node[kind = "target"], node[kind = "service"]', style: { width: 24, height: 24 } as unknown as cytoscape.Css.Node },
      { selector: 'node.visible-label', style: { label: 'data(label)' } as unknown as cytoscape.Css.Node },
      { selector: 'node.label-top', style: { 'text-valign': 'top', 'text-margin-y': '-6px' } as unknown as cytoscape.Css.Node },
      { selector: 'node.label-right', style: { 'text-valign': 'center', 'text-halign': 'right', 'text-margin-x': '6px', 'text-margin-y': 0 } as unknown as cytoscape.Css.Node },
      { selector: 'node.label-left', style: { 'text-valign': 'center', 'text-halign': 'left', 'text-margin-x': '-6px', 'text-margin-y': 0 } as unknown as cytoscape.Css.Node },
      { selector: 'node:selected', style: { 'border-color': '#f9e2af', 'border-width': 3, 'overlay-color': '#f9e2af', 'overlay-opacity': 0.12 } as unknown as cytoscape.Css.Node },
      { selector: 'edge', style: { width: 1, opacity: 0.48, 'line-color': '#585b70', 'target-arrow-color': '#7f849c', 'target-arrow-shape': showArrows ? 'triangle' : 'none', label: showEdgeLabels ? 'data(label)' : '', color: '#cdd6f4', 'font-size': '8px', 'curve-style': large ? (showArrows ? 'straight' : 'haystack') : edgeCurve, 'haystack-radius': 0, 'text-rotation': 'autorotate' } as unknown as cytoscape.Css.Edge },
      { selector: 'edge:loop', style: { 'curve-style': 'bezier' } as unknown as cytoscape.Css.Edge },
      { selector: 'edge.hovered', style: { width: 2.5, opacity: 1, 'line-color': '#89b4fa', 'target-arrow-color': '#89b4fa', 'target-arrow-shape': 'triangle', label: 'data(label)', 'text-background-color': '#11111b', 'text-background-opacity': 0.9, 'text-background-padding': '3px' } as unknown as cytoscape.Css.Edge },
    ], layout: { name: 'preset', fit: false } })
    const coreMs = performance.now() - coreStartedAt
    if (oldViewport) { cy.zoom(oldViewport.zoom); cy.pan(oldViewport.pan) }
    else if (visibleEntities.length) {
      const points = elements.slice(0, visibleEntities.length).map(element => element.position!)
      const minX = Math.min(...points.map(p => p.x)), maxX = Math.max(...points.map(p => p.x))
      const minY = Math.min(...points.map(p => p.y)), maxY = Math.max(...points.map(p => p.y))
      const zoom = Math.max(.0001, Math.min(1.6, Math.max(1, cy.width() - 80) / Math.max(60, maxX - minX + 40), Math.max(1, cy.height() - 80) / Math.max(60, maxY - minY + 40)))
      cy.viewport({ zoom, pan: { x: cy.width() / 2 - (minX + maxX) / 2 * zoom, y: cy.height() / 2 - (minY + maxY) / 2 * zoom } })
    }
    cy.on('tap', 'node', event => {
      const node = event.target
      const id = node.id()
      const position = event.renderedPosition
      const mobile = isTouchViewport()
      const wasSelected = selectedIdRef.current === id
      const originalEvent = event.originalEvent as MouseEvent | TouchEvent | undefined
      const additive = Boolean(originalEvent && 'shiftKey' in originalEvent && (originalEvent.shiftKey || (originalEvent as MouseEvent).metaKey))
      setSelectedId(id)
      selectedIdRef.current = id
      setSelectedIds(current => additive ? (current.includes(id) ? current.filter(item => item !== id) : [...current, id]) : [id])
      if (!additive) { setPathNodeIds([]); setPathEdgeIds([]) }
      setTouchLabel({ text: String(node.data('label') || id), x: position.x, y: position.y })
      setMobileTouchNodeId(id)
      setMobileMenuId('')
      if (mobile) setMobileInspectorOpen(wasSelected)
    })
    cy.on('taphold', 'node', event => {
      const node = event.target
      const position = event.renderedPosition
      setSelectedId(node.id())
      selectedIdRef.current = node.id()
      setMobileTouchNodeId(node.id())
      setTouchLabel({ text: String(node.data('label') || node.id()), x: position.x, y: position.y })
      setMobileMenuId(node.id())
      setMobileInspectorOpen(false)
    })
    cy.on('tap', 'edge', event => {
      const edge = event.target
      const position = event.renderedPosition
      setTouchLabel({ text: String(edge.data('label') || edge.data('kind') || 'relationship'), x: position.x, y: position.y })
      setMobileTouchNodeId('')
      setMobileMenuId('')
    })
    cy.on('boxselect', 'node', () => {
      const ids = cy.nodes(':selected').map(node => node.id())
      setSelectedIds(ids)
      setSelectedId(ids[0] || '')
      selectedIdRef.current = ids[0] || ''
      setPathNodeIds([])
      setPathEdgeIds([])
      setNotice(ids.length ? `Selected ${ids.length} graph entities.` : 'No graph entities selected.')
    })
    cy.on('tap', event => {
      if (event.target === cy) {
        setTouchLabel(null)
        setMobileTouchNodeId('')
        setMobileMenuId('')
      }
    })
    cy.on('mouseover', 'node', event => event.target.addClass('hovered'))
    cy.on('mouseout', 'node', event => event.target.removeClass('hovered'))
    cy.on('mouseover', 'edge', event => {
      // Highlighting edges repaints the entire overview. While using the lens,
      // keep pointer movement local rather than redrawing thousands of links.
      if (!large || !magnifierEnabledRef.current) event.target.addClass('hovered')
    })
    cy.on('mouseout', 'edge', event => { if (event.target.hasClass('hovered')) event.target.removeClass('hovered') })
    let labelFrame = 0
    let visibleLabels = new Map<string, LabelSide>()
    const updateSmartLabels = () => {
      labelFrame = 0
      if (disposed || !hydrated || labelPolicy !== 'smart') return
      const zoom = cy.zoom()
      const next = collisionFreeLabels(cy.nodes().map(node => ({
        id: node.id(), kind: String(node.data('kind')), ...node.position(),
        priority: node.hasClass('hovered') ? 3 : node.selected() ? 2 : ['target', 'service'].includes(node.data('kind')) ? 1 : 0,
        eligible: Boolean(node.data('label')) && (zoom >= 1.15 || node.hasClass('hovered') || node.selected() || ['target', 'service'].includes(node.data('kind'))),
      })), zoom, cy.extent())
      cy.batch(() => {
        for (const [id, side] of visibleLabels) if (next.get(id) !== side) cy.$id(id).removeClass('visible-label label-top label-right label-left')
        for (const [id, side] of next) if (visibleLabels.get(id) !== side) cy.$id(id).addClass(side === 'bottom' ? 'visible-label' : `visible-label label-${side}`)
      })
      visibleLabels = next
    }
    const scheduleLabels = () => {
      if (labelPolicy === 'smart' && !labelFrame) labelFrame = requestAnimationFrame(updateSmartLabels)
    }
    cy.on('zoom pan position select unselect', scheduleLabels)
    cy.on('mouseover mouseout', 'node', scheduleLabels)
    const drawMinimap = () => {
      const canvas = minimapRef.current
      if (!canvas) return
      const width = canvas.clientWidth || 180
      const height = canvas.clientHeight || 110
      const dpr = Math.min(window.devicePixelRatio || 1, 2)
      if (canvas.width !== Math.round(width * dpr)) canvas.width = Math.round(width * dpr)
      if (canvas.height !== Math.round(height * dpr)) canvas.height = Math.round(height * dpr)
      const context = canvas.getContext('2d')
      if (!context) return
      context.setTransform(dpr, 0, 0, dpr, 0, 0)
      context.clearRect(0, 0, width, height)
      context.fillStyle = '#11111b'
      context.fillRect(0, 0, width, height)
      const bounds = cy.nodes().boundingBox({ includeLabels: false, includeOverlays: false })
      const scale = Math.min((width - 12) / Math.max(bounds.w, 1), (height - 12) / Math.max(bounds.h, 1))
      const map = (point: { x: number; y: number }) => ({ x: 6 + (point.x - bounds.x1) * scale, y: 6 + (point.y - bounds.y1) * scale })
      context.strokeStyle = '#45475a'; context.lineWidth = 0.7; context.beginPath()
      cy.edges().forEach(edge => {
        const source = map(edge.source().position()); const target = map(edge.target().position())
        context.moveTo(source.x, source.y); context.lineTo(target.x, target.y)
      })
      context.stroke()
      cy.nodes().forEach(node => {
        const point = map(node.position())
        context.fillStyle = node.selected() ? '#f9e2af' : String(node.data('color') || '#bac2de')
        context.fillRect(point.x - 2, point.y - 2, 4, 4)
      })
      const extent = cy.extent(); const topLeft = map({ x: extent.x1, y: extent.y1 })
      context.strokeStyle = '#89b4fa'; context.lineWidth = 1; context.strokeRect(topLeft.x, topLeft.y, extent.w * scale, extent.h * scale)
    }
    let minimapTimer = 0
    const scheduleMinimap = () => {
      if (minimapTimer) return
      minimapTimer = window.setTimeout(() => { minimapTimer = 0; if (!cy.destroyed()) drawMinimap() }, 100)
    }
    cy.on('render position layoutstop', scheduleMinimap)
    drawMinimap()
    cy.on('dragfree', 'node', () => {
      const positions: Record<string, { x: number; y: number }> = {}
      cy.nodes().forEach(node => { positions[node.id()] = node.position() })
      const currentGraph = graphViewRef.current
      if (currentGraph) void api.saveGraphPreferences(projectId, currentGraph.investigation.id, { preferences: { ...(currentGraph.investigation.preferences || {}), positions, view: viewPreferencesRef.current }, revision: preferenceRevisionRef.current || currentGraph.investigation.revision }).then(saved => {
        queryClient.setQueriesData<GraphBundle>({ queryKey: ['projects', projectId, 'investigation-graph', saved.id] }, current => current && current.investigation.revision <= saved.revision ? { ...current, investigation: saved, revision: saved.revision } : current)
        if (graphViewRef.current?.investigation.id === saved.id) preferenceRevisionRef.current = Math.max(preferenceRevisionRef.current, saved.revision)
      }).catch(() => { if (graphViewRef.current?.investigation.id === currentGraph.investigation.id) setNotice('Could not save the graph layout position.') })
    })
    cyRef.current = cy
    const host = hostRef.current
    let resizeFrame = 0
    const resizeObserver = new ResizeObserver(() => {
      if (resizeFrame) return
      resizeFrame = requestAnimationFrame(() => {
        resizeFrame = 0
        if (!cy.destroyed()) { cy.resize(); scheduleMinimap(); scheduleLabels() }
      })
    })
    resizeObserver.observe(host)
    host.dataset.graphReady = 'false'
    host.dataset.investigationId = investigationId
    host.dataset.graphCoreMs = coreMs.toFixed(1)
    host.dataset.nodeCount = '0'
    host.dataset.edgeCount = '0'
    host.dataset.layoutState = settled ? 'retained' : 'preview'
    let cancelWorker: (() => void) | undefined, applyingLayout = false, disposed = false, hydrated = false, paintFrame = 0, fitAfterPaint = false
    const cachedPositions = new Map(Object.entries(oldPositions))
    let refinementRequested = !settled
    const keepCurrentLayout = () => {
      cancelWorker?.(); cancelWorker = undefined; settled = true; refinementRequested = false
      host.dataset.layoutState = 'kept'
      if (!disposed) setLayoutStatus('ready')
    }
    const refineLayout = () => {
      if (!hydrated) { refinementRequested = true; return }
      cancelWorker?.()
      if (cy.nodes().length < 2) { keepCurrentLayout(); return }
      settled = false
      host.dataset.layoutState = 'running'
      setLayoutStatus('running')
      const complete = (result: LayoutResult) => {
        if (disposed || cyRef.current !== cy) return
        const positions = result.positions
        if (!cy.nodes().map(node => positions[node.id()]).every(validPosition)) { failed(); return }
        applyingLayout = true
        cy.batch(() => { cy.nodes().positions(node => positions[node.id()]) })
        cy.fit(undefined, 40)
        applyingLayout = false
        settled = true; cancelWorker = undefined
        host.dataset.layoutState = 'refined'
        setLayoutStatus('ready')
        scheduleMinimap()
      }
      const failed = () => { if (!disposed) { settled = true; cancelWorker = undefined; host.dataset.layoutState = 'fallback'; setLayoutStatus('fallback') } }
      cancelWorker = startGraphLayout({
        nodes: visibleEntities.map(entity => ({ id: entity.id, kind: entity.kind, ...cy.$id(entity.id).position() })),
        edges: displayRelationships.map(edge => ({ id: edge.id, source: edge.source_id, target: edge.target_id })),
        mode: layoutMode, orientation: graphOrientation,
      }, complete, failed)
    }
    // Any manipulation cancels refinement before it can move a node under the
    // pointer or overwrite an analyst's drag/pan/zoom.
    const userInteracted = () => { if (!applyingLayout && (!hydrated || cancelWorker)) keepCurrentLayout() }
    cy.on('tapstart grab pan zoom', userInteracted)
    requestLayoutRef.current = refineLayout
    cancelLayoutRef.current = keepCurrentLayout
    setLayoutStatus('ready')
    let elementOffset = 0
    setPaintProgress(elements.length ? { done: 0, total: elements.length } : null)
    const drawBatch = () => {
      if (disposed) return
      // Element construction/style application is expensive too. Yield between
      // small batches so layout, events, filtering and navigation keep running.
      const end = Math.min(elementOffset + 35, elements.length)
      cy.add(elements.slice(elementOffset, end))
      elementOffset = end
      host.dataset.nodeCount = String(cy.nodes().length)
      host.dataset.edgeCount = String(cy.edges().length)
      scheduleMinimap()
      if (elementOffset < elements.length) {
        setPaintProgress({ done: elementOffset, total: elements.length })
        paintFrame = requestAnimationFrame(drawBatch)
      } else {
        hydrated = true
        host.dataset.graphReady = 'true'
        setPaintProgress(null)
        setPaintRevision(value => value + 1)
        if (fitAfterPaint && cy.nodes().length) {
          applyingLayout = true
          cy.fit(undefined, 40)
          if (cy.zoom() > 1.6) cy.zoom({ level: 1.6, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } })
          applyingLayout = false
        }
        fitAfterPaint = false
        scheduleLabels()
        if (refinementRequested && visibleEntities.length) refineLayout()
      }
    }
    syncGraphRef.current = () => {
      const next = renderStateRef.current
      if (disposed || next.renderSignature === applied.renderSignature && next.relationshipSignature === applied.relationshipSignature && next.viewportKey === applied.viewportKey) return
      fitAfterPaint = next.viewportKey !== applied.viewportKey || cy.nodes().length === 0
      // Stale workers must never move a refreshed graph. A settled live graph
      // keeps its layout; filters may fit the subset, and Auto layout is explicit.
      cancelWorker?.(); cancelWorker = undefined
      if (hydrated) { settled = true; refinementRequested = false; host.dataset.layoutState = 'kept'; setLayoutStatus('ready') }
      cancelAnimationFrame(paintFrame)
      cy.nodes().forEach(node => { cachedPositions.delete(node.id()); cachedPositions.set(node.id(), { ...node.position() }) })
      while (cachedPositions.size > MAX_RENDER_NODES * 4) cachedPositions.delete(cachedPositions.keys().next().value!)
      visibleEntities = visibleEntitiesRef.current
      displayRelationships = displayRelationshipsRef.current
      const nodeIds = new Set(visibleEntities.map(node => node.id)), edgeIds = new Set(displayRelationships.map(edge => edge.id))
      const additions: cytoscape.ElementDefinition[] = []
      const missing = visibleEntities.filter(node => !cy.$id(node.id).length)
      const positions = previewPositions(missing, layoutMode, graphOrientation)
      const bottom = cy.nodes().reduce((value, node) => Math.max(value, node.position('y')), 0)
      const saved = graphViewRef.current?.investigation.preferences?.positions as Record<string, { x: number; y: number }> | undefined
      const patchData = (element: cytoscape.CollectionReturnValue, values: Record<string, unknown>) => {
        for (const [field, value] of Object.entries(values)) if (element.data(field) !== value) element.data(field, value)
      }
      cy.batch(() => {
        cy.edges().filter(edge => !edgeIds.has(edge.id())).remove()
        cy.nodes().filter(node => !nodeIds.has(node.id())).remove()
        for (const entity of visibleEntities) {
          const node = cy.$id(entity.id), data = { ...nodeRenderData(entity), color: color(entity.kind) }
          if (node.length) patchData(node, data)
          else {
            const cached = cachedPositions.get(entity.id)
            const position = validPosition(cached) ? cached : validPosition(saved?.[entity.id]) ? saved![entity.id]
              : { x: positions[entity.id].x, y: positions[entity.id].y + (cy.nodes().length ? bottom + 120 : 0) }
            additions.push({ data, position })
          }
        }
        for (const relation of displayRelationships) {
          const edge = cy.$id(relation.id), data = edgeRenderData(relation)
          if (edge.length && (edge.data('source') !== data.source || edge.data('target') !== data.target)) edge.remove()
          if (cy.$id(relation.id).length) patchData(edge, data)
          else additions.push({ data })
        }
      })
      const nextLarge = visibleEntities.length > 150 || displayRelationships.length > 500
      if (nextLarge !== large) {
        large = nextLarge
        cy.style().selector('edge').style({ 'curve-style': large ? (showArrows ? 'straight' : 'haystack') : edgeCurve }).selector('edge:loop').style({ 'curve-style': 'bezier' }).update()
      }
      elements = additions; elementOffset = 0; hydrated = false
      applied = next
      graphKey = `${projectId}:${investigationId}:${next.renderSignature}`
      host.dataset.graphReady = 'false'
      setPaintProgress(additions.length > 35 ? { done: 0, total: additions.length } : null)
      paintFrame = requestAnimationFrame(drawBatch)
    }
    paintFrame = requestAnimationFrame(drawBatch)
    host.dataset.graphInitMs = (performance.now() - initStartedAt).toFixed(1)
    return () => {
      disposed = true
      cancelWorker?.()
      cancelAnimationFrame(paintFrame)
      cancelAnimationFrame(labelFrame)
      cancelAnimationFrame(resizeFrame)
      resizeObserver.disconnect()
      window.clearTimeout(minimapTimer)
      canvasSnapshotRef.current = { graphKey, layoutKey, settled, positions: Object.fromEntries(cy.nodes().map(node => [node.id(), node.position()])), zoom: cy.zoom(), pan: cy.pan() }
      cy.removeListener('zoom pan position select unselect', scheduleLabels)
      cy.removeListener('mouseover mouseout', 'node', scheduleLabels)
      cy.removeListener('render position layoutstop', scheduleMinimap)
      cy.destroy()
      delete host.dataset.graphReady
      cyRef.current = null
      syncGraphRef.current = null
      requestLayoutRef.current = null
      cancelLayoutRef.current = null
    }

  }, [projectId, investigationId, hasGraph, graphOrientation, layoutMode, edgeCurve, showArrows, showEdgeLabels, labelPolicy, graphFont, queryClient])

  useEffect(() => { syncGraphRef.current?.() }, [renderSignature, relationshipSignature, viewportKey])

  useEffect(() => {
    const cy = cyRef.current
    if (!cy) return
    cy.batch(() => {
      cy.nodes().unselect()
      selectedIds.forEach(id => cy.$id(id).select())
      if (selectedId && !selectedIds.includes(selectedId)) cy.$id(selectedId).select()
      cy.nodes().removeClass('path-node')
      cy.edges().removeClass('path-edge')
      pathNodeIds.forEach(id => cy.$id(id).addClass('path-node'))
      pathEdgeIds.forEach(id => cy.$id(id).addClass('path-edge'))
    })
  }, [selectedIds, selectedId, pathNodeIds, pathEdgeIds, renderSignature, relationshipSignature, paintRevision])

  useEffect(() => { cyRef.current?.boxSelectionEnabled(lassoMode) }, [lassoMode])
  useEffect(() => {
    const graph = cyRef.current
    if (!graph) return
    const palette = getComputedStyle(document.documentElement), color = (name: string) => palette.getPropertyValue(`--awe-${name}`).trim()
    graph.style().selector('node').style({ color: color('text'), 'font-family': uiFonts[appPreferences.appearance.uiFont], 'border-color': color('border'), 'text-background-color': color('bg'), 'text-border-color': color('border') })
      .selector('edge').style({ color: color('text'), 'line-color': color('subtle'), 'target-arrow-color': color('muted') })
      .selector('edge.hovered').style({ 'line-color': color('accent'), 'target-arrow-color': color('accent'), 'text-background-color': color('bg') }).update()
  }, [appPreferences, rendererKey, queryClient])

  function selectNetwork(id: string) {
    setInvestigationId(id); setSelectedId(''); setSelectedIds([]); setFocusId('')
    setLinkParams(previous => { const next = new URLSearchParams(previous); next.set('investigation', id); next.delete('entity'); return next })
  }
  const changeMembers = useMutation({ mutationFn: (action: 'exclude' | 'restore') => serviceNetworksApi.members(projectId, investigationId, {
    action, entity_ids: action === 'restore' ? [] : selectedServiceIds,
  }), onSuccess: row => {
    preferenceRevisionRef.current = row.revision; setSelectedId(''); setSelectedIds([])
    void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigation-graph', investigationId] })
    void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigations'] })
    void queryClient.invalidateQueries({ queryKey: serviceNetworksKey(projectId) })
  } })
  const createInvestigation = useMutation({ mutationFn: () => api.createInvestigation(projectId, 'New investigation'), onSuccess: item => { selectNetwork(item.id); void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigations'] }) } })
  const createEntity = useMutation({ mutationFn: () => api.createGraphEntity(projectId, investigationId, { ...entityDraft, data: {}, confidence: 1, severity: '', scope: 'unknown', x: 0, y: 0 }), onSuccess: () => { setEntityDraft({ kind: 'custom', label: '', value: '' }); void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigation-graph', investigationId] }) } })
  const createRelationship = useMutation({ mutationFn: () => api.createGraphRelationship(projectId, investigationId, { ...relationshipDraft, data: {}, confidence: 1 }), onSuccess: () => { setRelationshipDraft({ source_id: '', target_id: '', kind: 'linked_to', label: '' }); void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigation-graph', investigationId] }) } })
  const deleteEntity = useMutation({ mutationFn: (id: string) => api.deleteGraphEntity(projectId, investigationId, id), onSuccess: () => { setSelectedId(''); void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigation-graph', investigationId] }) } })
  const updateIdentity = useMutation({ mutationFn: () => { if (!selected) throw new Error('Select an entity first'); return api.updateGraphIdentity(projectId, investigationId, selected.id, { canonical_id: selected.canonical_id || selected.id, aliases: aliasValues, confidence: Math.max(0, Math.min(1, Number(confidenceDraft) || 0)) }) }, onSuccess: () => { setNotice('Identity metadata saved.'); void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigation-graph', investigationId] }) } })
  const mergeEntity = useMutation({ mutationFn: (sourceId: string) => { if (!selected) throw new Error('Select a canonical entity first'); return api.mergeGraphEntity(projectId, investigationId, sourceId, selected.id) }, onSuccess: result => { setSelectedId(result.entity.id); selectedIdRef.current = result.entity.id; setNotice(`Merged ${result.merged_entity_ids.length} duplicate entit${result.merged_entity_ids.length === 1 ? 'y' : 'ies'}; rewired ${result.rewired_relationships} relationship${result.rewired_relationships === 1 ? '' : 's'}.`); void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigation-graph', investigationId] }) } })
  const preflight = useExecutionPreflight(projectId, selectedTransform, '', Boolean(selectedTransform), { investigationId, selection: transformInputSelection })
  const transform = useMutation({ mutationFn: () => { if (!transformInput) throw new Error('Choose a compatible entity or previous transform output.'); if (activeTransform?.requires_approval && !window.confirm(`This is an ${activeTransform.mode} transform and may actively interact with the target. Continue?`)) throw new Error('Active transform cancelled by user.'); return api.startGraphTransform(projectId, { transform_id: selectedTransform, entity_ids: transformInput.entityIds, source_job_id: transformInput.sourceJobId, parameters: transformParameters, investigation_id: investigationId, approved: activeTransform?.requires_approval === true }) }, onSuccess: job => { setTransformJobId(job.id); setNotice(`Transform queued: ${activeTransform?.display_name || job.transform_id}.`); setSelectedTransform(''); setTransformInputSelection(''); setTransformParameters({}); void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'transform-jobs'] }) } })
  const cancelTransform = useMutation({ mutationFn: () => { if (!transformJobId) throw new Error('No transform job is active'); return api.cancelGraphTransform(projectId, transformJobId) }, onSuccess: () => setNotice('Transform cancellation requested.') })
  const retryTransform = useMutation({ mutationFn: () => { const job = transformJob.data; if (!job) throw new Error('No transform job is available'); return api.startGraphTransform(projectId, { transform_id: job.transform_id, entity_ids: job.entity_ids, parameters: job.parameters, investigation_id: job.investigation_id, approved: true, source_job_id: job.id }) }, onSuccess: job => { setTransformJobId(job.id); setNotice(`Retry queued for ${job.transform_id}.`) } })
  useEffect(() => {
    if (transformJob.data?.status !== 'completed') return
    void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'investigation-graph', investigationId] })
    void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'transform-jobs'] })
  }, [investigationId, projectId, queryClient, transformJob.data?.status])
  const createEntityEvidence = useMutation({
    mutationFn: () => {
      if (!selected) throw new Error('Select an entity first')
      return api.createEvidence(projectId, {
        title: `Note for ${selected.label}`,
        summary: evidenceNote,
        kind: 'note',
        source_type: 'network_graph',
        source_id: selected.id,
        investigation_id: investigationId,
        entity_ids: [selected.id],
        relationship_ids: [],
        tags: [selected.kind],
        data: { entity_label: selected.label, entity_value: selected.value || selected.label },
      })
    },
    onSuccess: () => {
      setEvidenceNote('')
      setNotice('Evidence note saved.')
      void queryClient.invalidateQueries({ queryKey: ['projects', projectId, 'evidence'] })
    },
  })
  const expandNeighbors = useMutation({
    mutationFn: () => {
      if (!selected) throw new Error('Select an entity first')
      return api.getInvestigationGraph(projectId, investigationId, { focus_id: selected.id, depth: 1, limit: 500 })
    },
    onSuccess: data => {
      setSupplementalGraph(current => current ? mergeGraphBundles(current, data) : data)
      setNotice(`Expanded neighbors for ${selected?.label || 'selected entity'}.`)
    },
  })

  useEffect(() => {
    if (!graphExpanded) return
    const closeOnEscape = (event: KeyboardEvent) => { if (event.key === 'Escape') setGraphExpanded(false) }
    document.addEventListener('keydown', closeOnEscape)
    return () => document.removeEventListener('keydown', closeOnEscape)
  }, [graphExpanded])

  const kinds = [...new Set((graphView?.entities || []).map(item => item.kind))].sort()
  const selectedRelationships = useMemo(() => (graphView?.relationships || []).filter(item => item.source_id === selected?.id || item.target_id === selected?.id), [graphView?.relationships, selected?.id])
  const relationshipPages = Math.max(1, Math.ceil(selectedRelationships.length / 100))
  const currentRelationshipPage = Math.min(relationshipPage, relationshipPages)
  const exportGraph = () => {
    if (!graphView) return
    const safeName = graphView.investigation.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'investigation'
    const blob = new Blob([JSON.stringify(graphView, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `awe-${safeName}.json`
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    URL.revokeObjectURL(url)
  }
  const findPathToTarget = () => {
    if (!selected || !graphView) return
    const target = graphView.entities.find(entity => entity.kind === 'target' || entity.kind === 'service')
    if (!target) return
    if (selected.id === target.id) {
      setPathNodeIds([target.id]); setPathEdgeIds([]); setNotice('The selected entity is the investigation target.'); return
    }
    const adjacency = new Map<string, Array<{ id: string; edgeId: string }>>()
    graphView.relationships.forEach(edge => {
      adjacency.set(edge.source_id, [...(adjacency.get(edge.source_id) || []), { id: edge.target_id, edgeId: edge.id }])
      adjacency.set(edge.target_id, [...(adjacency.get(edge.target_id) || []), { id: edge.source_id, edgeId: edge.id }])
    })
    const previous = new Map<string, { id: string; edgeId: string } | null>([[selected.id, null]])
    const queue = [selected.id]
    while (queue.length && !previous.has(target.id)) {
      const current = queue.shift()!
      for (const next of adjacency.get(current) || []) {
        if (previous.has(next.id)) continue
        previous.set(next.id, { id: current, edgeId: next.edgeId }); queue.push(next.id)
      }
    }
    if (!previous.has(target.id)) { setNotice('No path to the target is available in the current graph view.'); return }
    const nodes: string[] = []; const edges: string[] = []
    let cursor = target.id
    while (cursor !== selected.id) {
      nodes.unshift(cursor)
      const step = previous.get(cursor)
      if (!step) break
      edges.unshift(step.edgeId); cursor = step.id
    }
    nodes.unshift(selected.id)
    setPathNodeIds(nodes); setPathEdgeIds(edges); setNotice(`Highlighted ${nodes.length - 1} relationship step${nodes.length === 2 ? '' : 's'} to the target.`)
  }
  const selectedEntities = (graphView?.entities || []).filter(entity => selectedIds.includes(entity.id))
  const saveSelectionSet = () => {
    const name = selectionSetName.trim()
    if (!name || !selectedIds.length) { setNotice('Choose entities and enter a name before saving a selection set.'); return }
    const item = { name, ids: selectedIds, updatedAt: new Date().toISOString() }
    setSelectionSets(current => [item, ...current.filter(existing => existing.name !== name)])
    setSelectionSetName('')
    setNotice(`Saved selection set “${name}” with ${selectedIds.length} entit${selectedIds.length === 1 ? 'y' : 'ies'}.`)
  }
  const applySelectionSet = (item: SelectionSet) => {
    const available = item.ids.filter(id => graphView?.entities.some(entity => entity.id === id))
    setSelectedIds(available)
    setSelectedId(available[0] || '')
    selectedIdRef.current = available[0] || ''
    setPathNodeIds([])
    setPathEdgeIds([])
    setNotice(`Loaded “${item.name}”: ${available.length} of ${item.ids.length} entities are in the current view.`)
  }
  const deleteSelectionSet = (name: string) => {
    setSelectionSets(current => current.filter(item => item.name !== name))
    setNotice(`Deleted selection set “${name}”.`)
  }
  const copySelection = () => {
    const values = selectedEntities.map(entity => entity.value || entity.label).join('\n')
    if (!values) return
    void navigator.clipboard?.writeText(values)
    setNotice(`Copied ${selectedEntities.length} selected entit${selectedEntities.length === 1 ? 'y' : 'ies'}.`)
  }
  const exportSelection = () => {
    if (!graphView || !selectedEntities.length) return
    const ids = new Set(selectedEntities.map(entity => entity.id))
    const payload = { investigation: graphView.investigation, entities: selectedEntities, relationships: graphView.relationships.filter(edge => ids.has(edge.source_id) && ids.has(edge.target_id)) }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = 'awe-selection.json'
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    URL.revokeObjectURL(url)
    setNotice(`Exported ${selectedEntities.length} selected entit${selectedEntities.length === 1 ? 'y' : 'ies'}.`)
  }
  const showSelectedNeighborhood = () => {
    if (!selectedIds.length) { setNotice('Select at least one entity first.'); return }
    setComponentOnly(false)
    setNeighborhoodOnly(value => !value)
    setNotice(neighborhoodOnly ? 'Showing the full graph again.' : `Showing the selected ${analysisDepth}-hop neighborhood.`)
  }
  const showSelectedComponents = () => {
    if (!selectedIds.length) { setNotice('Select at least one entity first.'); return }
    setNeighborhoodOnly(false)
    setComponentOnly(value => !value)
    setNotice(componentOnly ? 'Showing the full graph again.' : 'Showing the connected component containing the selection.')
  }
  const clearSelection = () => { setSelectedId(''); selectedIdRef.current = ''; setSelectedIds([]); setPathNodeIds([]); setPathEdgeIds([]); setNeighborhoodOnly(false); setComponentOnly(false); setNotice('Graph selection cleared.') }
  const applyViewSnapshot = (snapshot: ViewSnapshot, skipHistory = false) => {
    if (skipHistory) historySkipKeyRef.current = JSON.stringify(snapshot)
    setQuery(snapshot.query); setKind(snapshot.kind); setFocusId(snapshot.focusId); setFocusDepth(snapshot.focusDepth)
    setGraphOrientation(snapshot.graphOrientation); setLayoutMode(snapshot.layoutMode); setEdgeCurve(snapshot.edgeCurve)
    setShowArrows(snapshot.showArrows); setShowEdgeLabels(snapshot.showEdgeLabels); setLabelPolicy(snapshot.labelPolicy)
    setMagnifierEnabled(snapshot.magnifierEnabled === true)
    setMagnifierScale(MAGNIFIER_SCALES.some(scale => scale === snapshot.magnifierScale) ? snapshot.magnifierScale! : 3)
    setVisibleRelationshipKinds(snapshot.visibleRelationshipKinds); setSelectedIds(snapshot.selectedIds); setSelectedId(snapshot.selectedIds[0] || ''); selectedIdRef.current = snapshot.selectedIds[0] || ''
    setNeighborhoodOnly(snapshot.neighborhoodOnly); setComponentOnly(snapshot.componentOnly); setAnalysisDepth(snapshot.analysisDepth)
  }
  const saveView = () => {
    const name = savedViewName.trim()
    if (!name) { setNotice('Enter a name before saving this graph view.'); return }
    setSavedViews(current => [{ name, snapshot: viewSnapshot, updatedAt: new Date().toISOString() }, ...current.filter(item => item.name !== name)])
    setSavedViewName(''); setNotice(`Saved graph view “${name}”.`)
  }
  const deleteView = (name: string) => { setSavedViews(current => current.filter(item => item.name !== name)); setNotice(`Deleted graph view “${name}”.`) }
  const undoView = () => {
    const current = historyCurrentRef.current
    const target = historyPastRef.current.pop()
    if (!current || !target) return
    historyFutureRef.current = [current, ...historyFutureRef.current]
    applyViewSnapshot(target, true)
    setHistoryAvailable({ undo: historyPastRef.current.length > 0, redo: true }); setNotice('Undid the last graph view change.')
  }
  const redoView = () => {
    const current = historyCurrentRef.current
    const target = historyFutureRef.current.shift()
    if (!current || !target) return
    historyPastRef.current = [...historyPastRef.current, current]
    applyViewSnapshot(target, true)
    setHistoryAvailable({ undo: true, redo: historyFutureRef.current.length > 0 }); setNotice('Redid the graph view change.')
  }
  const zoomToSelection = () => {
    const cy = cyRef.current
    if (!cy) return
    const ids = selectedIds.length ? selectedIds : selected ? [selected.id] : []
    const collection = cy.collection()
    ids.forEach(id => { const node = cy.$id(id); if (node.length) collection.merge(node) })
    if (collection.length) { cy.animate({ fit: { eles: collection, padding: 70 }, duration: document.documentElement.dataset.aweMotion === 'reduce' ? 0 : 250 }); setNotice(`Zoomed to ${collection.length} selected entit${collection.length === 1 ? 'y' : 'ies'}.`) }
    else setNotice('No selected entities are in the current rendered view.')
  }
  const resetGraphView = () => {
    setMagnifierEnabled(false); setMagnifierScale(3)
    setQuery(''); setKind(''); setFocusId(''); setFocusDepth(1); setSelectedId(''); selectedIdRef.current = ''; setSelectedIds([]); setPathNodeIds([]); setPathEdgeIds([]); setNeighborhoodOnly(false); setComponentOnly(false); setVisibleRelationshipKinds(null); setLayoutMode('force'); setEdgeCurve('bezier'); setShowArrows(false); setShowEdgeLabels(false); setLabelPolicy('smart'); setRelationshipGrouping('all'); setGraphOrientation('portrait'); setNotice('Graph view reset to the investigation overview.')
    window.setTimeout(() => cyRef.current?.fit(undefined, 40), 50)
  }
  const addAlias = () => {
    const alias = aliasDraft.trim()
    if (alias && !aliasValues.includes(alias) && alias !== selected?.label && alias !== selected?.value) setAliasValues(current => [...current, alias].slice(0, 100))
    setAliasDraft('')
  }
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'z') return
      event.preventDefault()
      if (event.shiftKey) redoView(); else undoView()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  })

  const minimapClick = (event: ReactMouseEvent<HTMLCanvasElement>) => {
    const cy = cyRef.current
    const canvas = minimapRef.current
    if (!cy || !canvas || !cy.nodes().length) return
    const rect = canvas.getBoundingClientRect()
    const bounds = cy.nodes().boundingBox({ includeLabels: false, includeOverlays: false })
    const scale = Math.min((rect.width - 12) / Math.max(bounds.w, 1), (rect.height - 12) / Math.max(bounds.h, 1))
    const point = { x: bounds.x1 + (event.clientX - rect.left - 6) / scale, y: bounds.y1 + (event.clientY - rect.top - 6) / scale }
    let nearest = cy.nodes()[0]
    let distance = Number.POSITIVE_INFINITY
    cy.nodes().forEach(node => {
      const dx = node.position('x') - point.x
      const dy = node.position('y') - point.y
      const nextDistance = dx * dx + dy * dy
      if (nextDistance < distance) { distance = nextDistance; nearest = node }
    })
    cy.animate({ center: { eles: nearest } }, { duration: document.documentElement.dataset.aweMotion === 'reduce' ? 0 : 250 })
  }

  const graphStatus = <div className="graph-status-stack">
    {serviceNetwork && <p className="graph-service-membership"><span>{serviceNetwork.membership.hosts.length} host rules · {serviceNetwork.entity_ids.length} saved records</span><button type="button" onClick={() => setNetworkEditor('edit')}>Edit membership</button><Link to={`/projects/${projectId}/network/services`}>All service networks</Link></p>}
    {!!graphView?.discovery?.entry_points && <p className="graph-service-membership" title={graphView.discovery.attribution}><span>{graphView.discovery.entry_points} entry points · {graphView.discovery.observed_endpoints || 0} observed endpoints · {graphView.discovery.referenced_endpoints || 0} unobserved references · {graphView.discovery.relationships || 0} relationships</span><Link to={`/projects/${projectId}/static-analysis`}>Passive analysis</Link></p>}
    {graphView?.discovery?.indexing_notice && <p className="muted">{graphView.discovery.indexing_notice}</p>}
    {serviceNetwork && graphView?.entities.length === 1 && <p className="muted">Add hosts or graph records to populate this service.</p>}
    {graphView?.warnings?.map(warning => <p className="muted" key={warning}>{warning}</p>)}
    {changeMembers.error && <p className="error" role="alert">{changeMembers.error.message}</p>}
    {notice && <p className="success">{notice}</p>}
    {graph.isError && <p className="error">Could not load the investigation graph.</p>}
    {transformJob.data && <p className={transformJob.data.status === 'failed' ? 'error' : 'success'}>Transform {transformJob.data.status}{transformJob.data.message ? ` — ${transformJob.data.message}` : ''}</p>}
    {focusId && <p className="graph-focus-notice">Focused on <code>{focusId}</code> through depth {focusDepth}. <button onClick={() => setFocusId('')}>Return to overview</button></p>}
    {paintProgress && <p className="graph-layout-notice" role="status">Drawing graph… {paintProgress.done} / {paintProgress.total} elements</p>}
    {layoutStatus === 'running' && <p className="graph-layout-notice" role="status">Graph ready · Refining layout… <button onClick={() => cancelLayoutRef.current?.()}>Stop layout</button></p>}
    {layoutStatus === 'fallback' && <p className="graph-layout-notice" role="status">Fast layout kept. Focus or filter the graph to refine a smaller view.</p>}
    {renderedRelationships.omitted > 0 && <p className="graph-limit-notice">Showing {renderedRelationships.edges.length} of {renderedRelationships.total} links between visible entities. Hidden links remain available in the inspector and export.</p>}
    {filteredEntities.length > MAX_RENDER_NODES && <p className="graph-limit-notice">Large graph detected: showing {visibleEntities.length} of {filteredEntities.length} matching entities. Search, filter, or focus an entity to explore the rest.</p>}
  </div>

  const graphControls = <section className="graph-control-panel">
    <header><div><b>Network</b><span>{visibleEntities.length} entities · {renderedRelationships.edges.length} shown links · {graphView?.relationships.length || 0} total links{selectedIds.length > 0 ? ` · ${selectedIds.length} selected` : ''}</span></div><OptionsMenu label="Network options">
      <span className="graph-options-heading">Investigation</span>
      <button type="button" onClick={() => createInvestigation.mutate()} disabled={createInvestigation.isPending}>New investigation</button>
      <button type="button" onClick={() => setNetworkEditor('new')}>New service network</button>
      <Link to={`/projects/${projectId}/network/services`}>Service networks</Link>
      <button type="button" onClick={exportGraph} disabled={!graphView}>Export investigation JSON</button>
      <hr />
      <span className="graph-options-heading">Graph layout</span>
      <button type="button" onClick={() => cyRef.current?.fit(undefined, 40)}>Fit graph</button>
      <button type="button" onClick={() => requestLayoutRef.current?.()}>Auto layout</button>
      <button type="button" onClick={() => setGraphOrientation(value => value === 'portrait' ? 'landscape' : 'portrait')}>Rotate to {graphOrientation === 'portrait' ? 'landscape' : 'portrait'}</button>
      <button type="button" onClick={() => setGraphExpanded(value => !value)}>{graphExpanded ? 'Exit full workspace' : 'View full workspace'}</button>
      <button type="button" onClick={() => setDisplayMenuOpen(value => !value)}>Display &amp; relationships</button>
      <button type="button" onClick={() => setViewsMenuOpen(value => !value)}>Saved views{savedViews.length ? ` · ${savedViews.length}` : ''}</button>
      <label className="graph-option-select">Edge density<select aria-label="Edge density" value={relationshipGrouping} onChange={event => setRelationshipGrouping(event.target.value as RelationshipGrouping)}><option value="all">All relationships</option><option value="pairs">Group parallel edges</option></select></label>
      <label className="graph-option-select">Labels<select aria-label="Graph labels" value={labelPolicy} onChange={event => setLabelPolicy(event.target.value as LabelPolicy)}><option value="smart">Smart zoom</option><option value="all">Always show</option><option value="none">Hide labels</option></select></label>
      <hr />
      <span className="graph-options-heading">Selection</span>
      <button type="button" disabled={!selectedServiceIds.length} onClick={() => setNetworkSelection({ investigationId, entityIds: selectedServiceIds })}>Add selected to service network…</button>
      {serviceNetwork && <><button type="button" disabled={changeMembers.isPending || !selectedServiceIds.length} onClick={() => changeMembers.mutate('exclude')}>Remove selected from this service</button><button type="button" disabled={changeMembers.isPending || !(serviceNetwork.membership.excluded_entity_ids.length + serviceNetwork.membership.excluded_hosts.length)} onClick={() => changeMembers.mutate('restore')}>Restore excluded service items</button></>}
      <button type="button" onClick={() => expandNeighbors.mutate()} disabled={!selected || expandNeighbors.isPending}>Expand neighbors</button>
      <button type="button" onClick={findPathToTarget} disabled={!selected}>Shortest path to target</button>
      <button type="button" onClick={() => setLassoMode(value => !value)}>{lassoMode ? 'Disable area selection' : 'Enable area selection'}</button>
      <button type="button" onClick={() => setSelectionMenuOpen(value => !value)}>Selection tools &amp; saved sets</button>
      <button type="button" onClick={() => selected && setFocusId(selected.id)} disabled={!selected}>Focus selected entity</button>
      {focusId && <button type="button" onClick={() => setFocusId('')}>Return to overview</button>}
      <button type="button" onClick={zoomToSelection} disabled={!selectedIds.length && !selected}>Zoom selection</button>
      {selectedIds.length > 0 && <button type="button" onClick={clearSelection}>Clear selection and path</button>}
      <label className="graph-option-select">Focus depth<select aria-label="Focus depth" value={focusDepth} onChange={event => setFocusDepth(Number(event.target.value))}><option value={1}>1 hop</option><option value={2}>2 hops</option><option value={3}>3 hops</option></select></label>
      <hr />
      <span className="graph-options-heading">History</span>
      <button type="button" onClick={undoView} disabled={!historyAvailable.undo}>Undo</button>
      <button type="button" onClick={redoView} disabled={!historyAvailable.redo}>Redo</button>
      <button type="button" onClick={() => cyRef.current?.fit(undefined, 40)}>Overview</button>
      <button type="button" onClick={resetGraphView}>Reset view</button>
    </OptionsMenu></header>
    <div className="graph-control-fields"><select aria-label="Investigation" value={investigationId} onChange={event => selectNetwork(event.target.value)}>{investigationChoices.map(item => <option value={item.id} key={item.id}>{item.kind === 'service' ? 'Service · ' : ''}{item.name}</option>)}</select><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search entities…"/><select aria-label="Entity type" value={kind} onChange={event => setKind(event.target.value)}><option value="">All entity types</option>{kinds.map(item => <option value={item} key={item}>{item}</option>)}</select></div>
    {viewsMenuOpen && <div className="graph-views-popover"><header><b>Saved views</b><button onClick={() => setViewsMenuOpen(false)} aria-label="Close saved views">×</button></header><form onSubmit={event => { event.preventDefault(); saveView() }}><input value={savedViewName} onChange={event => setSavedViewName(event.target.value)} placeholder="View name"/><button disabled={!savedViewName.trim()}>Save current</button></form>{savedViews.length ? <div className="graph-saved-views">{savedViews.map(item => <div key={item.name}><button onClick={() => { applyViewSnapshot(item.snapshot); setNotice(`Loaded graph view “${item.name}”.`) }}>{item.name}</button><button onClick={() => deleteView(item.name)} aria-label={`Delete ${item.name}`}>×</button></div>)}</div> : <small>No saved views yet.</small>}</div>}
    {displayMenuOpen && <div className="graph-display-popover"><header><b>Display &amp; relationships</b><button onClick={() => setDisplayMenuOpen(false)} aria-label="Close display controls">×</button></header><label className="graph-display-row">Layout<select aria-label="Graph layout" value={layoutMode} onChange={event => setLayoutMode(event.target.value as LayoutMode)}><option value="force">Force-directed</option><option value="hierarchy">Hierarchy</option><option value="radial">Radial target map</option><option value="concentric">Concentric</option><option value="timeline">Timeline</option></select></label><label className="graph-display-row">Edge shape<select disabled={visibleEntities.length > 150 || renderedRelationships.edges.length > 500} title="Large overviews use simple links; focus or filter to customize curves." value={edgeCurve} onChange={event => setEdgeCurve(event.target.value as EdgeCurve)}><option value="bezier">Curved</option><option value="straight">Straight</option><option value="taxi">Orthogonal</option></select></label><label className="graph-display-check"><input type="checkbox" checked={magnifierEnabled} onChange={event => setMagnifierEnabled(event.target.checked)}/> Cursor magnifier</label><label className="graph-display-row">Magnification<select aria-label="Magnifier zoom" disabled={!magnifierEnabled} value={magnifierScale} onChange={event => setMagnifierScale(Number(event.target.value))}>{MAGNIFIER_SCALES.map(scale => <option key={scale} value={scale}>{scale}×</option>)}</select></label><label className="graph-display-check"><input type="checkbox" checked={showArrows} onChange={event => setShowArrows(event.target.checked)}/> Arrowheads</label><label className="graph-display-check"><input type="checkbox" checked={showEdgeLabels} onChange={event => setShowEdgeLabels(event.target.checked)}/> Relationship labels</label><div className="graph-display-kinds"><small>Relationship types</small>{relationshipKinds.length ? relationshipKinds.map(item => <label key={item}><input type="checkbox" checked={!visibleRelationshipKinds || visibleRelationshipKinds.includes(item)} onChange={() => setVisibleRelationshipKinds(current => { if (!current) return relationshipKinds.filter(kind => kind !== item); return current.includes(item) ? current.filter(kind => kind !== item) : [...current, item] })}/>{item}</label>) : <span>No relationships</span>}<button onClick={() => setVisibleRelationshipKinds(null)} disabled={!visibleRelationshipKinds}>Show all types</button></div></div>}
    {selectionMenuOpen && <div className="graph-selection-popover"><header><b>Selection tools</b><button onClick={() => setSelectionMenuOpen(false)} aria-label="Close selection tools">×</button></header><div className="graph-selection-actions"><button onClick={() => setLassoMode(value => !value)}>{lassoMode ? 'Disable area select' : 'Enable area select'}</button><button onClick={copySelection} disabled={!selectedEntities.length}>Copy values</button><button onClick={exportSelection} disabled={!selectedEntities.length}>Export selection</button><button onClick={showSelectedNeighborhood} disabled={!selectedIds.length}>{neighborhoodOnly ? 'Show full graph' : 'Selected neighborhood'}</button><button onClick={showSelectedComponents} disabled={!selectedIds.length}>{componentOnly ? 'Show full graph' : 'Connected component'}</button></div><label className="graph-selection-depth">Neighborhood depth<select value={analysisDepth} onChange={event => setAnalysisDepth(Number(event.target.value))}><option value={1}>1 hop</option><option value={2}>2 hops</option><option value={3}>3 hops</option></select></label><form className="graph-selection-save" onSubmit={event => { event.preventDefault(); saveSelectionSet() }}><input value={selectionSetName} onChange={event => setSelectionSetName(event.target.value)} placeholder="Selection set name"/><button disabled={!selectedIds.length || !selectionSetName.trim()}>Save set</button></form>{selectionSets.length > 0 && <div className="graph-selection-sets"><small>Saved sets</small>{selectionSets.map(item => <div key={item.name}><button onClick={() => applySelectionSet(item)} title={`Load ${item.name}`}>{item.name}<span>{item.ids.length}</span></button><button onClick={() => deleteSelectionSet(item.name)} aria-label={`Delete ${item.name}`}>×</button></div>)}</div>}</div>}
  </section>

  return <main className={`page feature-page network-page${graphExpanded ? ' network-expanded' : ''}`}>
    {networkEditor && <ServiceNetworkEditor project={projectId} network={networkEditor === 'edit' && serviceNetwork ? { ...serviceNetwork, revision: Math.max(serviceNetwork.revision, preferenceRevisionRef.current) } : undefined} onClose={() => setNetworkEditor(null)} onSaved={row => { preferenceRevisionRef.current = row.revision; setNetworkEditor(null); selectNetwork(row.id) }} />}
    {networkSelection && <ServiceNetworkPicker project={projectId} source={{ kind: 'graph', ...networkSelection }} onClose={() => setNetworkSelection(null)} />}
    <section className="graph-workbench"><section className="panel graph-canvas"><div ref={hostRef} className="cytoscape-host" /><GraphMagnifier enabled={magnifierEnabled} scale={magnifierScale} graph={cyRef.current} hostRef={hostRef} fontFamily={graphFont} hideLabels={labelPolicy === 'none'} /><canvas ref={minimapRef} className="graph-minimap" aria-label="Graph minimap" onClick={minimapClick} />{graphExpanded && <button className="graph-expanded-exit" onClick={() => setGraphExpanded(false)} aria-label="Exit full workspace">×</button>}{touchLabel && <div className="graph-touch-label" style={{ left: touchLabel.x, top: touchLabel.y }} aria-live="polite">{touchLabel.text}</div>}{mobileTouchNodeId && selected && <div className="graph-touch-actions" aria-label="Selected node actions"><button onClick={() => setMobileInspectorOpen(true)}>Inspect</button><button onClick={() => { setFocusId(mobileTouchNodeId); setMobileMenuId('') }}>Focus</button><button onClick={() => void navigator.clipboard?.writeText(selected.value || selected.label)}>Copy</button></div>}{mobileMenuId && selected && <div className="graph-touch-menu" aria-label="Node actions"><button onClick={() => { setMobileInspectorOpen(true); setMobileMenuId('') }}>◉<span>Inspect</span></button><button onClick={() => { setFocusId(mobileMenuId); setMobileMenuId('') }}>◎<span>Focus</span></button><button onClick={() => { void navigator.clipboard?.writeText(selected.value || selected.label); setMobileMenuId('') }}>⧉<span>Copy</span></button><button onClick={() => setMobileMenuId('')}>×<span>Close</span></button></div>}{graph.isPending && !graph.data && <div className="graph-overlay"><Spinner label="Loading graph…" /></div>}{!visibleEntities.length && !graph.isPending && <div className="graph-overlay">No entities match the active filters.</div>}</section>
      <aside className={`panel graph-inspector${mobileInspectorOpen ? ' mobile-inspector-open' : ''}`}>
        {graphControls}
        {graphStatus}
        {selected ? <>
          <section className="graph-selected-card">
            <header><div><b>{selected.label}</b><span>{selected.kind} · {selected.source}</span></div><button className="graph-mobile-close" onClick={() => setMobileInspectorOpen(false)} aria-label="Close inspector">×</button><button className="danger" onClick={() => { if (selected.source === 'manual' && confirm('Delete this analyst entity?')) deleteEntity.mutate(selected.id) }}>Delete</button></header>
            <dl className="graph-properties"><dt>Value</dt><dd><code>{selected.value || selected.label}</code></dd><dt>Confidence</dt><dd>{Math.round(selected.confidence * 100)}%</dd><dt>Relationships</dt><dd>{selectedRelationships.length}</dd></dl>
            <div className="graph-actions"><select value={selectedTransform} onChange={event => { setSelectedTransform(event.target.value); setTransformInputSelection(''); setTransformParameters({}) }}><option value="">Run transform…</option>{runnableTransforms.map(item => <option value={item.id} key={item.id}>{item.display_name}{item.requires_approval ? ' · approval' : ''}</option>)}</select><button disabled={!selectedTransform || !transformInput || transform.isPending || preflight.isFetching || preflight.isError || !preflight.data?.ready} onClick={() => transform.mutate()}>Run</button></div>{selectedTransform && <ExecutionPreflight projectId={projectId} report={preflight.data} pending={preflight.isFetching} error={preflight.error} onRecheck={() => void preflight.refetch()} />}
            {activeTransform && <div className="transform-parameters"><small>{activeTransform.description || 'Transform parameters'}</small><label>Input source<select aria-label="Graph transform input source" value={transformInputSelection} onChange={event => setTransformInputSelection(event.target.value)}>{activeTransform.input_types.includes(selected.kind) ? <option value={`entity:${selected.id}`}>{selected.label} · selected {selected.kind}</option> : null}{compatibleTransformOutputs.length ? <optgroup label="Previous transform output">{compatibleTransformOutputs.map(output => <option value={`job:${output.job.id}`} key={output.job.id}>{output.manifest?.display_name || output.job.transform_id} · {output.entities.length} compatible {output.entities.length === 1 ? 'entity' : 'entities'}</option>)}</optgroup> : null}</select></label>{activeTransform.parameters.map(parameter => { const key = String(parameter.key || ''); return <label key={key}>{String(parameter.label || key)}<input value={transformParameters[key] || String(parameter.default || '')} onChange={event => setTransformParameters({ ...transformParameters, [key]: event.target.value })} placeholder={key} /></label> })}<span className={`transform-risk risk-${activeTransform.mode}`}>{activeTransform.mode}{activeTransform.requires_approval ? ' · approval required' : ''}</span></div>}
            <div className="graph-relationships"><b>Relationships</b>{selectedRelationships.slice((currentRelationshipPage - 1) * 100, currentRelationshipPage * 100).map(edge => <span key={edge.id}>{edge.kind}: {edge.source_id === selected.id ? edge.target_id : edge.source_id}</span>)}{relationshipPages > 1 && <div className="graph-relationship-pages"><button aria-label="Previous relationships" disabled={currentRelationshipPage === 1} onClick={() => setRelationshipPage(currentRelationshipPage - 1)}>‹</button><small>{currentRelationshipPage} / {relationshipPages} · {selectedRelationships.length} links</small><button aria-label="Next relationships" disabled={currentRelationshipPage === relationshipPages} onClick={() => setRelationshipPage(currentRelationshipPage + 1)}>›</button></div>}</div>
            <div className="graph-provenance"><b>Provenance</b>{selected.provenance.length ? selected.provenance.map((item, index) => <span key={`${String(item.source || item.tool_key || 'source')}-${index}`}>{String(item.source || item.tool_key || 'source')}{item.tool_key ? ` · ${String(item.tool_key)}` : ''}{item.transform_job_id ? ` · job ${String(item.transform_job_id)}` : ''}</span>) : <small>No source metadata recorded.</small>}</div>
            <section className="graph-evidence-panel"><header><b>Evidence</b><span>{selectedEvidence.data?.length || 0} linked</span></header>{selectedEvidence.data?.slice(0, 4).map(item => <article key={item.id}><strong>{item.title}</strong><small>{item.kind} · {new Date(item.created_at).toLocaleString()}</small><p>{item.summary || item.source_type}</p></article>)}{!selectedEvidence.isPending && !selectedEvidence.data?.length && <small>No linked evidence yet.</small>}<textarea value={evidenceNote} onChange={event => setEvidenceNote(event.target.value)} placeholder="Add evidence note for this entity..." /><button onClick={() => createEntityEvidence.mutate()} disabled={!evidenceNote.trim() || createEntityEvidence.isPending}>{createEntityEvidence.isPending ? 'Saving...' : 'Save evidence note'}</button>{createEntityEvidence.isError && <p className="error">{createEntityEvidence.error.message}</p>}</section>
            <details><summary>Properties</summary><pre>{JSON.stringify(selected.data, null, 2)}</pre></details>
          </section>
          <section className="graph-identity-workbench"><header><div><b>Identity review</b><span>{selected.canonical_id ? `Canonical: ${selected.canonical_id}` : 'No canonical identity assigned'}</span></div><small>{identityCandidates.length} duplicate group{identityCandidates.length === 1 ? '' : 's'} detected</small></header>{selectedIdentityPeers.length ? <div className="graph-identity-candidates"><b>Potential duplicates for this entity</b>{selectedIdentityPeers.slice((currentIdentityPage - 1) * 50, currentIdentityPage * 50).map(peer => <div key={peer.id}><span><strong>{peer.label}</strong><small>{peer.kind} · {peer.source} · {Math.round(peer.confidence * 100)}%</small></span><button disabled={selected.source === 'derived' || peer.source === 'derived' || mergeEntity.isPending} title={selected.source === 'derived' || peer.source === 'derived' ? 'Derived entities must first be materialized as analyst entities' : 'Merge this persisted entity into the selected canonical entity'} onClick={() => { if (confirm(`Merge ${peer.label} into ${selected.label}?`)) mergeEntity.mutate(peer.id) }}>Merge into selected</button></div>)}{identityPages > 1 && <div className="graph-relationship-pages"><button aria-label="Previous duplicate candidates" disabled={currentIdentityPage === 1} onClick={() => setIdentityPage(currentIdentityPage - 1)}>‹</button><small>{currentIdentityPage} / {identityPages} · {selectedIdentityPeers.length} candidates</small><button aria-label="Next duplicate candidates" disabled={currentIdentityPage === identityPages} onClick={() => setIdentityPage(currentIdentityPage + 1)}>›</button></div>}</div> : <p className="muted">No exact kind/value duplicate was detected for the selected entity.</p>}<form className="graph-identity-form" onSubmit={event => { event.preventDefault(); updateIdentity.mutate() }}><label>Confidence<input type="number" min="0" max="1" step="0.05" value={confidenceDraft} onChange={event => setConfidenceDraft(event.target.value)} /></label><label>Alias<input value={aliasDraft} onChange={event => setAliasDraft(event.target.value)} placeholder="Alternate label or value" onKeyDown={event => { if (event.key === 'Enter') { event.preventDefault(); addAlias() } }} /></label><button type="button" onClick={addAlias} disabled={!aliasDraft.trim()}>Add alias</button><button type="submit" disabled={selected.source === 'derived' || updateIdentity.isPending}>{updateIdentity.isPending ? 'Saving…' : 'Save identity'}</button></form>{aliasValues.length ? <div className="graph-alias-list"><small>Aliases</small>{aliasValues.map(alias => <button type="button" key={alias} onClick={() => setAliasValues(current => current.filter(item => item !== alias))} title="Remove alias">{alias} ×</button>)}</div> : null}</section>
        </> : <div className="empty">Select an entity to inspect it.</div>}
        {transformJob.data && <section className={`graph-transform-activity transform-${transformJob.data.status}`}><header><div><b>Transform activity</b><span>{transformJob.data.transform_id} · {transformJob.data.status}</span></div>{['queued', 'running'].includes(transformJob.data.status) ? <button onClick={() => cancelTransform.mutate()} disabled={cancelTransform.isPending}>Cancel</button> : ['failed', 'cancelled'].includes(transformJob.data.status) ? <button onClick={() => retryTransform.mutate()} disabled={retryTransform.isPending}>Retry</button> : <span className="transform-complete">{transformJob.data.outputs_ingested ? 'Outputs ingested' : 'Completed'}</span>}</header><div className="transform-progress-track"><span style={{ width: `${transformJob.data.progress_total ? Math.min(100, Math.round(((transformJob.data.progress_completed || 0) / transformJob.data.progress_total) * 100)) : ['completed', 'failed', 'cancelled'].includes(transformJob.data.status) ? 100 : 18}%` }} /></div><div className="transform-activity-meta"><span>{transformJob.data.progress_total ? `${transformJob.data.progress_completed || 0}/${transformJob.data.progress_total} steps` : transformJob.data.message || 'Waiting for Docker operation…'}</span><button onClick={() => setTransformJobId('')} aria-label="Dismiss transform activity">×</button></div>{transformJob.data.logs?.length ? <details><summary>Recent logs ({transformJob.data.logs.length})</summary><pre>{transformJob.data.logs.slice(-8).join('\n')}</pre></details> : null}</section>}
        <form className="graph-form" onSubmit={event => { event.preventDefault(); if (entityDraft.label.trim()) createEntity.mutate() }}><b>Add analyst entity</b><input value={entityDraft.kind} onChange={event => setEntityDraft({ ...entityDraft, kind: event.target.value })} placeholder="Type"/><input value={entityDraft.label} onChange={event => setEntityDraft({ ...entityDraft, label: event.target.value })} placeholder="Label"/><input value={entityDraft.value} onChange={event => setEntityDraft({ ...entityDraft, value: event.target.value })} placeholder="Canonical value"/><button>Add entity</button></form>
        <form className="graph-form" onSubmit={event => { event.preventDefault(); if (relationshipDraft.source_id && relationshipDraft.target_id) createRelationship.mutate() }}><b>Add relationship</b><input value={relationshipDraft.source_id} onChange={event => setRelationshipDraft({ ...relationshipDraft, source_id: event.target.value })} placeholder="Source entity ID"/><input value={relationshipDraft.target_id} onChange={event => setRelationshipDraft({ ...relationshipDraft, target_id: event.target.value })} placeholder="Target entity ID"/><input value={relationshipDraft.kind} onChange={event => setRelationshipDraft({ ...relationshipDraft, kind: event.target.value })} placeholder="Relationship type"/><button>Add link</button></form>
      </aside></section>
  </main>
}
