import cytoscape, { type LayoutOptions } from 'cytoscape'
import { type LayoutRequest, type LayoutResult, validPosition } from './graphPerformance'
import { nodeFootprint, separateNodes } from './graphSpacing'

self.onmessage = (event: MessageEvent<LayoutRequest>) => {
  const { nodes, edges, mode, orientation } = event.data
  let cy: cytoscape.Core | undefined
  try {
    // A separate thread owns the expensive simulation; no application data or
    // renderer is copied here, just the bounded topology and numeric positions.
    const footprint = nodeFootprint()
    // Numeric proxy boxes let native layouts reserve label space without fonts,
    // DOM measurements or a renderer. The final pass handles residual overlap.
    cy = cytoscape({ headless: true, styleEnabled: true,
      style: [{ selector: 'node', style: { width: footprint.width, height: footprint.height, label: '' } }], elements: [
      ...nodes.map(node => ({ data: { id: node.id }, position: { x: node.x, y: node.y } })),
      ...edges.map(edge => ({ data: edge })),
    ], layout: { name: 'preset', fit: false } })
    const root = nodes.find(node => node.kind === 'target' || node.kind === 'service')?.id
    const options = mode === 'hierarchy' ? { name: 'breadthfirst', directed: true, roots: root ? [root] : undefined, spacingFactor: 1.3 }
      : mode === 'radial' ? { name: 'concentric', concentric: (node: cytoscape.NodeSingular) => node.id() === root ? 3 : 1, levelWidth: () => 1 }
        : mode === 'concentric' ? { name: 'concentric', concentric: (node: cytoscape.NodeSingular) => node.degree(), levelWidth: () => 2 }
          : mode === 'timeline' ? { name: 'grid', rows: 1, cols: Math.max(1, nodes.length) }
            : { name: 'cose', numIter: nodes.length > 150 ? 120 : 250, randomize: true, componentSpacing: 80, idealEdgeLength: () => footprint.width + 24 }
    // Headless instances have no real viewport. Supplying explicit bounds avoids
    // breadth-first/concentric layouts deriving enormous coordinates from it.
    const side = Math.max(800, Math.ceil(Math.sqrt(nodes.length)) * 100)
    cy.layout({ ...options, boundingBox: { x1: 0, y1: 0, w: side, h: side }, animate: false, fit: false, padding: 40 } as LayoutOptions).run()
    const positions: LayoutResult['positions'] = Object.create(null)
    for (const node of cy.nodes()) {
      const position = node.position()
      if (!validPosition(position)) throw Error('Invalid layout position')
      positions[node.id()] = orientation === 'landscape' && mode !== 'timeline' ? { x: position.y, y: -position.x } : { x: position.x, y: position.y }
    }
    self.postMessage({ positions: separateNodes(nodes, positions) } satisfies LayoutResult)
  } catch {
    self.postMessage({ positions: {}, error: 'Layout unavailable' } satisfies LayoutResult)
  } finally { cy?.destroy() }
}
