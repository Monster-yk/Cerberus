import { useMemo, useState } from 'react'
import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import type { Finding, Package } from '@/api/client'
import { vulnerableNames } from './ScanDetailPage'
import { buildGraph, pathToRoot } from './graph'

export default function DependencyGraph({ pkgs, vulns }: { pkgs: Package[]; vulns: Finding[] }) {
  const [selected, setSelected] = useState<string | null>(null)
  const vulnIds = useMemo(() => {
    const names = vulnerableNames(vulns)
    return new Set(pkgs.filter((p) => names.has(`${p.name}@${p.version}`)).map((p) => p.id))
  }, [pkgs, vulns])
  const graph = useMemo(() => buildGraph(pkgs, vulnIds), [pkgs, vulnIds])
  const path = useMemo(() => new Set(selected ? pathToRoot(pkgs, selected) : []), [pkgs, selected])

  const { nodes, edges } = useMemo(() => {
    const perDepth = new Map<number, number>()
    const nodes: Node[] = graph.nodes.map((n) => {
      const row = perDepth.get(n.depth) ?? 0
      perDepth.set(n.depth, row + 1)
      const onPath = path.has(n.id)
      return {
        id: n.id,
        position: { x: n.depth * 260, y: row * 60 },
        data: { label: `${n.pkg.name}@${n.pkg.version}` },
        className: [
          'rounded border px-2 py-1 text-xs',
          n.vulnerable ? 'border-red-600 bg-red-50 text-red-900 font-semibold' : 'border-slate-300 bg-white text-slate-800',
          onPath ? 'ring-2 ring-indigo-500' : '',
        ].join(' '),
      }
    })
    const edges: Edge[] = graph.edges.map((e) => ({
      id: `${e.source}->${e.target}`,
      source: e.source,
      target: e.target,
      markerEnd: { type: MarkerType.ArrowClosed },
      animated: path.has(e.source) && path.has(e.target),
    }))
    return { nodes, edges }
  }, [graph, path])

  return (
    <div>
      <p className="mb-2 text-sm text-slate-500">
        {graph.collapsed
          ? `Showing ${graph.nodes.length} of ${pkgs.length} packages: the vulnerable ones and the paths that pull them in.`
          : `${pkgs.length} packages.`}{' '}
        Red packages are vulnerable; click one to highlight how it is introduced.
      </p>
      {selected && (
        <p className="mb-2 text-sm" aria-live="polite">
          Path: <span className="font-mono">{pathToRoot(pkgs, selected).reverse().map((id) => id.split(':').slice(1).join(':')).join(' → ')}</span>
        </p>
      )}
      <div className="h-[32rem] rounded border border-slate-200 dark:border-slate-800">
        <ReactFlow nodes={nodes} edges={edges} fitView nodesConnectable={false} onNodeClick={(_, n) => setSelected(n.id)} proOptions={{ hideAttribution: true }}>
          <Background />
          <Controls />
        </ReactFlow>
      </div>
    </div>
  )
}
