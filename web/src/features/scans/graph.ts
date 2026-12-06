import type { Package } from '@/api/client'

export type GraphNode = { id: string; pkg: Package; depth: number; vulnerable: boolean }
export type GraphEdge = { source: string; target: string }
export type Graph = { nodes: GraphNode[]; edges: GraphEdge[]; collapsed: boolean }

/**
 * buildGraph lays packages out by depth from the direct dependencies. Large
 * graphs are collapsed to the vulnerable packages and every path that leads
 * to them, which is what a reviewer needs to see.
 */
export function buildGraph(pkgs: Package[], vulnerable: Set<string>, limit = 150): Graph {
  const byId = new Map(pkgs.map((p) => [p.id, p]))
  let keep = new Set(byId.keys())
  const collapsed = pkgs.length > limit
  if (collapsed) {
    keep = new Set()
    const stack = pkgs.filter((p) => vulnerable.has(p.id)).map((p) => p.id)
    while (stack.length) {
      const id = stack.pop()!
      if (keep.has(id) || !byId.has(id)) continue
      keep.add(id)
      stack.push(...(byId.get(id)?.parents ?? []))
    }
  }
  // Depth = shortest distance from a root (no parents / direct).
  const children = new Map<string, string[]>()
  for (const p of pkgs) for (const par of p.parents) children.set(par, [...(children.get(par) ?? []), p.id])
  const depth = new Map<string, number>()
  const queue = pkgs.filter((p) => p.direct || p.parents.length === 0).map((p) => p.id)
  for (const id of queue) depth.set(id, 0)
  for (let i = 0; i < queue.length; i++) {
    const id = queue[i]!
    for (const c of children.get(id) ?? []) {
      if (!depth.has(c)) {
        depth.set(c, depth.get(id)! + 1)
        queue.push(c)
      }
    }
  }
  const nodes = [...keep].map((id) => ({ id, pkg: byId.get(id)!, depth: depth.get(id) ?? 0, vulnerable: vulnerable.has(id) }))
  const edges: GraphEdge[] = []
  for (const n of nodes) for (const par of n.pkg.parents) if (keep.has(par)) edges.push({ source: par, target: n.id })
  return { nodes, edges, collapsed }
}

/** pathToRoot returns one shortest chain root → … → id, for "why is this here?". */
export function pathToRoot(pkgs: Package[], id: string): string[] {
  const byId = new Map(pkgs.map((p) => [p.id, p]))
  const prev = new Map<string, string | null>([[id, null]])
  const queue = [id]
  for (let i = 0; i < queue.length; i++) {
    const cur = queue[i]!
    const p = byId.get(cur)
    if (!p || p.direct || p.parents.length === 0) {
      const path: string[] = []
      for (let x: string | null | undefined = cur; x; x = prev.get(x)) path.push(x)
      return path
    }
    for (const par of p.parents) {
      if (!prev.has(par)) {
        prev.set(par, cur)
        queue.push(par)
      }
    }
  }
  return [id]
}
