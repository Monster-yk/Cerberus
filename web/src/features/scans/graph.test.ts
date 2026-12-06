import { packages } from '@/test/fixtures'
import { buildGraph, pathToRoot } from './graph'

describe('dependency graph', () => {
  it('lays out by depth from direct dependencies', () => {
    const g = buildGraph(packages, new Set())
    const depth = Object.fromEntries(g.nodes.map((n) => [n.pkg.name, n.depth]))
    expect(depth).toEqual({ express: 0, 'body-parser': 1, qs: 1, debug: 2 })
    expect(g.edges).toHaveLength(4)
    expect(g.collapsed).toBe(false)
  })
  it('collapses large graphs to vulnerable paths', () => {
    const g = buildGraph(packages, new Set(['npm:debug@2.6.9']), 2)
    expect(g.collapsed).toBe(true)
    expect(g.nodes.map((n) => n.pkg.name).sort()).toEqual(['body-parser', 'debug', 'express'])
    expect(g.nodes.find((n) => n.pkg.name === 'debug')?.vulnerable).toBe(true)
  })
  it('finds the shortest path to a root', () => {
    const p = pathToRoot(packages, 'npm:debug@2.6.9')
    expect(p[0]).toBe('npm:express@4.17.1')
    expect(p[p.length - 1]).toBe('npm:debug@2.6.9')
    expect(pathToRoot(packages, 'npm:qs@6.7.0')).toHaveLength(2)
  })
})
