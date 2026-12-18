// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import { GRAPHIFY_OUT_DIR } from './shared.js';

export const GRAPH_TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|e2e)\//i;

export const STRUCTURAL_RELATIONS = new Set<string>([
  'contains',
  'rationale_for',
  'documented_in',
  'defines',
  'declares',
  'method',
]);

export interface RawGraphNode {
  id?: string;
  source_file?: string;
  file?: string;
}

export interface RawGraphLink {
  source?: string;
  target?: string;
  source_file?: string;
  relation?: string;
  reverse_import?: boolean;
}

export function resolveSubgraphPrefixForTopology(relGraph: string): string {
  const norm = relGraph.replace(/\\/g, '/').replace(/^\.\//, '');
  const marker = `/${GRAPHIFY_OUT_DIR}/`;
  const idx = norm.lastIndexOf(marker);
  return idx > 0 ? norm.slice(0, idx) : '';
}

export function qualifyTopologyPath(rawPath: string, subgraphPrefix: string): string {
  const norm = rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!subgraphPrefix || !norm || norm === 'unknown') {
    return norm;
  }
  if (norm === subgraphPrefix || norm.startsWith(`${subgraphPrefix}/`)) {
    return norm;
  }
  return `${subgraphPrefix}/${norm}`;
}

export function resolveGraphNodeFiles(
  nodes: readonly RawGraphNode[],
  subgraphPrefix = ''
): Map<string, string> {
  const nodeFileMap = new Map<string, string>();
  for (const node of nodes) {
    if (node.id) {
      const raw = node.source_file ?? node.file ?? node.id;
      nodeFileMap.set(node.id, qualifyTopologyPath(raw, subgraphPrefix));
    }
  }
  return nodeFileMap;
}

export function collectQualifiedGraphNodeFiles(
  nodes: readonly RawGraphNode[],
  subgraphPrefix: string
): string[] {
  const out: string[] = [];
  for (const node of nodes) {
    const raw = node.source_file ?? node.file ?? '';
    const qualified = qualifyTopologyPath(raw, subgraphPrefix);
    if (qualified && qualified !== 'unknown') {
      out.push(qualified);
    }
  }
  return out;
}

function isSameFileCallEdge(
  link: RawGraphLink,
  nodeFileMap: ReadonlyMap<string, string>,
  subgraphPrefix = ''
): boolean {
  const src = link.source ?? '';
  const tgt = link.target ?? '';
  const rawSrc = link.source_file ?? nodeFileMap.get(src) ?? '';
  const srcFile = qualifyTopologyPath(rawSrc, subgraphPrefix);
  const tgtFile = (nodeFileMap.get(tgt) ?? '').replace(/\\/g, '/');
  return Boolean(srcFile && srcFile === tgtFile);
}

function addDirectedAdjEdge(rawAdj: Map<string, Set<string>>, from: string, to: string): void {
  let set = rawAdj.get(from);
  if (!set) {
    set = new Set<string>();
    rawAdj.set(from, set);
  }
  set.add(to);
}

function collectDependencyAdjacency(
  links: readonly RawGraphLink[],
  nodeFileMap: ReadonlyMap<string, string>,
  subgraphPrefix = ''
): Map<string, string[]> {
  const rawAdj = new Map<string, Set<string>>();
  for (const link of links) {
    const src = link.source ?? '';
    const tgt = link.target ?? '';
    const rel = link.relation ?? '';
    if (!src || !tgt || src === tgt || STRUCTURAL_RELATIONS.has(rel)) {
      continue;
    }
    if (rel === 'calls' && isSameFileCallEdge(link, nodeFileMap, subgraphPrefix)) {
      continue;
    }
    addDirectedAdjEdge(rawAdj, src, tgt);
    if (link.reverse_import === true) {
      addDirectedAdjEdge(rawAdj, tgt, src);
    }
  }
  const adj = new Map<string, string[]>();
  for (const [key, vals] of rawAdj.entries()) {
    adj.set(key, Array.from(vals).sort((a, b) => a.localeCompare(b)));
  }
  return adj;
}

function formatCanonicalCycle(pathNodes: readonly string[], backTarget: string): string {
  const startIdx = pathNodes.indexOf(backTarget);
  const core = pathNodes.slice(startIdx);
  let minIdx = 0;
  for (let i = 1; i < core.length; i += 1) {
    if ((core[i] ?? '') < (core[minIdx] ?? '')) minIdx = i;
  }
  const rotated = [...core.slice(minIdx), ...core.slice(0, minIdx)];
  return [...rotated, rotated[0] ?? backTarget].join(' -> ');
}

interface CycleDfsState {
  readonly adj: ReadonlyMap<string, string[]>;
  readonly color: Map<string, number>;
  readonly pathStack: string[];
  readonly found: Set<string>;
}

interface CycleFrame {
  readonly node: string;
  readonly neighbors: readonly string[];
  nextIdx: number;
}

function visitCycleNode(startNode: string, state: CycleDfsState): void {
  const frames: CycleFrame[] = [
    { node: startNode, neighbors: state.adj.get(startNode) ?? [], nextIdx: 0 },
  ];
  state.color.set(startNode, 1);
  state.pathStack.push(startNode);

  while (frames.length > 0) {
    const frame = frames[frames.length - 1];
    if (!frame) break;
    if (frame.nextIdx >= frame.neighbors.length) {
      frames.pop();
      state.pathStack.pop();
      state.color.set(frame.node, 2);
      continue;
    }
    const nxt = frame.neighbors[frame.nextIdx] ?? '';
    frame.nextIdx += 1;
    const nxtColor = state.color.get(nxt) ?? 0;
    if (nxtColor === 1) {
      state.found.add(formatCanonicalCycle(state.pathStack, nxt));
    } else if (nxtColor === 0) {
      state.color.set(nxt, 1);
      state.pathStack.push(nxt);
      frames.push({ node: nxt, neighbors: state.adj.get(nxt) ?? [], nextIdx: 0 });
    }
  }
}

export function detectAstGraphCycles(
  links: readonly RawGraphLink[],
  nodeFileMap: ReadonlyMap<string, string>,
  relGraph: string,
  subgraphPrefix = ''
): string[] {
  const adj = collectDependencyAdjacency(links, nodeFileMap, subgraphPrefix);
  const state: CycleDfsState = {
    adj,
    color: new Map<string, number>(),
    pathStack: [],
    found: new Set<string>(),
  };
  for (const start of Array.from(adj.keys()).sort((a, b) => a.localeCompare(b))) {
    if ((state.color.get(start) ?? 0) === 0) {
      visitCycleNode(start, state);
    }
  }
  return Array.from(state.found)
    .sort((a, b) => a.localeCompare(b))
    .map((cycle) => `Ciclo de dependencia AST en ${relGraph}: ${cycle}`);
}
