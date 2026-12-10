// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

import * as path from 'node:path';
import { writeTextAtomicSafe } from './atomicWriter.js';
import { toPosixRel } from './projectDiscovery.js';
import { IMPACT_EXPLORER_FILENAME, type EcosystemImpactGraphDocument } from './types.js';

export function escapeHtmlText(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function escapeEmbeddedJsonForHtml(value: unknown): string {
  return JSON.stringify(value)
    .replaceAll('<', '\\u003c')
    .replaceAll('>', '\\u003e')
    .replaceAll('&', '\\u0026')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029');
}

const EXPLORER_CSS = `
:root {
  --bg: #0f172a;
  --panel: #111827;
  --panel-alt: #1e293b;
  --border: #334155;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --accent: #4f46e5;
  --upstream: #f59e0b;
  --downstream: #10b981;
  --cross: #f472b6;
}
* { box-sizing: border-box; }
:focus-visible { outline: 2px solid #818cf8; outline-offset: 2px; }
body {
  margin: 0;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  display: flex;
  flex-direction: column;
  height: 100vh;
  overflow: hidden;
}
header {
  padding: 12px 18px;
  border-bottom: 1px solid var(--border);
  background: var(--panel);
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  justify-content: space-between;
}
.title-group h1 { margin: 0; font-size: 16px; font-weight: 700; }
.title-group p { margin: 2px 0 0; font-size: 12px; color: var(--muted); }
.tabs { display: flex; gap: 6px; }
.tab-btn, button {
  background: var(--panel-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 12px;
  font-size: 12px;
  cursor: pointer;
}
.tab-btn.active { background: var(--accent); border-color: var(--accent); font-weight: 600; }
.toolbar {
  padding: 10px 18px;
  background: #0b1220;
  border-bottom: 1px solid var(--border);
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}
.toolbar input[type="search"], .toolbar select {
  background: var(--panel-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px;
  font-size: 12px;
}
.toolbar input[type="search"] { min-width: 240px; }
.toolbar label { font-size: 12px; color: var(--muted); display: flex; align-items: center; gap: 6px; }
.zoom-group { margin-left: auto; display: flex; gap: 6px; align-items: center; }
.workspace {
  flex: 1;
  display: grid;
  grid-template-columns: 1fr 360px;
  min-height: 0;
}
.main-pane { position: relative; overflow: hidden; display: flex; flex-direction: column; min-width: 0; }
.canvas-wrap { flex: 1; overflow: hidden; cursor: grab; position: relative; user-select: none; }
.canvas-wrap.dragging { cursor: grabbing; }
svg#impact-svg { width: 100%; height: 100%; display: block; }
.table-wrap { flex: 1; overflow: auto; padding: 12px 16px; display: none; }
.table-wrap.active { display: block; }
.canvas-wrap.hidden { display: none; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; }
th { position: sticky; top: 0; background: var(--panel); color: var(--muted); font-weight: 600; }
tr.node-row { cursor: pointer; }
tr.node-row:hover { background: rgba(99, 102, 241, 0.14); }
tr.node-row.selected { background: rgba(99, 102, 241, 0.28); }
tr.node-row.upstream { background: rgba(245, 158, 11, 0.16); }
tr.node-row.downstream { background: rgba(16, 185, 129, 0.16); }
.detail-pane {
  border-left: 1px solid var(--border);
  background: var(--panel);
  padding: 14px 16px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.badge {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 11px;
  background: var(--panel-alt);
  border: 1px solid var(--border);
}
.badge.up { border-color: var(--upstream); color: var(--upstream); }
.badge.down { border-color: var(--downstream); color: var(--downstream); }
.badge.cross { border-color: var(--cross); color: var(--cross); }
.detail-section h2 { margin: 0 0 6px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
.impact-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.impact-item {
  width: 100%;
  text-align: left;
  background: var(--panel-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 8px;
  font-size: 12px;
  cursor: pointer;
}
.impact-item:hover { border-color: var(--accent); }
.citation { display: block; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: var(--muted); margin-top: 2px; word-break: break-all; }
.copy-btn { background: var(--accent); border-color: var(--accent); font-weight: 600; width: 100%; padding: 8px 12px; }
.legend { display: flex; gap: 10px; flex-wrap: wrap; font-size: 11px; color: var(--muted); }
.dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; margin-right: 4px; }
`;

const EXPLORER_JS = `
(function () {
  const LAYER_TITLES = [
    '0 · UI / Pantallas',
    '1 · HTTP Endpoints',
    '2 · Servicios / Handlers',
    '3 · Modelos / DTOs',
    '4 · Tablas / Colas / Externos'
  ];
  const PALETTE = ['#38bdf8', '#a78bfa', '#34d399', '#fbbf24', '#fb7185', '#22d3ee', '#c084fc'];
  const rawEl = document.getElementById('qa11x-impact-data');
  const DATA = rawEl ? JSON.parse(rawEl.textContent || '{}') : { nodes: [], edges: [], stats: {} };
  const NODES = Array.isArray(DATA.nodes) ? DATA.nodes : [];
  const EDGES = Array.isArray(DATA.edges) ? DATA.edges : [];
  const NODE_BY_ID = new Map(NODES.map((n) => [n.id, n]));

  const FORWARD = new Map();
  const REVERSE = new Map();
  const CROSS_NODE_IDS = new Set();
  for (const e of EDGES) {
    if (!FORWARD.has(e.source)) FORWARD.set(e.source, []);
    FORWARD.get(e.source).push(e.target);
    if (!REVERSE.has(e.target)) REVERSE.set(e.target, []);
    REVERSE.get(e.target).push(e.source);
    if (e.cross_repo) {
      CROSS_NODE_IDS.add(e.source);
      CROSS_NODE_IDS.add(e.target);
    }
  }

  const projects = Array.from(new Set(NODES.map((n) => n.project_slug))).sort();
  const kinds = Array.from(new Set(NODES.map((n) => n.kind))).sort();
  const projectColor = new Map(projects.map((p, idx) => [p, PALETTE[idx % PALETTE.length]]));

  const COPY_BTN_LABEL = 'Copiar reporte de impacto (Markdown)';
  const state = {
    tab: 'svg',
    search: '',
    project: 'all',
    kind: 'all',
    crossOnly: false,
    depth: 3,
    selectedId: null,
    scale: 1,
    tx: 24,
    ty: 24,
    dragging: false,
    dragMoved: false,
    dragStartedOnNode: false,
    suppressClick: false,
    suppressClickTimer: null,
    copyResetTimer: null,
    copyReqSeq: 0,
    dragDownX: 0,
    dragDownY: 0,
    dragStartX: 0,
    dragStartY: 0,
  };

  function clearSuppressClickTimer() {
    if (state.suppressClickTimer !== null) {
      clearTimeout(state.suppressClickTimer);
      state.suppressClickTimer = null;
    }
  }

  function clearCopyResetTimer() {
    if (state.copyResetTimer !== null) {
      clearTimeout(state.copyResetTimer);
      state.copyResetTimer = null;
    }
  }

  function isInsideNodeCard(target) {
    let cur = target;
    while (cur) {
      if (typeof cur.getAttribute === 'function' && cur.getAttribute('data-node-id')) {
        return true;
      }
      cur = cur.parentNode || null;
    }
    return false;
  }

  const svgEl = document.getElementById('impact-svg');
  const SVG_NS = svgEl.namespaceURI;
  const canvasWrap = document.getElementById('canvas-wrap');
  const tableWrap = document.getElementById('table-wrap');
  const tableBody = document.getElementById('matrix-body');
  const detailBox = document.getElementById('detail-box');
  const searchInput = document.getElementById('search-input');
  const projectSelect = document.getElementById('project-filter');
  const kindSelect = document.getElementById('kind-filter');
  const crossCheck = document.getElementById('cross-filter');
  const depthSelect = document.getElementById('depth-select');
  const tabSvgBtn = document.getElementById('tab-svg');
  const tabTableBtn = document.getElementById('tab-table');
  const statusBar = document.getElementById('status-summary');

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    }
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function svgNode(tag, attrs, text) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    }
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function populateSelect(selectEl, values, allLabel) {
    selectEl.replaceChildren(el('option', { value: 'all' }, allLabel));
    for (const v of values) selectEl.appendChild(el('option', { value: v }, v));
  }
  populateSelect(projectSelect, projects, 'Todos los proyectos');
  populateSelect(kindSelect, kinds, 'Todos los tipos');

  function runBfs(startId, adjMap, maxDepth) {
    const visited = new Map();
    const queue = [[startId, 0]];
    let head = 0;
    while (head < queue.length) {
      const [cur, d] = queue[head++];
      if (d >= maxDepth) continue;
      for (const nxt of adjMap.get(cur) || []) {
        if (nxt === startId || visited.has(nxt)) continue;
        visited.set(nxt, d + 1);
        queue.push([nxt, d + 1]);
      }
    }
    return visited;
  }

  function computeImpact(selectedId) {
    if (!selectedId || !NODE_BY_ID.has(selectedId)) {
      return { upstream: new Map(), downstream: new Map() };
    }
    return {
      upstream: runBfs(selectedId, REVERSE, state.depth),
      downstream: runBfs(selectedId, FORWARD, state.depth),
    };
  }

  function getFilteredNodes() {
    const q = state.search.trim().toLowerCase();
    return NODES.filter((n) => {
      if (state.project !== 'all' && n.project_slug !== state.project) return false;
      if (state.kind !== 'all' && n.kind !== state.kind) return false;
      if (state.crossOnly && !CROSS_NODE_IDS.has(n.id)) return false;
      if (q) {
        const hay = (n.label + ' ' + n.project_slug + ' ' + n.kind + ' ' + (n.citation || '')).toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function buildImpactMarkdown(node, impact) {
    const lines = [
      '# Reporte de Impacto Cross-Repo',
      '',
      '- **Nodo seleccionado:** \`' + node.label + '\` (' + node.kind + ' · \`' + node.project_slug + '\`)',
      '- **Cita:** \`' + (node.citation || node.id) + '\`',
      '- **Profundidad BFS:** ' + state.depth,
      '',
      '## Upstream — Afectados (' + impact.upstream.size + ')',
    ];
    if (impact.upstream.size === 0) {
      lines.push('- Ningún componente upstream detectado.');
    } else {
      for (const [id, hop] of impact.upstream.entries()) {
        const item = NODE_BY_ID.get(id);
        if (item) lines.push('- [+' + hop + '] **' + item.label + '** (\`' + item.project_slug + '\`, \`' + (item.citation || item.id) + '\`)');
      }
    }
    lines.push('', '## Downstream — Dependencias (' + impact.downstream.size + ')');
    if (impact.downstream.size === 0) {
      lines.push('- Ninguna dependencia downstream detectada.');
    } else {
      for (const [id, hop] of impact.downstream.entries()) {
        const item = NODE_BY_ID.get(id);
        if (item) lines.push('- [+' + hop + '] **' + item.label + '** (\`' + item.project_slug + '\`, \`' + (item.citation || item.id) + '\`)');
      }
    }
    return lines.join('\\n');
  }

  function copyMarkdownText(text, btn) {
    const reqSeq = ++state.copyReqSeq;
    const done = () => {
      if (reqSeq !== state.copyReqSeq || !btn.parentNode) return;
      clearCopyResetTimer();
      btn.textContent = 'Copiado al portapapeles';
      state.copyResetTimer = setTimeout(() => {
        state.copyResetTimer = null;
        if (btn.parentNode) btn.textContent = COPY_BTN_LABEL;
      }, 1600);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => {
        fallbackCopy(text);
        done();
      });
      return;
    }
    fallbackCopy(text);
    done();
  }

  function fallbackCopy(text) {
    const ta = el('textarea', { style: 'position:fixed;opacity:0' });
    ta.value = text;
    document.body.appendChild(ta);
    try {
      ta.select();
      document.execCommand('copy');
    } catch (_err) {
      // Fallback copy unavailable in restricted context
    } finally {
      if (ta.parentNode) ta.parentNode.removeChild(ta);
    }
  }

  function bindActivateKey(targetEl, handler) {
    targetEl.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ' || ev.key === 'Spacebar') {
        ev.preventDefault();
        ev.stopPropagation();
        handler();
      }
    });
  }

  function renderImpactList(title, entriesMap, badgeClass) {
    const sec = el('div', { class: 'detail-section' });
    sec.appendChild(el('h2', null, title + ' (' + entriesMap.size + ')'));
    if (entriesMap.size === 0) {
      sec.appendChild(el('p', { class: 'citation' }, 'Sin elementos en el radio actual.'));
      return sec;
    }
    const ul = el('ul', { class: 'impact-list' });
    for (const [id, hop] of entriesMap.entries()) {
      const target = NODE_BY_ID.get(id);
      if (!target) continue;
      const li = el('li');
      const btn = el('button', {
        type: 'button',
        class: 'impact-item',
        tabindex: '0',
        'aria-label': 'Seleccionar ' + target.label + ' (' + target.project_slug + '), hop ' + hop,
      });
      const top = el('span', { style: 'display:block' });
      top.appendChild(el('span', { class: 'badge ' + badgeClass }, 'hop ' + hop));
      top.appendChild(document.createTextNode(' ' + target.label + ' (' + target.project_slug + ')'));
      btn.appendChild(top);
      btn.appendChild(el('span', { class: 'citation' }, target.citation || target.id));
      btn.addEventListener('click', () => selectNode(target.id));
      li.appendChild(btn);
      ul.appendChild(li);
    }
    sec.appendChild(ul);
    return sec;
  }

  function renderDetailPanel(impact) {
    state.copyReqSeq += 1;
    clearCopyResetTimer();
    const node = state.selectedId ? NODE_BY_ID.get(state.selectedId) : null;
    if (!node) {
      const hint = el('div');
      hint.appendChild(el('h2', null, 'Inspección de Radio de Impacto'));
      hint.appendChild(
        el(
          'p',
          { class: 'citation' },
          'Haz clic en cualquier pantalla, endpoint, servicio, modelo o tabla para calcular el BFS bidireccional (Upstream afectados vs Downstream dependencias).'
        )
      );
      detailBox.replaceChildren(hint);
      return;
    }
    const frag = document.createDocumentFragment();
    const head = el('div', { class: 'detail-section' });
    head.appendChild(el('h2', null, 'Nodo Seleccionado'));
    head.appendChild(el('div', { style: 'font-size:15px;font-weight:700;margin-bottom:6px' }, node.label));
    const badges = el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px' });
    badges.appendChild(el('span', { class: 'badge' }, node.project_slug));
    badges.appendChild(el('span', { class: 'badge' }, node.kind));
    badges.appendChild(el('span', { class: 'badge' }, LAYER_TITLES[node.layer] || ('Capa ' + node.layer)));
    if (CROSS_NODE_IDS.has(node.id)) badges.appendChild(el('span', { class: 'badge cross' }, 'cross-repo'));
    head.appendChild(badges);
    head.appendChild(el('span', { class: 'citation' }, node.citation || node.id));
    frag.appendChild(head);

    const copyBtn = el('button', { class: 'copy-btn', type: 'button' }, COPY_BTN_LABEL);
    copyBtn.addEventListener('click', () => copyMarkdownText(buildImpactMarkdown(node, impact), copyBtn));
    frag.appendChild(copyBtn);

    frag.appendChild(renderImpactList('Upstream · Afectados', impact.upstream, 'up'));
    frag.appendChild(renderImpactList('Downstream · Dependencias', impact.downstream, 'down'));
    detailBox.replaceChildren(frag);
  }

  function renderSvgCanvas(filteredNodes, impact) {
    const visibleIds = new Set(filteredNodes.map((n) => n.id));
    const byLayer = [[], [], [], [], []];
    for (const n of filteredNodes) {
      const idx = Math.max(0, Math.min(4, Number(n.layer) || 0));
      byLayer[idx].push(n);
    }

    const colW = 240;
    const colGap = 76;
    const cardW = 216;
    const cardH = 54;
    const rowGap = 16;
    const headerY = 26;
    const pos = new Map();

    const viewport = svgNode('g', {
      id: 'svg-viewport',
      transform: 'translate(' + state.tx + ',' + state.ty + ') scale(' + state.scale + ')',
    });

    let maxColHeight = 240;
    for (let layer = 0; layer < 5; layer += 1) {
      const x = layer * (colW + colGap);
      const colHeight = Math.max(240, byLayer[layer].length * (cardH + rowGap) + 64);
      if (colHeight > maxColHeight) maxColHeight = colHeight;
      viewport.appendChild(
        svgNode('rect', {
          x: x - 8,
          y: 0,
          width: colW,
          height: colHeight,
          rx: 10,
          fill: '#111827',
          stroke: '#1e293b',
        })
      );
      viewport.appendChild(
        svgNode(
          'text',
          { x: x + 4, y: headerY, fill: '#94a3b8', 'font-size': 12, 'font-weight': 700 },
          LAYER_TITLES[layer]
        )
      );
      byLayer[layer].forEach((node, idx) => {
        const y = 44 + idx * (cardH + rowGap);
        pos.set(node.id, { x: x + 4, y, cx: x + 4 + cardW / 2, cy: y + cardH / 2 });
      });
    }
    const totalViewW = 5 * colW + 4 * colGap + 48;
    const totalViewH = maxColHeight + 48;
    svgEl.setAttribute('viewBox', '0 0 ' + totalViewW + ' ' + totalViewH);
    svgEl.setAttribute('preserveAspectRatio', 'xMidYMin meet');

    const hasSel = Boolean(state.selectedId && visibleIds.has(state.selectedId));
    for (const e of EDGES) {
      const p1 = pos.get(e.source);
      const p2 = pos.get(e.target);
      if (!p1 || !p2) continue;
      const inUp = impact.upstream.has(e.source) && (impact.upstream.has(e.target) || e.target === state.selectedId);
      const inDown = (impact.downstream.has(e.source) || e.source === state.selectedId) && impact.downstream.has(e.target);
      let stroke = e.cross_repo ? '#ec4899' : '#475569';
      let opacity = hasSel ? 0.16 : 0.72;
      if (inUp) { stroke = '#f59e0b'; opacity = 0.95; }
      if (inDown) { stroke = '#10b981'; opacity = 0.95; }
      let d;
      if (p1.x === p2.x) {
        const rx = p1.x + cardW;
        const arc = 48;
        d = 'M ' + rx + ' ' + p1.cy + ' C ' + (rx + arc) + ' ' + p1.cy + ', ' + (rx + arc) + ' ' + p2.cy + ', ' + rx + ' ' + p2.cy;
      } else {
        const dir = p2.x > p1.x ? 1 : -1;
        const x1 = p1.x + (dir > 0 ? cardW : 0);
        const x2 = p2.x + (dir > 0 ? 0 : cardW);
        const dx = Math.max(40, Math.abs(x2 - x1) * 0.45);
        d = 'M ' + x1 + ' ' + p1.cy + ' C ' + (x1 + dir * dx) + ' ' + p1.cy + ', ' + (x2 - dir * dx) + ' ' + p2.cy + ', ' + x2 + ' ' + p2.cy;
      }
      const pathAttrs = {
        d,
        fill: 'none',
        stroke,
        'stroke-width': inUp || inDown ? 2.4 : 1.4,
        opacity,
      };
      if (e.cross_repo) pathAttrs['stroke-dasharray'] = '5 4';
      const pathEl = svgNode('path', pathAttrs);
      pathEl.appendChild(svgNode('title', null, e.label + (e.cross_repo ? ' [cross-repo]' : '')));
      viewport.appendChild(pathEl);
    }

    for (const node of filteredNodes) {
      const p = pos.get(node.id);
      if (!p) continue;
      const isSel = node.id === state.selectedId;
      const isUp = impact.upstream.has(node.id);
      const isDown = impact.downstream.has(node.id);
      let stroke = projectColor.get(node.project_slug) || '#475569';
      let fill = '#1e293b';
      let opacity = hasSel && !isSel && !isUp && !isDown ? 0.25 : 1;
      if (isSel) { stroke = '#6366f1'; fill = '#312e81'; }
      else if (isUp) { stroke = '#f59e0b'; fill = '#451a03'; }
      else if (isDown) { stroke = '#10b981'; fill = '#064e3b'; }

      const g = svgNode('g', {
        'data-node-id': node.id,
        tabindex: '0',
        role: 'button',
        'aria-label': node.label + ' (' + node.project_slug + ' · ' + node.kind + ')',
        'aria-pressed': isSel ? 'true' : 'false',
        transform: 'translate(' + p.x + ',' + p.y + ')',
        opacity,
        style: 'cursor:pointer',
      });
      g.appendChild(svgNode('rect', { width: cardW, height: cardH, rx: 8, fill, stroke, 'stroke-width': isSel ? 2.6 : 1.4 }));
      const shortLabel = node.label.length > 26 ? node.label.slice(0, 25) + '…' : node.label;
      const rawSub = node.project_slug + ' · ' + node.kind;
      const shortSub = rawSub.length > 32 ? rawSub.slice(0, 31) + '…' : rawSub;
      g.appendChild(svgNode('text', { x: 10, y: 22, fill: '#f8fafc', 'font-size': 12, 'font-weight': 600 }, shortLabel));
      g.appendChild(svgNode('text', { x: 10, y: 40, fill: '#94a3b8', 'font-size': 10 }, shortSub));
      g.appendChild(svgNode('title', null, node.label + ' (' + (node.citation || node.id) + ')'));
      g.addEventListener('click', (ev) => {
        ev.stopPropagation();
        if (state.suppressClick) {
          state.suppressClick = false;
          clearSuppressClickTimer();
          return;
        }
        selectNode(node.id);
      });
      bindActivateKey(g, () => selectNode(node.id));
      viewport.appendChild(g);
    }

    svgEl.replaceChildren(viewport);
  }

  function renderTableView(filteredNodes, impact) {
    const frag = document.createDocumentFragment();
    if (filteredNodes.length === 0) {
      const emptyTr = el('tr');
      emptyTr.appendChild(el('td', { colspan: '6', class: 'citation' }, 'Sin nodos que coincidan con los filtros activos.'));
      frag.appendChild(emptyTr);
      tableBody.replaceChildren(frag);
      return;
    }
    for (const node of filteredNodes) {
      const cls = ['node-row'];
      if (node.id === state.selectedId) cls.push('selected');
      else if (impact.upstream.has(node.id)) cls.push('upstream');
      else if (impact.downstream.has(node.id)) cls.push('downstream');
      const tr = el('tr', {
        class: cls.join(' '),
        tabindex: '0',
        role: 'button',
        'aria-label': 'Seleccionar fila ' + node.label + ' (' + node.project_slug + ')',
      });
      tr.appendChild(el('td', null, node.label));
      tr.appendChild(el('td', null, LAYER_TITLES[node.layer] || String(node.layer)));
      tr.appendChild(el('td', null, node.project_slug));
      tr.appendChild(el('td', null, node.kind));
      tr.appendChild(el('td', null, CROSS_NODE_IDS.has(node.id) ? 'Sí' : 'No'));
      tr.appendChild(el('td', { class: 'citation' }, node.citation || node.id));
      tr.addEventListener('click', () => selectNode(node.id));
      bindActivateKey(tr, () => selectNode(node.id));
      frag.appendChild(tr);
    }
    tableBody.replaceChildren(frag);
  }

  function applyViewportTransform() {
    const vp = document.getElementById('svg-viewport');
    if (vp) vp.setAttribute('transform', 'translate(' + state.tx + ',' + state.ty + ') scale(' + state.scale + ')');
  }

  function renderAll() {
    const filtered = getFilteredNodes();
    const impact = computeImpact(state.selectedId);
    const ver = DATA.schema_version ? ('Schema v' + DATA.schema_version + ' · ') : '';
    statusBar.textContent =
      ver + filtered.length + '/' + NODES.length + ' nodos · ' + EDGES.length + ' aristas (' +
      (DATA.stats ? DATA.stats.cross_repo_edges_count : 0) + ' cross-repo) · 100% Offline';
    renderSvgCanvas(filtered, impact);
    renderTableView(filtered, impact);
    renderDetailPanel(impact);
  }

  function selectNode(id) {
    state.selectedId = state.selectedId === id ? null : id;
    renderAll();
  }

  function setTab(nextTab) {
    state.tab = nextTab;
    tabSvgBtn.classList.toggle('active', nextTab === 'svg');
    tabTableBtn.classList.toggle('active', nextTab === 'table');
    canvasWrap.classList.toggle('hidden', nextTab !== 'svg');
    tableWrap.classList.toggle('active', nextTab === 'table');
  }

  tabSvgBtn.addEventListener('click', () => setTab('svg'));
  tabTableBtn.addEventListener('click', () => setTab('table'));
  searchInput.addEventListener('input', () => { state.search = searchInput.value; renderAll(); });
  projectSelect.addEventListener('change', () => { state.project = projectSelect.value; renderAll(); });
  kindSelect.addEventListener('change', () => { state.kind = kindSelect.value; renderAll(); });
  crossCheck.addEventListener('change', () => { state.crossOnly = crossCheck.checked; renderAll(); });
  depthSelect.addEventListener('change', () => { state.depth = Number(depthSelect.value) || 3; renderAll(); });

  document.getElementById('zoom-in').addEventListener('click', () => { state.scale = Math.min(2.5, state.scale * 1.18); applyViewportTransform(); });
  document.getElementById('zoom-out').addEventListener('click', () => { state.scale = Math.max(0.35, state.scale / 1.18); applyViewportTransform(); });
  document.getElementById('zoom-reset').addEventListener('click', () => { state.scale = 1; state.tx = 24; state.ty = 24; applyViewportTransform(); });
  const zoomFitBtn = document.getElementById('zoom-fit');
  if (zoomFitBtn) {
    zoomFitBtn.addEventListener('click', () => {
      const vp = document.getElementById('svg-viewport');
      const wrapW = Math.max(1, canvasWrap.clientWidth || 1200);
      const wrapH = Math.max(1, canvasWrap.clientHeight || 720);
      if (vp && typeof vp.getBBox === 'function') {
        const bbox = vp.getBBox();
        if (bbox.width > 0 && bbox.height > 0) {
          const pad = 24;
          const fitScale = Math.min((wrapW - pad * 2) / bbox.width, (wrapH - pad * 2) / bbox.height);
          state.scale = Math.max(0.35, Math.min(2.5, fitScale));
          state.tx = Math.round(pad - bbox.x * state.scale);
          state.ty = Math.round(pad - bbox.y * state.scale);
          applyViewportTransform();
          return;
        }
      }
      state.scale = 1; state.tx = 24; state.ty = 24; applyViewportTransform();
    });
  }

  canvasWrap.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    state.scale = ev.deltaY < 0 ? Math.min(2.5, state.scale * 1.08) : Math.max(0.35, state.scale / 1.08);
    applyViewportTransform();
  }, { passive: false });
  function stopDragging() {
    state.dragging = false;
    state.dragMoved = false;
    state.dragStartedOnNode = false;
    canvasWrap.classList.remove('dragging');
  }
  canvasWrap.addEventListener('mousedown', (ev) => {
    if (ev.button !== undefined && ev.button !== 0) return;
    const onNodeCard = isInsideNodeCard(ev.target);
    if (!onNodeCard) ev.preventDefault();
    clearSuppressClickTimer();
    state.suppressClick = false;
    state.dragging = true;
    state.dragMoved = false;
    state.dragStartedOnNode = onNodeCard;
    state.dragDownX = ev.clientX;
    state.dragDownY = ev.clientY;
    state.dragStartX = ev.clientX - state.tx;
    state.dragStartY = ev.clientY - state.ty;
    canvasWrap.classList.add('dragging');
  });
  canvasWrap.addEventListener('click', () => {
    state.suppressClick = false;
    clearSuppressClickTimer();
  });
  window.addEventListener('mousemove', (ev) => {
    if (!state.dragging) return;
    if (Math.hypot(ev.clientX - state.dragDownX, ev.clientY - state.dragDownY) > 4) {
      state.dragMoved = true;
    }
    state.tx = ev.clientX - state.dragStartX;
    state.ty = ev.clientY - state.dragStartY;
    applyViewportTransform();
  });
  window.addEventListener('mouseup', () => {
    if (state.dragging && state.dragMoved && state.dragStartedOnNode) {
      state.suppressClick = true;
      clearSuppressClickTimer();
      state.suppressClickTimer = setTimeout(() => {
        state.suppressClick = false;
        state.suppressClickTimer = null;
      }, 0);
    }
    stopDragging();
  });
  window.addEventListener('blur', stopDragging);
  window.addEventListener('keydown', (ev) => {
    const activeTag = document.activeElement ? document.activeElement.tagName : '';
    if (ev.key === '/' && activeTag !== 'INPUT' && activeTag !== 'TEXTAREA' && activeTag !== 'SELECT') {
      ev.preventDefault();
      searchInput.focus();
    } else if (ev.key === 'Escape' && document.activeElement === searchInput) {
      searchInput.blur();
    }
  });

  renderAll();
})();
`;

export function renderImpactExplorerHtml(graph: EcosystemImpactGraphDocument): string {
  const safeTitle = escapeHtmlText(graph.workspace_root_name);
  const safeVersion = escapeHtmlText(graph.schema_version);
  const safeGenerated = escapeHtmlText(graph.generated_at_utc);
  const safeJson = escapeEmbeddedJsonForHtml(graph);

  return `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>QA-11X Impact Explorer — ${safeTitle}</title>
<style>${EXPLORER_CSS}</style>
</head>
<body>
<header>
  <div class="title-group">
    <h1>QA-11X Cross-Repo Impact Explorer · ${safeTitle}</h1>
    <p id="status-summary">Schema v${safeVersion} · Generado ${safeGenerated} · 100% Offline</p>
  </div>
  <div class="legend">
    <span><i class="dot" style="background:#6366f1"></i>Seleccionado</span>
    <span><i class="dot" style="background:#f59e0b"></i>Upstream (Afectados)</span>
    <span><i class="dot" style="background:#10b981"></i>Downstream (Dependencias)</span>
    <span><i class="dot" style="background:#ec4899"></i>Cross-Repo</span>
  </div>
  <div class="tabs">
    <button id="tab-svg" class="tab-btn active" type="button">Lienzo SVG (5 capas)</button>
    <button id="tab-table" class="tab-btn" type="button">Matriz / Tabla</button>
  </div>
</header>
<section class="toolbar" aria-label="Controles de filtrado y zoom">
  <input id="search-input" type="search" placeholder="Buscar pantalla, endpoint, tabla... (atajo /)" aria-label="Buscar nodos" />
  <select id="project-filter" aria-label="Filtrar por proyecto"></select>
  <select id="kind-filter" aria-label="Filtrar por tipo"></select>
  <label><input id="cross-filter" type="checkbox" /> Solo cross-repo</label>
  <label>Profundidad BFS:
    <select id="depth-select" aria-label="Profundidad BFS">
      <option value="1">1</option>
      <option value="2">2</option>
      <option value="3" selected>3</option>
      <option value="4">4</option>
      <option value="5">5</option>
      <option value="6">6</option>
    </select>
  </label>
  <div class="zoom-group">
    <button id="zoom-out" type="button" aria-label="Alejar">−</button>
    <button id="zoom-reset" type="button">100%</button>
    <button id="zoom-in" type="button" aria-label="Acercar">+</button>
    <button id="zoom-fit" type="button" aria-label="Ajustar vista">Ajustar</button>
  </div>
</section>
<div class="workspace">
  <main class="main-pane">
    <div id="canvas-wrap" class="canvas-wrap">
      <svg id="impact-svg" role="group" aria-label="Grafo interactivo de impacto cross-repo en 5 capas"></svg>
    </div>
    <div id="table-wrap" class="table-wrap">
      <table>
        <thead>
          <tr><th>Nodo</th><th>Capa</th><th>Proyecto</th><th>Tipo</th><th>Cross-Repo</th><th>Cita</th></tr>
        </thead>
        <tbody id="matrix-body"></tbody>
      </table>
    </div>
  </main>
  <aside id="detail-box" class="detail-pane" aria-label="Panel de detalles e impacto"></aside>
</div>
<script id="qa11x-impact-data" type="application/json">${safeJson}</script>
<script>${EXPLORER_JS}</script>
</body>
</html>
`;
}

export function writeImpactExplorerHtml(
  workspaceReal: string,
  outputRealDir: string,
  graph: EcosystemImpactGraphDocument
): string {
  const targetAbs = path.join(outputRealDir, IMPACT_EXPLORER_FILENAME);
  writeTextAtomicSafe(workspaceReal, targetAbs, renderImpactExplorerHtml(graph));
  return toPosixRel(workspaceReal, targetAbs);
}
