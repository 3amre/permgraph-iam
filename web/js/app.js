/* PermGraph IAM — Vanilla ES6+ Interactive SVG Graph & Least-Privilege Simulator */

(() => {
  "use strict";

  const state = {
    baselineGraph: null,
    activeGraph: null,
    simulationResult: null,
    blastData: null,
    removedEdges: new Set(),
    selectedNodeId: null,
    highlightedNodeIds: null,
    highlightedEdgeIds: null,
    focusedFindingId: null,
    identityFilter: "",
    severityFilter: "",
    unusedOnly: false,
    zoom: 1,
    baseViewBox: { x: 0, y: 0, w: 1120, h: 640 },
  };

  const els = {
    healthPill: document.getElementById("healthPill"),
    healthText: document.getElementById("healthText"),
    identityFilter: document.getElementById("identityFilter"),
    severityFilter: document.getElementById("severityFilter"),
    btnApplyRecommended: document.getElementById("btnApplyRecommended"),
    btnResetSim: document.getElementById("btnResetSim"),
    btnClearRemovals: document.getElementById("btnClearRemovals"),
    toggleUnusedOnly: document.getElementById("toggleUnusedOnly"),
    btnZoomIn: document.getElementById("btnZoomIn"),
    btnZoomOut: document.getElementById("btnZoomOut"),
    btnZoomReset: document.getElementById("btnZoomReset"),
    svg: document.getElementById("iamGraphSvg"),
    nodeInspector: document.getElementById("nodeInspector"),
    kpiHighPriv: document.getElementById("kpiHighPriv"),
    kpiHighPrivDelta: document.getElementById("kpiHighPrivDelta"),
    kpiEscalations: document.getElementById("kpiEscalations"),
    kpiEscalationsDelta: document.getElementById("kpiEscalationsDelta"),
    kpiToxic: document.getElementById("kpiToxic"),
    kpiToxicDelta: document.getElementById("kpiToxicDelta"),
    kpiUnused: document.getElementById("kpiUnused"),
    kpiUnusedDelta: document.getElementById("kpiUnusedDelta"),
    kpiBlast: document.getElementById("kpiBlast"),
    kpiBlastDelta: document.getElementById("kpiBlastDelta"),
    tabBadgeFindings: document.getElementById("tabBadgeFindings"),
    tabBadgeSim: document.getElementById("tabBadgeSim"),
    findingsList: document.getElementById("findingsList"),
    simComparisonBox: document.getElementById("simComparisonBox"),
    activeRemovalsList: document.getElementById("activeRemovalsList"),
    recommendationsList: document.getElementById("recommendationsList"),
    blastIdentitiesList: document.getElementById("blastIdentitiesList"),
    blastResourcesList: document.getElementById("blastResourcesList"),
    blastRolesList: document.getElementById("blastRolesList"),
  };

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function fetchJson(url, options) {
    const res = await fetch(url, options);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${res.statusText}`);
    }
    return res.json();
  }

  async function checkHealth() {
    try {
      const data = await fetchJson("/api/health");
      els.healthPill.className = "health-pill ok";
      els.healthText.textContent = `API Online (${data.counts.identities} IDs)`;
    } catch (err) {
      els.healthPill.className = "health-pill err";
      els.healthText.textContent = "API Disconnected";
    }
  }

  async function loadInitialData() {
    await checkHealth();
    const [graph, blast] = await Promise.all([
      fetchJson("/api/graph"),
      fetchJson("/api/analytics/blast-exposure"),
    ]);
    state.baselineGraph = graph;
    state.activeGraph = graph;
    state.blastData = blast;

    populateIdentityFilter(blast.identities);
    renderAll();
  }

  function populateIdentityFilter(identities) {
    const current = els.identityFilter.value;
    els.identityFilter.innerHTML = '<option value="">All Identities</option>';
    identities.forEach((ident) => {
      const opt = document.createElement("option");
      opt.value = ident.id;
      opt.textContent = `${ident.name} (${ident.kind})`;
      els.identityFilter.appendChild(opt);
    });
    els.identityFilter.value = current;
  }

  async function refreshFilteredView() {
    if (state.removedEdges.size > 0) {
      await runSimulation();
      return;
    }
    const params = new URLSearchParams();
    if (state.identityFilter) params.set("identity_id", state.identityFilter);
    if (state.severityFilter) params.set("severity", state.severityFilter);
    const qs = params.toString() ? `?${params.toString()}` : "";

    const [graph, blast] = await Promise.all([
      fetchJson(`/api/graph${qs}`),
      fetchJson("/api/analytics/blast-exposure"),
    ]);
    state.activeGraph = graph;
    state.blastData = blast;
    if (!state.identityFilter && !state.severityFilter) {
      state.baselineGraph = graph;
    }
    renderAll();
  }

  async function runSimulation() {
    const removeList = Array.from(state.removedEdges);
    if (removeList.length === 0) {
      state.simulationResult = null;
      await refreshFilteredView();
      return;
    }

    const payload = {
      remove_edges: removeList,
      identity_id: state.identityFilter || null,
    };
    const result = await fetchJson("/api/policies/simulate-tighten", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    state.simulationResult = result;
    state.activeGraph = result.graph;
    if (state.severityFilter) {
      state.activeGraph = {
        ...result.graph,
        findings: result.graph.findings.filter((f) => f.severity === state.severityFilter),
      };
    }
    renderAll();
  }

  function toggleEdgeRemoval(edgeId) {
    if (!edgeId) return;
    if (state.removedEdges.has(edgeId)) {
      state.removedEdges.delete(edgeId);
    } else {
      state.removedEdges.add(edgeId);
    }
    if (state.removedEdges.size === 0) {
      state.simulationResult = null;
      refreshFilteredView();
    } else {
      runSimulation();
    }
  }

  function clearSimulation() {
    state.removedEdges.clear();
    state.simulationResult = null;
    state.focusedFindingId = null;
    state.highlightedNodeIds = null;
    state.highlightedEdgeIds = null;
    refreshFilteredView();
  }

  function applyRecommendedPack() {
    const recs =
      (state.baselineGraph && state.baselineGraph.recommendations) ||
      (state.activeGraph && state.activeGraph.recommendations) ||
      [];
    if (!recs.length) return;
    // Select edges that eliminate escalations or resolve multiple findings (prefer policy_permission or non-primary roles)
    recs.slice(0, 5).forEach((rec) => state.removedEdges.add(rec.edge_id));
    runSimulation();
    switchTab("simulator");
  }

  function renderAll() {
    renderKpis();
    renderSvgGraph();
    renderFindings();
    renderSimulator();
    renderBlastAnalytics();
    els.btnResetSim.disabled = state.removedEdges.size === 0;
    els.tabBadgeSim.textContent = String(state.removedEdges.size);
  }

  function setDeltaBadge(el, deltaVal, suffix = "", lowerIsBetter = true) {
    if (!state.simulationResult || deltaVal === 0 || deltaVal === undefined) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    const sign = lowerIsBetter ? (deltaVal > 0 ? "-" : "+") : (deltaVal > 0 ? "+" : "");
    el.textContent = `${sign}${Math.abs(deltaVal)}${suffix}`;
    el.classList.remove("hidden");
  }

  function renderKpis() {
    const summary = state.activeGraph.summary;
    const sim = state.simulationResult;

    els.kpiHighPriv.textContent = sim ? sim.after.reachable_high_priv_actions : summary.reachable_high_priv_actions;
    els.kpiEscalations.textContent = sim ? sim.after.escalation_paths_count : summary.escalation_paths_count;
    els.kpiToxic.textContent = summary.toxic_combos_count;
    els.kpiUnused.textContent = `${summary.unused_permission_ratio}%`;
    els.kpiBlast.textContent = sim ? sim.after.blast_exposure_score : summary.avg_blast_exposure_score;

    if (sim) {
      setDeltaBadge(els.kpiHighPrivDelta, sim.delta.high_priv_actions_reduced);
      setDeltaBadge(els.kpiEscalationsDelta, sim.delta.escalations_eliminated);
      setDeltaBadge(
        els.kpiToxicDelta,
        (state.baselineGraph?.summary?.toxic_combos_count || summary.toxic_combos_count) - summary.toxic_combos_count
      );
      const unusedDiff = Number(
        (sim.before.unused_permission_ratio - sim.after.unused_permission_ratio).toFixed(1)
      );
      setDeltaBadge(els.kpiUnusedDelta, unusedDiff, "%");
      setDeltaBadge(els.kpiBlastDelta, sim.delta.blast_exposure_reduced);
    } else {
      [els.kpiHighPrivDelta, els.kpiEscalationsDelta, els.kpiToxicDelta, els.kpiUnusedDelta, els.kpiBlastDelta]
        .forEach((b) => b.classList.add("hidden"));
    }
  }

  function renderSvgGraph() {
    const graph = state.activeGraph;
    const svg = els.svg;
    if (!graph) return;

    const cols = [[], [], [], []];
    graph.nodes.forEach((n) => {
      if (cols[n.column]) cols[n.column].push(n);
    });

    const maxRows = Math.max(...cols.map((c) => c.length), 1);
    const width = 1120;
    const topPad = 56;
    const rowGap = 62;
    const height = Math.max(540, topPad + maxRows * rowGap + 30);
    state.baseViewBox = { x: 0, y: 0, w: width, h: height };
    applySvgViewBox();

    const colX = [40, 315, 595, 885];
    const nodeW = 195;
    const nodeH = 44;
    const pos = {};

    cols.forEach((colNodes, cIdx) => {
      const totalH = colNodes.length * rowGap;
      const startY = Math.max(topPad, (height - totalH) / 2 + 12);
      colNodes.forEach((node, rIdx) => {
        pos[node.id] = {
          x: colX[cIdx],
          y: startY + rIdx * rowGap,
          w: nodeW,
          h: nodeH,
        };
      });
    });

    const ns = "http://www.w3.org/2000/svg";
    svg.innerHTML = "";

    // Defs for markers
    const defs = document.createElementNS(ns, "defs");
    defs.innerHTML = `
      <marker id="arrow-normal" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#476082" />
      </marker>
      <marker id="arrow-escalation" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
      </marker>
      <marker id="arrow-unused" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#eab308" />
      </marker>
      <marker id="arrow-accent" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
      </marker>
      <marker id="arrow-removed" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#2dd4bf" />
      </marker>
    `;
    svg.appendChild(defs);

    // Column titles
    const headers = ["Identities", "Roles", "Permissions", "Sensitive Resources"];
    headers.forEach((title, idx) => {
      const txt = document.createElementNS(ns, "text");
      txt.setAttribute("x", colX[idx] + nodeW / 2);
      txt.setAttribute("y", 26);
      txt.setAttribute("text-anchor", "middle");
      txt.setAttribute("class", "svg-col-header");
      txt.textContent = title;
      svg.appendChild(txt);
    });

    const edgesLayer = document.createElementNS(ns, "g");
    const nodesLayer = document.createElementNS(ns, "g");
    svg.appendChild(edgesLayer);
    svg.appendChild(nodesLayer);

    const hasHighlight = Boolean(state.highlightedNodeIds || state.highlightedEdgeIds);

    // Render edges
    graph.edges.forEach((edge) => {
      const s = pos[edge.source];
      const t = pos[edge.target];
      if (!s || !t) return;

      if (state.unusedOnly && edge.used_last_90d && !edge.simulated_removed) {
        return;
      }

      const x1 = s.x + s.w;
      const y1 = s.y + s.h / 2;
      const x2 = t.x;
      const y2 = t.y + t.h / 2;
      const dx = (x2 - x1) * 0.48;

      const path = document.createElementNS(ns, "path");
      path.setAttribute("d", `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`);

      const classes = ["graph-edge"];
      let marker = "url(#arrow-normal)";

      if (edge.removable) classes.push("removable");
      if (edge.simulated_removed) {
        classes.push("removed");
        marker = "url(#arrow-removed)";
      } else if (edge.is_escalation) {
        classes.push("escalation");
        marker = "url(#arrow-escalation)";
      } else if (!edge.used_last_90d) {
        classes.push("unused");
        marker = "url(#arrow-unused)";
      }

      if (hasHighlight) {
        const edgeMatch = state.highlightedEdgeIds && state.highlightedEdgeIds.has(edge.id);
        const nodeMatch =
          state.highlightedNodeIds &&
          state.highlightedNodeIds.has(edge.source) &&
          state.highlightedNodeIds.has(edge.target);
        if (edgeMatch || nodeMatch) {
          classes.push("highlighted");
          if (!edge.is_escalation && !edge.simulated_removed) marker = "url(#arrow-accent)";
        } else {
          classes.push("dimmed");
        }
      }

      path.setAttribute("class", classes.join(" "));
      path.setAttribute("marker-end", marker);

      const titleEl = document.createElementNS(ns, "title");
      const statusText = edge.simulated_removed
        ? "[SIMULATED REMOVED - click to restore]"
        : edge.removable
          ? "[Click to simulate removing edge]"
          : "[Resource mapping]";
      titleEl.textContent = `${edge.source} -> ${edge.target}\n${edge.label} | used_90d=${edge.used_last_90d}\n${statusText}`;
      path.appendChild(titleEl);

      if (edge.removable) {
        path.addEventListener("click", (ev) => {
          ev.stopPropagation();
          toggleEdgeRemoval(edge.id);
        });
      }
      edgesLayer.appendChild(path);
    });

    // Render nodes
    graph.nodes.forEach((node) => {
      const box = pos[node.id];
      if (!box) return;

      const g = document.createElementNS(ns, "g");
      const classes = ["graph-node", `sev-${node.severity || "low"}`];
      if (state.selectedNodeId === node.id) classes.push("selected");
      if (hasHighlight && state.highlightedNodeIds && !state.highlightedNodeIds.has(node.id)) {
        classes.push("dimmed");
      }
      g.setAttribute("class", classes.join(" "));
      g.setAttribute("transform", `translate(${box.x}, ${box.y})`);

      const rect = document.createElementNS(ns, "rect");
      rect.setAttribute("width", box.w);
      rect.setAttribute("height", box.h);
      g.appendChild(rect);

      const label = document.createElementNS(ns, "text");
      label.setAttribute("x", 10);
      label.setAttribute("y", 18);
      label.setAttribute("class", "node-label");
      label.textContent = truncate(node.label, 24);
      g.appendChild(label);

      const sub = document.createElementNS(ns, "text");
      sub.setAttribute("x", 10);
      sub.setAttribute("y", 34);
      sub.setAttribute("class", "node-sub");
      sub.textContent = truncate(node.sublabel || "", 29);
      g.appendChild(sub);

      if (node.layer === "identity" && node.risk_score !== undefined) {
        const badgeBg = document.createElementNS(ns, "rect");
        badgeBg.setAttribute("x", box.w - 38);
        badgeBg.setAttribute("y", 7);
        badgeBg.setAttribute("width", 31);
        badgeBg.setAttribute("height", 16);
        badgeBg.setAttribute("rx", 8);
        badgeBg.setAttribute("fill", scoreColor(node.risk_score));
        badgeBg.setAttribute("stroke", "none");
        g.appendChild(badgeBg);

        const badgeTxt = document.createElementNS(ns, "text");
        badgeTxt.setAttribute("x", box.w - 22.5);
        badgeTxt.setAttribute("y", 18.5);
        badgeTxt.setAttribute("text-anchor", "middle");
        badgeTxt.setAttribute("class", "node-badge-text");
        badgeTxt.textContent = Math.round(node.risk_score);
        g.appendChild(badgeTxt);
      }

      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        selectNode(node);
      });
      nodesLayer.appendChild(g);
    });

    svg.onclick = () => clearNodeHighlight();
  }

  function truncate(str, max) {
    return str.length > max ? str.slice(0, max - 1) + "…" : str;
  }

  function scoreColor(score) {
    if (score >= 70) return "#dc2626";
    if (score >= 45) return "#ea580c";
    if (score >= 25) return "#ca8a04";
    return "#16a34a";
  }

  function selectNode(node) {
    if (state.selectedNodeId === node.id) {
      clearNodeHighlight();
      return;
    }
    state.selectedNodeId = node.id;
    state.focusedFindingId = null;

    // BFS forward and backward over active edges
    const edges = state.activeGraph.edges.filter((e) => !e.simulated_removed);
    const fwd = new Map();
    const rev = new Map();
    edges.forEach((e) => {
      if (!fwd.has(e.source)) fwd.set(e.source, []);
      if (!rev.has(e.target)) rev.set(e.target, []);
      fwd.get(e.source).push(e);
      rev.get(e.target).push(e);
    });

    const nodeSet = new Set([node.id]);
    const edgeSet = new Set();

    const walk = (start, adj, dir) => {
      const q = [start];
      const visited = new Set([start]);
      while (q.length) {
        const cur = q.shift();
        (adj.get(cur) || []).forEach((e) => {
          edgeSet.add(e.id);
          const nxt = dir === "fwd" ? e.target : e.source;
          nodeSet.add(nxt);
          if (!visited.has(nxt)) {
            visited.add(nxt);
            q.push(nxt);
          }
        });
      }
    };
    walk(node.id, fwd, "fwd");
    walk(node.id, rev, "rev");

    state.highlightedNodeIds = nodeSet;
    state.highlightedEdgeIds = edgeSet;
    renderNodeInspector(node);
    renderSvgGraph();
  }

  function clearNodeHighlight() {
    state.selectedNodeId = null;
    state.focusedFindingId = null;
    state.highlightedNodeIds = null;
    state.highlightedEdgeIds = null;
    els.nodeInspector.classList.add("hidden");
    renderSvgGraph();
    renderFindings();
  }

  function renderNodeInspector(node) {
    const m = node.meta || {};
    let details = "";
    if (node.layer === "identity") {
      details = `
        <div><strong>Blast Score:</strong> ${m.blast_exposure_score} / 100</div>
        <div><strong>High-Priv Actions:</strong> ${m.reachable_high_priv_actions}</div>
        <div><strong>Unused Permissions (90d):</strong> ${m.unused_permissions} / ${m.total_permissions} (${m.unused_ratio}%)</div>
        <div><strong>MFA Enabled:</strong> ${m.mfa_enabled ? "Yes" : "No"}</div>
      `;
    } else if (node.layer === "role") {
      details = `
        <div><strong>Tier:</strong> ${esc(m.tier)} | <strong>Custom:</strong> ${m.is_custom ? "Yes" : "Built-in"}</div>
        <div><strong>Permissions:</strong> ${m.permission_count} (${m.high_priv_permission_count} high/crit)</div>
        <div><strong>Unused Ratio:</strong> ${m.unused_ratio}%</div>
      `;
    } else if (node.layer === "permission") {
      details = `
        <div><strong>Privilege:</strong> ${esc(m.privilege_level)} | <strong>Escalation Primitive:</strong> ${m.is_escalation_primitive ? "Yes" : "No"}</div>
        <div>${esc(m.description)}</div>
      `;
    } else {
      details = `
        <div><strong>Environment:</strong> ${esc(m.environment)} | <strong>Sensitivity:</strong> ${esc(m.sensitivity)}</div>
        <div><strong>Reachable Identities:</strong> ${m.reachable_identity_count} (${m.high_priv_identity_count} high-priv)</div>
      `;
    }

    els.nodeInspector.innerHTML = `
      <div class="inspector-header">
        <span class="inspector-title">[${esc(node.layer.toUpperCase())}] ${esc(node.label)}</span>
        <button class="inspector-close" title="Close">&times;</button>
      </div>
      <div class="card-desc">${details}</div>
    `;
    els.nodeInspector.querySelector(".inspector-close").onclick = clearNodeHighlight;
    els.nodeInspector.classList.remove("hidden");
  }

  function focusFindingPath(finding) {
    if (state.focusedFindingId === finding.id) {
      clearNodeHighlight();
      return;
    }
    state.focusedFindingId = finding.id;
    state.selectedNodeId = null;

    const nodeSet = new Set([finding.identity_id]);
    const edgeSet = new Set();

    // Map policy_permissions -> role/perm nodes from witness paths
    (finding.witness_paths || []).forEach((wp) => {
      wp.forEach((id) => nodeSet.add(id));
    });

    // Add connected permission->resource edges for trigger permissions
    const trigPerms = new Set(finding.trigger_permission_ids || []);
    state.activeGraph.edges.forEach((e) => {
      if (e.simulated_removed) return;
      if (
        (e.source === finding.identity_id && nodeSet.has(e.target)) ||
        (nodeSet.has(e.source) && trigPerms.has(e.target)) ||
        (trigPerms.has(e.source) && e.edge_type === "permission_resource")
      ) {
        edgeSet.add(e.id);
        nodeSet.add(e.source);
        nodeSet.add(e.target);
      }
    });

    state.highlightedNodeIds = nodeSet;
    state.highlightedEdgeIds = edgeSet;
    renderSvgGraph();
    renderFindings();
  }

  function renderFindings() {
    const findings = state.activeGraph.findings || [];
    els.tabBadgeFindings.textContent = String(findings.length);

    if (!findings.length) {
      els.findingsList.innerHTML = `
        <div class="finding-card">
          <div class="card-title">No active findings match the current filter/simulation.</div>
          <div class="card-desc">All privilege escalation and toxic permission paths in scope are mitigated.</div>
        </div>`;
      return;
    }

    els.findingsList.innerHTML = "";
    findings.forEach((f) => {
      const card = document.createElement("div");
      card.className = "finding-card" + (state.focusedFindingId === f.id ? " active-focus" : "");

      const witnessHtml = (f.witness_paths || [])
        .map((p) => esc(p.join(" → ")))
        .join("<br/>");

      card.innerHTML = `
        <div class="card-top">
          <span class="card-title">${esc(f.title)}</span>
          <span class="sev-pill ${esc(f.severity)}">${esc(f.severity)}</span>
        </div>
        <div class="card-desc">${esc(f.description)}</div>
        <div class="witness-box">${witnessHtml || esc(f.escalation_target)}</div>
        <div class="card-actions">
          <button class="btn btn-xs btn-trace">Trace on Graph</button>
        </div>
      `;

      card.querySelector(".btn-trace").addEventListener("click", () => focusFindingPath(f));

      const actionsEl = card.querySelector(".card-actions");
      (f.remediations || []).slice(0, 2).forEach((rem) => {
        const isRemoved = state.removedEdges.has(rem.edge_id);
        const btn = document.createElement("button");
        btn.className = "btn btn-xs" + (isRemoved ? " active-removed" : "");
        btn.textContent = isRemoved ? `Restore (${rem.edge_id})` : `Simulate: ${rem.label}`;
        btn.addEventListener("click", () => toggleEdgeRemoval(rem.edge_id));
        actionsEl.appendChild(btn);
      });

      els.findingsList.appendChild(card);
    });
  }

  function renderSimulator() {
    const sim = state.simulationResult;
    if (!sim) {
      els.simComparisonBox.innerHTML = `
        <div class="sim-empty">
          No edges removed yet. Click any <strong>Identity &rarr; Role</strong> or <strong>Role &rarr; Permission</strong> edge on the SVG graph, or toggle a recommendation below to simulate least-privilege reduction.
        </div>`;
    } else {
      els.simComparisonBox.innerHTML = `
        <div class="card-title">Before vs. After Least-Privilege Tightening</div>
        <div class="sim-grid">
          <div class="sim-metric">
            <span>High-Priv Actions</span>
            <strong>${sim.before.reachable_high_priv_actions} &rarr; ${sim.after.reachable_high_priv_actions} (-${sim.delta.high_priv_actions_reduced})</strong>
          </div>
          <div class="sim-metric">
            <span>Escalation Paths</span>
            <strong>${sim.before.escalation_paths_count} &rarr; ${sim.after.escalation_paths_count} (-${sim.delta.escalations_eliminated})</strong>
          </div>
          <div class="sim-metric">
            <span>Avg Blast Score</span>
            <strong>${sim.before.blast_exposure_score} &rarr; ${sim.after.blast_exposure_score} (-${sim.delta.blast_exposure_reduced})</strong>
          </div>
          <div class="sim-metric">
            <span>Findings Resolved</span>
            <strong>${sim.delta.findings_resolved_count} mitigated</strong>
          </div>
        </div>
      `;
    }

    // Active removal chips
    els.activeRemovalsList.innerHTML = "";
    if (state.removedEdges.size === 0) {
      els.activeRemovalsList.innerHTML = '<span class="hint">None active</span>';
    } else {
      state.removedEdges.forEach((edgeId) => {
        const chip = document.createElement("span");
        chip.className = "edge-chip";
        chip.innerHTML = `${esc(edgeId)} <button title="Restore edge">&times;</button>`;
        chip.querySelector("button").onclick = () => toggleEdgeRemoval(edgeId);
        els.activeRemovalsList.appendChild(chip);
      });
    }

    // Recommendations list (always sourced from baseline so user can toggle freely)
    const recs =
      (state.baselineGraph && state.baselineGraph.recommendations) ||
      state.activeGraph.recommendations ||
      [];
    els.recommendationsList.innerHTML = "";
    recs.forEach((rec) => {
      const isRemoved = state.removedEdges.has(rec.edge_id);
      const card = document.createElement("div");
      card.className = "rec-card";
      card.innerHTML = `
        <div class="card-top">
          <span class="card-title">${esc(rec.label)}</span>
          <span class="sev-pill ${rec.escalations_resolved > 0 ? "critical" : "medium"}">
            ${rec.escalations_resolved > 0 ? `-${rec.escalations_resolved} ESC` : `-${rec.high_priv_reduction} HP`}
          </span>
        </div>
        <div class="card-desc">
          Edge <code>${esc(rec.edge_id)}</code> (${esc(rec.edge_type)}) &bull;
          Findings resolved: <strong>${rec.findings_resolved}</strong> &bull;
          Avg blast delta: <strong>-${rec.avg_blast_reduction}</strong>
        </div>
        <div class="card-actions">
          <button class="btn btn-xs ${isRemoved ? "active-removed" : ""}">
            ${isRemoved ? "Simulated Removed (Click to Restore)" : "Simulate Edge Removal"}
          </button>
        </div>
      `;
      card.querySelector("button").onclick = () => toggleEdgeRemoval(rec.edge_id);
      els.recommendationsList.appendChild(card);
    });
  }

  function renderBlastAnalytics() {
    const identities = state.simulationResult
      ? [...state.simulationResult.identities].sort((a, b) => b.blast_exposure_score - a.blast_exposure_score)
      : state.blastData?.identities || [];
    const resources = state.blastData?.resources || [];
    const roles = state.blastData?.roles || [];

    els.blastIdentitiesList.innerHTML = identities
      .map((i) => {
        const color = scoreColor(i.blast_exposure_score);
        return `
          <div class="meter-row">
            <div class="meter-head">
              <span class="meter-name">${esc(i.name)}</span>
              <strong>${i.blast_exposure_score} / 100</strong>
            </div>
            <div class="meter-bar-bg">
              <div class="meter-bar-fill" style="width:${i.blast_exposure_score}%;background:${color};"></div>
            </div>
            <div class="meter-meta">
              <span>${esc(i.kind)} &bull; ${i.reachable_high_priv_actions} high-priv</span>
              <span>Unused 90d: ${i.unused_ratio}%</span>
            </div>
          </div>`;
      })
      .join("");

    els.blastResourcesList.innerHTML = resources
      .map((r) => {
        const pct = Math.min(100, Math.round((r.high_priv_identity_count / Math.max(1, identities.length)) * 100));
        return `
          <div class="meter-row">
            <div class="meter-head">
              <span class="meter-name">${esc(r.name)}</span>
              <span class="sev-pill ${esc(r.sensitivity)}">${esc(r.sensitivity)}</span>
            </div>
            <div class="meter-bar-bg">
              <div class="meter-bar-fill" style="width:${pct}%;background:#f97316;"></div>
            </div>
            <div class="meter-meta">
              <span>${esc(r.environment)} &bull; ${esc(r.kind)}</span>
              <span>${r.high_priv_identity_count} high-priv / ${r.reachable_identity_count} total IDs</span>
            </div>
          </div>`;
      })
      .join("");

    els.blastRolesList.innerHTML = roles
      .map((role) => `
        <div class="meter-row">
          <div class="meter-head">
            <span class="meter-name">${esc(role.name)}</span>
            <strong>${role.unused_ratio}% unused</strong>
          </div>
          <div class="meter-bar-bg">
            <div class="meter-bar-fill" style="width:${role.unused_ratio}%;background:#eab308;"></div>
          </div>
          <div class="meter-meta">
            <span>tier: ${esc(role.tier)}</span>
            <span>${role.unused_permission_count}/${role.permission_count} perms unused</span>
          </div>
        </div>`)
      .join("");
  }

  function applySvgViewBox() {
    const vb = state.baseViewBox;
    const w = vb.w / state.zoom;
    const h = vb.h / state.zoom;
    const x = (vb.w - w) / 2;
    const y = (vb.h - h) / 2;
    els.svg.setAttribute("viewBox", `${x} ${y} ${w} ${h}`);
    els.btnZoomReset.textContent = `${Math.round(state.zoom * 100)}%`;
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab").forEach((t) => {
      const active = t.dataset.tab === tabName;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === `tab-${tabName}`);
    });
  }

  // Event wiring
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => switchTab(tab.dataset.tab));
  });

  els.identityFilter.addEventListener("change", (e) => {
    state.identityFilter = e.target.value;
    clearNodeHighlight();
    refreshFilteredView();
  });

  els.severityFilter.addEventListener("change", (e) => {
    state.severityFilter = e.target.value;
    refreshFilteredView();
  });

  els.toggleUnusedOnly.addEventListener("change", (e) => {
    state.unusedOnly = e.target.checked;
    renderSvgGraph();
  });

  els.btnApplyRecommended.addEventListener("click", applyRecommendedPack);
  els.btnResetSim.addEventListener("click", clearSimulation);
  els.btnClearRemovals.addEventListener("click", clearSimulation);

  els.btnZoomIn.addEventListener("click", () => {
    state.zoom = Math.min(2.0, Number((state.zoom + 0.15).toFixed(2)));
    applySvgViewBox();
  });
  els.btnZoomOut.addEventListener("click", () => {
    state.zoom = Math.max(0.65, Number((state.zoom - 0.15).toFixed(2)));
    applySvgViewBox();
  });
  els.btnZoomReset.addEventListener("click", () => {
    state.zoom = 1;
    applySvgViewBox();
  });

  loadInitialData().catch((err) => {
    console.error("Failed to initialize PermGraph IAM UI:", err);
    els.healthPill.className = "health-pill err";
    els.healthText.textContent = "Load Error";
  });
})();
