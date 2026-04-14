/* @jsxImportSource react */
import { useEffect, useRef, useState, useMemo, useCallback } from "react";
import * as d3 from "d3";
import { getProtocolColor } from "../../utils/protocol-colors";

// ── Types ──────────────────────────────────────────────────────────────────

export interface Conversation {
  id: string;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  protocol: string;
  packets: number;
  bytes: number;
  startTime: number;
  endTime: number;
  streams: string[];
}

interface Props {
  conversations: Conversation[];
  onConversationSelect?: (conv: Conversation) => void;
}

interface GraphNode extends d3.SimulationNodeDatum {
  id:         string;
  totalBytes: number;
  topProto:   string;
}

interface GraphLink extends d3.SimulationLinkDatum<GraphNode> {
  convId:   string;
  srcIp:    string;
  dstIp:    string;
  bytes:    number;
  packets:  number;
  protocol: string;
  color:    string;
}

// ── Style constants ────────────────────────────────────────────────────────

const C = {
  outline:    "var(--color-outline)",
  onSurface:  "var(--color-on-surface)",
  primary:    "var(--color-primary)",
  outlineVar: "var(--color-outline-variant)",
  surface:    "var(--color-surface-container)",
  bg:         "#070a0d",
  bg2:        "#0a0d10",
  panelBg:    "#090c0f",
  primaryA05: "rgba(165,200,255,0.05)",
  primaryA10: "rgba(165,200,255,0.10)",
  primaryA20: "rgba(165,200,255,0.20)",
  outVarA15:  "rgba(65,71,82,0.15)",
  outVarA25:  "rgba(65,71,82,0.25)",
  outVarA40:  "rgba(65,71,82,0.40)",
  mono:       "ui-monospace,'JetBrains Mono',monospace",
} as const;

// ── Helpers ────────────────────────────────────────────────────────────────

function fmtBytes(b: number): string {
  if (b < 1024) return `${b}B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)}KB`;
  return `${(b / 1048576).toFixed(1)}MB`;
}

function fmtDur(ms: number): string {
  if (ms <= 0) return "—";
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

// ── Component ──────────────────────────────────────────────────────────────

export function ConversationGraph({ conversations, onConversationSelect }: Props) {
  const svgRef       = useRef<SVGSVGElement>(null);
  const wrapRef      = useRef<HTMLDivElement>(null);
  const simRef       = useRef<d3.Simulation<GraphNode, GraphLink> | null>(null);

  type ViewMode = "graph" | "table";
  type SortKey  = "bytes" | "packets" | "startTime";

  const [viewMode,    setViewMode]    = useState<ViewMode>("graph");
  const [selected,    setSelected]    = useState<Conversation | null>(null);
  const [filterProto, setFilterProto] = useState<string | null>(null);
  const [sortKey,     setSortKey]     = useState<SortKey>("bytes");
  const [sortDesc,    setSortDesc]    = useState(true);

  const allProtocols = useMemo(
    () => Array.from(new Set(conversations.map(c => c.protocol))).sort(),
    [conversations]
  );

  const filtered = useMemo(
    () => filterProto ? conversations.filter(c => c.protocol === filterProto) : conversations,
    [conversations, filterProto]
  );

  const sortedConvs = useMemo(() => {
    const list = [...filtered];
    list.sort((a, b) => sortDesc
      ? (b[sortKey] as number) - (a[sortKey] as number)
      : (a[sortKey] as number) - (b[sortKey] as number));
    return list;
  }, [filtered, sortKey, sortDesc]);

  const toggleSort = (k: SortKey) => {
    if (sortKey === k) setSortDesc(p => !p);
    else { setSortKey(k); setSortDesc(true); }
  };

  // ── Graph data ────────────────────────────────────────────────────────

  const { graphNodes, graphLinks } = useMemo(() => {
    const bytesMap  = new Map<string, number>();
    const protoMap  = new Map<string, Map<string, number>>();

    for (const c of filtered) {
      bytesMap.set(c.srcIp, (bytesMap.get(c.srcIp) ?? 0) + c.bytes);
      bytesMap.set(c.dstIp, (bytesMap.get(c.dstIp) ?? 0) + c.bytes);

      for (const ip of [c.srcIp, c.dstIp]) {
        if (!protoMap.has(ip)) protoMap.set(ip, new Map());
        const pm = protoMap.get(ip)!;
        pm.set(c.protocol, (pm.get(c.protocol) ?? 0) + c.bytes);
      }
    }

    const graphNodes: GraphNode[] = Array.from(bytesMap.keys()).map(ip => {
      const pm = protoMap.get(ip)!;
      const topProto = [...pm.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "TCP";
      return { id: ip, totalBytes: bytesMap.get(ip)!, topProto };
    });

    const graphLinks: GraphLink[] = filtered
      .filter(c => c.srcIp !== c.dstIp)
      .map(c => ({
        convId:   c.id,
        srcIp:    c.srcIp,
        dstIp:    c.dstIp,
        source:   c.srcIp,
        target:   c.dstIp,
        bytes:    c.bytes,
        packets:  c.packets,
        protocol: c.protocol,
        color:    getProtocolColor(c.protocol),
      }));

    return { graphNodes, graphLinks };
  }, [filtered]);

  // ── D3 rendering ─────────────────────────────────────────────────────

  const drawGraph = useCallback(() => {
    const svgEl = svgRef.current;
    const wrap  = wrapRef.current;
    if (!svgEl || viewMode !== "graph" || graphNodes.length === 0) return;

    simRef.current?.stop();

    const W = wrap?.clientWidth  ?? 900;
    const H = wrap?.clientHeight ?? 520;

    const svg = d3.select(svgEl)
      .attr("width", W)
      .attr("height", H)
      .attr("viewBox", `0 0 ${W} ${H}`);

    svg.selectAll("*").remove();

    // ── Defs ────────────────────────────────────────────────────────────

    const defs = svg.append("defs");

    // Grid pattern
    defs.append("pattern")
      .attr("id", "cg-grid")
      .attr("width", 32).attr("height", 32)
      .attr("patternUnits", "userSpaceOnUse")
      .append("path")
      .attr("d", "M 32 0 L 0 0 0 32")
      .attr("fill", "none")
      .attr("stroke", "rgba(65,71,82,0.12)")
      .attr("stroke-width", 0.5);

    // Radial vignette
    const rad = defs.append("radialGradient")
      .attr("id", "cg-vignette")
      .attr("cx", "50%").attr("cy", "50%").attr("r", "50%");
    rad.append("stop").attr("offset", "50%").attr("stop-color", "transparent");
    rad.append("stop").attr("offset", "100%").attr("stop-color", "rgba(7,10,13,0.65)");

    // Glow filter
    const glow = defs.append("filter").attr("id", "cg-glow").attr("x", "-40%").attr("y", "-40%").attr("width", "180%").attr("height", "180%");
    glow.append("feGaussianBlur").attr("stdDeviation", "4").attr("result", "blur");
    const merge = glow.append("feMerge");
    merge.append("feMergeNode").attr("in", "blur");
    merge.append("feMergeNode").attr("in", "SourceGraphic");

    // Selected glow filter
    const selGlow = defs.append("filter").attr("id", "cg-selglow").attr("x", "-60%").attr("y", "-60%").attr("width", "220%").attr("height", "220%");
    selGlow.append("feGaussianBlur").attr("stdDeviation", "8").attr("result", "blur");
    const merge2 = selGlow.append("feMerge");
    merge2.append("feMergeNode").attr("in", "blur");
    merge2.append("feMergeNode").attr("in", "SourceGraphic");

    // Arrowhead per protocol
    for (const proto of allProtocols) {
      const col = getProtocolColor(proto);
      defs.append("marker")
        .attr("id", `cg-arrow-${proto}`)
        .attr("viewBox", "0 -4 8 8")
        .attr("refX", 8).attr("refY", 0)
        .attr("markerWidth", 5).attr("markerHeight", 5)
        .attr("orient", "auto")
        .append("path")
        .attr("d", "M0,-4L8,0L0,4Z")
        .attr("fill", col)
        .attr("opacity", 0.85);
    }

    // ── Background layers ───────────────────────────────────────────────

    svg.append("rect").attr("width", W).attr("height", H).attr("fill", C.bg);
    svg.append("rect").attr("width", W).attr("height", H).attr("fill", "url(#cg-grid)");
    svg.append("rect").attr("width", W).attr("height", H).attr("fill", "url(#cg-vignette)");

    // ── Zoom/pan group ──────────────────────────────────────────────────

    const g = svg.append("g");

    const zoom = d3.zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.15, 5])
      .on("zoom", (e) => g.attr("transform", e.transform));
    svg.call(zoom);

    // ── Node radius scale ───────────────────────────────────────────────

    const maxBytes = d3.max(graphNodes, n => n.totalBytes) ?? 1;
    const rScale   = d3.scaleSqrt().domain([0, maxBytes]).range([14, 32]);

    // ── Force simulation ────────────────────────────────────────────────

    const sim = d3.forceSimulation<GraphNode>(graphNodes)
      .force("link",      d3.forceLink<GraphNode, GraphLink>(graphLinks)
                            .id(d => d.id)
                            .distance(d => {
                              const sr = rScale((d.source as GraphNode).totalBytes);
                              const tr = rScale((d.target as GraphNode).totalBytes);
                              return 120 + sr + tr;
                            })
                            .strength(0.4))
      .force("charge",    d3.forceManyBody().strength(-700).distanceMax(600))
      .force("center",    d3.forceCenter(W / 2, H / 2).strength(0.06))
      .force("collision", d3.forceCollide<GraphNode>(n => rScale(n.totalBytes) + 28))
      .alphaDecay(0.025);

    simRef.current = sim;

    // ── Links ───────────────────────────────────────────────────────────

    const linkG = g.append("g").attr("class", "links");

    const linkPath = (d: GraphLink) => {
      const s = d.source as GraphNode;
      const t = d.target as GraphNode;
      if (!s.x || !t.x) return "";
      const dx = t.x - s.x, dy = t.y - s.y;
      const len = Math.hypot(dx, dy) || 1;
      // Perpendicular offset for gentle curve
      const nx = -dy / len, ny = dx / len;
      const bend = Math.min(len * 0.18, 40);
      const mx = (s.x + t.x) / 2 + nx * bend;
      const my = (s.y + t.y) / 2 + ny * bend;
      return `M${s.x},${s.y} Q${mx},${my} ${t.x},${t.y}`;
    };

    const maxLinkBytes = d3.max(graphLinks, l => l.bytes) ?? 1;
    const strokeScale  = d3.scaleSqrt().domain([0, maxLinkBytes]).range([1.5, 6]);

    const linkPaths = linkG.selectAll<SVGPathElement, GraphLink>("path")
      .data(graphLinks)
      .join("path")
      .attr("fill", "none")
      .attr("stroke", d => d.color)
      .attr("stroke-width", d => strokeScale(d.bytes))
      .attr("stroke-opacity", 0.35)
      .attr("marker-end", d => `url(#cg-arrow-${d.protocol})`)
      .style("cursor", "pointer")
      .on("mouseenter", function(_, d) {
        d3.select(this).attr("stroke-opacity", 0.95).attr("stroke-width", strokeScale(d.bytes) + 2);
        linkLabels.filter(l => l.convId === d.convId).attr("opacity", 1);
      })
      .on("mouseleave", function(_, d) {
        d3.select(this).attr("stroke-opacity", 0.35).attr("stroke-width", strokeScale(d.bytes));
        linkLabels.filter(l => l.convId === d.convId).attr("opacity", 0);
      })
      .on("click", (_, d) => {
        const conv = conversations.find(c => c.id === d.convId);
        if (conv) { setSelected(conv); onConversationSelect?.(conv); }
      });

    // Link labels (hidden by default, shown on hover)
    const linkLabels = linkG.selectAll<SVGTextElement, GraphLink>("text")
      .data(graphLinks)
      .join("text")
      .attr("text-anchor", "middle")
      .attr("dominant-baseline", "central")
      .attr("font-family", C.mono)
      .attr("font-size", "8px")
      .attr("fill", d => d.color)
      .attr("opacity", 0)
      .style("pointer-events", "none")
      .text(d => `${d.protocol} · ${fmtBytes(d.bytes)}`);

    // ── Nodes ───────────────────────────────────────────────────────────

    const nodeG = g.append("g").attr("class", "nodes");

    const nodeGroups = nodeG.selectAll<SVGGElement, GraphNode>("g")
      .data(graphNodes)
      .join("g")
      .style("cursor", "move")
      .call(d3.drag<SVGGElement, GraphNode>()
        .on("start", (e, d) => { if (!e.active) sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
        .on("drag",  (e, d) => { d.fx = e.x; d.fy = e.y; })
        .on("end",   (e, d) => { if (!e.active) sim.alphaTarget(0); d.fx = null; d.fy = null; })
      );

    // Outer glow ring (only shows on hover/select via opacity)
    nodeGroups.append("circle")
      .attr("r", d => rScale(d.totalBytes) + 10)
      .attr("fill", d => getProtocolColor(d.topProto) + "10")
      .attr("stroke", d => getProtocolColor(d.topProto))
      .attr("stroke-width", 1)
      .attr("stroke-opacity", 0)
      .attr("class", "glow-ring");

    // Main circle
    nodeGroups.append("circle")
      .attr("r", d => rScale(d.totalBytes))
      .attr("fill", C.bg2)
      .attr("stroke", d => getProtocolColor(d.topProto))
      .attr("stroke-width", 1.5)
      .attr("stroke-opacity", 0.7);

    // Inner dot (protocol accent)
    nodeGroups.append("circle")
      .attr("r", 3)
      .attr("fill", d => getProtocolColor(d.topProto))
      .attr("opacity", 0.9);

    // IP label below node
    nodeGroups.append("text")
      .attr("text-anchor", "middle")
      .attr("dy", d => rScale(d.totalBytes) + 13)
      .attr("font-family", C.mono)
      .attr("font-size", "9px")
      .attr("fill", "#c1c7d4")
      .attr("letter-spacing", "0.03em")
      .style("pointer-events", "none")
      .text(d => d.id);

    // Traffic ring (thin arc showing relative traffic)
    nodeGroups.each(function(d) {
      const r   = rScale(d.totalBytes);
      const pct = d.totalBytes / maxBytes;
      const arc = d3.arc<unknown>()
        .innerRadius(r + 3)
        .outerRadius(r + 5)
        .startAngle(-Math.PI / 2)
        .endAngle(-Math.PI / 2 + 2 * Math.PI * pct);
      d3.select(this).append("path")
        .attr("d", arc(null as unknown as unknown) ?? "")
        .attr("fill", getProtocolColor(d.topProto))
        .attr("opacity", 0.55);
    });

    // Hover interactions
    nodeGroups
      .on("mouseenter", function(_, d) {
        d3.select(this).select(".glow-ring")
          .attr("stroke-opacity", 0.6)
          .attr("fill-opacity", 1);
        // Dim links not connected to this node
        linkPaths.attr("stroke-opacity", l =>
          ((l.source as GraphNode).id === d.id || (l.target as GraphNode).id === d.id)
            ? 0.9 : 0.06
        );
      })
      .on("mouseleave", function() {
        d3.select(this).select(".glow-ring").attr("stroke-opacity", 0).attr("fill-opacity", 0);
        linkPaths.attr("stroke-opacity", 0.35);
      })
      .on("click", (_, d) => {
        // Find conversation(s) involving this node and select the heaviest
        const candidates = conversations
          .filter(c => c.srcIp === d.id || c.dstIp === d.id)
          .sort((a, b) => b.bytes - a.bytes);
        if (candidates[0]) {
          setSelected(candidates[0]);
          onConversationSelect?.(candidates[0]);
        }
      });

    // ── Tick ────────────────────────────────────────────────────────────

    sim.on("tick", () => {
      linkPaths.attr("d", linkPath);

      // Position link labels at the midpoint of the bezier
      linkLabels.each(function(d) {
        const s = d.source as GraphNode;
        const t = d.target as GraphNode;
        if (!s.x || !t.x) return;
        const dx = t.x - s.x, dy = t.y - s.y;
        const len = Math.hypot(dx, dy) || 1;
        const nx = -dy / len, ny = dx / len;
        const bend = Math.min(len * 0.18, 40);
        d3.select(this)
          .attr("x", (s.x + t.x) / 2 + nx * bend)
          .attr("y", (s.y + t.y) / 2 + ny * bend - 6);
      });

      nodeGroups.attr("transform", d => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    // ── Static legend (outside zoom group) ─────────────────────────────

    const legend = svg.append("g").attr("transform", `translate(16, ${H - 16 - allProtocols.length * 18})`);

    legend.append("rect")
      .attr("x", -8).attr("y", -10)
      .attr("width", 112).attr("height", allProtocols.length * 18 + 14)
      .attr("fill", "rgba(7,10,13,0.75)")
      .attr("stroke", "rgba(65,71,82,0.3)")
      .attr("stroke-width", 0.5);

    allProtocols.forEach((proto, i) => {
      const col = getProtocolColor(proto);
      legend.append("circle")
        .attr("cx", 6).attr("cy", i * 18 + 4)
        .attr("r", 4).attr("fill", col).attr("opacity", 0.85);
      legend.append("text")
        .attr("x", 16).attr("y", i * 18 + 4)
        .attr("dominant-baseline", "central")
        .attr("font-family", C.mono).attr("font-size", "8.5px")
        .attr("fill", col).attr("letter-spacing", "0.06em")
        .text(proto.toUpperCase());
    });

    // ── Controls hint ───────────────────────────────────────────────────

    const hint = svg.append("g").attr("transform", `translate(${W - 16}, ${H - 16})`);
    [
      "SCROLL · ZOOM",
      "DRAG  · MOVE",
      "CLICK · SELECT",
    ].forEach((t, i) => {
      hint.append("text")
        .attr("x", 0).attr("y", -(i * 14))
        .attr("text-anchor", "end")
        .attr("font-family", C.mono).attr("font-size", "7.5px")
        .attr("fill", "rgba(65,71,82,0.6)")
        .attr("letter-spacing", "0.06em")
        .text(t);
    });

  }, [graphNodes, graphLinks, viewMode, allProtocols, conversations]);

  useEffect(() => { drawGraph(); }, [drawGraph]);

  // Stop simulation on unmount
  useEffect(() => () => { simRef.current?.stop(); }, []);

  // ── Empty state ───────────────────────────────────────────────────────

  if (conversations.length === 0) {
    return (
      <div style={{
        display: "flex", flexDirection: "column", alignItems: "center",
        justifyContent: "center", height: 280, gap: 10, fontFamily: C.mono,
      }}>
        <svg width="32" height="32" viewBox="0 0 24 24" fill="none">
          <circle cx="12" cy="12" r="10" stroke="var(--color-outline-variant)" strokeWidth="1"/>
          <path d="M8 12h8M12 8v8" stroke="var(--color-outline-variant)" strokeWidth="1.5" strokeLinecap="square"/>
        </svg>
        <p style={{ fontSize: 10, color: "var(--color-outline)", textTransform: "uppercase", letterSpacing: "0.1em" }}>
          NO_CONVERSATIONS_DETECTED
        </p>
      </div>
    );
  }

  // ── Table sort header ─────────────────────────────────────────────────

  const TH = ({ col, label, right }: { col?: SortKey; label: string; right?: boolean }) => (
    <th
      style={{
        textAlign: right ? "right" : "left",
        padding: "9px 12px", fontSize: 9, textTransform: "uppercase",
        letterSpacing: "0.1em", fontWeight: 400, fontFamily: C.mono,
        color: col && sortKey === col ? C.primary : C.outline,
        cursor: col ? "pointer" : "default",
        borderBottom: `1px solid ${C.outVarA40}`,
        whiteSpace: "nowrap",
      }}
      onClick={col ? () => toggleSort(col) : undefined}
    >
      {label}{col && sortKey === col ? (sortDesc ? " ↓" : " ↑") : ""}
    </th>
  );

  // ── Render ────────────────────────────────────────────────────────────

  return (
    <div style={{ width: "100%", fontFamily: C.mono, fontSize: 10 }}>

      {/* ── Toolbar ── */}
      <div style={{
        display: "flex", alignItems: "center", gap: 12, padding: "10px 16px",
        borderBottom: `1px solid ${C.outVarA40}`,
        background: "rgba(7,10,13,0.6)", flexWrap: "wrap",
      }}>
        {/* View toggle */}
        <div style={{ display: "flex", border: `1px solid ${C.outVarA40}`, gap: 1 }}>
          {(["graph", "table"] as ViewMode[]).map(m => (
            <button key={m} onClick={() => setViewMode(m)} style={{
              padding: "5px 14px", fontSize: 9, textTransform: "uppercase",
              letterSpacing: "0.08em", cursor: "pointer", border: "none",
              fontFamily: C.mono,
              background: viewMode === m ? C.primary : "transparent",
              color: viewMode === m ? "#000" : C.outline,
              fontWeight: viewMode === m ? 700 : 400,
            }}>
              {m === "graph" ? "TOPOLOGY" : "DATA_TABLE"}
            </button>
          ))}
        </div>

        {/* Protocol filter */}
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <span style={{ fontSize: 9, color: C.outlineVar, textTransform: "uppercase", letterSpacing: "0.08em" }}>PROTO:</span>
          {allProtocols.map(proto => {
            const col = getProtocolColor(proto);
            const active = filterProto === proto;
            return (
              <button key={proto} onClick={() => setFilterProto(active ? null : proto)} style={{
                padding: "3px 8px", fontSize: 9, fontWeight: 700, textTransform: "uppercase",
                border: `1px solid ${col}60`,
                background: active ? col : col + "14",
                color: active ? "#000" : col,
                cursor: "pointer", fontFamily: C.mono,
              }}>
                {proto}
              </button>
            );
          })}
          {filterProto && (
            <button onClick={() => setFilterProto(null)} style={{
              fontSize: 9, color: C.outline, background: "none",
              border: "none", cursor: "pointer", fontFamily: C.mono, textTransform: "uppercase",
            }}>
              ✕ CLEAR
            </button>
          )}
        </div>

        <span style={{ marginLeft: "auto", fontSize: 9, color: C.outlineVar, whiteSpace: "nowrap" }}>
          {filtered.length} conv · {graphNodes.length} hosts
        </span>
      </div>

      {/* ── Main area ── */}
      <div style={{ display: "flex", height: 540 }}>

        {/* Graph / Table */}
        <div ref={wrapRef} style={{
          flex: 1, position: "relative", overflow: "hidden",
          background: C.bg,
          borderRight: selected ? `1px solid ${C.outVarA25}` : "none",
        }}>
          {viewMode === "graph" && (
            <svg ref={svgRef} style={{ display: "block", width: "100%", height: "100%" }} />
          )}

          {viewMode === "table" && (
            <div style={{ height: "100%", overflowX: "auto", overflowY: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", minWidth: 640 }}>
                <thead style={{ position: "sticky", top: 0, zIndex: 10, background: C.bg2 }}>
                  <tr>
                    <TH label="SOURCE" />
                    <TH label="DESTINATION" />
                    <TH label="PROTO" />
                    <TH col="packets" label="PACKETS" right />
                    <TH col="bytes"   label="VOLUME"  right />
                    <TH col="startTime" label="START" />
                    <TH label="DURATION" />
                    <TH label="STREAMS" right />
                  </tr>
                </thead>
                <tbody>
                  {sortedConvs.map(conv => {
                    const isSelected = selected?.id === conv.id;
                    const col = getProtocolColor(conv.protocol);
                    return (
                      <tr
                        key={conv.id}
                        onClick={() => { setSelected(conv); onConversationSelect?.(conv); }}
                        style={{
                          borderBottom: `1px solid ${C.outVarA15}`,
                          background: isSelected ? "rgba(165,200,255,0.06)" : "transparent",
                          cursor: "pointer", transition: "background 0.1s",
                        }}
                        onMouseEnter={e => { if (!isSelected) e.currentTarget.style.background = "rgba(165,200,255,0.03)"; }}
                        onMouseLeave={e => { e.currentTarget.style.background = isSelected ? "rgba(165,200,255,0.06)" : "transparent"; }}
                      >
                        <td style={{ padding: "8px 12px", color: "var(--color-on-surface)", fontVariantNumeric: "tabular-nums" }}>
                          {conv.srcIp}
                          {conv.srcPort != null && <span style={{ color: C.outline }}>:{conv.srcPort}</span>}
                        </td>
                        <td style={{ padding: "8px 12px", color: "var(--color-on-surface)", fontVariantNumeric: "tabular-nums" }}>
                          {conv.dstIp}
                          {conv.dstPort != null && <span style={{ color: C.outline }}>:{conv.dstPort}</span>}
                        </td>
                        <td style={{ padding: "8px 12px" }}>
                          <span style={{ padding: "2px 7px", fontSize: 9, fontWeight: 700, color: col, background: col + "18", letterSpacing: "0.06em" }}>
                            {conv.protocol}
                          </span>
                        </td>
                        <td style={{ padding: "8px 12px", textAlign: "right", fontVariantNumeric: "tabular-nums", color: "var(--color-on-surface)" }}>
                          {conv.packets.toLocaleString()}
                        </td>
                        <td style={{ padding: "8px 12px", textAlign: "right", fontVariantNumeric: "tabular-nums", color: "var(--color-on-surface)" }}>
                          {fmtBytes(conv.bytes)}
                        </td>
                        <td style={{ padding: "8px 12px", color: C.outline, fontVariantNumeric: "tabular-nums" }}>
                          +{fmtDur(conv.startTime)}
                        </td>
                        <td style={{ padding: "8px 12px", color: C.outline, fontVariantNumeric: "tabular-nums" }}>
                          {fmtDur(conv.endTime - conv.startTime)}
                        </td>
                        <td style={{ padding: "8px 12px", textAlign: "center" }}>
                          {conv.streams.length > 0
                            ? <span style={{ color: C.primary, fontWeight: 700 }}>{conv.streams.length}</span>
                            : <span style={{ color: C.outlineVar }}>—</span>
                          }
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* ── Detail panel ── */}
        {selected ? (
          <div style={{
            width: 272, flexShrink: 0, display: "flex", flexDirection: "column",
            background: C.panelBg, overflow: "hidden",
          }}>
            {/* Panel header */}
            <div style={{
              padding: "12px 16px", borderBottom: `1px solid ${C.outVarA25}`,
              display: "flex", alignItems: "center", justifyContent: "space-between",
            }}>
              <span style={{ fontSize: 9, color: C.primary, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.1em" }}>
                SELECTED_CONV
              </span>
              <button onClick={() => setSelected(null)} style={{
                background: "none", border: "none", color: C.outlineVar,
                cursor: "pointer", fontSize: 14, lineHeight: 1, padding: 0,
              }}>✕</button>
            </div>

            {/* Flow indicator */}
            <div style={{ padding: "14px 16px", borderBottom: `1px solid ${C.outVarA15}` }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                <span style={{
                  fontSize: 10, color: C.primary, fontWeight: 700,
                  background: C.primaryA10, padding: "3px 8px",
                  border: `1px solid ${C.primaryA20}`,
                }}>
                  {selected.srcIp}{selected.srcPort != null ? `:${selected.srcPort}` : ""}
                </span>
                <svg width="20" height="10" viewBox="0 0 20 10" fill="none">
                  <path d="M0 5h16M13 1l4 4-4 4" stroke={C.outlineVar} strokeWidth="1.2" strokeLinecap="square"/>
                </svg>
                <span style={{
                  fontSize: 10, color: "var(--color-on-surface)", fontWeight: 700,
                  background: C.outVarA15, padding: "3px 8px",
                  border: `1px solid ${C.outVarA25}`,
                }}>
                  {selected.dstIp}{selected.dstPort != null ? `:${selected.dstPort}` : ""}
                </span>
              </div>
            </div>

            {/* Metrics */}
            <div style={{ flex: 1, overflowY: "auto", padding: "12px 16px" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {[
                  { label: "PROTOCOL",     value: selected.protocol, accent: getProtocolColor(selected.protocol) },
                  { label: "PACKETS",      value: selected.packets.toLocaleString() },
                  { label: "BYTE_VOLUME",  value: fmtBytes(selected.bytes) },
                  { label: "START",        value: `+${fmtDur(selected.startTime)}` },
                  { label: "DURATION",     value: fmtDur(selected.endTime - selected.startTime) },
                  { label: "TCP_STREAMS",  value: String(selected.streams.length) },
                ].map(({ label, value, accent }) => (
                  <div key={label} style={{ borderBottom: `1px solid ${C.outVarA15}`, paddingBottom: 8 }}>
                    <div style={{ fontSize: 8, color: C.outlineVar, textTransform: "uppercase", letterSpacing: "0.1em", marginBottom: 3 }}>
                      {label}
                    </div>
                    <div style={{ fontSize: 12, color: accent ?? "var(--color-on-surface)", fontWeight: 600 }}>
                      {value}
                    </div>
                  </div>
                ))}
              </div>

              {selected.streams.length > 0 && (
                <button
                  onClick={() => onConversationSelect?.(selected)}
                  style={{
                    marginTop: 20, width: "100%", padding: "10px 0",
                    background: C.primary, color: "#000", border: "none",
                    fontFamily: C.mono, fontWeight: 700, fontSize: 9,
                    textTransform: "uppercase", letterSpacing: "0.1em",
                    cursor: "pointer", display: "flex", alignItems: "center",
                    justifyContent: "center", gap: 6,
                  }}
                >
                  <svg width="11" height="11" viewBox="0 0 24 24" fill="none">
                    <path d="M9 18l6-6-6-6" stroke="currentColor" strokeWidth="2.5" strokeLinecap="square"/>
                  </svg>
                  FOLLOW_TCP_STREAM
                </button>
              )}
            </div>
          </div>
        ) : (
          <div style={{
            width: 220, flexShrink: 0, display: "flex", flexDirection: "column",
            alignItems: "center", justifyContent: "center", gap: 10,
            background: C.panelBg, borderLeft: `1px solid ${C.outVarA15}`,
          }}>
            <svg width="28" height="28" viewBox="0 0 24 24" fill="none">
              <circle cx="12" cy="5"  r="2.5" stroke={C.outlineVar} strokeWidth="1.2"/>
              <circle cx="5"  cy="19" r="2.5" stroke={C.outlineVar} strokeWidth="1.2"/>
              <circle cx="19" cy="19" r="2.5" stroke={C.outlineVar} strokeWidth="1.2"/>
              <path d="M12 7.5v4M7 17.5l3-3M17 17.5l-3-3" stroke={C.outlineVar} strokeWidth="1.2" strokeLinecap="square"/>
            </svg>
            <p style={{ fontSize: 9, color: C.outlineVar, textTransform: "uppercase", letterSpacing: "0.1em", textAlign: "center", padding: "0 16px" }}>
              CLICK A NODE<br/>OR EDGE<br/>TO INSPECT
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
