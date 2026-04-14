/* @jsxImportSource react */
import { useEffect, useRef, useCallback, useState, useMemo } from "react";
import * as d3 from "d3";
import { getProtocolColor } from "../../utils/protocol-colors";

interface TimelinePacket {
  id: number;
  timestamp: number;
  absTimestamp: number;
  protocol: string;
  length: number;
  flags: string[];
  info: string;
  srcIp: string | null;
  dstIp: string | null;
  srcPort: number | null;
  dstPort: number | null;
}

interface Summary {
  packetCount: number;
  durationMs: number;
  startTime: number | null;
  endTime: number | null;
  protocols: Record<string, number>;
  topTalkers: Array<{ ip: string; packets: number; bytes: number }>;
  uniqueIps: number;
  uniquePorts: number;
}

interface Props {
  packets: TimelinePacket[];
  summary?: Summary;
  onRangeSelect?: (startMs: number, endMs: number) => void;
}

// Inline style constants — avoids Tailwind class generation issues with dynamic imports
const C = {
  outline:     "var(--color-outline)",
  onSurface:   "var(--color-on-surface)",
  primary:     "var(--color-primary)",
  outlineVar:  "var(--color-outline-variant)",
  surface:     "var(--color-surface-container)",
  bg:          "#050505",
  primaryA05:  "rgba(165,200,255,0.05)",
  primaryA12:  "rgba(165,200,255,0.12)",
  primaryA30:  "rgba(165,200,255,0.30)",
  outVarA20:   "rgba(65,71,82,0.20)",
  outVarA30:   "rgba(65,71,82,0.30)",
  outVarA50:   "rgba(65,71,82,0.50)",
  mono:        "ui-monospace,'JetBrains Mono',monospace",
} as const;

const LABEL: React.CSSProperties = {
  color: C.outline, textTransform: "uppercase", letterSpacing: "0.08em",
  fontSize: 9, marginBottom: 2, fontFamily: C.mono,
};
const VALUE: React.CSSProperties = { color: C.onSurface, fontWeight: 700, fontFamily: C.mono, fontSize: 11 };
const VALUE_ACCENT: React.CSSProperties = { color: C.primary, fontWeight: 700, fontFamily: C.mono, fontSize: 11 };

function fmtBytes(b: number): string {
  if (b < 1024) return `${b}B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)}KB`;
  return `${(b / 1024 / 1024).toFixed(1)}MB`;
}

function fmtDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(2)}s`;
  const m = Math.floor(ms / 60000);
  const s = ((ms % 60000) / 1000).toFixed(1);
  return `${m}m ${s}s`;
}

function fmtAbsTime(unixSec: number): string {
  const d = new Date(unixSec * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${ms}`;
}

function fmtAbsDate(unixSec: number): string {
  const d = new Date(unixSec * 1000);
  return d.toLocaleDateString("fr-FR", { year: "numeric", month: "2-digit", day: "2-digit" });
}

function buildBins(packets: TimelinePacket[], numBins: number) {
  if (packets.length === 0) return { bins: [], protocols: [], maxTs: 0, binSize: 0 };

  const maxTs = d3.max(packets, (p) => p.timestamp) ?? 0;
  if (maxTs === 0) return { bins: [], protocols: [], maxTs: 0, binSize: 0 };

  const binSize = maxTs / numBins;
  const protocolSet = new Set(packets.map((p) => p.protocol));
  const protocols = Array.from(protocolSet).sort();

  const bins: Array<{ start: number; end: number; byteCount: number; counts: Record<string, number> }> =
    Array.from({ length: numBins }, (_, i) => ({
      start: i * binSize,
      end: (i + 1) * binSize,
      byteCount: 0,
      counts: Object.fromEntries(protocols.map((pr) => [pr, 0])),
    }));

  for (const pkt of packets) {
    const idx = Math.min(Math.floor(pkt.timestamp / binSize), numBins - 1);
    bins[idx].counts[pkt.protocol] = (bins[idx].counts[pkt.protocol] ?? 0) + 1;
    bins[idx].byteCount += pkt.length;
  }

  return { bins, protocols, maxTs, binSize };
}

function extractKeyEvents(packets: TimelinePacket[]): TimelinePacket[] {
  const events: TimelinePacket[] = [];
  const seenDomains = new Set<string>();
  const seenConns = new Set<string>();

  for (const pkt of packets) {
    if (pkt.protocol === "DNS" && pkt.info.startsWith("DNS ")) {
      const domain = pkt.info.slice(4);
      if (!seenDomains.has(domain)) {
        seenDomains.add(domain);
        events.push(pkt);
      }
      continue;
    }
    if (pkt.flags?.includes("SYN") && !pkt.flags?.includes("ACK")) {
      const key = `${pkt.srcIp}:${pkt.srcPort}-${pkt.dstIp}:${pkt.dstPort}`;
      if (!seenConns.has(key)) {
        seenConns.add(key);
        events.push(pkt);
      }
      continue;
    }
    if (pkt.flags?.includes("RST")) { events.push(pkt); continue; }
    if (pkt.protocol === "ICMP")    { events.push(pkt); continue; }
    if (pkt.protocol === "ARP")     { events.push(pkt); continue; }
  }

  return events.slice(0, 200);
}

export function TimelineChart({ packets, summary, onRangeSelect }: Props) {
  const histRef     = useRef<SVGSVGElement>(null);
  const bandRef     = useRef<SVGSVGElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const [brushRange, setBrushRange]   = useState<[number, number] | null>(null);
  const [activeProtocol, setActiveProtocol] = useState<string | null>(null);

  const numBins = 60;
  const { bins, protocols, maxTs } = useMemo(() => buildBins(packets, numBins), [packets]);
  const keyEvents      = useMemo(() => extractKeyEvents(packets), [packets]);
  const totalBytes     = useMemo(() => packets.reduce((s, p) => s + p.length, 0), [packets]);
  const sortedProtocols = useMemo(
    () => Object.entries(summary?.protocols ?? {}).sort(([, a], [, b]) => b - a),
    [summary]
  );

  const drawHistogram = useCallback(() => {
    if (!histRef.current || bins.length === 0) return;

    const W = containerRef.current?.clientWidth ?? 900;
    const H = 140;
    const margin = { top: 10, right: 20, bottom: 28, left: 48 };
    const iW = W - margin.left - margin.right;
    const iH = H - margin.top - margin.bottom;

    const svg = d3.select(histRef.current)
      .attr("viewBox", `0 0 ${W} ${H}`)
      .attr("width", W).attr("height", H);
    svg.selectAll("*").remove();

    const g = svg.append("g").attr("transform", `translate(${margin.left},${margin.top})`);

    const filteredProtocols = activeProtocol ? [activeProtocol] : protocols;
    const maxCount = d3.max(bins, (b) =>
      filteredProtocols.reduce((s, pr) => s + (b.counts[pr] ?? 0), 0)
    ) ?? 1;

    const xScale = d3.scaleLinear().domain([0, maxTs]).range([0, iW]);
    const yScale = d3.scaleLinear().domain([0, maxCount]).range([iH, 0]).nice();
    const barW = Math.max(1, iW / bins.length - 1);

    g.append("g").attr("transform", `translate(0,${iH})`)
      .call(d3.axisBottom(xScale).ticks(6).tickSize(-iH).tickFormat(() => ""))
      .call(gg => gg.select(".domain").remove())
      .call(gg => gg.selectAll(".tick line").attr("stroke", "rgba(255,255,255,0.04)").attr("stroke-dasharray", "2,4"));

    for (let i = 0; i < bins.length; i++) {
      const bin = bins[i];
      let yOffset = iH;
      for (const proto of filteredProtocols) {
        const count = bin.counts[proto] ?? 0;
        if (count === 0) continue;
        const barH = iH - yScale(count);
        yOffset -= barH;
        g.append("rect")
          .attr("x", xScale(bin.start))
          .attr("y", yOffset)
          .attr("width", barW)
          .attr("height", barH)
          .attr("fill", getProtocolColor(proto))
          .attr("opacity", activeProtocol && activeProtocol !== proto ? 0.1 : 0.85);
      }
    }

    g.append("g").attr("transform", `translate(0,${iH})`)
      .call(d3.axisBottom(xScale).ticks(6).tickFormat((d) => {
        const ms = Number(d);
        if (ms < 1000) return `${ms}ms`;
        return `${(ms / 1000).toFixed(1)}s`;
      }))
      .call(gg => gg.select(".domain").attr("stroke", "rgba(255,255,255,0.15)"))
      .call(gg => gg.selectAll(".tick line").attr("stroke", "rgba(255,255,255,0.15)"))
      .call(gg => gg.selectAll(".tick text")
        .attr("fill", C.outline).attr("font-size", "9").attr("font-family", C.mono));

    g.append("g")
      .call(d3.axisLeft(yScale).ticks(4))
      .call(gg => gg.select(".domain").attr("stroke", "rgba(255,255,255,0.15)"))
      .call(gg => gg.selectAll(".tick line").attr("stroke", "rgba(255,255,255,0.15)"))
      .call(gg => gg.selectAll(".tick text")
        .attr("fill", C.outline).attr("font-size", "9").attr("font-family", C.mono));

    if (onRangeSelect) {
      const brush = d3.brushX()
        .extent([[0, 0], [iW, iH]])
        .on("end", ({ selection }) => {
          if (!selection) { setBrushRange(null); return; }
          const [x0, x1] = selection.map((x: number) => xScale.invert(x));
          setBrushRange([x0, x1]);
          onRangeSelect(x0, x1);
        });
      g.append("g").attr("class", "brush").call(brush)
        .call(gg => gg.select(".selection")
          .attr("fill", C.primary).attr("fill-opacity", 0.12)
          .attr("stroke", C.primary).attr("stroke-width", 1));
    }
  }, [bins, protocols, maxTs, activeProtocol, onRangeSelect]);

  const drawBandwidth = useCallback(() => {
    if (!bandRef.current || bins.length === 0) return;

    const W = containerRef.current?.clientWidth ?? 900;
    const H = 60;
    const margin = { top: 6, right: 20, bottom: 20, left: 48 };
    const iW = W - margin.left - margin.right;
    const iH = H - margin.top - margin.bottom;

    const svg = d3.select(bandRef.current)
      .attr("viewBox", `0 0 ${W} ${H}`)
      .attr("width", W).attr("height", H);
    svg.selectAll("*").remove();

    const g = svg.append("g").attr("transform", `translate(${margin.left},${margin.top})`);

    const maxBytes = d3.max(bins, (b) => b.byteCount) ?? 1;
    const xScale = d3.scaleLinear().domain([0, maxTs]).range([0, iW]);
    const yScale = d3.scaleLinear().domain([0, maxBytes]).range([iH, 0]).nice();

    const area = d3.area<typeof bins[0]>()
      .x((d) => xScale(d.start))
      .y0(iH).y1((d) => yScale(d.byteCount))
      .curve(d3.curveBasis);

    g.append("defs").append("linearGradient")
      .attr("id", "bw-grad").attr("gradientUnits", "userSpaceOnUse")
      .attr("x1", 0).attr("y1", 0).attr("x2", 0).attr("y2", iH)
      .selectAll("stop").data([
        { offset: "0%",   color: C.primary, opacity: 0.5 },
        { offset: "100%", color: C.primary, opacity: 0.02 },
      ]).join("stop")
      .attr("offset", d => d.offset)
      .attr("stop-color", d => d.color)
      .attr("stop-opacity", d => d.opacity);

    g.append("path").datum(bins).attr("d", area).attr("fill", "url(#bw-grad)");

    const line = d3.line<typeof bins[0]>()
      .x((d) => xScale(d.start)).y((d) => yScale(d.byteCount))
      .curve(d3.curveBasis);

    g.append("path").datum(bins).attr("d", line)
      .attr("fill", "none").attr("stroke", C.primary).attr("stroke-width", 1.5).attr("opacity", 0.8);

    g.append("g").attr("transform", `translate(0,${iH})`)
      .call(d3.axisBottom(xScale).ticks(0))
      .call(gg => gg.select(".domain").attr("stroke", "rgba(255,255,255,0.15)"));

    g.append("g")
      .call(d3.axisLeft(yScale).ticks(2).tickFormat((d) => fmtBytes(Number(d))))
      .call(gg => gg.select(".domain").attr("stroke", "rgba(255,255,255,0.15)"))
      .call(gg => gg.selectAll(".tick line").attr("stroke", "rgba(255,255,255,0.1)"))
      .call(gg => gg.selectAll(".tick text")
        .attr("fill", C.outline).attr("font-size", "9").attr("font-family", C.mono));
  }, [bins, maxTs]);

  useEffect(() => {
    drawHistogram();
    drawBandwidth();
    const observer = new ResizeObserver(() => { drawHistogram(); drawBandwidth(); });
    if (containerRef.current) observer.observe(containerRef.current);
    return () => observer.disconnect();
  }, [drawHistogram, drawBandwidth]);

  if (packets.length === 0) {
    return (
      <div style={{
        height: 200, display: "flex", alignItems: "center", justifyContent: "center",
        fontSize: 10, color: C.outline, fontFamily: C.mono, textTransform: "uppercase",
        letterSpacing: "0.1em", border: `1px dashed ${C.outlineVar}`, margin: 16,
      }}>
        NO_DATA_STREAM_DETECTED
      </div>
    );
  }

  const startUnix = summary?.startTime ?? (packets[0]?.absTimestamp ? packets[0].absTimestamp / 1000 : null);
  const endUnix   = summary?.endTime ?? null;

  const statItems: Array<{ label: string; value: string; accent?: boolean }> = [
    ...(startUnix ? [{ label: "CAPTURE_DATE", value: fmtAbsDate(startUnix) }] : []),
    ...(startUnix ? [{ label: "START → END",  value: fmtAbsTime(startUnix) + (endUnix ? ` → ${fmtAbsTime(endUnix)}` : "") }] : []),
    { label: "DURATION",     value: fmtDuration(summary?.durationMs ?? 0), accent: true },
    { label: "TOTAL_VOLUME", value: fmtBytes(totalBytes) },
    { label: "PACKETS",      value: (summary?.packetCount ?? packets.length).toLocaleString("fr-FR") },
    { label: "UNIQUE_IPS",   value: String(summary?.uniqueIps ?? "—") },
    { label: "UNIQUE_PORTS", value: String(summary?.uniquePorts ?? "—") },
    ...(summary?.topTalkers[0]
      ? [{ label: "TOP_TALKER", value: `${summary.topTalkers[0].ip} (${fmtBytes(summary.topTalkers[0].bytes)})` }]
      : []),
  ];

  return (
    <div ref={containerRef} style={{ width: "100%", fontFamily: C.mono, fontSize: 10 }}>

      {/* ── File details header ── */}
      <div style={{
        borderBottom: `1px solid ${C.outlineVar}`, background: C.bg,
        padding: "12px 16px",
        display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(160px, 1fr))", gap: "8px 24px",
      }}>
        {statItems.map(({ label, value, accent }) => (
          <div key={label}>
            <div style={LABEL}>{label}</div>
            <div style={accent ? VALUE_ACCENT : VALUE}>{value}</div>
          </div>
        ))}
      </div>

      {/* ── Protocol legend ── */}
      <div style={{ padding: "8px 16px", borderBottom: `1px solid ${C.outlineVar}`, display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
        <span style={{ color: C.outline, textTransform: "uppercase", letterSpacing: "0.08em", fontSize: 9, marginRight: 4, fontFamily: C.mono }}>PROTOCOLS:</span>
        {sortedProtocols.map(([proto, count]) => (
          <button
            key={proto}
            onClick={() => setActiveProtocol(activeProtocol === proto ? null : proto)}
            style={{
              display: "inline-flex", alignItems: "center", gap: 6,
              padding: "2px 8px",
              border: `1px solid ${getProtocolColor(proto)}`,
              background: getProtocolColor(proto) + "15",
              color: getProtocolColor(proto),
              fontSize: 9, fontFamily: C.mono, fontWeight: 700, textTransform: "uppercase",
              opacity: activeProtocol && activeProtocol !== proto ? 0.35 : 1,
              cursor: "pointer",
            }}
          >
            {proto}
            <span style={{ opacity: 0.6, fontWeight: 400 }}>[{count.toLocaleString("fr-FR")}]</span>
          </button>
        ))}
        {activeProtocol && (
          <button
            onClick={() => setActiveProtocol(null)}
            style={{ fontSize: 9, color: C.outline, textTransform: "uppercase", background: "none", border: "none", cursor: "pointer", marginLeft: 4, fontFamily: C.mono }}
          >
            CLEAR_FILTER
          </button>
        )}
      </div>

      {/* ── Histogram ── */}
      <div style={{ padding: "12px 16px 0" }}>
        <div style={{ fontSize: 9, color: C.outline, textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 4, fontFamily: C.mono }}>
          PACKET_DISTRIBUTION <span style={{ color: C.outlineVar, fontWeight: 400, textTransform: "none" }}>(click &amp; drag to filter)</span>
        </div>
        <svg ref={histRef} style={{ width: "100%", display: "block", height: 140 }} />
      </div>

      {/* ── Bandwidth ── */}
      <div style={{ padding: "0 16px 12px" }}>
        <div style={{ fontSize: 9, color: C.outline, textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 4, fontFamily: C.mono }}>BANDWIDTH_BYTES_PER_BIN</div>
        <svg ref={bandRef} style={{ width: "100%", display: "block", height: 60 }} />
      </div>

      {brushRange && (
        <div style={{
          margin: "0 16px 12px",
          padding: "6px 12px",
          border: `1px solid ${C.primaryA30}`,
          background: C.primaryA05,
          fontSize: 9, fontFamily: C.mono, color: C.primary,
          display: "flex", alignItems: "center", gap: 12,
        }}>
          <span>SELECTION:</span>
          <span>{fmtDuration(brushRange[0])} → {fmtDuration(brushRange[1])}</span>
          <span style={{ color: C.outline }}>({fmtDuration(brushRange[1] - brushRange[0])} window)</span>
        </div>
      )}

      {/* ── Key events ── */}
      {keyEvents.length > 0 && (
        <div style={{ borderTop: `1px solid ${C.outlineVar}` }}>
          <div style={{
            padding: "8px 16px", fontSize: 9, color: C.outline,
            textTransform: "uppercase", letterSpacing: "0.08em",
            borderBottom: `1px solid ${C.outVarA50}`, fontFamily: C.mono,
          }}>
            KEY_EVENTS <span style={{ color: C.outlineVar, fontWeight: 400, textTransform: "none", marginLeft: 8 }}>({keyEvents.length} events)</span>
          </div>
          <div style={{ overflowY: "auto", maxHeight: 260 }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 10, fontFamily: C.mono }}>
              <thead>
                <tr style={{ borderBottom: `1px solid ${C.outVarA30}` }}>
                  {(["TIME", "PROTO", "EVENT", "SIZE"] as const).map((h) => (
                    <th key={h} style={{
                      textAlign: h === "SIZE" ? "right" : "left",
                      padding: "6px 8px", color: C.outline, fontWeight: 400,
                      textTransform: "uppercase", letterSpacing: "0.08em", fontSize: 9,
                      width: h === "TIME" ? 112 : h === "PROTO" ? 80 : h === "SIZE" ? 80 : undefined,
                    }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {keyEvents.map((evt) => (
                  <tr key={evt.id} style={{ borderBottom: `1px solid ${C.outVarA20}` }}>
                    <td style={{ padding: "4px 8px", color: C.outlineVar, fontVariantNumeric: "tabular-nums" }}>
                      +{fmtDuration(evt.timestamp)}
                    </td>
                    <td style={{ padding: "4px 8px" }}>
                      <span style={{
                        padding: "2px 6px", fontSize: 9, fontWeight: 700, textTransform: "uppercase",
                        color: getProtocolColor(evt.protocol),
                        background: getProtocolColor(evt.protocol) + "20",
                      }}>
                        {evt.protocol}
                      </span>
                    </td>
                    <td style={{ padding: "4px 8px", color: C.onSurface, maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {evt.info}
                    </td>
                    <td style={{ padding: "4px 8px", textAlign: "right", color: C.outline, fontVariantNumeric: "tabular-nums" }}>
                      {fmtBytes(evt.length)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
