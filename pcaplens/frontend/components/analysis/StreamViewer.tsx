/* @jsxImportSource react */
import { useState, useEffect, useRef } from "react";

// ── Types ──────────────────────────────────────────────────────────────────

interface SegmentAnalysis {
  entropy: number;
  size: number;
  encoding: "utf8" | "hex";
  encodings?: Array<{ layer: number; type: string; decoded: string; field?: string }>;
  crypto?: {
    likelyEncrypted: boolean;
    type: string;
    entropy: number;
    indicators: string[];
  };
  hashes?: Array<{ type: string; value: string; decoded: string | null; source: string }>;
}

interface Segment {
  direction: "client" | "server";
  timestamp: number;
  payload: string;
  encoding: "utf8" | "hex";
  analysis?: SegmentAnalysis;
}

interface EmbeddedFile {
  type: string;
  extension: string;
  mimeType: string;
  direction: "client" | "server";
  offset: number;
  size: number;
  truncated: boolean;
}

interface StreamData {
  streamId: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  protocol: string;
  segments: Segment[];
  embeddedFiles?: EmbeddedFile[];
}

interface Props {
  streamId: string;
  sessionId: string;
  apiUrl?: string;
}

// ── Style constants ────────────────────────────────────────────────────────

const C = {
  outline:    "var(--color-outline)",
  onSurface:  "var(--color-on-surface)",
  primary:    "var(--color-primary)",
  outlineVar: "var(--color-outline-variant)",
  surface:    "var(--color-surface-container)",
  error:      "var(--color-error)",
  bg:         "#050505",
  bg2:        "#0a0a0a",
  primaryA05: "rgba(165,200,255,0.05)",
  primaryA20: "rgba(165,200,255,0.20)",
  outVarA30:  "rgba(65,71,82,0.30)",
  mono:       "ui-monospace,'JetBrains Mono',monospace",
} as const;

// ── Helpers ────────────────────────────────────────────────────────────────

function fmtBytes(b: number): string {
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1024 / 1024).toFixed(1)} MB`;
}

// Maps file type → icon label shown in the badge
const FILE_ICON: Record<string, string> = {
  "PE Executable": "EXE",
  "ELF Executable": "ELF",
  "Mach-O Executable (64-bit)": "MACH",
  "Mach-O Executable (32-bit)": "MACH",
  "Mach-O Fat Binary": "MACH",
  "ZIP Archive": "ZIP",
  "RAR Archive": "RAR",
  "GZIP Archive": "GZ",
  "BZIP2 Archive": "BZ2",
  "XZ Archive": "XZ",
  "PDF Document": "PDF",
  "PNG Image": "PNG",
  "JPEG Image": "JPG",
  "GIF Image": "GIF",
  "MS Office Document (OLE)": "DOC",
};

// Accent colours by file category
function fileColor(type: string): string {
  if (type.includes("Executable") || type.includes("Mach-O")) return "#f87171"; // red – binary exec
  if (type.includes("Archive")) return "#fb923c"; // orange
  if (type.includes("PDF"))     return "#a78bfa"; // purple
  if (type.includes("Image"))   return "#34d399"; // green
  return "var(--color-primary)";
}

// ── Sub-component: EntropyBar ─────────────────────────────────────────────

function EntropyBar({ value }: { value: number }) {
  const pct   = Math.min(100, (value / 8) * 100);
  const color = value >= 7.0 ? "#f87171"
              : value >= 5.5 ? "#fb923c"
              : value >= 3.5 ? "#facc15"
              : "#34d399";
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
      <span style={{
        width: 56, height: 5, background: "rgba(255,255,255,0.07)",
        display: "inline-block", position: "relative" as const, flexShrink: 0,
      }}>
        <span style={{
          position: "absolute" as const, left: 0, top: 0,
          height: "100%", width: `${pct}%`, background: color,
        }} />
      </span>
      <span style={{ color, fontVariantNumeric: "tabular-nums" }}>{value.toFixed(2)}</span>
      <span style={{ color: C.outlineVar }}>b/B</span>
    </span>
  );
}

// ── Sub-component: SegmentAnalysisPanel ───────────────────────────────────

function SegmentAnalysisPanel({ analysis }: { analysis: SegmentAnalysis }) {
  const hasEncodings = !!analysis.encodings?.length;
  const hasCrypto    = !!analysis.crypto;
  const hasHashes    = !!analysis.hashes?.length;

  const encodingColor = C.primary;
  const cryptoColor   = analysis.crypto?.likelyEncrypted ? "#f87171" : "#fb923c";

  return (
    <div style={{
      marginTop: 6, padding: "8px 10px",
      background: "rgba(0,0,0,0.35)",
      border: `1px solid rgba(65,71,82,0.35)`,
      display: "flex", flexDirection: "column", gap: 5,
      fontSize: 9, fontFamily: C.mono,
    }}>
      {/* Entropy */}
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <span style={{ color: C.outline, minWidth: 66, textTransform: "uppercase", letterSpacing: "0.05em" }}>ENTROPY</span>
        <EntropyBar value={analysis.entropy} />
      </div>

      {/* Status when nothing notable detected */}
      {!hasEncodings && !hasCrypto && !hasHashes && (
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ color: C.outline, minWidth: 66, textTransform: "uppercase", letterSpacing: "0.05em" }}>STATUS</span>
          {analysis.encoding === "hex" ? (
            <span style={{ fontSize: 8, color: analysis.entropy >= 7.0 ? "#fb923c" : C.outlineVar, textTransform: "uppercase", letterSpacing: "0.05em" }}>
              {analysis.entropy >= 7.0
                ? "ENCRYPTED_PAYLOAD · NO_OUTER_STRUCTURE · CIPHER_FRAGMENT"
                : "BINARY_PAYLOAD · NO_KNOWN_SIGNATURE · UNIDENTIFIED_PROTOCOL"}
            </span>
          ) : (
            <span style={{ fontSize: 8, color: C.outlineVar, textTransform: "uppercase", letterSpacing: "0.05em" }}>
              NO_ENCODING_DETECTED · PLAINTEXT
            </span>
          )}
        </div>
      )}

      {/* Encoding layers */}
      {hasEncodings && analysis.encodings!.map((enc, i) => (
        <div key={i} style={{ display: "flex", alignItems: "flex-start", gap: 6, flexWrap: "wrap" }}>
          <span style={{ color: C.outline, minWidth: 66, textTransform: "uppercase", letterSpacing: "0.05em", flexShrink: 0, paddingTop: 1 }}>
            {i === 0 ? "ENCODING" : ""}
          </span>
          <span style={{
            background: "rgba(165,200,255,0.08)",
            border: `1px solid rgba(165,200,255,0.25)`,
            color: encodingColor, padding: "1px 6px",
            fontSize: 8, textTransform: "uppercase", letterSpacing: "0.05em", flexShrink: 0,
          }}>
            {enc.type.replace(/_/g, " ")}
          </span>
          {enc.field && (
            <span style={{ fontSize: 8, color: C.outlineVar, flexShrink: 0, paddingTop: 1 }}>
              [{enc.field}]
            </span>
          )}
          <span style={{ color: C.outlineVar, fontSize: 8, flexShrink: 0, paddingTop: 1 }}>→</span>
          <span style={{
            fontSize: 9, color: C.onSurface, fontFamily: C.mono,
            overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: 300,
          }}>
            {enc.decoded.slice(0, 80)}{enc.decoded.length > 80 ? "…" : ""}
          </span>
        </div>
      ))}

      {/* Crypto hint */}
      {hasCrypto && (
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <span style={{ color: C.outline, minWidth: 66, textTransform: "uppercase", letterSpacing: "0.05em" }}>CRYPTO</span>
          <span style={{
            background: cryptoColor + "12",
            border: `1px solid ${cryptoColor}40`,
            color: cryptoColor, padding: "1px 6px",
            fontSize: 8, textTransform: "uppercase", letterSpacing: "0.05em",
          }}>
            {analysis.crypto!.type}
          </span>
          <span style={{ color: C.outlineVar, fontSize: 8 }}>
            [{analysis.crypto!.indicators.join(" · ")}]
          </span>
        </div>
      )}

      {/* Hashes */}
      {hasHashes && (
        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
          <span style={{ color: C.outline, textTransform: "uppercase", letterSpacing: "0.05em" }}>
            HASHES ({analysis.hashes!.length})
          </span>
          {analysis.hashes!.slice(0, 4).map((h, i) => (
            <div key={i} style={{ display: "flex", alignItems: "center", gap: 6, paddingLeft: 70 }}>
              <span style={{
                fontSize: 8, color: "#a78bfa",
                border: "1px solid rgba(167,139,250,0.3)",
                background: "rgba(167,139,250,0.08)",
                padding: "1px 5px", textTransform: "uppercase", flexShrink: 0,
              }}>
                {h.type}
              </span>
              <span style={{
                fontSize: 9, color: C.onSurface, fontFamily: C.mono,
                overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
                maxWidth: 260,
              }}>
                {h.value}
              </span>
              {h.source !== "raw" && (
                <span style={{ fontSize: 8, color: C.outlineVar, flexShrink: 0 }}>
                  [{h.source}]
                </span>
              )}
            </div>
          ))}
          {analysis.hashes!.length > 4 && (
            <span style={{ fontSize: 8, color: C.outlineVar, paddingLeft: 70 }}>
              +{analysis.hashes!.length - 4} more…
            </span>
          )}
        </div>
      )}
    </div>
  );
}

// ── Sub-component: EmbeddedFileCard ───────────────────────────────────────

function EmbeddedFileCard({
  file,
  streamId,
  sessionId,
  apiUrl,
}: {
  file: EmbeddedFile;
  streamId: string;
  sessionId: string;
  apiUrl: string;
}) {
  const [downloading, setDownloading] = useState(false);
  const [done, setDone]               = useState(false);
  const color = fileColor(file.type);
  const icon  = FILE_ICON[file.type] ?? "BIN";

  const filename = `pcaplens_${streamId.slice(0, 8)}${file.extension || ".bin"}`;

  async function handleDownload() {
    setDownloading(true);
    try {
      const url = new URL(`${apiUrl}/analysis/${sessionId}/stream/${streamId}/extract`);
      url.searchParams.set("direction", file.direction);
      url.searchParams.set("offset",    String(file.offset));
      url.searchParams.set("size",      String(file.size));
      url.searchParams.set("mime",      file.mimeType);
      url.searchParams.set("filename",  filename);

      const res = await fetch(url.toString());
      if (!res.ok) throw new Error(`HTTP ${res.status}`);

      const blob = await res.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
      URL.revokeObjectURL(a.href);
      setDone(true);
      setTimeout(() => setDone(false), 3000);
    } catch (err) {
      console.error("[StreamViewer] download failed:", err);
    } finally {
      setDownloading(false);
    }
  }

  return (
    <div style={{
      display: "flex", alignItems: "center", gap: 12,
      padding: "10px 14px",
      border: `1px solid ${color}30`,
      background: color + "08",
      fontFamily: C.mono,
    }}>
      {/* Type badge */}
      <div style={{
        width: 48, height: 36,
        border: `1px solid ${color}60`,
        background: color + "18",
        display: "flex", alignItems: "center", justifyContent: "center",
        fontSize: 9, fontWeight: 700, color, textTransform: "uppercase",
        flexShrink: 0,
      }}>
        {icon}
      </div>

      {/* Details */}
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ fontSize: 10, fontWeight: 700, color, textTransform: "uppercase", letterSpacing: "0.05em" }}>
          {file.type}
        </div>
        <div style={{ fontSize: 9, color: C.outline, marginTop: 3, display: "flex", gap: 10, flexWrap: "wrap" }}>
          <span>
            <span style={{ color: C.outlineVar }}>SIZE: </span>
            {fmtBytes(file.size)}
            {file.truncated && (
              <span style={{ color: "#fb923c", marginLeft: 4 }}>⚠ PARTIAL_CAPTURE</span>
            )}
          </span>
          <span>
            <span style={{ color: C.outlineVar }}>DIR: </span>
            <span style={{ color: file.direction === "client" ? C.primary : C.onSurface }}>
              {file.direction === "client" ? "CLIENT→SERVER (UPLOAD)" : "SERVER→CLIENT (DOWNLOAD)"}
            </span>
          </span>
          <span>
            <span style={{ color: C.outlineVar }}>OFFSET: </span>
            {file.offset.toLocaleString()} B
          </span>
        </div>
      </div>

      {/* Download button */}
      <button
        onClick={handleDownload}
        disabled={downloading}
        style={{
          padding: "6px 14px",
          border: `1px solid ${done ? "#34d399" : color}`,
          background: done ? "#34d39918" : color + "15",
          color: done ? "#34d399" : color,
          fontSize: 9, fontWeight: 700, fontFamily: C.mono,
          textTransform: "uppercase", letterSpacing: "0.08em",
          cursor: downloading ? "wait" : "pointer",
          opacity: downloading ? 0.6 : 1,
          flexShrink: 0,
          display: "flex", alignItems: "center", gap: 6,
          transition: "opacity 0.15s",
        }}
      >
        {done ? (
          <>
            <svg width="10" height="10" viewBox="0 0 24 24" fill="none">
              <path d="M20 6L9 17l-5-5" stroke="currentColor" strokeWidth="2.5" strokeLinecap="square"/>
            </svg>
            SAVED
          </>
        ) : downloading ? (
          "EXTRACTING…"
        ) : (
          <>
            <svg width="10" height="10" viewBox="0 0 24 24" fill="none">
              <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3" stroke="currentColor" strokeWidth="2" strokeLinecap="square"/>
            </svg>
            EXTRACT_FILE
          </>
        )}
      </button>
    </div>
  );
}

// ── Main component ─────────────────────────────────────────────────────────

export function StreamViewer({ streamId, sessionId, apiUrl = "http://localhost:3001" }: Props) {
  const [stream,   setStream]   = useState<StreamData | null>(null);
  const [loading,  setLoading]  = useState(true);
  const [error,    setError]    = useState<string | null>(null);
  const [encoding, setEncoding] = useState<"auto" | "hex">("auto");
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setLoading(true);
    setError(null);
    fetch(`${apiUrl}/analysis/${sessionId}/stream/${streamId}`)
      .then((r) => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        return r.json();
      })
      .then((data: StreamData) => { setStream(data); setLoading(false); })
      .catch((err) => { setError(String(err)); setLoading(false); });
  }, [streamId, sessionId, apiUrl]);

  // ── Loading ──────────────────────────────────────────────────────────────
  if (loading) {
    return (
      <div style={{
        display: "flex", alignItems: "center", justifyContent: "center",
        height: 192, gap: 8,
        fontSize: 10, color: C.outline, fontFamily: C.mono, textTransform: "uppercase", letterSpacing: "0.1em",
      }}>
        <svg style={{ animation: "spin 1s linear infinite" }} width="16" height="16" viewBox="0 0 24 24" fill="none">
          <style>{"@keyframes spin{from{transform:rotate(0deg)}to{transform:rotate(360deg)}}"}</style>
          <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="2" opacity="0.2" />
          <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
        </svg>
        LOADING_STREAM_MATRIX…
      </div>
    );
  }

  // ── Error ────────────────────────────────────────────────────────────────
  if (error || !stream) {
    return (
      <div style={{
        display: "flex", alignItems: "center", justifyContent: "center",
        height: 192, fontSize: 10, fontFamily: C.mono,
        textTransform: "uppercase", letterSpacing: "0.1em", color: C.error,
      }}>
        {error ?? "TARGET_STREAM_NOT_FOUND"}
      </div>
    );
  }

  const totalBytes     = stream.segments.reduce((s, seg) =>
    s + (seg.encoding === "hex" ? seg.payload.length / 2 : seg.payload.length), 0);
  const embeddedFiles  = stream.embeddedFiles ?? [];
  const hasFiles       = embeddedFiles.length > 0;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12, fontFamily: C.mono }}>

      {/* ── Header bar ── */}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 10, textTransform: "uppercase", letterSpacing: "0.05em" }}>
          <span style={{ color: C.primary, fontWeight: 700 }}>
            {stream.srcIp}{stream.srcPort != null ? `:${stream.srcPort}` : ""}
          </span>
          <span style={{ color: C.outlineVar }}>↔</span>
          <span style={{ color: C.onSurface, fontWeight: 700 }}>
            {stream.dstIp}{stream.dstPort != null ? `:${stream.dstPort}` : ""}
          </span>
          <span style={{ color: C.outlineVar }}>·</span>
          <span style={{ color: C.outline }}>{stream.segments.length} FRAGMENTS</span>
          <span style={{ color: C.outlineVar }}>·</span>
          <span style={{ color: C.outline }}>{fmtBytes(totalBytes)}</span>
        </div>

        {/* Encoding toggle */}
        <div style={{ display: "flex", gap: 4 }}>
          {(["auto", "hex"] as const).map((enc) => (
            <button
              key={enc}
              onClick={() => setEncoding(enc)}
              style={{
                padding: "4px 12px", fontSize: 9, fontFamily: C.mono,
                textTransform: "uppercase", letterSpacing: "0.08em",
                border: `1px solid ${encoding === enc ? C.primary : C.outlineVar}`,
                background: encoding === enc ? C.primaryA05 : "transparent",
                color: encoding === enc ? C.primary : C.outline,
                fontWeight: encoding === enc ? 700 : 400,
                cursor: "pointer",
              }}
            >
              {enc === "auto" ? "AUTO_FMT" : "HEX_DUMP"}
            </button>
          ))}
        </div>
      </div>

      {/* ── Embedded-file alerts ── */}
      {hasFiles && (
        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          <div style={{
            fontSize: 9, color: C.outline, textTransform: "uppercase",
            letterSpacing: "0.08em", paddingBottom: 4,
            borderBottom: `1px solid ${C.outlineVar}`,
          }}>
            EMBEDDED_FILES_DETECTED — {embeddedFiles.length} object{embeddedFiles.length !== 1 ? "s" : ""}
          </div>
          {embeddedFiles.map((f, i) => (
            <EmbeddedFileCard
              key={i}
              file={f}
              streamId={streamId}
              sessionId={sessionId}
              apiUrl={apiUrl}
            />
          ))}
        </div>
      )}

      {/* ── Direction legend ── */}
      <div style={{ display: "flex", gap: 16, fontSize: 9, textTransform: "uppercase", letterSpacing: "0.08em", color: C.outline }}>
        <span style={{ display: "flex", alignItems: "center", gap: 6, color: C.primary, fontWeight: 700 }}>
          <span style={{ width: 10, height: 10, border: `1px solid ${C.primary}`, background: C.primaryA05, display: "inline-block" }} />
          CLIENT → SERVER
        </span>
        <span style={{ display: "flex", alignItems: "center", gap: 6, color: C.onSurface, fontWeight: 700 }}>
          <span style={{ width: 10, height: 10, border: `1px solid ${C.outlineVar}`, background: C.surface, display: "inline-block" }} />
          SERVER → CLIENT
        </span>
      </div>

      {/* ── Segment stream ── */}
      <div
        ref={scrollRef}
        style={{
          height: 384, overflowY: "auto",
          border: `1px solid ${C.outlineVar}`,
          background: C.bg, padding: 12,
          display: "flex", flexDirection: "column", gap: 8,
        }}
      >
        {stream.segments.map((seg, i) => {
          const isClient = seg.direction === "client";

          let payload = seg.payload;
          if (encoding === "hex" && seg.encoding !== "hex") {
            payload = Array.from(new TextEncoder().encode(seg.payload))
              .map((b) => b.toString(16).padStart(2, "0"))
              .join(" ");
          }

          return (
            <div
              key={i}
              style={{
                display: "flex", gap: 8,
                flexDirection: isClient ? "row" : "row-reverse",
              }}
            >
              <div style={{
                maxWidth: "85%",
                border: `1px solid ${isClient ? C.primaryA20 : C.outVarA30}`,
                background: isClient ? C.primaryA05 : C.bg2,
                padding: "8px 12px",
              }}>
                {/* Segment header */}
                <div style={{
                  display: "flex", alignItems: "center", gap: 8,
                  marginBottom: 6, paddingBottom: 6,
                  borderBottom: "1px solid rgba(255,255,255,0.05)",
                }}>
                  <span style={{
                    fontSize: 9, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.08em",
                    color: isClient ? C.primary : C.outline,
                  }}>
                    {isClient ? "SRC_CLIENT" : "DST_SERVER"}
                  </span>
                  <span style={{ fontSize: 9, color: C.outlineVar, fontVariantNumeric: "tabular-nums" }}>
                    +{(seg.timestamp / 1000).toFixed(4).padStart(8, "0")}s
                  </span>
                  {seg.encoding === "hex" && encoding === "auto" && (
                    <span style={{
                      fontSize: 8, textTransform: "uppercase", letterSpacing: "0.06em",
                      color: C.outline, padding: "0 4px",
                      border: `1px solid ${C.outlineVar}`, background: C.surface,
                    }}>
                      RAW_BIN
                    </span>
                  )}
                </div>

                {/* Payload */}
                <pre style={{
                  fontSize: 11, fontFamily: C.mono,
                  whiteSpace: "pre-wrap", wordBreak: "break-all",
                  lineHeight: 1.5, margin: 0,
                  color: isClient ? "rgba(165,200,255,0.9)" : "rgba(139,145,158,0.9)",
                }}>
                  {payload}
                </pre>

                {/* Analysis panel */}
                {seg.analysis && (
                  <SegmentAnalysisPanel analysis={seg.analysis} />
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
