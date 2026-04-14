/* @jsxImportSource react */
import { useState } from "react";

// ── Types ──────────────────────────────────────────────────────────────────

export interface Credential {
  type: string;
  protocol: string;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  username: string | null;
  password: string | null;
  context: string;
  timestamp: number;
}

interface Props {
  credentials: Credential[];
}

// ── Style constants ────────────────────────────────────────────────────────

const C = {
  outline:    "var(--color-outline)",
  onSurface:  "var(--color-on-surface)",
  primary:    "var(--color-primary)",
  outlineVar: "var(--color-outline-variant)",
  surface:    "var(--color-surface-container)",
  error:      "var(--color-error)",
  mono:       "ui-monospace,'JetBrains Mono',monospace",
  bg:         "#050505",
  bg2:        "#0a0a0a",
} as const;

// ── Type metadata ──────────────────────────────────────────────────────────

const TYPE_META: Record<string, { label: string; color: string; severity: "critical" | "warning" | "info" }> = {
  HTTP_BASIC:   { label: "HTTP BASIC",  color: "#f87171", severity: "critical" },
  HTTP_FORM:    { label: "HTTP FORM",   color: "#f87171", severity: "critical" },
  FTP_PASS:     { label: "FTP PASS",    color: "#f87171", severity: "critical" },
  FTP_USER:     { label: "FTP USER",    color: "#60a5fa", severity: "info"     },
  SMTP_AUTH:    { label: "SMTP AUTH",   color: "#fb923c", severity: "warning"  },
  NTLM_AUTH:    { label: "NTLM",        color: "#fb923c", severity: "warning"  },
  HTTP_DIGEST:  { label: "HTTP DIGEST", color: "#a78bfa", severity: "info"     },
  HASH_CAPTURE: { label: "HASH",        color: "#a78bfa", severity: "warning"  },
  krb5asrep:    { label: "KRB5 ASREP", color: "#f97316", severity: "warning"  },
  krb5tgs:      { label: "KRB5 TGS",   color: "#f97316", severity: "warning"  },
  kerberos:     { label: "KERBEROS",   color: "#facc15", severity: "info"     },
};

function getTypeMeta(type: string) {
  return TYPE_META[type] ?? { label: type, color: "var(--color-primary)", severity: "info" as const };
}

// ── Helpers ────────────────────────────────────────────────────────────────

function fmtMs(ms: number): string {
  const s = ms / 1000;
  if (s < 60)  return `+${s.toFixed(2)}s`;
  const m = Math.floor(s / 60);
  return `+${m}m${(s % 60).toFixed(0)}s`;
}

/** True when this credential is a crackable hash (not cleartext). */
function isHashCred(c: Credential): boolean {
  return c.type === "HASH_CAPTURE" || c.type === "NTLM_AUTH" ||
    c.type === "HTTP_DIGEST" || c.type === "krb5asrep" || c.type === "krb5tgs";
}

/** Extract hashcat / JtR info from the context string. */
function parseHashcatInfo(context: string): { mode: number | null; tool: "hashcat" | "john" | null } {
  const m = context.match(/hashcat\s+-m\s+(\d+)/i);
  if (m) return { mode: parseInt(m[1]), tool: "hashcat" };
  if (/john|JohnTheRipper/i.test(context)) return { mode: null, tool: "john" };
  return { mode: null, tool: null };
}

/** Label for a hash based on its value prefix. */
function detectHashKind(value: string): string {
  if (value.startsWith("$krb5asrep$18$")) return "KRB5 AS-REP (AES256)";
  if (value.startsWith("$krb5asrep$23$")) return "KRB5 AS-REP (RC4)";
  if (value.startsWith("$krb5tgs$18$"))  return "KRB5 TGS-REP (AES256)";
  if (value.startsWith("$krb5tgs$17$"))  return "KRB5 TGS-REP (AES128)";
  if (value.startsWith("$krb5tgs$23$"))  return "KRB5 TGS-REP (RC4)";
  if (value.startsWith("$2"))            return "BCRYPT";
  if (value.startsWith("$6$"))           return "SHA-512 CRYPT";
  if (value.startsWith("$5$"))           return "SHA-256 CRYPT";
  if (value.startsWith("$1$"))           return "MD5 CRYPT";
  if (/^[A-Fa-f0-9]{128}$/.test(value)) return "SHA-512";
  if (/^[A-Fa-f0-9]{64}$/.test(value))  return "SHA-256";
  if (/^[A-Fa-f0-9]{40}$/.test(value))  return "SHA-1";
  if (/^[A-Fa-f0-9]{32}$/.test(value))  return "MD5";
  if (/::[^:]+:[A-Fa-f0-9]{16}:/.test(value)) return "NetNTLMv2";
  return "HASH";
}

// ── Shared: copy button ────────────────────────────────────────────────────

function CopyButton({ value, label = "COPY" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      onClick={() => navigator.clipboard.writeText(value).then(() => {
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      })}
      style={{
        background: done ? "rgba(52,211,153,0.1)" : "rgba(165,200,255,0.06)",
        border: `1px solid ${done ? "#34d399" : "rgba(65,71,82,0.5)"}`,
        color: done ? "#34d399" : C.outline,
        fontSize: 8, fontFamily: C.mono, fontWeight: 700,
        textTransform: "uppercase", letterSpacing: "0.08em",
        padding: "3px 8px", cursor: "pointer",
        display: "inline-flex", alignItems: "center", gap: 4,
        transition: "all 0.15s", flexShrink: 0,
      }}
    >
      {done ? (
        <svg width="8" height="8" viewBox="0 0 24 24" fill="none">
          <path d="M20 6L9 17l-5-5" stroke="currentColor" strokeWidth="3" strokeLinecap="square"/>
        </svg>
      ) : (
        <svg width="8" height="8" viewBox="0 0 24 24" fill="none">
          <rect x="9" y="9" width="13" height="13" stroke="currentColor" strokeWidth="2"/>
          <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1" stroke="currentColor" strokeWidth="2"/>
        </svg>
      )}
      {done ? "COPIED" : label}
    </button>
  );
}

// ── Hash card ──────────────────────────────────────────────────────────────

function HashCard({ cred }: { cred: Credential }) {
  const meta    = getTypeMeta(cred.type);
  const hash    = cred.password ?? "";
  const kind    = detectHashKind(hash);
  const hcInfo  = parseHashcatInfo(cred.context);
  const srcLabel = cred.srcPort != null ? `${cred.srcIp}:${cred.srcPort}` : cred.srcIp;
  const dstLabel = cred.dstPort != null ? `${cred.dstIp}:${cred.dstPort}` : cred.dstIp;

  // Build hashcat / JtR command
  let crackCmd: string | null = null;
  if (hcInfo.tool === "hashcat" && hcInfo.mode !== null) {
    crackCmd = `hashcat -m ${hcInfo.mode} hash.txt wordlist.txt`;
  } else if (hcInfo.tool === "john") {
    crackCmd = `john --wordlist=rockyou.txt hash.txt`;
  }

  // Identity line from context (before " — ")
  const identity = cred.context.split(" — ")[0].trim();

  return (
    <div style={{
      border: `1px solid ${meta.color}30`,
      background: meta.color + "06",
      fontFamily: C.mono,
    }}>
      {/* Card header */}
      <div style={{
        display: "flex", alignItems: "center", justifyContent: "space-between",
        padding: "8px 12px",
        borderBottom: `1px solid ${meta.color}20`,
        flexWrap: "wrap", gap: 8,
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{
            fontSize: 8, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.06em",
            color: meta.color, border: `1px solid ${meta.color}50`,
            background: meta.color + "14", padding: "2px 7px", flexShrink: 0,
          }}>
            {kind}
          </span>
          <span style={{ fontSize: 10, color: C.onSurface, fontWeight: 600 }}>{identity}</span>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 9, color: C.outlineVar }}>
          <span style={{ color: C.primary }}>{srcLabel}</span>
          <span>→</span>
          <span>{dstLabel}</span>
          <span style={{ color: C.outline }}>·</span>
          <span>{fmtMs(cred.timestamp)}</span>
        </div>
      </div>

      {/* Hashcat command */}
      {crackCmd && (
        <div style={{
          display: "flex", alignItems: "center", gap: 8,
          padding: "6px 12px",
          borderBottom: `1px solid rgba(65,71,82,0.2)`,
          background: "rgba(0,0,0,0.2)",
        }}>
          <span style={{
            fontSize: 8, color: C.outlineVar, textTransform: "uppercase",
            letterSpacing: "0.06em", flexShrink: 0, minWidth: 60,
          }}>
            CRACK CMD
          </span>
          <code style={{
            fontSize: 10, color: "#34d399", fontFamily: C.mono,
            background: "rgba(52,211,153,0.06)",
            border: "1px solid rgba(52,211,153,0.2)",
            padding: "2px 8px", flex: 1,
          }}>
            {crackCmd}
          </code>
          <CopyButton value={crackCmd} label="COPY CMD" />
        </div>
      )}

      {/* Hash value */}
      <div style={{ padding: "8px 12px", display: "flex", flexDirection: "column", gap: 6 }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
          <span style={{
            fontSize: 8, color: C.outlineVar, textTransform: "uppercase", letterSpacing: "0.06em",
          }}>
            HASH
            <span style={{ color: C.outline, marginLeft: 6 }}>
              ({(hash.length / 2 | 0)} chars shown · {hash.length} total)
            </span>
          </span>
          <CopyButton value={hash} label="COPY HASH" />
        </div>
        <div style={{
          background: "rgba(0,0,0,0.4)",
          border: "1px solid rgba(65,71,82,0.4)",
          padding: "6px 10px",
          overflowX: "auto",
          maxHeight: 60,
          overflowY: "auto",
        }}>
          <code style={{
            fontSize: 10, color: "#e2e8f0", fontFamily: C.mono,
            wordBreak: "break-all", whiteSpace: "pre-wrap", display: "block",
          }}>
            {hash}
          </code>
        </div>
      </div>
    </div>
  );
}

// ── Cleartext credential row ───────────────────────────────────────────────

function SecretField({ value, label }: { value: string; label: string }) {
  const [revealed, setRevealed] = useState(false);
  const masked = "●".repeat(Math.min(value.length, 16));
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
      <span style={{
        fontFamily: C.mono, fontSize: 11,
        color: revealed ? "#f87171" : C.outlineVar,
        letterSpacing: revealed ? 0 : "0.1em",
        userSelect: revealed ? "text" : "none",
        maxWidth: 220, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap",
        display: "inline-block",
      }} title={revealed ? value : label}>
        {revealed ? value : masked}
      </span>
      <button
        onClick={() => setRevealed(r => !r)}
        style={{
          background: "none", border: "none", cursor: "pointer",
          color: C.outline, padding: "0 2px", fontSize: 8,
          fontFamily: C.mono, display: "inline-flex", alignItems: "center",
        }}
      >
        {revealed ? (
          <svg width="10" height="10" viewBox="0 0 24 24" fill="none">
            <path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19M1 1l22 22" stroke="currentColor" strokeWidth="2" strokeLinecap="square"/>
          </svg>
        ) : (
          <svg width="10" height="10" viewBox="0 0 24 24" fill="none">
            <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" stroke="currentColor" strokeWidth="2"/>
            <circle cx="12" cy="12" r="3" stroke="currentColor" strokeWidth="2"/>
          </svg>
        )}
      </button>
      {revealed && <CopyButton value={value} />}
    </span>
  );
}

function CredRow({ cred }: { cred: Credential }) {
  const meta     = getTypeMeta(cred.type);
  const srcLabel = cred.srcPort != null ? `${cred.srcIp}:${cred.srcPort}` : cred.srcIp;
  const dstLabel = cred.dstPort != null ? `${cred.dstIp}:${cred.dstPort}` : cred.dstIp;
  return (
    <div style={{
      display: "grid", gridTemplateColumns: "92px 1fr 1fr 1fr 80px",
      gap: 0, borderBottom: `1px solid rgba(65,71,82,0.3)`, fontFamily: C.mono,
    }}>
      <div style={{ padding: "10px 12px", display: "flex", alignItems: "center", borderRight: `1px solid rgba(65,71,82,0.3)` }}>
        <span style={{
          fontSize: 8, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.06em",
          color: meta.color, border: `1px solid ${meta.color}40`,
          background: meta.color + "10", padding: "2px 5px", whiteSpace: "nowrap",
        }}>
          {meta.label}
        </span>
      </div>
      <div style={{ padding: "10px 12px", display: "flex", flexDirection: "column", justifyContent: "center", gap: 2, borderRight: `1px solid rgba(65,71,82,0.3)`, minWidth: 0 }}>
        <div style={{ fontSize: 9, color: C.outline, textTransform: "uppercase", letterSpacing: "0.05em", marginBottom: 1 }}>{cred.context}</div>
        <div style={{ fontSize: 10, display: "flex", alignItems: "center", gap: 4, flexWrap: "wrap" }}>
          <span style={{ color: C.primary, fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{srcLabel}</span>
          <span style={{ color: C.outlineVar, fontSize: 8 }}>→</span>
          <span style={{ color: C.onSurface, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{dstLabel}</span>
        </div>
      </div>
      <div style={{ padding: "10px 12px", display: "flex", alignItems: "center", gap: 4, borderRight: `1px solid rgba(65,71,82,0.3)`, minWidth: 0 }}>
        {cred.username ? (
          <>
            <span style={{ fontSize: 11, fontFamily: C.mono, color: C.onSurface, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{cred.username}</span>
            <CopyButton value={cred.username} />
          </>
        ) : (
          <span style={{ fontSize: 10, color: C.outlineVar }}>—</span>
        )}
      </div>
      <div style={{ padding: "10px 12px", display: "flex", alignItems: "center", borderRight: `1px solid rgba(65,71,82,0.3)`, minWidth: 0 }}>
        {cred.password ? <SecretField value={cred.password} label="password" /> : <span style={{ fontSize: 10, color: C.outlineVar }}>—</span>}
      </div>
      <div style={{ padding: "10px 12px", display: "flex", alignItems: "center", fontSize: 9, color: C.outlineVar, fontVariantNumeric: "tabular-nums" }}>
        {fmtMs(cred.timestamp)}
      </div>
    </div>
  );
}

// ── Main component ─────────────────────────────────────────────────────────

export function CredentialPanel({ credentials }: Props) {
  const [filter, setFilter] = useState<string | null>(null);

  const hashes   = credentials.filter(isHashCred);
  const cleartext = credentials.filter(c => !isHashCred(c));

  const cleartextPwds = cleartext.filter(c =>
    (c.type === "HTTP_BASIC" || c.type === "HTTP_FORM" || c.type === "FTP_PASS" || c.type === "SMTP_AUTH") && c.password
  ).length;
  const userOnly = cleartext.filter(c => c.username && !c.password).length;

  const types = Array.from(new Set(credentials.map(c => c.type))).sort();
  const visibleHashes   = filter ? hashes.filter(c => c.type === filter)    : hashes;
  const visibleCleartext = filter ? cleartext.filter(c => c.type === filter) : cleartext;

  // Export all crackable hashes as a text file
  function exportHashes() {
    const lines = hashes
      .filter(c => c.password)
      .map(c => c.password as string);
    if (!lines.length) return;
    const blob = new Blob([lines.join("\n")], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "pcaplens_hashes.txt";
    a.click();
    URL.revokeObjectURL(a.href);
  }

  if (credentials.length === 0) {
    return (
      <div style={{
        display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center",
        height: 320, gap: 12, fontFamily: C.mono,
      }}>
        <svg width="32" height="32" viewBox="0 0 24 24" fill="none" style={{ opacity: 0.3 }}>
          <rect x="3" y="11" width="18" height="11" rx="2" stroke="currentColor" strokeWidth="1.5"/>
          <path d="M7 11V7a5 5 0 0110 0v4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="square"/>
        </svg>
        <p style={{ fontSize: 11, color: C.outline, textTransform: "uppercase", letterSpacing: "0.1em" }}>
          NO_CREDENTIALS_DETECTED
        </p>
        <p style={{ fontSize: 9, color: C.outlineVar, textTransform: "uppercase", letterSpacing: "0.06em", textAlign: "center", maxWidth: 320 }}>
          No credentials or hashes found in HTTP, FTP, SMTP or Kerberos streams.
          Encrypted channels (TLS/SSH) cannot be inspected.
        </p>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, fontFamily: C.mono }}>

      {/* Summary strip */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3,1fr)", gap: 8 }}>
        {[
          { label: "CLEARTEXT_PWD", value: cleartextPwds, color: "#f87171" },
          { label: "CRACKABLE_HASH", value: hashes.length, color: "#f97316" },
          { label: "USER_ONLY",     value: userOnly,       color: "#60a5fa" },
        ].map(({ label, value, color }) => (
          <div key={label} style={{
            border: `1px solid ${value > 0 ? color + "40" : "rgba(65,71,82,0.4)"}`,
            background: value > 0 ? color + "08" : "transparent",
            padding: "12px 16px", opacity: value === 0 ? 0.45 : 1,
          }}>
            <div style={{ fontSize: 22, fontWeight: 700, color: value > 0 ? color : C.outlineVar, lineHeight: 1 }}>{value}</div>
            <div style={{ fontSize: 9, color: C.outlineVar, marginTop: 4, textTransform: "uppercase", letterSpacing: "0.06em" }}>{label}</div>
          </div>
        ))}
      </div>

      {/* Filter strip */}
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
        <button
          onClick={() => setFilter(null)}
          style={{
            padding: "4px 12px", fontSize: 9, fontFamily: C.mono,
            textTransform: "uppercase", letterSpacing: "0.08em", cursor: "pointer",
            border: `1px solid ${filter === null ? C.primary : C.outlineVar}`,
            background: filter === null ? "rgba(165,200,255,0.06)" : "transparent",
            color: filter === null ? C.primary : C.outline,
            fontWeight: filter === null ? 700 : 400,
          }}
        >
          ALL ({credentials.length})
        </button>
        {types.map(type => {
          const meta  = getTypeMeta(type);
          const count = credentials.filter(c => c.type === type).length;
          return (
            <button key={type} onClick={() => setFilter(filter === type ? null : type)}
              style={{
                padding: "4px 12px", fontSize: 9, fontFamily: C.mono,
                textTransform: "uppercase", letterSpacing: "0.08em", cursor: "pointer",
                border: `1px solid ${filter === type ? meta.color : C.outlineVar}`,
                background: filter === type ? meta.color + "12" : "transparent",
                color: filter === type ? meta.color : C.outline,
                fontWeight: filter === type ? 700 : 400,
              }}
            >
              {meta.label} ({count})
            </button>
          );
        })}
      </div>

      {/* ── Hashes section ─────────────────────────────────────────────────── */}
      {visibleHashes.length > 0 && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{
            display: "flex", alignItems: "center", justifyContent: "space-between",
            paddingBottom: 6, borderBottom: `1px solid rgba(249,115,22,0.3)`,
          }}>
            <span style={{
              fontSize: 9, fontWeight: 700, color: "#f97316",
              textTransform: "uppercase", letterSpacing: "0.08em",
            }}>
              CRACKABLE HASHES — {visibleHashes.length} found
            </span>
            <button
              onClick={exportHashes}
              style={{
                padding: "4px 12px", fontSize: 9, fontFamily: C.mono,
                textTransform: "uppercase", letterSpacing: "0.08em", cursor: "pointer",
                border: "1px solid rgba(249,115,22,0.5)",
                background: "rgba(249,115,22,0.08)",
                color: "#f97316", fontWeight: 700,
                display: "flex", alignItems: "center", gap: 6,
              }}
            >
              <svg width="9" height="9" viewBox="0 0 24 24" fill="none">
                <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3"
                  stroke="currentColor" strokeWidth="2" strokeLinecap="square"/>
              </svg>
              EXPORT_HASHES.TXT
            </button>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {visibleHashes.map((cred, i) => (
              <HashCard key={i} cred={cred} />
            ))}
          </div>
        </div>
      )}

      {/* ── Cleartext credentials ───────────────────────────────────────────── */}
      {visibleCleartext.length > 0 && (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div style={{
            fontSize: 9, fontWeight: 700, color: "#f87171",
            textTransform: "uppercase", letterSpacing: "0.08em",
            paddingBottom: 6, borderBottom: `1px solid rgba(248,113,113,0.3)`,
          }}>
            CLEARTEXT CREDENTIALS — {visibleCleartext.length} found
          </div>
          <div style={{ border: `1px solid rgba(65,71,82,0.5)`, background: C.bg2 }}>
            <div style={{
              display: "grid", gridTemplateColumns: "92px 1fr 1fr 1fr 80px",
              gap: 0, borderBottom: `1px solid rgba(65,71,82,0.5)`,
              background: "#0f0f0f",
            }}>
              {["TYPE", "ENDPOINT", "USERNAME", "PASSWORD", "TIME"].map((h, i) => (
                <div key={h} style={{
                  padding: "8px 12px", fontSize: 9, fontWeight: 700,
                  textTransform: "uppercase", letterSpacing: "0.08em", color: C.primary,
                  borderRight: i < 4 ? `1px solid rgba(65,71,82,0.4)` : undefined,
                }}>
                  {h}
                </div>
              ))}
            </div>
            <div style={{ maxHeight: 360, overflowY: "auto" }}>
              {visibleCleartext.map((cred, i) => <CredRow key={i} cred={cred} />)}
            </div>
          </div>
        </div>
      )}

      {/* Warning */}
      <div style={{
        padding: "10px 14px",
        border: "1px solid rgba(251,146,60,0.3)",
        background: "rgba(251,146,60,0.05)",
        fontSize: 9, color: "#fb923c",
        textTransform: "uppercase", letterSpacing: "0.05em",
        fontFamily: C.mono,
      }}>
        ⚠ ANALYST_USE_ONLY — Extracted from unencrypted network traffic.
        Handle according to your organisation's data classification policy.
      </div>
    </div>
  );
}
