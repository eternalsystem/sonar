/* @jsxImportSource react */
import { useState } from "react";
import {
  formatIOCAsJSON,
  formatIOCAsSTIX,
  formatIOCAsCSV,
  downloadBlob,
  type IOCBundle,
} from "../../utils/ioc-formatter";

interface Props {
  iocs: IOCBundle;
  sessionId: string;
}

type TabKey = keyof IOCBundle;

const TABS: { key: TabKey; label: (count: number) => string }[] = [
  { key: "ips",        label: (n) => `IPS (${n})` },
  { key: "domains",    label: (n) => `DOMAINS (${n})` },
  { key: "ja3",        label: (n) => `JA3_FINGERPRINTS (${n})` },
  { key: "userAgents", label: (n) => `USER_AGENTS (${n})` },
  { key: "hashes",     label: (n) => `PAYLOAD_HASHES (${n})` },
];

const COPY_ICONS = {
  idle: (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none">
      <rect x="9" y="9" width="13" height="13" stroke="currentColor" strokeWidth="2" />
      <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1" stroke="currentColor" strokeWidth="2" />
    </svg>
  ),
  done: (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none">
      <path d="M20 6L9 17l-5-5" stroke="currentColor" strokeWidth="2" strokeLinecap="square" />
    </svg>
  ),
};

export function IocPanel({ iocs, sessionId }: Props) {
  const [activeTab, setActiveTab] = useState<TabKey>(() => {
    const firstNonEmpty = TABS.find(t => iocs[t.key].length > 0);
    return firstNonEmpty ? firstNonEmpty.key : "ips";
  });
  const [copied, setCopied] = useState(false);

  const totalIOCs = Object.values(iocs).reduce((s, arr) => s + arr.length, 0);

  function handleCopy() {
    const items = iocs[activeTab];
    navigator.clipboard.writeText(items.join("\n")).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }

  function handleExport(format: "json" | "stix" | "csv") {
    if (format === "json") {
      downloadBlob(
        formatIOCAsJSON(iocs, sessionId),
        `pcaplens-ioc-${sessionId}.json`,
        "application/json"
      );
    } else if (format === "stix") {
      downloadBlob(
        formatIOCAsSTIX(iocs),
        `pcaplens-ioc-${sessionId}.stix.json`,
        "application/json"
      );
    } else {
      downloadBlob(
        formatIOCAsCSV(iocs),
        `pcaplens-ioc-${sessionId}.csv`,
        "text/csv"
      );
    }
  }

  const items = iocs[activeTab];

  return (
    <div className="flex flex-col gap-4 font-['JetBrains_Mono']">
      {/* Summary strip */}
      {totalIOCs === 0 ? (
        <div className="border border-outline-variant bg-surface-container-low p-6 text-center">
          <p className="text-[10px] text-outline font-mono uppercase tracking-widest">NO_IOCS_DETECTED_IN_STREAM</p>
        </div>
      ) : (
        <div className="grid grid-cols-5 gap-2">
          {TABS.map((tab) => {
            const count = iocs[tab.key].length;
            return (
              <div
                key={tab.key}
                className={`border bg-[#050505] p-3 cursor-pointer transition-all ${
                  activeTab === tab.key
                    ? "border-primary border-b-[3px] bg-primary/5"
                    : count === 0
                    ? "opacity-40 border-outline-variant"
                    : "border-outline-variant hover:border-outline"
                }`}
                onClick={() => setActiveTab(tab.key)}
              >
                <p className={`text-xl font-mono font-bold ${activeTab === tab.key ? 'text-primary' : 'text-on-surface'}`}>{count}</p>
                <p className="text-[9px] font-mono text-outline-variant mt-0.5 uppercase tracking-widest">
                  {tab.key === "userAgents"
                    ? "user_agents"
                    : tab.key === "ja3"
                    ? "JA3_TLS"
                    : tab.key}
                </p>
              </div>
            );
          })}
        </div>
      )}

      {/* IOC list */}
      <div className="border border-outline-variant bg-[#0A0A0A]">
        <div className="flex items-center justify-between px-4 py-3 border-b border-outline-variant bg-surface-container-low">
          <div className="flex gap-1.5 flex-wrap">
            {TABS.map((tab) => (
              <button
                key={tab.key}
                onClick={() => setActiveTab(tab.key)}
                className={`px-3 py-1.5 text-[9px] uppercase tracking-widest border font-mono transition-colors cursor-pointer ${
                  activeTab === tab.key
                    ? "bg-primary text-background font-bold border-primary"
                    : "text-outline border-outline-variant hover:border-outline hover:text-on-surface bg-surface-container"
                }`}
              >
                {tab.label(iocs[tab.key].length)}
              </button>
            ))}
          </div>
          <div className="flex gap-1.5">
            <button
              onClick={handleCopy}
              disabled={items.length === 0}
              className="flex items-center gap-1.5 text-[9px] uppercase tracking-widest border border-outline hover:border-primary font-mono px-3 py-1.5 bg-surface-container text-outline hover:text-primary transition-colors disabled:opacity-40 cursor-pointer"
            >
              {copied ? COPY_ICONS.done : COPY_ICONS.idle}
              {copied ? "COPIED" : "COPY_DATA"}
            </button>
            <button
              onClick={() => handleExport("json")}
              className="text-[9px] uppercase tracking-widest border border-outline hover:border-primary font-mono px-3 py-1.5 bg-surface-container text-outline hover:text-primary transition-colors cursor-pointer"
            >
              JSON
            </button>
            <button
              onClick={() => handleExport("stix")}
              className="text-[9px] uppercase tracking-widest border border-outline hover:border-primary font-mono px-3 py-1.5 bg-surface-container text-outline hover:text-primary transition-colors cursor-pointer"
            >
              STIX
            </button>
            <button
              onClick={() => handleExport("csv")}
              className="text-[9px] uppercase tracking-widest border border-outline hover:border-primary font-mono px-3 py-1.5 bg-surface-container text-outline hover:text-primary transition-colors cursor-pointer"
            >
              CSV
            </button>
          </div>
        </div>

        <div className="p-3 max-h-64 overflow-y-auto">
          {items.length === 0 ? (
            <p className="text-[10px] text-outline-variant font-mono py-4 text-center uppercase tracking-widest">
              EMPTY_CATEGORY_MATRIX
            </p>
          ) : (
            <ul className="space-y-1">
              {items.map((item, i) => (
                <li
                  key={i}
                  className="font-mono text-xs text-on-surface flex items-center gap-3 py-1.5 px-3 border border-transparent hover:border-outline-variant hover:bg-surface-container-high transition-colors group cursor-text"
                >
                  <span className="w-1.5 h-1.5 bg-primary/80 flex-shrink-0" />
                  <span className="break-all flex-1">{item}</span>
                  <button
                    onClick={() => navigator.clipboard.writeText(item)}
                    className="opacity-0 group-hover:opacity-100 text-outline hover:text-primary transition-colors cursor-pointer"
                    title="Copy"
                  >
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none">
                      <rect x="9" y="9" width="13" height="13" stroke="currentColor" strokeWidth="2" />
                      <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1" stroke="currentColor" strokeWidth="2" />
                    </svg>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
