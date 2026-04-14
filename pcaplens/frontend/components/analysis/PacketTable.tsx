/* @jsxImportSource react */
import {
  useReactTable,
  getCoreRowModel,
  flexRender,
  createColumnHelper,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useRef, useState, useMemo } from "react";
import { getProtocolColor, getProtocolBg } from "../../utils/protocol-colors";

export interface Packet {
  id: number;
  timestamp: number;
  srcIp: string | null;
  dstIp: string | null;
  srcPort: number | null;
  dstPort: number | null;
  protocol: string;
  length: number;
  flags: string[];
  info: string;
  streamId?: string;
}

const col = createColumnHelper<Packet>();

// Column sizes must sum to a table width that fits in the panel (~1200px available).
// react-virtual uses position:absolute on rows so every cell MUST have an explicit width;
// a size of 0 means the cell grows unbounded → table overflows to the right.
const columns = [
  col.accessor("id", {
    header: "#",
    size: 52,
    cell: (i) => (
      <span className="font-mono text-[10px] text-outline-variant tabular-nums">
        {(i.getValue() ?? 0).toString().padStart(5, "0")}
      </span>
    ),
  }),
  col.accessor("timestamp", {
    header: "TIME",
    size: 78,
    cell: (i) => (
      <span className="font-mono text-[10px] tabular-nums text-outline">
        {(i.getValue() / 1000).toFixed(3)}s
      </span>
    ),
  }),
  col.accessor("srcIp", {
    header: "SRC",
    size: 148,
    cell: (i) => (
      <div className="font-mono text-[10px] text-on-surface overflow-hidden" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
        {i.getValue() ?? "—"}
        {i.row.original.srcPort ? (
          <span className="text-outline-variant">:{i.row.original.srcPort}</span>
        ) : null}
      </div>
    ),
  }),
  col.accessor("dstIp", {
    header: "DST",
    size: 148,
    cell: (i) => (
      <div className="font-mono text-[10px] text-on-surface overflow-hidden" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
        {i.getValue() ?? "—"}
        {i.row.original.dstPort ? (
          <span className="text-outline-variant">:{i.row.original.dstPort}</span>
        ) : null}
      </div>
    ),
  }),
  col.accessor("protocol", {
    header: "PROTO",
    size: 64,
    cell: (i) => {
      const proto = i.getValue();
      return (
        <span
          className="px-1.5 py-0 border text-[9px] font-mono font-bold uppercase"
          style={{
            borderColor: getProtocolColor(proto) + "40",
            background: getProtocolBg(proto),
            color: getProtocolColor(proto),
          }}
        >
          {proto}
        </span>
      );
    },
  }),
  col.accessor("length", {
    header: "BYTES",
    size: 52,
    cell: (i) => (
      <span className="font-mono text-[10px] tabular-nums text-outline-variant">
        {i.getValue()}
      </span>
    ),
  }),
  col.accessor("flags", {
    header: "FLAGS",
    size: 88,
    cell: (i) => {
      const flags = i.getValue();
      return flags.length ? (
        <div className="flex gap-0.5 flex-wrap" style={{ overflow: "hidden", maxHeight: "1.4em" }}>
          {flags.map((f) => (
            <span
              key={f}
              className="px-1 border border-outline-variant text-[8px] font-mono bg-surface-container text-outline"
              style={{ lineHeight: "1.4" }}
            >
              {f}
            </span>
          ))}
        </div>
      ) : null;
    },
  }),
  col.accessor("info", {
    header: "INFO",
    size: 320, // explicit width — must NOT be 0 with react-virtual absolute rows
    cell: (i) => (
      <span
        className="font-mono text-[10px] text-outline"
        style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", display: "block" }}
        title={i.getValue()}
      >
        {i.getValue()}
      </span>
    ),
  }),
];

interface Props {
  packets: Packet[];
  onSelect?: (p: Packet) => void;
  selectedId?: number | null;
}

export function PacketTable({ packets, onSelect, selectedId }: Props) {
  const parentRef = useRef<HTMLDivElement>(null);
  const [search, setSearch] = useState("");
  const [protoFilter, setProtoFilter] = useState<string | null>(null);

  const filtered = useMemo(() => {
    let data = packets;
    if (protoFilter) {
      data = data.filter((p) => p.protocol === protoFilter);
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      data = data.filter(
        (p) =>
          p.srcIp?.includes(q) ||
          p.dstIp?.includes(q) ||
          p.info.toLowerCase().includes(q) ||
          p.protocol.toLowerCase().includes(q) ||
          String(p.srcPort).includes(q) ||
          String(p.dstPort).includes(q)
      );
    }
    return data;
  }, [packets, search, protoFilter]);

  const protocols = useMemo(() => {
    const set = new Set(packets.map((p) => p.protocol));
    return Array.from(set).sort();
  }, [packets]);

  const table = useReactTable({
    data: filtered,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });

  const { rows } = table.getRowModel();

  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => parentRef.current,
    estimateSize: () => 33,
    overscan: 25,
  });

  return (
    <div className="flex flex-col gap-3 font-['JetBrains_Mono']">
      {/* Toolbar */}
      <div className="flex items-center gap-2 flex-wrap">
        <div className="relative flex-1 min-w-48">
          <span className="absolute left-3 top-1/2 -translate-y-1/2 text-outline material-symbols-outlined text-sm">
            search
          </span>
          <input
            className="w-full pl-9 pr-3 py-1.5 text-xs font-mono bg-surface-container border border-outline-variant focus:outline-none focus:border-primary text-on-surface transition-colors"
            placeholder="FILTER_MATRIX..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <div className="flex gap-1.5 flex-wrap">
          <button
            className={`px-3 py-1.5 text-[10px] font-mono border uppercase tracking-wider transition-colors cursor-pointer ${
              protoFilter === null
                ? "border-primary bg-primary/10 text-primary font-bold"
                : "border-outline-variant bg-surface-container text-outline hover:text-on-surface hover:border-outline"
            }`}
            onClick={() => setProtoFilter(null)}
          >
            ALL_PROTO
          </button>
          {protocols.map((proto) => (
            <button
              key={proto}
              className="px-3 py-1.5 text-[10px] font-mono border uppercase tracking-wider transition-colors cursor-pointer"
              style={
                protoFilter === proto
                  ? {
                      borderColor: getProtocolColor(proto),
                      background: getProtocolBg(proto),
                      color: getProtocolColor(proto),
                      fontWeight: "bold",
                    }
                  : {
                      borderColor: "var(--color-outline-variant)",
                      background: "var(--color-surface-container)",
                      color: "var(--color-outline)",
                    }
              }
              onClick={() =>
                setProtoFilter(protoFilter === proto ? null : proto)
              }
            >
              {proto}
            </button>
          ))}
        </div>
        <span className="text-[10px] text-primary font-mono font-bold tracking-widest ml-auto border border-primary/30 px-3 py-1.5 bg-primary/5 uppercase">
          {filtered.length.toLocaleString("fr-FR")} ENTRIES
        </span>
      </div>

      {/* Table */}
      <div
        ref={parentRef}
        className="overflow-auto border border-outline-variant bg-[#0A0A0A]"
        style={{ height: 440 }}
      >
        <table className="border-collapse" style={{ width: "100%", minWidth: 950, tableLayout: "fixed" }}>
          <thead className="sticky top-0 z-10 bg-[#0F0F0F] border-b border-outline-variant">
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id}>
                {hg.headers.map((h) => (
                  <th
                    key={h.id}
                    style={{ width: h.getSize() || undefined }}
                    className="text-left px-3 py-2 text-[10px] uppercase tracking-widest text-primary font-mono select-none"
                  >
                    {flexRender(h.column.columnDef.header, h.getContext())}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody
            style={{ height: rowVirtualizer.getTotalSize(), position: "relative" }}
          >
            {rowVirtualizer.getVirtualItems().map((virtualRow) => {
              const row = rows[virtualRow.index];
              const isSelected = row.original.id === selectedId;
              return (
                <tr
                  key={row.id}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    transform: `translateY(${virtualRow.start}px)`,
                  }}
                  className={`cursor-pointer border-b border-outline-variant/30 transition-colors ${
                    isSelected
                      ? "bg-primary/10 border-l-2 border-l-primary"
                      : "hover:bg-surface-container-high/30"
                  }`}
                  onClick={() => onSelect?.(row.original)}
                >
                  {row.getVisibleCells().map((cell) => (
                    <td
                      key={cell.id}
                      style={{ width: cell.column.getSize() || undefined }}
                      className="px-3 py-1.5 overflow-hidden"
                    >
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
