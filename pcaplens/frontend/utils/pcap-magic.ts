export type PcapFormat = "pcap" | "pcapng" | "unknown";

export function detectPcapFormat(buffer: ArrayBuffer): PcapFormat {
  if (buffer.byteLength < 4) return "unknown";

  const view = new DataView(buffer);
  const magicBE = view.getUint32(0, false);
  const magicLE = view.getUint32(0, true);

  // PCAP: 0xa1b2c3d4 (standard) or 0xa1b23c4d (nanosecond)
  const PCAP_MAGIC_MS = 0xa1b2c3d4;
  const PCAP_MAGIC_NS = 0xa1b23c4d;

  if (
    magicBE === PCAP_MAGIC_MS || magicLE === PCAP_MAGIC_MS ||
    magicBE === PCAP_MAGIC_NS || magicLE === PCAP_MAGIC_NS
  ) {
    return "pcap";
  }

  // PCAPng: 0x0a0d0d0a (Section Header Block type)
  if (magicBE === 0x0a0d0d0a) {
    return "pcapng";
  }

  return "unknown";
}
