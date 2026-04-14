import { ref, computed } from "vue";
import type { Packet } from "./useAnalysis";

// Lightweight filter state (no Zustand needed for Vue-native state)
const activeProtocol = ref<string | null>(null);
const searchQuery = ref("");
const timeRange = ref<[number, number] | null>(null);
const selectedPacket = ref<Packet | null>(null);

export function useFilterStore() {
  function setProtocol(proto: string | null) {
    activeProtocol.value = proto;
  }

  function setSearch(q: string) {
    searchQuery.value = q;
  }

  function setTimeRange(range: [number, number] | null) {
    timeRange.value = range;
  }

  function selectPacket(packet: Packet | null) {
    selectedPacket.value = packet;
  }

  function reset() {
    activeProtocol.value = null;
    searchQuery.value = "";
    timeRange.value = null;
    selectedPacket.value = null;
  }

  function filterPackets(packets: Packet[]): Packet[] {
    let result = packets;

    if (activeProtocol.value) {
      result = result.filter((p) => p.protocol === activeProtocol.value);
    }

    if (searchQuery.value.trim()) {
      const q = searchQuery.value.toLowerCase();
      result = result.filter(
        (p) =>
          p.srcIp?.includes(q) ||
          p.dstIp?.includes(q) ||
          p.info.toLowerCase().includes(q) ||
          p.protocol.toLowerCase().includes(q) ||
          String(p.srcPort).includes(q) ||
          String(p.dstPort).includes(q)
      );
    }

    if (timeRange.value) {
      const [start, end] = timeRange.value;
      result = result.filter(
        (p) => p.timestamp >= start * 1000 && p.timestamp <= end * 1000
      );
    }

    return result;
  }

  return {
    activeProtocol: computed(() => activeProtocol.value),
    searchQuery: computed(() => searchQuery.value),
    timeRange: computed(() => timeRange.value),
    selectedPacket: computed(() => selectedPacket.value),
    setProtocol,
    setSearch,
    setTimeRange,
    selectPacket,
    reset,
    filterPackets,
  };
}
