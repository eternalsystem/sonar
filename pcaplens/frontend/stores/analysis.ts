// Zustand store for global analysis state
// Used from React components via direct import

import { create } from "zustand";

interface Packet {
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

interface AnalysisStore {
  selectedPacket: Packet | null;
  activeProtocol: string | null;
  searchQuery: string;
  timeRange: [number, number] | null;

  setSelectedPacket: (p: Packet | null) => void;
  setActiveProtocol: (proto: string | null) => void;
  setSearchQuery: (q: string) => void;
  setTimeRange: (range: [number, number] | null) => void;
  reset: () => void;
}

export const useAnalysisStore = create<AnalysisStore>((set) => ({
  selectedPacket: null,
  activeProtocol: null,
  searchQuery: "",
  timeRange: null,

  setSelectedPacket: (p) => set({ selectedPacket: p }),
  setActiveProtocol: (proto) => set({ activeProtocol: proto }),
  setSearchQuery: (q) => set({ searchQuery: q }),
  setTimeRange: (range) => set({ timeRange: range }),
  reset: () =>
    set({
      selectedPacket: null,
      activeProtocol: null,
      searchQuery: "",
      timeRange: null,
    }),
}));
