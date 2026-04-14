import { ref, computed } from "vue";

export interface AnalysisSummary {
  packetCount: number;
  durationMs: number;
  startTime: number | null;
  endTime: number | null;
  captureInterfaces: string[];
  protocols: Record<string, number>;
  topTalkers: Array<{ ip: string; packets: number; bytes: number; sent: number; received: number }>;
  uniqueIps: number;
  uniquePorts: number;
}

export interface Packet {
  id: number;
  timestamp: number;
  absTimestamp: number;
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

export interface IOCs {
  ips: string[];
  domains: string[];
  ja3: string[];
  userAgents: string[];
  hashes: string[];
}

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

export interface AnalysisData {
  sessionId: string;
  status: "processing" | "done" | "error";
  progress: number;
  filename?: string;
  summary?: AnalysisSummary;
  packets?: Packet[];
  conversations?: Conversation[];
  iocs?: IOCs;
  credentials?: Credential[];
  streamIds?: string[];
  error?: string;
}

export function useAnalysis(sessionId: string) {
  const apiUrl = useApiUrl();

  const data = ref<AnalysisData | null>(null);
  const isLoading = ref(true);
  const isError = ref(false);
  let pollTimer: ReturnType<typeof setInterval> | null = null;

  async function fetchAnalysis() {
    try {
      const res = await fetch(`${apiUrl}/analysis/${sessionId}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as AnalysisData;
      data.value = json;

      if (json.status === "done" || json.status === "error") {
        stopPolling();
        isLoading.value = false;
      }
    } catch (err) {
      isError.value = true;
      isLoading.value = false;
      stopPolling();
    }
  }

  function startPolling(intervalMs = 1500) {
    fetchAnalysis();
    pollTimer = setInterval(fetchAnalysis, intervalMs);
  }

  function stopPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  const status = computed(() => data.value?.status ?? "processing");
  const progress = computed(() => data.value?.progress ?? 0);

  return {
    data,
    isLoading,
    isError,
    status,
    progress,
    startPolling,
    stopPolling,
  };
}
