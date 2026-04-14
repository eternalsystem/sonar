<template>
  <div class="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 mb-6">
    <div
      v-for="stat in stats"
      :key="stat.label"
      class="border border-outline-variant bg-[#0A0A0A] px-4 py-3 hover:border-primary/50 transition-colors group"
    >
      <p class="text-[9px] text-outline font-mono mb-1 uppercase tracking-[0.2em] group-hover:text-primary transition-colors">{{ stat.label }}</p>
      <p class="text-xl font-mono font-bold text-on-surface tracking-tight">{{ stat.value }}</p>
      <p v-if="stat.sub" class="text-[9px] text-outline-variant font-mono mt-0.5 uppercase">{{ stat.sub }}</p>
    </div>

    <!-- Protocoles -->
    <div class="border border-outline-variant bg-surface-container-low px-4 py-3 col-span-2 sm:col-span-3 lg:col-span-2">
      <p class="text-[10px] text-outline font-mono mb-2 uppercase tracking-widest">PROTOCOL_DISTRIBUTION</p>
      <div class="flex flex-wrap gap-1.5">
        <span
          v-for="[proto, count] in topProtocols"
          :key="proto"
          class="inline-flex items-center gap-1.5 px-2 py-0.5 border border-primary/20 text-[10px] font-mono font-bold uppercase"
          :style="{ borderColor: getProtocolColor(proto), background: getProtocolBg(proto), color: getProtocolColor(proto) }"
        >
          {{ proto }}
          <span class="opacity-60 font-light tabular-nums">[{{ count.toLocaleString('fr-FR') }}]</span>
        </span>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed } from "vue";
import type { AnalysisSummary } from "~/composables/useAnalysis";
import { getProtocolColor, getProtocolBg } from "~/utils/protocol-colors";

const props = defineProps<{ summary: AnalysisSummary }>();

function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(2)}s`;
  const m = Math.floor(ms / 60000);
  const s = ((ms % 60000) / 1000).toFixed(0);
  return `${m}m ${s}s`;
}

function formatBytes(b: number): string {
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1024 * 1024 * 1024) return `${(b / 1024 / 1024).toFixed(1)} MB`;
  return `${(b / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

const totalBytes = computed(() =>
  props.summary.topTalkers.reduce((sum, t) => sum + t.bytes, 0)
);

const stats = computed(() => [
  {
    label: "PKT_COUNT",
    value: props.summary.packetCount.toLocaleString("fr-FR"),
  },
  {
    label: "TRACE_DURATION",
    value: formatDuration(props.summary.durationMs),
  },
  {
    label: "UNIQUE_IPS",
    value: props.summary.uniqueIps.toLocaleString("fr-FR"),
  },
  {
    label: "UNIQUE_PORTS",
    value: props.summary.uniquePorts.toLocaleString("fr-FR"),
  },
]);

const topProtocols = computed(() =>
  Object.entries(props.summary.protocols)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 8)
);
</script>
