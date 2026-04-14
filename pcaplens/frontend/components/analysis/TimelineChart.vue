<template>
  <div class="w-full">
    <!-- Shown while React is loading or if it errors -->
    <div
      v-if="!reactMounted"
      style="font-family:monospace;font-size:10px;color:#8b919e;padding:6px 16px 8px;border-bottom:1px solid #1e2530"
    >
      <span v-if="reactStatus.startsWith('ERROR') || reactStatus.startsWith('ERR')"
        style="color:#f87171">{{ reactStatus }}</span>
      <span v-else>{{ reactStatus }} · {{ packets.length }} paquets</span>
    </div>
    <div ref="mountRef" />
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, watch, toRaw, nextTick } from "vue";
import type { AnalysisSummary } from "~/composables/useAnalysis";

const props = defineProps<{
  packets: Array<{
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
  }>;
  summary?: AnalysisSummary;
}>();

const emit = defineEmits<{
  "range-select": [startMs: number, endMs: number];
}>();

const mountRef    = ref<HTMLDivElement | null>(null);
const reactMounted = ref(false);
const reactStatus  = ref("idle");
let root: any     = null;
let mounting      = false; // guard against concurrent calls

async function mount() {
  if (mounting) return;
  mounting = true;
  reactMounted.value = false;

  await nextTick();

  if (!mountRef.value) {
    reactStatus.value = "ERR: mountRef null";
    mounting = false;
    return;
  }

  reactStatus.value = "chargement…";

  try {
    const [React, { createRoot }, mod] = await Promise.all([
      import("react"),
      import("react-dom/client"),
      import("./TimelineChart.tsx"),
    ]);

    if (!mountRef.value) {
      reactStatus.value = "ERR: démontage pendant import";
      mounting = false;
      return;
    }

    if (root) { root.unmount(); root = null; }
    root = createRoot(mountRef.value);

    const packets = toRaw(props.packets).map((p: any) => ({ ...p }));
    const rawSummary = props.summary ? toRaw(props.summary) : undefined;
    const summary = rawSummary
      ? { ...rawSummary, topTalkers: Array.isArray(rawSummary.topTalkers) ? [...rawSummary.topTalkers] : [] }
      : undefined;

    root.render(React.createElement(mod.TimelineChart, {
      packets,
      summary,
      onRangeSelect: (start: number, end: number) => emit("range-select", start, end),
    }));

    reactStatus.value = "ok";
    reactMounted.value = true;
  } catch (err: any) {
    const msg = err?.message ?? String(err);
    reactStatus.value = `ERROR: ${msg}`;
    if (mountRef.value) {
      mountRef.value.innerHTML =
        `<div style="padding:16px;font-family:monospace;font-size:11px;color:#f87171;white-space:pre-wrap">RENDER_ERROR:\n${msg}</div>`;
    }
  } finally {
    mounting = false;
  }
}

// Single watcher — fires once when either prop changes
watch([() => props.packets, () => props.summary], mount, { deep: false });
onMounted(mount);
onUnmounted(() => { root?.unmount(); root = null; });
</script>
