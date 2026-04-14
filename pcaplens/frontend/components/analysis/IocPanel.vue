<template>
  <div ref="mountRef" class="w-full p-4" />
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, watch, toRaw, nextTick } from "vue";

const props = defineProps<{
  iocs: {
    ips: string[];
    domains: string[];
    ja3: string[];
    userAgents: string[];
    hashes: string[];
  };
  sessionId: string;
}>();

const mountRef = ref<HTMLDivElement | null>(null);
let root: any = null;

async function mount() {
  await nextTick();
  if (!mountRef.value) return;

  try {
    const [React, ReactDOM, mod] = await Promise.all([
      import("react"),
      import("react-dom/client"),
      import("./IocPanel.tsx"),
    ]);

    if (!mountRef.value) return;
    const iocs = {
      ips: [...toRaw(props.iocs.ips)],
      domains: [...toRaw(props.iocs.domains)],
      ja3: [...toRaw(props.iocs.ja3)],
      userAgents: [...toRaw(props.iocs.userAgents)],
      hashes: [...toRaw(props.iocs.hashes)],
    };

    if (root) root.unmount();
    root = ReactDOM.createRoot(mountRef.value);
    root.render(
      React.createElement(mod.IocPanel, {
        iocs,
        sessionId: props.sessionId,
      })
    );
  } catch (err) {
    console.error("[IocPanel wrapper]", err);
    if (mountRef.value) {
      mountRef.value.innerHTML = `<p style="color:#f87171;font-family:monospace;padding:1rem;font-size:11px">RENDER_ERROR: ${err}</p>`;
    }
  }
}

watch(() => props.iocs, mount, { deep: false });

onMounted(mount);
onUnmounted(() => { root?.unmount(); root = null; });
</script>
