<template>
  <div ref="mountRef" class="w-full p-4" />
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, watch, toRaw, nextTick } from "vue";
import type { Packet } from "~/composables/useAnalysis";

const props = defineProps<{
  packets: Packet[];
  selectedId?: number | null;
}>();

const emit = defineEmits<{
  select: [packet: Packet];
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
      import("./PacketTable.tsx"),
    ]);

    if (!mountRef.value) return;
    const packets = toRaw(props.packets).map((p: Packet) => ({ ...p }));

    if (root) root.unmount();
    root = ReactDOM.createRoot(mountRef.value);
    root.render(
      React.createElement(mod.PacketTable, {
        packets,
        selectedId: props.selectedId,
        onSelect: (p: Packet) => emit("select", p),
      })
    );
  } catch (err) {
    console.error("[PacketTable wrapper]", err);
    if (mountRef.value) {
      mountRef.value.innerHTML = `<p style="color:#f87171;font-family:monospace;padding:1rem;font-size:11px">RENDER_ERROR: ${err}</p>`;
    }
  }
}

watch(() => props.packets, mount, { deep: false });

onMounted(mount);
onUnmounted(() => { root?.unmount(); root = null; });
</script>
