<template>
  <div ref="mountRef" class="w-full p-4" />
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, watch, nextTick } from "vue";

const props = defineProps<{
  streamId: string;
  sessionId: string;
}>();

const apiUrl = useApiUrl();
const mountRef = ref<HTMLDivElement | null>(null);
let root: any = null;

async function mount() {
  await nextTick();
  if (!mountRef.value) return;

  try {
    const [React, ReactDOM, mod] = await Promise.all([
      import("react"),
      import("react-dom/client"),
      import("./StreamViewer.tsx"),
    ]);

    if (!mountRef.value) return;
    if (root) root.unmount();
    root = ReactDOM.createRoot(mountRef.value);
    root.render(
      React.createElement(mod.StreamViewer, {
        streamId: props.streamId,
        sessionId: props.sessionId,
        apiUrl,
      })
    );
  } catch (err) {
    console.error("[StreamViewer wrapper]", err);
    if (mountRef.value) {
      mountRef.value.innerHTML = `<p style="color:#f87171;font-family:monospace;padding:1rem;font-size:11px">RENDER_ERROR: ${err}</p>`;
    }
  }
}

watch(() => [props.streamId, props.sessionId], mount);

onMounted(mount);
onUnmounted(() => { root?.unmount(); root = null; });
</script>
