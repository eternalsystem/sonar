<template>
  <div ref="mountRef" class="w-full p-4" />
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, watch, toRaw, nextTick } from "vue";
import type { Credential } from "~/composables/useAnalysis";

const props = defineProps<{
  credentials: Credential[];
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
      import("./CredentialPanel.tsx"),
    ]);

    if (!mountRef.value) return;
    const credentials = toRaw(props.credentials).map((c: Credential) => ({ ...c }));

    if (root) root.unmount();
    root = ReactDOM.createRoot(mountRef.value);
    root.render(React.createElement(mod.CredentialPanel, { credentials }));
  } catch (err) {
    console.error("[CredentialPanel wrapper]", err);
    if (mountRef.value) {
      mountRef.value.innerHTML = `<p style="color:#f87171;font-family:monospace;padding:1rem;font-size:11px">RENDER_ERROR: ${err}</p>`;
    }
  }
}

watch(() => props.credentials, mount, { deep: false });
onMounted(mount);
onUnmounted(() => { root?.unmount(); root = null; });
</script>
