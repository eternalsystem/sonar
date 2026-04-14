<template>
  <div class="w-full">
    <div
      v-if="reactError"
      style="padding:16px;font-family:monospace;font-size:11px;color:#f87171;white-space:pre-wrap"
    >RENDER_ERROR: {{ reactError }}</div>
    <div ref="mountRef" />
  </div>
</template>

<script setup lang="ts">
import { ref, onMounted, onUnmounted, watch, toRaw, nextTick } from "vue";
import type { Conversation } from "~/composables/useAnalysis";

const props = defineProps<{
  conversations: Conversation[];
}>();

const emit = defineEmits<{
  "conversation-select": [conv: Conversation];
}>();

const mountRef  = ref<HTMLDivElement | null>(null);
const reactError = ref<string | null>(null);
let root: any   = null;
let mounting    = false;

async function mount() {
  if (mounting) return;
  mounting = true;
  reactError.value = null;

  await nextTick();
  if (!mountRef.value) { mounting = false; return; }

  try {
    const [React, { createRoot }, mod] = await Promise.all([
      import("react"),
      import("react-dom/client"),
      import("./ConversationGraph.tsx"),
    ]);

    if (!mountRef.value) { mounting = false; return; }

    const conversations = toRaw(props.conversations).map((c: Conversation) => ({
      ...c,
      streams: Array.isArray(c.streams) ? [...c.streams] : [],
    }));

    if (root) { root.unmount(); root = null; }
    root = createRoot(mountRef.value);
    root.render(
      React.createElement(mod.ConversationGraph, {
        conversations,
        onConversationSelect: (c: Conversation) => emit("conversation-select", c),
      })
    );
  } catch (err: any) {
    reactError.value = err?.message ?? String(err);
    console.error("[ConversationGraph wrapper]", err);
  } finally {
    mounting = false;
  }
}

watch(() => props.conversations, mount, { deep: false });
onMounted(mount);
onUnmounted(() => { root?.unmount(); root = null; });
</script>
