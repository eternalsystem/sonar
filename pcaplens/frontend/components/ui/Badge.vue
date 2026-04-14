<template>
  <span
    class="inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-medium"
    :style="{ background: bgColor, color: textColor }"
  >
    {{ label }}
  </span>
</template>

<script setup lang="ts">
import { computed } from "vue";
import { getProtocolColor, getProtocolBg } from "~/utils/protocol-colors";

const props = defineProps<{
  label: string;
  variant?: "protocol" | "status" | "default";
}>();

const textColor = computed(() => {
  if (props.variant === "protocol") return getProtocolColor(props.label);
  return "#52525b"; // zinc-600
});

const bgColor = computed(() => {
  if (props.variant === "protocol") return getProtocolBg(props.label);
  return "#f4f4f5"; // zinc-100
});
</script>
