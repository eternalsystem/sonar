<template>
  <svg
    :width="props.size"
    :height="props.size"
    viewBox="0 0 24 24"
    fill="none"
    class="animate-spin"
    :class="colorClass"
  >
    <circle
      cx="12"
      cy="12"
      r="10"
      stroke="currentColor"
      stroke-width="2"
      opacity="0.2"
    />
    <path
      d="M12 2a10 10 0 0 1 10 10"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
    />
  </svg>
</template>

<script setup lang="ts">
import { computed } from "vue";

const props = withDefaults(
  defineProps<{
    size?: number;
    color?: "violet" | "zinc" | "white";
  }>(),
  { size: 20, color: "violet" }
);

const colorClass = computed(() => {
  const map = {
    violet: "text-violet-600",
    zinc: "text-zinc-400",
    white: "text-white",
  };
  return map[props.color ?? "violet"];
});
</script>
