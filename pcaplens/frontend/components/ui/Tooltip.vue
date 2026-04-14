<template>
  <div class="relative inline-flex group">
    <slot />
    <div
      class="absolute z-50 bottom-full left-1/2 -translate-x-1/2 mb-2 px-2.5 py-1.5 bg-zinc-900 text-white text-xs font-mono rounded-lg whitespace-nowrap pointer-events-none opacity-0 group-hover:opacity-100 transition-opacity duration-150 shadow-lg"
    >
      {{ text }}
      <!-- Arrow -->
      <div class="absolute top-full left-1/2 -translate-x-1/2 border-4 border-transparent border-t-zinc-900" />
    </div>
  </div>
</template>

<script setup lang="ts">
defineProps<{ text: string }>();
</script>
