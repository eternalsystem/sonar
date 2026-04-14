<script setup lang="ts">
import { useHead, useRoute } from '#imports'
import { computed } from 'vue'

const route = useRoute()
const isAnalysisPage = computed(() => route.path.startsWith('/analysis/'))

useHead({
  htmlAttrs: {
    class: 'dark scroll-smooth'
  },
  title: 'SONAR // PCAP_ANALYZER',
  link: [
    { rel: 'stylesheet', href: 'https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;700&family=Inter:wght@300;400&family=Space+Grotesk:wght@400;700&display=swap' },
    { rel: 'stylesheet', href: 'https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap' }
  ]
})
</script>

<template>
  <div class="text-on-background min-h-screen flex flex-col dark relative">
    <div class="noise-overlay"></div>
    
    <!-- TopNavBar -->
    <nav class="bg-background/90 backdrop-blur-md border-b border-outline-variant w-full top-0 z-50 flex justify-between items-center px-6 py-3 h-14 sticky">
      <NuxtLink to="/" class="text-lg font-normal tracking-tighter text-primary-container mono no-underline">
        SONAR // PCAP_ANALYZER
      </NuxtLink>

      <!-- Standard Landing Page Nav -->
      <template v-if="!isAnalysisPage">
        <div class="hidden md:flex gap-8 items-center font-['JetBrains_Mono'] uppercase tracking-wider text-xs">
          <a class="text-primary-container hover:text-primary-fixed border-b-2 border-transparent hover:border-primary-container pb-1 transition-all" href="#home">01_ANALYSER</a>
          <a class="text-outline hover:text-primary-container transition-colors duration-150" href="#process">02_PROCESS_FLOW</a>
          <a class="text-outline hover:text-primary-container transition-colors duration-150" href="#features">03_CAPABILITIES</a>
        </div>
        <div class="flex items-center gap-4">
          <a href="#upload" class="bg-primary-container text-surface-dim px-4 py-1.5 mono font-bold text-[10px] uppercase hover:bg-primary-fixed transition-colors border-none cursor-pointer no-underline block">
            INIT_UPLOAD
          </a>
        </div>
      </template>

      <!-- Analysis Page Nav -->
      <template v-else>
        <div class="flex items-center gap-4">
          <NuxtLink to="/" class="text-primary-container hover:text-primary-fixed border border-primary-container/30 px-4 py-1.5 mono font-bold text-[10px] uppercase transition-all no-underline flex items-center gap-2 group">
            <span class="material-symbols-outlined text-xs group-hover:-translate-x-1 transition-transform">arrow_back</span>
            RETURN_TO_BASE
          </NuxtLink>
        </div>
      </template>
    </nav>

    <div class="relative z-10 flex-grow flex flex-col">
      <NuxtPage />
    </div>

    <!-- Footer -->
    <footer class="bg-background border-t border-outline-variant mt-auto font-['JetBrains_Mono'] text-[10px] uppercase tracking-widest flex justify-between items-center px-8 py-4 w-full bg-[url('https://www.transparenttextures.com/patterns/graphy.png')] relative z-20">
      <div class="text-outline-variant">
        © 2026 SONAR_FORENSICS // REF_ID: 0x882F
      </div>
      <div class="flex gap-10">
        <a class="text-outline-variant hover:text-outline hover:underline decoration-primary-container transition-opacity duration-300" href="#">PRIVACY_PROT</a>
        <a class="text-outline-variant hover:text-outline hover:underline decoration-primary-container transition-opacity duration-300" href="#">EULA_V2</a>
        <a class="text-outline-variant hover:text-outline hover:underline decoration-primary-container transition-opacity duration-300" href="#">GITHUB_REPO</a>
      </div>
      <div class="text-primary hidden md:block">
        V0.1.0_STABLE
      </div>
    </footer>
  </div>
</template>

