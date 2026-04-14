<template>
  <div class="bg-background min-h-screen relative z-10 w-full overflow-y-auto">
    <div class="max-w-7xl mx-auto px-4 py-6 font-['JetBrains_Mono']">

      <!-- Processing state -->
      <div v-if="status === 'processing'" class="flex flex-col items-center justify-center py-24 gap-6">
        <div class="relative w-12 h-12 border border-primary flex items-center justify-center">
          <div class="absolute w-8 h-8 bg-primary/20 animate-ping"></div>
          <div class="w-2 h-2 bg-primary"></div>
        </div>
        <div class="text-center">
          <p class="text-xs font-bold text-primary mb-1 uppercase tracking-widest">ANALYZING_PACKET_STREAM</p>
          <p class="text-[10px] text-outline font-mono uppercase">{{ id }}</p>
        </div>
        <!-- Progress bar -->
        <div class="w-64 h-1 border border-outline-variant bg-surface-container overflow-hidden">
          <div
            class="h-full bg-primary transition-all duration-500"
            :style="{ width: `${progress}%` }"
          />
        </div>
        <p class="text-[10px] text-primary font-mono font-bold">{{ progress }}%</p>
      </div>

      <!-- Error state -->
      <div v-else-if="status === 'error'" class="flex flex-col items-center justify-center py-24 gap-4">
        <div class="w-12 h-12 border border-error bg-error-container/20 flex items-center justify-center text-error">
          <span class="material-symbols-outlined text-2xl font-light">warning</span>
        </div>
        <p class="text-sm font-bold text-error uppercase tracking-widest">FATAL_EXCEPT</p>
        <p v-if="analysisData?.error" class="text-xs font-mono text-outline-variant max-w-lg text-center uppercase">
          {{ analysisData.error }}
        </p>
        <NuxtLink to="/" class="mt-4 px-6 py-2 border border-outline hover:border-primary text-outline hover:text-primary transition-colors text-xs uppercase cursor-pointer no-underline block">
          RETURN_CMD
        </NuxtLink>
      </div>

      <!-- Done state -->
      <template v-else-if="status === 'done' && analysisData">

        <!-- Breadcrumb -->
        <div class="flex items-center gap-2 text-[10px] font-mono text-outline mb-6 tracking-widest uppercase">
          <NuxtLink to="/" class="hover:text-primary transition-colors no-underline">PCAP_LENS</NuxtLink>
          <span class="text-outline-variant">/</span>
          <span class="text-on-surface truncate max-w-lg font-bold">{{ analysisData.filename || analysisData.summary?.captureInterfaces[0] || id }}</span>
        </div>

        <!-- Summary bar -->
        <AnalysisSummaryBar v-if="analysisData.summary" :summary="analysisData.summary" />

        <!-- Tabs -->
        <div class="flex gap-1 mb-6 border-b border-outline-variant pb-0 overflow-x-auto">
          <button
            v-for="tab in tabs"
            :key="tab.id"
            class="px-5 py-3 text-xs font-mono transition-colors border-b-2 -mb-px uppercase tracking-wider cursor-pointer whitespace-nowrap"
            :class="activeTab === tab.id
              ? 'text-primary border-primary bg-primary/5'
              : 'text-outline border-transparent hover:text-on-surface hover:border-outline-variant'"
            @click="activeTab = tab.id"
          >
            {{ tab.label }}
            <span
              v-if="tab.badge !== undefined"
              class="ml-2 text-[9px] px-1.5 py-0.5 border font-mono"
              :class="activeTab === tab.id ? 'border-primary/30 text-primary bg-primary/10' : 'border-outline-variant text-outline bg-surface-container'"
            >
              {{ tab.badge }}
            </span>
          </button>
        </div>

        <!-- Tab panels -->
        <div class="border border-outline-variant bg-surface-container-low min-h-[500px]">

          <!-- DEBUG: always visible — remove when tabs work -->
          <div style="padding:4px 12px;font-size:9px;font-family:monospace;color:#8b919e;border-bottom:1px solid #414752">
            tab={{ activeTab }} · pkts={{ analysisData.packets?.length ?? '?' }} · convs={{ analysisData.conversations?.length ?? '?' }}
          </div>

          <!-- Timeline -->
          <AnalysisTimelineChart
            v-if="activeTab === 'timeline'"
            :packets="analysisData.packets || []"
            :summary="analysisData.summary"
            @range-select="onRangeSelect"
          />

          <!-- Packets -->
          <AnalysisPacketTable
            v-else-if="activeTab === 'packets'"
            :packets="filteredPackets"
            :selected-id="selectedPacket?.id"
            @select="onPacketSelect"
          />

          <!-- Conversations -->
          <AnalysisConversationGraph
            v-else-if="activeTab === 'conversations'"
            :conversations="analysisData.conversations || []"
            @conversation-select="onConversationSelect"
          />

          <!-- Stream viewer -->
          <template v-else-if="activeTab === 'stream'">
            <template v-if="selectedStreamId">
              <!-- Stream header bar -->
              <div class="flex items-center gap-3 px-4 py-2 border-b border-outline-variant bg-[#0A0A0A] font-['JetBrains_Mono']">
                <span class="text-[10px] text-primary font-bold uppercase tracking-widest">STREAM_VIEWER</span>
                <span class="text-outline-variant text-[10px]">·</span>
                <span class="text-[10px] text-outline font-mono uppercase truncate max-w-xs">{{ selectedStreamId }}</span>
                <button
                  class="ml-auto px-3 py-1 border border-outline-variant hover:border-primary text-outline hover:text-primary transition-colors text-[9px] font-mono uppercase tracking-wider cursor-pointer flex items-center gap-1.5"
                  @click="activeTab = 'packets'"
                >
                  ← CHANGE_TARGET
                </button>
              </div>
              <div class="p-4">
                <AnalysisStreamViewer
                  :stream-id="selectedStreamId"
                  :session-id="id"
                />
              </div>
            </template>
            <div v-else class="flex flex-col items-center justify-center h-[400px] gap-3 text-center">
              <span class="material-symbols-outlined text-outline-variant text-4xl mb-2 font-light">account_tree</span>
              <p class="text-xs text-outline font-mono uppercase">TARGET_STREAM_UNDEFINED</p>
              <p class="text-[10px] text-outline-variant font-mono uppercase">SELECT_PACKET_FROM_TABLE_TO_INITIATE_TRACE</p>
              <button
                class="mt-4 px-6 py-2 border border-outline hover:border-primary text-outline hover:text-primary transition-colors text-xs uppercase cursor-pointer"
                @click="activeTab = 'packets'"
              >
                GOTO_PACKET_MATRIX
              </button>
            </div>
          </template>

          <!-- IOC -->
          <AnalysisIocPanel
            v-else-if="activeTab === 'ioc'"
            :iocs="analysisData.iocs || emptyIOCs"
            :session-id="id"
          />

          <!-- Credentials -->
          <AnalysisCredentialPanel
            v-else-if="activeTab === 'credentials'"
            :credentials="analysisData.credentials || []"
          />

        </div>
      </template>

    </div>
  </div>
</template>

<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from "vue";
import { useRoute } from "vue-router";
import { useAnalysis } from "~/composables/useAnalysis";
import type { Packet, Conversation } from "~/composables/useAnalysis";

const route = useRoute();
const id = route.params.id as string;

const { data: analysisData, status, progress, startPolling, stopPolling } = useAnalysis(id);

const activeTab = ref("timeline");
const selectedPacket = ref<Packet | null>(null);
const selectedStreamId = ref<string | null>(null);
const timeRange = ref<[number, number] | null>(null);

const emptyIOCs = { ips: [], domains: [], ja3: [], userAgents: [], hashes: [] };

const tabs = computed(() => [
  { id: "timeline",      label: "Timeline",       badge: undefined },
  { id: "packets",       label: "Paquets",        badge: analysisData.value?.packets?.length },
  { id: "conversations", label: "Conversations",  badge: analysisData.value?.conversations?.length },
  { id: "stream",        label: "Follow stream",  badge: undefined },
  { id: "ioc",           label: "IOC & Export",   badge: totalIOCs.value || undefined },
  { id: "credentials",   label: "Credentials",    badge: analysisData.value?.credentials?.length || undefined },
]);

const totalIOCs = computed(() => {
  const iocs = analysisData.value?.iocs;
  if (!iocs) return 0;
  return iocs.ips.length + iocs.domains.length + iocs.ja3.length + iocs.userAgents.length + iocs.hashes.length;
});

const filteredPackets = computed(() => {
  const packets = analysisData.value?.packets ?? [];
  if (!timeRange.value) return packets;
  const [start, end] = timeRange.value;
  return packets.filter((p) => p.timestamp >= start && p.timestamp <= end);
});

function onRangeSelect(startMs: number, endMs: number) {
  timeRange.value = [startMs, endMs];
  activeTab.value = "packets";
}

function onPacketSelect(packet: Packet) {
  selectedPacket.value = packet;
  // packet.streamId is computed by the Python analyser for all TCP and ICMP echo packets
  // that have actual payload data captured in a stream
  if (packet.streamId) {
    const knownStreamIds = analysisData.value?.streamIds ?? [];
    if (knownStreamIds.includes(packet.streamId)) {
      selectedStreamId.value = packet.streamId;
      activeTab.value = "stream";
    }
  }
}

function onConversationSelect(conv: Conversation) {
  if (conv.streams.length > 0) {
    selectedStreamId.value = conv.streams[0];
    activeTab.value = "stream";
  }
}

onMounted(() => {
  startPolling(1500);
});

onUnmounted(() => {
  stopPolling();
});
</script>
