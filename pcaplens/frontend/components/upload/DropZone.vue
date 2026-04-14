<template>
  <div
    class="relative border-2 border-dashed transition-all duration-200 cursor-pointer select-none group"
    :class="[
      isDragging
        ? 'border-primary bg-surface-container-low'
        : hasError
        ? 'border-error bg-surface-container-lowest'
        : file
        ? 'border-outline bg-surface-container'
        : 'border-outline-variant bg-surface-container-lowest hover:border-primary',
    ]"
    @dragover.prevent="isDragging = true"
    @dragleave.prevent="isDragging = false"
    @drop.prevent="handleDrop"
    @click="!file && fileInput?.click()"
  >
    <input
      ref="fileInput"
      type="file"
      accept=".pcap,.pcapng"
      class="hidden"
      @change="handleFileInput"
    />

    <!-- Empty state -->
    <div v-if="!file" class="p-20 flex flex-col items-center justify-center text-center">
      <div
        class="w-20 h-20 bg-primary/10 flex items-center justify-center mb-8 border transition-all"
        :class="isDragging ? 'border-primary bg-primary/30' : 'border-primary/20 group-hover:bg-primary/20'"
      >
        <span class="material-symbols-outlined text-primary text-5xl">upload_2</span>
      </div>
      <h3 class="text-2xl mono mb-4 text-on-surface">INGEST_DATA_STREAM</h3>
      <p class="text-outline font-light mb-12 max-w-md">
        Déposez vos fichiers .pcap, .pcapng ici. L'analyse est locale en mémoire. (Max: 500 MB)
      </p>
      
      <div class="flex flex-wrap justify-center gap-6">
        <div class="flex items-center gap-2 border border-outline-variant px-3 py-1.5 bg-surface-container-high">
          <div class="w-2 h-2 bg-green-500"></div>
          <span class="mono text-[10px] text-on-surface uppercase">PROCESSING_LOCAL</span>
        </div>
        <div class="flex items-center gap-2 border border-outline-variant px-3 py-1.5 bg-surface-container-high">
          <div class="w-2 h-2 bg-primary"></div>
          <span class="mono text-[10px] text-on-surface uppercase">NO_EXTERNAL_TRAFFIC</span>
        </div>
        <div class="flex items-center gap-2 border border-outline-variant px-3 py-1.5 bg-surface-container-high">
          <div class="w-2 h-2 bg-tertiary-container"></div>
          <span class="mono text-[10px] text-on-surface uppercase">MAX_FILE_SIZE: 500MB</span>
        </div>
      </div>
    </div>

    <!-- File selected state -->
    <div v-else class="p-6">
      <div class="flex items-start gap-5">
        <!-- File icon -->
        <div class="w-12 h-12 border border-outline-variant bg-surface-container-high flex items-center justify-center flex-shrink-0">
          <span class="material-symbols-outlined text-primary">description</span>
        </div>

        <div class="flex-1 min-w-0">
          <p class="text-sm font-bold text-on-surface truncate mono">{{ file.name }}</p>
          <div class="flex items-center gap-2 mt-1">
            <span class="text-xs text-outline mono">{{ formatBytes(preview?.fileSize) }}</span>
            <span class="text-outline-variant">·</span>
            <span class="text-[10px] mono border px-1.5 py-0.5 border-primary text-primary">
              {{ preview?.format?.toUpperCase() || 'UNKNOWN' }}
            </span>
            <span class="text-outline-variant">·</span>
            <span class="text-xs text-outline mono">
              ~{{ preview?.estimatedPackets?.toLocaleString("fr-FR") || "..." }} paquets
            </span>
          </div>

          <!-- Progress bar -->
          <div v-if="uploading" class="mt-4">
            <div class="flex items-center justify-between mb-2">
              <span class="text-[10px] text-primary mono uppercase">UPLOAD IN PROGRESS</span>
              <span class="text-[10px] text-primary mono">{{ uploadProgress }}%</span>
            </div>
            <div class="h-1 bg-surface-container-high overflow-hidden">
              <div
                class="h-full bg-primary transition-all duration-300"
                :style="{ width: `${uploadProgress}%` }"
              />
            </div>
          </div>
        </div>

        <!-- Actions -->
        <div class="flex items-center gap-3 flex-shrink-0">
          <button
            v-if="!uploading"
            class="text-outline hover:text-error hover:bg-surface-container-high p-2 transition-colors cursor-pointer border border-transparent hover:border-error bg-transparent flex items-center justify-center"
            @click.stop="resetFile"
            title="Supprimer"
          >
            <span class="material-symbols-outlined text-[18px]">close</span>
          </button>
          
          <button
            v-if="!uploading"
            class="px-5 py-2 border border-primary text-primary mono text-xs hover:bg-primary hover:text-surface transition-all cursor-pointer flex items-center gap-2 bg-transparent font-bold uppercase"
            @click.stop="startUpload"
          >
            EXECUTE_ANALYSIS
            <span class="material-symbols-outlined text-[16px]">play_arrow</span>
          </button>
          
          <UiSpinner v-else :size="20" class="text-primary" />
        </div>
      </div>
    </div>

    <!-- Error message -->
    <div v-if="hasError" class="px-6 pb-6 pt-0 border-t border-error/20 bg-error/5 mt-4">
      <div class="flex items-center gap-2 text-error mono text-xs pt-4">
        <span class="material-symbols-outlined text-[16px]">warning</span>
        <span>ERROR_CODE: {{ errorMsg }}</span>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ref } from "vue";
import { useRouter } from "vue-router";
import { useClientParser } from "~/composables/useClientParser";
import type { ClientPreview } from "~/composables/useClientParser";

const router = useRouter();
const apiUrl = useApiUrl();
const { parsePreview } = useClientParser();

const isDragging = ref(false);
const file = ref<File | null>(null);
const preview = ref<ClientPreview | null>(null);
const errorMsg = ref<string | null>(null);
const hasError = ref(false);
const uploading = ref(false);
const uploadProgress = ref(0);
const fileInput = ref<HTMLInputElement | null>(null);

async function handleFile(f: File) {
  errorMsg.value = null;
  hasError.value = false;
  file.value = f;
  preview.value = await parsePreview(f);

  if (!preview.value.isValid) {
    errorMsg.value = preview.value.error ?? "Fichier invalide";
    hasError.value = true;
    file.value = null;
  }
}

function handleDrop(e: DragEvent) {
  isDragging.value = false;
  const f = e.dataTransfer?.files[0];
  if (f) handleFile(f);
}

function handleFileInput(e: Event) {
  const f = (e.target as HTMLInputElement).files?.[0];
  if (f) handleFile(f);
}

function resetFile() {
  file.value = null;
  preview.value = null;
  errorMsg.value = null;
  hasError.value = false;
  if (fileInput.value) fileInput.value.value = "";
}

async function startUpload() {
  if (!file.value) return;
  uploading.value = true;
  uploadProgress.value = 0;

  const formData = new FormData();
  formData.append("file", file.value);

  try {
    // Simulate progress during upload
    const progressInterval = setInterval(() => {
      if (uploadProgress.value < 85) uploadProgress.value += 5;
    }, 150);

    const res = await fetch(`${apiUrl}/upload`, {
      method: "POST",
      body: formData,
    });

    clearInterval(progressInterval);
    uploadProgress.value = 100;

    const data = await res.json();

    if (data.sessionId) {
      await router.push(`/analysis/${data.sessionId}`);
    } else {
      errorMsg.value = data.error ?? "Erreur lors de l'upload";
      hasError.value = true;
      uploading.value = false;
    }
  } catch (err) {
    errorMsg.value = "Impossible de joindre le serveur";
    hasError.value = true;
    uploading.value = false;
  }
}

function formatBytes(b?: number): string {
  if (!b) return "0 B";
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1024 / 1024).toFixed(1)} MB`;
}
</script>
