<template>
  <main class="flex-grow overflow-hidden relative">
    
    <!-- SVG Luma Key Filter to remove the AI-generated black/gray backgrounds -->
    <svg width="0" height="0" class="absolute pointer-events-none">
      <filter id="luma-key" color-interpolation-filters="sRGB">
        <feColorMatrix type="matrix" values="
          1 0 0 0 0
          0 1 0 0 0
          0 0 1 0 0
          1 1 1 0 -0.5
        "/>
      </filter>
    </svg>

    <!-- Section 1: Hero -->
    <section id="home" class="relative h-[calc(100vh-3.5rem)] flex items-center justify-center border-b border-outline-variant">
      <!-- Schema 1 Fragment Overlay -->
      <img :src="schema1" class="absolute top-10 right-[5%] w-[450px] opacity-25 pointer-events-none z-0 transform -rotate-12" aria-hidden="true" style="filter: url(#luma-key);" />
      
      <div class="absolute inset-0 z-0 blueprint-radial flex items-center justify-center opacity-20">
        <div class="relative w-[600px] h-[600px] border border-outline-variant rounded-full">
          <div class="absolute inset-0 border border-outline-variant rounded-full scale-75"></div>
          <div class="absolute inset-0 border border-outline-variant rounded-full scale-50"></div>
          <div class="radar-line"></div>
        </div>
      </div>
      <div class="relative z-10 text-center px-4 max-w-4xl">
        <div class="inline-block border border-primary px-3 py-1 mb-6">
          <span class="mono text-[10px] tracking-widest text-primary">PCAP · PCAPNG · NETWORK FORENSICS</span>
        </div>
        <h1 class="text-7xl md:text-9xl font-bold mono tracking-tighter mb-4 text-on-surface">
          SONAR
        </h1>
        <p class="text-lg md:text-xl font-light text-outline max-w-2xl mx-auto mb-10">
          High-precision local packet analysis. Deconstruct network traffic within your browser environment with zero data exfiltration.
        </p>
        <div class="flex flex-col md:flex-row gap-4 justify-center items-center">
          <a href="#upload" class="w-full md:w-auto bg-transparent px-10 py-4 border border-primary text-primary mono text-sm hover:bg-primary hover:text-surface transition-all cursor-pointer no-underline inline-block">
            LAUNCH_ANALYZER_01
          </a>
          <a href="#" class="w-full md:w-auto bg-transparent px-10 py-4 border border-outline text-on-surface mono text-sm hover:bg-surface-container-high transition-all cursor-pointer no-underline inline-block">
            DOCUMENTATION.md
          </a>
        </div>
      </div>
    </section>

    <!-- Section 2: Process -->
    <section id="process" class="py-24 px-6 border-b border-outline-variant relative">
      <!-- Schema 2 Fragment Overlay -->
      <img :src="schema2" class="absolute top-[20%] left-[-150px] w-[500px] opacity-[0.15] pointer-events-none z-0" aria-hidden="true" style="filter: url(#luma-key);" />

      <div class="max-w-6xl mx-auto relative z-10">
        <div class="mb-16">
          <h2 class="mono text-xs text-primary mb-2">01 // PROCESS_FLOW</h2>
          <h3 class="text-3xl font-light">SYSTEM_EXECUTION_STAGES</h3>
        </div>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-12 relative">
          <!-- Connector lines (Desktop) -->
          <div class="hidden md:block absolute top-1/2 left-0 w-full h-[1px] border-t border-dashed border-outline-variant z-0"></div>
          <!-- Step 1 -->
          <div class="relative bg-surface-container-low/80 backdrop-blur border border-outline-variant p-8 z-10 hover:border-primary transition-colors group">
            <span class="absolute top-4 right-6 text-6xl font-bold text-white/5 mono pointer-events-none">01</span>
            <div class="mb-6 text-primary">
              <span class="material-symbols-outlined text-4xl">upload_file</span>
            </div>
            <h4 class="mono text-sm font-bold mb-4">INGEST_PCAP</h4>
            <p class="text-sm text-outline font-light leading-relaxed m-0">
              Drag-and-drop raw packet captures. Support for 802.11, Ethernet, and encapsulated tunnels.
            </p>
          </div>
          <!-- Step 2 -->
          <div class="relative bg-surface-container-low/80 backdrop-blur border border-outline-variant p-8 z-10 hover:border-primary transition-colors group">
            <span class="absolute top-4 right-6 text-6xl font-bold text-white/5 mono pointer-events-none">02</span>
            <div class="mb-6 text-primary">
              <span class="material-symbols-outlined text-4xl">layers</span>
            </div>
            <h4 class="mono text-sm font-bold mb-4">DISSECT_LAYERS</h4>
            <p class="text-sm text-outline font-light leading-relaxed m-0">
              Automated protocol identification from Layer 2 to Layer 7. Heuristic-based entropy analysis.
            </p>
          </div>
          <!-- Step 3 -->
          <div class="relative bg-surface-container-low/80 backdrop-blur border border-outline-variant p-8 z-10 hover:border-primary transition-colors group">
            <span class="absolute top-4 right-6 text-6xl font-bold text-white/5 mono pointer-events-none">03</span>
            <div class="mb-6 text-primary">
              <span class="material-symbols-outlined text-4xl">analytics</span>
            </div>
            <h4 class="mono text-sm font-bold mb-4">RECONSTRUCT_RESULTS</h4>
            <p class="text-sm text-outline font-light leading-relaxed m-0">
              Interactive conversation graphs and full TCP stream reconstruction for forensic review.
            </p>
          </div>
        </div>
      </div>
    </section>

    <!-- Section 3: Features (Bento) -->
    <section id="features" class="py-24 px-6 bg-surface-container-low/50 relative overflow-hidden">
      <!-- Schema 3 Fragment Overlay -->
      <img :src="schema3" class="absolute bottom-[-100px] right-[-100px] w-[700px] opacity-10 pointer-events-none z-0 transform rotate-12" aria-hidden="true" style="filter: url(#luma-key);" />

      <div class="max-w-6xl mx-auto relative z-10">
        <div class="mb-16 flex justify-between items-end">
          <div>
            <h2 class="mono text-xs text-primary mb-2">02 // CORE_CAPABILITIES</h2>
            <h3 class="text-3xl font-light">ANALYTICAL_MODULES</h3>
          </div>
        </div>
        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <!-- Feature 1 -->
          <div class="bg-surface-container/90 backdrop-blur-sm border border-outline-variant flex flex-col h-full">
            <div class="p-8 flex-grow">
              <span class="material-symbols-outlined text-primary mb-6">stethoscope</span>
              <h4 class="mono text-sm font-bold mb-3 uppercase">Real-time Entropy Viz</h4>
              <p class="text-sm text-outline font-light m-0">Visualize data randomness in real-time to detect encrypted tunnels, malware beacons, and exfiltration attempts.</p>
            </div>
            <div class="bg-surface-container-high/30 p-4 border-t border-outline-variant/30">
              <div class="mono text-[8px] text-outline/40 overflow-hidden whitespace-nowrap opacity-50">
                0x4500 0x003c 0x1c46 0x4000 0x4006 0xb1e6 0xac10 0x0a63 0xac10 0x0a0c
              </div>
            </div>
          </div>
          <!-- Feature 2 -->
          <div class="bg-surface-container/90 backdrop-blur-sm border border-outline-variant flex flex-col h-full">
            <div class="p-8 flex-grow">
              <span class="material-symbols-outlined text-primary mb-6">hub</span>
              <h4 class="mono text-sm font-bold mb-3 uppercase">Graph Reconstruction</h4>
              <p class="text-sm text-outline font-light m-0">Interactive node-link diagrams representing network conversations. Instantly identify top-talkers and broadcast storms.</p>
            </div>
            <div class="bg-surface-container-high/30 p-4 border-t border-outline-variant/30">
              <div class="mono text-[8px] text-outline/40 overflow-hidden whitespace-nowrap opacity-50">
                NODE_01 -&gt; NODE_02 [SYN] [ACK] [PUSH] | SEQ: 382949120 | WIN: 64240
              </div>
            </div>
          </div>
          <!-- Feature 3 -->
          <div class="bg-surface-container/90 backdrop-blur-sm border border-outline-variant flex flex-col h-full">
            <div class="p-8 flex-grow">
              <span class="material-symbols-outlined text-primary mb-6">sync_alt</span>
              <h4 class="mono text-sm font-bold mb-3 uppercase">TCP Stream Follow</h4>
              <p class="text-sm text-outline font-light m-0">Reassemble packets into human-readable data. Support for HTTP/1.1, DNS, FTP, and raw payload inspection.</p>
            </div>
            <div class="bg-surface-container-high/30 p-4 border-t border-outline-variant/30">
              <div class="mono text-[8px] text-outline/40 overflow-hidden whitespace-nowrap opacity-50">
                GET /index.html HTTP/1.1 | Host: internal-srv.lan | User-Agent: SonarBot/0.1
              </div>
            </div>
          </div>
          <!-- Feature 4 -->
          <div class="bg-surface-container/90 backdrop-blur-sm border border-outline-variant flex flex-col h-full">
            <div class="p-8 flex-grow">
              <span class="material-symbols-outlined text-primary mb-6">filter_alt</span>
              <h4 class="mono text-sm font-bold mb-3 uppercase">IOC Export Engine</h4>
              <p class="text-sm text-outline font-light m-0">Export suspicious IP addresses, domain names, and file hashes directly to JSON or STIX 2.1 formats.</p>
            </div>
            <div class="bg-surface-container-high/30 p-4 border-t border-outline-variant/30">
              <div class="mono text-[8px] text-outline/40 overflow-hidden whitespace-nowrap opacity-50">
                EXPORT_TYPE: JSON | TIMESTAMP: 2025-01-24T14:32:01Z | IOC_COUNT: 42
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Section 4: Drop Zone -->
    <section id="upload" class="py-24 px-6 border-b border-outline-variant relative">
      <div class="max-w-6xl mx-auto relative z-10">
        <UploadDropZone />
      </div>
    </section>
  </main>
</template>

<script setup lang="ts">
import schema1 from '~/assets/images/schema-1.png'
import schema2 from '~/assets/images/schema-2.png'
import schema3 from '~/assets/images/schema-3.png'
</script>
