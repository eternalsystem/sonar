import { detectPcapFormat } from "~/utils/pcap-magic";

export interface ClientPreview {
  format: "pcap" | "pcapng" | "unknown";
  estimatedPackets: number;
  fileSize: number;
  isValid: boolean;
  error?: string;
}

export function useClientParser() {
  async function parsePreview(file: File): Promise<ClientPreview> {
    if (file.size < 4) {
      return {
        format: "unknown",
        estimatedPackets: 0,
        fileSize: file.size,
        isValid: false,
        error: "Fichier trop petit",
      };
    }

    // Read only the first 28 bytes for magic number detection
    const headerSlice = file.slice(0, 28);
    const buffer = await headerSlice.arrayBuffer();

    const format = detectPcapFormat(buffer);

    if (format === "unknown") {
      return {
        format: "unknown",
        estimatedPackets: 0,
        fileSize: file.size,
        isValid: false,
        error: "Format non reconnu — seuls .pcap et .pcapng sont supportés",
      };
    }

    // Estimation heuristique: ~500 bytes/paquet en moyenne
    const headerSize = format === "pcap" ? 24 : 28;
    const estimatedPackets = Math.max(
      0,
      Math.floor((file.size - headerSize) / 500)
    );

    return {
      format,
      estimatedPackets,
      fileSize: file.size,
      isValid: true,
    };
  }

  return { parsePreview };
}
