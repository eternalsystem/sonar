import type { AnalysisResult } from "../schemas/analysis";

export interface Session {
  id: string;
  status: "processing" | "done" | "error";
  progress: number;
  filename: string;
  filepath: string;
  format: "pcap" | "pcapng";
  size: number;
  result: AnalysisResult | null;
  error?: string;
  createdAt: number;
}

export const sessions = new Map<string, Session>();

// Nettoyage des sessions de plus de 2h
setInterval(() => {
  const now = Date.now();
  for (const [id, session] of sessions.entries()) {
    if (now - session.createdAt > 2 * 60 * 60 * 1000) {
      sessions.delete(id);
    }
  }
}, 15 * 60 * 1000);
