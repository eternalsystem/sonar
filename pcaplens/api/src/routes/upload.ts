import Elysia, { t } from "elysia";
import { randomUUID } from "crypto";
import { writeFile, mkdir } from "fs/promises";
import path from "path";
import { sessions } from "../services/session";
import { runPythonAnalysis } from "../services/parser";

const UPLOAD_DIR = process.env.UPLOAD_DIR ?? "/tmp/pcaplens";

export const uploadRoute = new Elysia().post(
  "/upload",
  async ({ body, set }) => {
    const { file } = body;

    // Validation magic number
    const buffer = await file.arrayBuffer();
    const bytes = new Uint8Array(buffer.slice(0, 4));
    const magic = Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    const isPcap =
      magic === "d4c3b2a1" || magic === "a1b2c3d4" ||
      magic === "a1b23c4d" || magic === "4d3cb2a1"; // nanosecond variants
    const isPcapng = magic === "0a0d0d0a";

    if (!isPcap && !isPcapng) {
      console.warn(`[upload] rejected file "${file.name}" — bad magic: 0x${magic}`);
      set.status = 400;
      return { error: "Format invalide. Seuls .pcap et .pcapng sont acceptés." };
    }

    const sessionId = randomUUID();
    const ext = isPcapng ? ".pcapng" : ".pcap";
    const filename = `${sessionId}${ext}`;
    const filepath = path.join(UPLOAD_DIR, filename);

    await mkdir(UPLOAD_DIR, { recursive: true });
    await writeFile(filepath, Buffer.from(buffer));

    const sizeMB = (file.size / 1024 / 1024).toFixed(2);
    console.log(`\n[upload] ✓ received "${file.name}" (${sizeMB} MB, ${isPcapng ? "pcapng" : "pcap"})`);
    console.log(`[upload]   session: ${sessionId}`);
    console.log(`[upload]   saved  : ${filepath}`);

    sessions.set(sessionId, {
      id: sessionId,
      status: "processing",
      progress: 0,
      filename: file.name,
      filepath,
      format: isPcapng ? "pcapng" : "pcap",
      size: file.size,
      result: null,
      createdAt: Date.now(),
    });

    // Lance l'analyse en arrière-plan (non-bloquant)
    (async () => {
      try {
        const session = sessions.get(sessionId)!;
        session.progress = 10;
        const result = await runPythonAnalysis(filepath, sessionId);
        session.status = "done";
        session.progress = 100;
        session.result = result;
        console.log(`[${sessionId}] → status set to DONE, response ready for frontend\n`);
      } catch (err) {
        const session = sessions.get(sessionId);
        if (session) {
          session.status = "error";
          session.error = String(err);
        }
        console.error(`[${sessionId}] → status set to ERROR: ${err}\n`);
      }
    })();

    set.status = 202;
    return {
      sessionId,
      filename: file.name,
      size: file.size,
      format: isPcapng ? "pcapng" : "pcap",
      status: "processing" as const,
    };
  },
  {
    body: t.Object({
      file: t.File({ maxSize: "500m" }),
    }),
  }
);
