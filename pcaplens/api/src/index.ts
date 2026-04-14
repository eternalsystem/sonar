import { Elysia } from "elysia";
import { cors } from "@elysiajs/cors";
import { uploadRoute } from "./routes/upload";
import { analysisRoute } from "./routes/analysis";
import { streamRoute } from "./routes/stream";
import { exportRoute } from "./routes/export";

const PORT = Number(process.env.PORT ?? 3005);

const app = new Elysia()
  .use(cors({ origin: true })) // autorise toutes les origines en dev
  .get("/health", () => ({ status: "ok", timestamp: new Date().toISOString() }))
  .use(uploadRoute)
  .use(analysisRoute)
  .use(streamRoute)
  .use(exportRoute)
  .listen(PORT);

console.log(`PcapLens API running on http://localhost:${app.server?.port}`);
