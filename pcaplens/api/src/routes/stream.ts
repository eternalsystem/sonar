import Elysia, { t } from "elysia";
import { sessions } from "../services/session";
import { detectEmbeddedFiles, extractFile } from "../services/file-extractor";

export const streamRoute = new Elysia()

  // ── GET stream data (with embedded-file metadata) ─────────────────────
  .get(
    "/analysis/:id/stream/:streamId",
    ({ params, set }) => {
      const session = sessions.get(params.id);
      if (!session) { set.status = 404; return { error: "Session introuvable." }; }
      if (session.status !== "done" || !session.result) { set.status = 202; return { error: "Analyse en cours." }; }

      const stream = session.result.streams?.[params.streamId];
      if (!stream) { set.status = 404; return { error: "Stream introuvable." }; }

      const embeddedFiles = detectEmbeddedFiles(stream);

      return { ...stream, embeddedFiles };
    },
    { params: t.Object({ id: t.String(), streamId: t.String() }) }
  )

  // ── GET extract an embedded file as a binary download ─────────────────
  // Query params: direction (client|server), offset (number), size (number)
  .get(
    "/analysis/:id/stream/:streamId/extract",
    ({ params, query, set }) => {
      const session = sessions.get(params.id);
      if (!session) { set.status = 404; return { error: "Session introuvable." }; }
      if (session.status !== "done" || !session.result) { set.status = 202; return { error: "Analyse en cours." }; }

      const stream = session.result.streams?.[params.streamId];
      if (!stream) { set.status = 404; return { error: "Stream introuvable." }; }

      const direction = (query.direction ?? "client") as "client" | "server";
      const offset    = Number(query.offset ?? 0);
      const mimeType  = (query.mime as string | undefined) ?? "application/octet-stream";
      const filename  = (query.filename as string | undefined) ?? `extracted_${params.streamId}`;

      // Detect files to determine actual size if not provided
      let size = query.size !== undefined ? Number(query.size) : undefined;
      if (size === undefined) {
        const files = detectEmbeddedFiles(stream);
        const match = files.find((f) => f.direction === direction && f.offset === offset);
        size = match?.size ?? (stream.segments
          .filter((s) => s.direction === direction)
          .reduce((acc, s) => acc + (s.encoding === "hex" ? s.payload.length / 2 : s.payload.length), 0) - offset);
      }

      const data = extractFile(stream, direction, offset, size);

      set.headers["Content-Type"] = mimeType;
      set.headers["Content-Disposition"] = `attachment; filename="${filename}"`;
      set.headers["Content-Length"] = String(data.length);
      set.headers["X-Pcaplens-Truncated"] = offset + size > data.length + offset ? "1" : "0";

      return data;
    },
    {
      params: t.Object({ id: t.String(), streamId: t.String() }),
      query: t.Object({
        direction: t.Optional(t.String()),
        offset:    t.Optional(t.String()),
        size:      t.Optional(t.String()),
        mime:      t.Optional(t.String()),
        filename:  t.Optional(t.String()),
      }),
    }
  );
