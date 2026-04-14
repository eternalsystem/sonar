import { t } from "elysia";

export const UploadResponseSchema = t.Object({
  sessionId: t.String(),
  filename: t.String(),
  size: t.Number(),
  format: t.Union([t.Literal("pcap"), t.Literal("pcapng")]),
  status: t.Literal("processing"),
});

export const UploadErrorSchema = t.Object({
  error: t.String(),
});
