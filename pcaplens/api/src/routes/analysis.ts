import Elysia, { t } from "elysia";
import { sessions } from "../services/session";

export const analysisRoute = new Elysia().get(
  "/analysis/:id",
  ({ params, set }) => {
    const session = sessions.get(params.id);

    if (!session) {
      set.status = 404;
      return { error: "Session introuvable." };
    }

    if (session.status === "processing") {
      return {
        sessionId: session.id,
        status: "processing" as const,
        progress: session.progress,
      };
    }

    if (session.status === "error") {
      return {
        sessionId: session.id,
        status: "error" as const,
        progress: 0,
        error: session.error,
      };
    }

    const result = session.result!;

    return {
      sessionId: session.id,
      status: "done" as const,
      progress: 100,
      filename: session.filename,
      summary: {
        ...result.summary,
        captureInterfaces: result.summary.captureInterfaces ?? [],
      },
      packets:      result.packets.slice(0, 5000),
      conversations: result.conversations,
      iocs:         result.iocs,
      credentials:  result.credentials ?? [],
      streamIds:    Object.keys(result.streams ?? {}),
    };
  },
  {
    params: t.Object({ id: t.String() }),
  }
);
