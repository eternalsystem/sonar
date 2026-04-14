import Elysia, { t } from "elysia";
import { sessions } from "../services/session";
import { buildSTIXBundle } from "../services/ioc";

export const exportRoute = new Elysia().get(
  "/analysis/:id/export",
  ({ params, query, set }) => {
    const session = sessions.get(params.id);

    if (!session) {
      set.status = 404;
      return { error: "Session introuvable." };
    }

    if (session.status !== "done" || !session.result) {
      set.status = 202;
      return { error: "Analyse en cours." };
    }

    const iocs = session.result.iocs;
    const format = query.format ?? "json";

    if (format === "stix") {
      const bundle = buildSTIXBundle(iocs, params.id);
      set.headers = {
        "Content-Type": "application/json",
        "Content-Disposition": `attachment; filename="pcaplens-ioc-${params.id}.stix.json"`,
      };
      return JSON.stringify(bundle, null, 2);
    }

    if (format === "csv") {
      const rows = [
        "type,value",
        ...iocs.ips.map((ip) => `ip,${ip}`),
        ...iocs.domains.map((d) => `domain,${d}`),
        ...iocs.ja3.map((h) => `ja3,${h}`),
        ...iocs.userAgents.map((ua) => `user_agent,${ua.replace(/,/g, ";")}`),
        ...iocs.hashes.map((h) => `hash,${h}`),
      ];
      set.headers = {
        "Content-Type": "text/csv",
        "Content-Disposition": `attachment; filename="pcaplens-ioc-${params.id}.csv"`,
      };
      return rows.join("\n");
    }

    // JSON (default)
    set.headers = {
      "Content-Type": "application/json",
      "Content-Disposition": `attachment; filename="pcaplens-ioc-${params.id}.json"`,
    };
    return JSON.stringify(
      {
        sessionId: params.id,
        filename: session.filename,
        timestamp: new Date().toISOString(),
        iocs,
      },
      null,
      2
    );
  },
  {
    params: t.Object({ id: t.String() }),
    query: t.Object({
      format: t.Optional(t.Union([t.Literal("json"), t.Literal("stix"), t.Literal("csv")])),
    }),
  }
);
