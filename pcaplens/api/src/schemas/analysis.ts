import { t } from "elysia";

export const PacketSchema = t.Object({
  id: t.Number(),
  timestamp: t.Number(),
  absTimestamp: t.Number(),
  srcIp: t.Union([t.String(), t.Null()]),
  dstIp: t.Union([t.String(), t.Null()]),
  srcPort: t.Union([t.Number(), t.Null()]),
  dstPort: t.Union([t.Number(), t.Null()]),
  protocol: t.String(),
  length: t.Number(),
  flags: t.Array(t.String()),
  info: t.String(),
  streamId: t.Optional(t.String()),
});

export const ConversationSchema = t.Object({
  id: t.String(),
  srcIp: t.String(),
  dstIp: t.String(),
  srcPort: t.Union([t.Number(), t.Null()]),
  dstPort: t.Union([t.Number(), t.Null()]),
  protocol: t.String(),
  packets: t.Number(),
  bytes: t.Number(),
  startTime: t.Number(),
  endTime: t.Number(),
  streams: t.Array(t.String()),
});

export const SummarySchema = t.Object({
  packetCount: t.Number(),
  durationMs: t.Number(),
  startTime: t.Union([t.Number(), t.Null()]),
  endTime: t.Union([t.Number(), t.Null()]),
  captureInterfaces: t.Array(t.String()),
  protocols: t.Record(t.String(), t.Number()),
  topTalkers: t.Array(t.Object({
    ip: t.String(),
    packets: t.Number(),
    bytes: t.Number(),
  })),
  uniqueIps: t.Number(),
  uniquePorts: t.Number(),
});

export const IocSchema = t.Object({
  ips: t.Array(t.String()),
  domains: t.Array(t.String()),
  ja3: t.Array(t.String()),
  userAgents: t.Array(t.String()),
  hashes: t.Array(t.String()),
});

export const StreamSegmentSchema = t.Object({
  direction: t.Union([t.Literal("client"), t.Literal("server")]),
  timestamp: t.Number(),
  payload: t.String(),
  encoding: t.Union([t.Literal("utf8"), t.Literal("hex")]),
});

export const CredentialSchema = t.Object({
  type:      t.String(),
  protocol:  t.String(),
  srcIp:     t.String(),
  dstIp:     t.String(),
  srcPort:   t.Union([t.Number(), t.Null()]),
  dstPort:   t.Union([t.Number(), t.Null()]),
  username:  t.Union([t.String(), t.Null()]),
  password:  t.Union([t.String(), t.Null()]),
  context:   t.String(),
  timestamp: t.Number(),
});

export const StreamSchema = t.Object({
  streamId: t.String(),
  srcIp:    t.String(),
  srcPort:  t.Union([t.Number(), t.Null()]),
  dstIp:    t.String(),
  dstPort:  t.Union([t.Number(), t.Null()]),
  protocol: t.String(),
  segments: t.Array(StreamSegmentSchema),
});

export interface AnalysisResult {
  summary: {
    packetCount: number;
    durationMs: number;
    startTime: number | null;
    endTime: number | null;
    captureInterfaces: string[];
    protocols: Record<string, number>;
    topTalkers: Array<{ ip: string; packets: number; bytes: number }>;
    uniqueIps: number;
    uniquePorts: number;
  };
  packets: Array<{
    id: number;
    timestamp: number;
    absTimestamp: number;
    srcIp: string | null;
    dstIp: string | null;
    srcPort: number | null;
    dstPort: number | null;
    protocol: string;
    length: number;
    flags: string[];
    info: string;
    streamId?: string;
  }>;
  conversations: Array<{
    id: string;
    srcIp: string;
    dstIp: string;
    srcPort: number | null;
    dstPort: number | null;
    protocol: string;
    packets: number;
    bytes: number;
    startTime: number;
    endTime: number;
    streams: string[];
  }>;
  streams: Record<string, {
    streamId: string;
    srcIp: string;
    srcPort: number | null;
    dstIp: string;
    dstPort: number | null;
    protocol: string;
    segments: Array<{
      direction: "client" | "server";
      timestamp: number;
      payload: string;
      encoding: "utf8" | "hex";
    }>;
  }>;
  iocs: {
    ips: string[];
    domains: string[];
    ja3: string[];
    userAgents: string[];
    hashes: string[];
  };
  credentials: Array<{
    type: string;
    protocol: string;
    srcIp: string;
    dstIp: string;
    srcPort: number | null;
    dstPort: number | null;
    username: string | null;
    password: string | null;
    context: string;
    timestamp: number;
  }>;
}
