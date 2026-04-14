export const PROTOCOL_COLORS: Record<string, string> = {
  TCP:   "#00F2FE", // Primary Electric Blue
  UDP:   "#00d2ff", // Cyan
  DNS:   "#4facfe", // Bright Blue
  HTTP:  "#e0f2fe", // Off-white Cyan
  HTTPS: "#bae6fd", // Light Sky
  TLS:   "#bae6fd", // Light Sky
  SSH:   "#7dd3fc", // Sky
  FTP:   "#38bdf8", // Sky 400
  SMTP:  "#0284c7", // Sky 600
  ICMP:  "#f8fafc", // White
  ARP:   "#94a3b8", // Slate 400
  DHCP:  "#64748b", // Slate 500
  Other: "#475569", // Slate 600
};

export function getProtocolColor(proto: string): string {
  return PROTOCOL_COLORS[proto.toUpperCase()] ?? PROTOCOL_COLORS.Other;
}

export function getProtocolBg(proto: string): string {
  const color = getProtocolColor(proto);
  return color + "20"; // 12% opacity
}
