export interface IOCBundle {
  ips: string[];
  domains: string[];
  ja3: string[];
  userAgents: string[];
  hashes: string[];
}

export function formatIOCAsJSON(iocs: IOCBundle, sessionId: string): string {
  return JSON.stringify(
    {
      sessionId,
      timestamp: new Date().toISOString(),
      iocs,
    },
    null,
    2
  );
}

export function formatIOCAsSTIX(iocs: IOCBundle): string {
  const now = new Date().toISOString();

  const bundle = {
    type: "bundle",
    id: `bundle--${crypto.randomUUID()}`,
    spec_version: "2.1",
    objects: [
      ...iocs.ips.map((ip) => ({
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${crypto.randomUUID()}`,
        created: now,
        modified: now,
        name: `Suspicious IP: ${ip}`,
        pattern: `[ipv4-addr:value = '${ip}']`,
        pattern_type: "stix",
        valid_from: now,
        labels: ["malicious-activity"],
      })),
      ...iocs.domains.map((domain) => ({
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${crypto.randomUUID()}`,
        created: now,
        modified: now,
        name: `Suspicious domain: ${domain}`,
        pattern: `[domain-name:value = '${domain}']`,
        pattern_type: "stix",
        valid_from: now,
        labels: ["malicious-activity"],
      })),
      ...iocs.ja3.map((hash) => ({
        type: "indicator",
        spec_version: "2.1",
        id: `indicator--${crypto.randomUUID()}`,
        created: now,
        modified: now,
        name: `JA3 fingerprint: ${hash}`,
        pattern: `[network-traffic:extensions.'tls-ext'.ja3_hash = '${hash}']`,
        pattern_type: "stix",
        valid_from: now,
        labels: ["malicious-activity"],
      })),
    ],
  };

  return JSON.stringify(bundle, null, 2);
}

export function formatIOCAsCSV(iocs: IOCBundle): string {
  const rows = [
    "type,value",
    ...iocs.ips.map((ip) => `ip,${ip}`),
    ...iocs.domains.map((d) => `domain,${d}`),
    ...iocs.ja3.map((h) => `ja3,${h}`),
    ...iocs.userAgents.map((ua) => `user_agent,"${ua.replace(/"/g, '""')}"`),
    ...iocs.hashes.map((h) => `hash,${h}`),
  ];
  return rows.join("\n");
}

export function downloadBlob(content: string, filename: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
