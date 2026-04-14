export interface IOCBundle {
  ips: string[];
  domains: string[];
  ja3: string[];
  userAgents: string[];
  hashes: string[];
}

export function deduplicateIOCs(iocs: IOCBundle): IOCBundle {
  return {
    ips: [...new Set(iocs.ips)],
    domains: [...new Set(iocs.domains)],
    ja3: [...new Set(iocs.ja3)],
    userAgents: [...new Set(iocs.userAgents)],
    hashes: [...new Set(iocs.hashes)],
  };
}

export function buildSTIXBundle(iocs: IOCBundle, sessionId: string) {
  const now = new Date().toISOString();
  return {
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
}
