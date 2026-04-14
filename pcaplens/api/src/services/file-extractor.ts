/**
 * file-extractor.ts
 *
 * Reassembles raw bytes from TCP stream segments and detects embedded
 * binary files using magic-byte signatures.  The extraction is fully
 * server-side so nothing needs to change in the Python analyser.
 */

export interface EmbeddedFile {
  type: string;         // human-readable (e.g. "PE Executable")
  extension: string;   // e.g. ".exe"
  mimeType: string;
  direction: "client" | "server";
  offset: number;      // byte offset inside the reassembled direction buffer
  size: number;        // estimated size in bytes
  truncated: boolean;  // true when size extends beyond what was captured
}

interface Segment {
  direction: "client" | "server";
  timestamp: number;
  payload: string;
  encoding: "utf8" | "hex";
}

interface Stream {
  segments: Segment[];
}

// ── Magic-byte signatures ──────────────────────────────────────────────────

const SIGNATURES: Array<{
  magic: number[];
  type: string;
  extension: string;
  mimeType: string;
}> = [
  {
    magic: [0x4D, 0x5A],
    type: "PE Executable",
    extension: ".exe",
    mimeType: "application/vnd.microsoft.portable-executable",
  },
  {
    magic: [0x7F, 0x45, 0x4C, 0x46],
    type: "ELF Executable",
    extension: "",
    mimeType: "application/x-elf",
  },
  {
    magic: [0xCF, 0xFA, 0xED, 0xFE],
    type: "Mach-O Executable (64-bit)",
    extension: "",
    mimeType: "application/x-mach-binary",
  },
  {
    magic: [0xCE, 0xFA, 0xED, 0xFE],
    type: "Mach-O Executable (32-bit)",
    extension: "",
    mimeType: "application/x-mach-binary",
  },
  {
    magic: [0xCA, 0xFE, 0xBA, 0xBE],
    type: "Mach-O Fat Binary",
    extension: "",
    mimeType: "application/x-mach-binary",
  },
  {
    magic: [0x50, 0x4B, 0x03, 0x04],
    type: "ZIP Archive",
    extension: ".zip",
    mimeType: "application/zip",
  },
  {
    magic: [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07],
    type: "RAR Archive",
    extension: ".rar",
    mimeType: "application/vnd.rar",
  },
  {
    magic: [0x1F, 0x8B],
    type: "GZIP Archive",
    extension: ".gz",
    mimeType: "application/gzip",
  },
  {
    magic: [0x42, 0x5A, 0x68],
    type: "BZIP2 Archive",
    extension: ".bz2",
    mimeType: "application/x-bzip2",
  },
  {
    magic: [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00],
    type: "XZ Archive",
    extension: ".xz",
    mimeType: "application/x-xz",
  },
  {
    magic: [0x25, 0x50, 0x44, 0x46],
    type: "PDF Document",
    extension: ".pdf",
    mimeType: "application/pdf",
  },
  {
    magic: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
    type: "PNG Image",
    extension: ".png",
    mimeType: "image/png",
  },
  {
    magic: [0xFF, 0xD8, 0xFF],
    type: "JPEG Image",
    extension: ".jpg",
    mimeType: "image/jpeg",
  },
  {
    magic: [0x47, 0x49, 0x46, 0x38],
    type: "GIF Image",
    extension: ".gif",
    mimeType: "image/gif",
  },
  {
    magic: [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
    type: "MS Office Document (OLE)",
    extension: ".doc",
    mimeType: "application/msword",
  },
];

// ── Buffer helpers ─────────────────────────────────────────────────────────

function segmentsToBuffer(segs: Segment[]): Buffer {
  const parts: Buffer[] = segs.map((s) =>
    s.encoding === "hex"
      ? Buffer.from(s.payload, "hex")
      : Buffer.from(s.payload, "utf8")
  );
  return Buffer.concat(parts);
}

function findMagic(buf: Buffer, magic: number[]): number {
  const first = magic[0];
  const last = buf.length - magic.length;
  for (let i = 0; i <= last; i++) {
    if (buf[i] !== first) continue;
    let ok = true;
    for (let j = 1; j < magic.length; j++) {
      if (buf[i + j] !== magic[j]) { ok = false; break; }
    }
    if (ok) return i;
  }
  return -1;
}

// ── PE size estimation (parses the section table) ─────────────────────────

function estimatePESize(buf: Buffer, base: number): number {
  try {
    if (base + 0x40 > buf.length) return buf.length - base;
    const peOff = base + buf.readUInt32LE(base + 0x3C);
    if (peOff + 28 > buf.length) return buf.length - base;
    if (buf.readUInt32LE(peOff) !== 0x00004550) return buf.length - base; // "PE\0\0"

    const numSections  = buf.readUInt16LE(peOff + 6);
    const optHdrSize   = buf.readUInt16LE(peOff + 20);
    const sectionBase  = peOff + 24 + optHdrSize;

    let maxEnd = 0;
    for (let i = 0; i < numSections; i++) {
      const s = sectionBase + i * 40;
      if (s + 40 > buf.length) break;
      const rawPtr = buf.readUInt32LE(s + 20);
      const rawSz  = buf.readUInt32LE(s + 16);
      if (rawPtr + rawSz > maxEnd) maxEnd = rawPtr + rawSz;
    }
    return maxEnd > 0 ? maxEnd : buf.length - base;
  } catch {
    return buf.length - base;
  }
}

function estimateSize(buf: Buffer, offset: number, ext: string): number {
  if (ext === ".exe") return estimatePESize(buf, offset);
  return buf.length - offset;
}

// ── Public API ─────────────────────────────────────────────────────────────

/** Detect all recognisable files embedded in a TCP stream. */
export function detectEmbeddedFiles(stream: Stream): EmbeddedFile[] {
  const found: EmbeddedFile[] = [];

  for (const dir of ["client", "server"] as const) {
    const segs = stream.segments.filter((s) => s.direction === dir);
    if (segs.length === 0) continue;

    const buf = segmentsToBuffer(segs);

    for (const sig of SIGNATURES) {
      const offset = findMagic(buf, sig.magic);
      if (offset === -1) continue;

      const rawSize   = estimateSize(buf, offset, sig.extension);
      const available = buf.length - offset;
      found.push({
        type:      sig.type,
        extension: sig.extension,
        mimeType:  sig.mimeType,
        direction: dir,
        offset,
        size:      rawSize,
        truncated: rawSize > available,
      });
    }
  }

  // Sort: uploads (client→server) first, then by offset
  found.sort((a, b) => {
    if (a.direction !== b.direction) return a.direction === "client" ? -1 : 1;
    return a.offset - b.offset;
  });

  return found;
}

/** Extract raw bytes for a detected file. */
export function extractFile(
  stream: Stream,
  direction: "client" | "server",
  offset: number,
  size: number
): Buffer {
  const segs = stream.segments.filter((s) => s.direction === direction);
  const buf  = segmentsToBuffer(segs);
  // Clamp to actual available bytes (size may be estimated > available)
  const end  = Math.min(offset + size, buf.length);
  return buf.subarray(offset, end);
}
