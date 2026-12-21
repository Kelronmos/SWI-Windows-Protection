import type { EvidenceEntry, LedgerVerificationResult } from '@/src/types/swi';

/**
 * Computes a real SHA-256 hex digest using the browser Web Crypto API.
 */
export async function sha256Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
  const bytes = new Uint8Array(hashBuffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Synchronous deterministic FNV-1a/mix digest solely for pure synchronous unit helpers
 * where async Web Crypto cannot be awaited (evidence ledger always uses real SHA-256).
 */
export function deterministicDigestSync(input: string): string {
  let h1 = 0xdeadbeef ^ input.length;
  let h2 = 0x41c6ce57 ^ input.length;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
}

export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`).join(',')}}`;
}

export async function computeEvidenceEntryHash(
  entry: Omit<EvidenceEntry, 'entryHash'>,
): Promise<string> {
  const canonical = canonicalStringify({
    id: entry.id,
    sequence: entry.sequence,
    timestamp: entry.timestamp,
    eventType: entry.eventType,
    module: entry.module,
    origin: entry.origin,
    target: entry.target,
    summary: entry.summary,
    swiState: entry.swiState,
    payload: entry.payload,
    prevHash: entry.prevHash,
  });
  return sha256Hex(canonical);
}

export async function verifyEvidenceLedger(
  entries: EvidenceEntry[],
): Promise<LedgerVerificationResult> {
  const verifiedAt = new Date().toISOString();
  if (entries.length === 0) {
    return {
      verified: true,
      checkedCount: 0,
      brokenAtSequence: null,
      reason: 'Ledger is empty — no entries to verify.',
      verifiedAt,
    };
  }

  let expectedPrevHash = '0'.repeat(64);
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.sequence !== i + 1) {
      return {
        verified: false,
        checkedCount: i,
        brokenAtSequence: entry.sequence,
        reason: `Sequence gap or reorder detected at index ${i} (expected ${i + 1}, got ${entry.sequence}).`,
        verifiedAt,
      };
    }
    if (entry.prevHash !== expectedPrevHash) {
      return {
        verified: false,
        checkedCount: i,
        brokenAtSequence: entry.sequence,
        reason: `Previous hash mismatch at entry #${entry.sequence}. Chain link broken.`,
        verifiedAt,
      };
    }
    const recomputed = await computeEvidenceEntryHash({
      id: entry.id,
      sequence: entry.sequence,
      timestamp: entry.timestamp,
      eventType: entry.eventType,
      module: entry.module,
      origin: entry.origin,
      target: entry.target,
      summary: entry.summary,
      swiState: entry.swiState,
      payload: entry.payload,
      prevHash: entry.prevHash,
    });
    if (recomputed !== entry.entryHash) {
      return {
        verified: false,
        checkedCount: i,
        brokenAtSequence: entry.sequence,
        reason: `SHA-256 content digest mismatch at entry #${entry.sequence}. Post-hoc modification detected.`,
        verifiedAt,
      };
    }
    expectedPrevHash = entry.entryHash;
  }

  return {
    verified: true,
    checkedCount: entries.length,
    brokenAtSequence: null,
    reason: `All ${entries.length} SHA-256 chain links verified. Note: hash integrity does not prove underlying observation truth.`,
    verifiedAt,
  };
}

/**
 * Scrubs secret-like keys before exporting any audit report.
 */
const FORBIDDEN_SECRET_KEYS = /password|secret|apikey|api_key|token|privatekey|private_key|authorization|bearer|recoverykey/i;

export function scrubSecretsDeep(data: unknown): unknown {
  if (data === null || typeof data !== 'object') {
    return data;
  }
  if (Array.isArray(data)) {
    return data.map((item) => scrubSecretsDeep(item));
  }
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(data as Record<string, unknown>)) {
    if (FORBIDDEN_SECRET_KEYS.test(key)) {
      result[key] = '[REDACTED_BY_SWI_EXPORT_POLICY]';
    } else {
      result[key] = scrubSecretsDeep(value);
    }
  }
  return result;
}

/**
 * Dependency-free pure-TS CRC32 + STORE ZIP archive builder.
 * Produces a valid standard .zip file downloadable in any browser.
 */
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export interface ZipFileEntry {
  filename: string;
  content: string;
}

export function buildZipBlob(files: ZipFileEntry[]): Blob {
  const encoder = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;

  for (const file of files) {
    const nameBytes = encoder.encode(file.filename);
    const dataBytes = encoder.encode(file.content);
    const crc = crc32(dataBytes);

    // Local file header (30 bytes + name)
    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true); // Signature
    lv.setUint16(4, 20, true); // Version needed
    lv.setUint16(6, 0x0800, true); // UTF-8 flag
    lv.setUint16(8, 0, true); // STORE compression
    lv.setUint16(10, 0, true); // Mod time
    lv.setUint16(12, 0x5d95, true); // Mod date
    lv.setUint32(14, crc, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    localHeader.set(nameBytes, 30);

    localParts.push(localHeader, dataBytes);

    // Central directory header (46 bytes + name)
    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0x5d95, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    centralHeader.set(nameBytes, 46);

    centralParts.push(centralHeader);
    offset += localHeader.length + dataBytes.length;
  }

  const centralSize = centralParts.reduce((sum, part) => sum + part.length, 0);
  const endRecord = new Uint8Array(22);
  const ev = new DataView(endRecord.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const blobParts: BlobPart[] = [...localParts, ...centralParts, endRecord].map(
    (u8) => u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer,
  );
  return new Blob(blobParts, { type: 'application/zip' });
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.rel = 'noopener';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
