import JSZip from 'jszip';

export const DEFAULT_SWI_DRIVE_FOLDER_ID = '1ih9Gkn0_inXsVEqw33Q3Kar7f6wQ-8qw';

export interface DriveFileEntry {
  id: string;
  name: string;
  mimeType: string;
  size?: string;
  modifiedTime?: string;
  createdTime?: string;
  md5Checksum?: string;
  webViewLink?: string;
}

export interface ExtractedZipEntry {
  path: string;
  sizeBytes: number;
  compressedBytes: number;
  extension: string;
  isTextReadable: boolean;
  textContent?: string;
  truncated?: boolean;
}

export interface InspectedArchiveSummary {
  fileId: string;
  fileName: string;
  archiveSizeBytes: number;
  archiveSha256: string;
  inspectedAt: string;
  totalEntries: number;
  totalUncompressedBytes: number;
  entries: ExtractedZipEntry[];
  keyHighlights: string[];
  jsonKeysFound: string[];
  statusMentions: string[];
  errorWarningsFound: string[];
}

export function extractDriveFolderId(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  const folderMatch = trimmed.match(/\/folders\/([a-zA-Z0-9_-]+)/);
  if (folderMatch?.[1]) return folderMatch[1];
  const idMatch = trimmed.match(/[?&]id=([a-zA-Z0-9_-]+)/);
  if (idMatch?.[1]) return idMatch[1];
  if (/^[a-zA-Z0-9_-]{12,}$/.test(trimmed)) return trimmed;
  return null;
}

async function sha256BufferHex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export class DriveAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DriveAuthError';
  }
}

export async function listDriveFolderFiles(
  folderId: string,
  accessToken: string,
): Promise<DriveFileEntry[]> {
  const safeId = folderId.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId) throw new Error('Invalid Google Drive folder ID.');

  const q = encodeURIComponent(`'${safeId}' in parents and trashed = false`);
  const fields = encodeURIComponent(
    'files(id,name,mimeType,size,modifiedTime,createdTime,md5Checksum,webViewLink)',
  );
  const url = `https://www.googleapis.com/drive/v3/files?q=${q}&fields=${fields}&orderBy=modifiedTime%20desc&pageSize=100`;

  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });

  if (res.status === 401) {
    throw new DriveAuthError('Google Drive session expired. Please sign in again.');
  }
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Drive API error (${res.status}): ${errText.slice(0, 180) || res.statusText}`);
  }

  const data = (await res.json()) as { files?: DriveFileEntry[] };
  return Array.isArray(data.files) ? data.files : [];
}

export async function downloadDriveFileBuffer(
  fileId: string,
  accessToken: string,
): Promise<ArrayBuffer> {
  const safeId = encodeURIComponent(fileId);
  const url = `https://www.googleapis.com/drive/v3/files/${safeId}?alt=media`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });

  if (res.status === 401) {
    throw new DriveAuthError('Google Drive session expired. Please sign in again.');
  }
  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(`Failed to download file (${res.status}): ${errText.slice(0, 180) || res.statusText}`);
  }
  return res.arrayBuffer();
}

const TEXT_EXTENSIONS = new Set([
  'txt',
  'md',
  'json',
  'csv',
  'log',
  'ps1',
  'psm1',
  'bat',
  'cmd',
  'sh',
  'yml',
  'yaml',
  'xml',
  'ini',
  'cfg',
  'conf',
  'ts',
  'tsx',
  'js',
  'mjs',
  'cjs',
  'py',
  'html',
  'css',
  'sha256',
  'sums',
]);

function isTextFile(path: string): boolean {
  const base = path.split('/').pop()?.toLowerCase() ?? '';
  if (base === 'sha256sums' || base === 'readme' || base === 'license') return true;
  const dot = base.lastIndexOf('.');
  if (dot < 0) return false;
  return TEXT_EXTENSIONS.has(base.slice(dot + 1));
}

export function isZipFile(file: DriveFileEntry): boolean {
  return (
    file.name.toLowerCase().endsWith('.zip') ||
    file.mimeType === 'application/zip' ||
    file.mimeType === 'application/x-zip-compressed'
  );
}

const MAX_TEXT_PREVIEW_BYTES = 120_000;

export async function inspectDriveZipArchive(
  file: DriveFileEntry,
  accessToken: string,
): Promise<InspectedArchiveSummary> {
  const buffer = await downloadDriveFileBuffer(file.id, accessToken);
  const archiveSha256 = await sha256BufferHex(buffer);
  const zip = await JSZip.loadAsync(buffer);

  const entries: ExtractedZipEntry[] = [];
  let totalUncompressedBytes = 0;
  const jsonKeysFound = new Set<string>();
  const statusMentions = new Set<string>();
  const errorWarningsFound: string[] = [];
  const keyHighlights: string[] = [];

  const fileNames = Object.keys(zip.files).sort();
  for (const path of fileNames) {
    const zipObj = zip.files[path];
    if (!zipObj || zipObj.dir) continue;

    const rawBytes = await zipObj.async('uint8array');
    const sizeBytes = rawBytes.byteLength;
    totalUncompressedBytes += sizeBytes;
    const dot = path.lastIndexOf('.');
    const extension = dot >= 0 ? path.slice(dot + 1).toLowerCase() : '';
    const readable = isTextFile(path);

    let textContent: string | undefined;
    let truncated = false;

    if (readable && sizeBytes <= 2_000_000) {
      const decoder = new TextDecoder('utf-8', { fatal: false });
      const fullText = decoder.decode(rawBytes);
      if (fullText.length > MAX_TEXT_PREVIEW_BYTES) {
        textContent = fullText.slice(0, MAX_TEXT_PREVIEW_BYTES);
        truncated = true;
      } else {
        textContent = fullText;
      }

      if (extension === 'json') {
        try {
          const parsed = JSON.parse(fullText) as Record<string, unknown>;
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            for (const k of Object.keys(parsed).slice(0, 15)) {
              jsonKeysFound.add(`${path}: ${k}`);
            }
          }
        } catch {
          errorWarningsFound.push(`Malformed JSON inside archive: ${path}`);
        }
      }

      const lines = fullText.split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        if (/\b(FAIL|FAILED|ERROR|EXCEPTION|REFUSE|HOLD|MISMATCH|TAMPER|MISSING)\b/i.test(trimmed)) {
          if (errorWarningsFound.length < 18) {
            errorWarningsFound.push(`[${path}] ${trimmed.slice(0, 180)}`);
          }
        }
        if (/\b(PASS|VERIFIED|OK|COMPLETE|BLOCKED|NOT_AUTHORIZED|NOT_OBSERVABLE|PENDING|PHASE\s*0|G0)\b/i.test(trimmed)) {
          if (statusMentions.size < 18) {
            statusMentions.add(`[${path}] ${trimmed.slice(0, 140)}`);
          }
        }
      }
    }

    entries.push({
      path,
      sizeBytes,
      compressedBytes: 0,
      extension,
      isTextReadable: readable,
      textContent,
      truncated,
    });
  }

  keyHighlights.push(`Archive contains ${entries.length} file(s), totaling ${(totalUncompressedBytes / 1024).toFixed(1)} KB uncompressed.`);
  const shaFiles = entries.filter((e) => e.path.toLowerCase().includes('sha256') || e.path.toLowerCase().includes('checksum') || e.path.toLowerCase().includes('manifest'));
  if (shaFiles.length > 0) {
    keyHighlights.push(`Integrity/manifest files found: ${shaFiles.map((f) => f.path).join(', ')}`);
  }
  const jsonCount = entries.filter((e) => e.extension === 'json').length;
  const docCount = entries.filter((e) => ['md', 'txt', 'csv', 'log'].includes(e.extension)).length;
  const scriptCount = entries.filter((e) => ['ps1', 'psm1', 'bat', 'cmd', 'sh', 'py', 'js', 'mjs'].includes(e.extension)).length;
  keyHighlights.push(`Breakdown: ${jsonCount} JSON, ${docCount} text/log/report, ${scriptCount} script(s).`);
  if (errorWarningsFound.length > 0) {
    keyHighlights.push(`${errorWarningsFound.length} line(s) mention failures, warnings, refusals, or missing/malformed items.`);
  }

  return {
    fileId: file.id,
    fileName: file.name,
    archiveSizeBytes: buffer.byteLength,
    archiveSha256,
    inspectedAt: new Date().toISOString(),
    totalEntries: entries.length,
    totalUncompressedBytes,
    entries,
    keyHighlights,
    jsonKeysFound: Array.from(jsonKeysFound).slice(0, 30),
    statusMentions: Array.from(statusMentions).slice(0, 18),
    errorWarningsFound: errorWarningsFound.slice(0, 18),
  };
}
