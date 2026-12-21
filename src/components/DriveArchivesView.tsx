import { useEffect, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Download,
  FileArchive,
  FolderOpen,
  LogOut,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { triggerBlobDownload } from '@/src/engine/crypto';
import {
  DEFAULT_SWI_DRIVE_FOLDER_ID,
  DriveAuthError,
  extractDriveFolderId,
  inspectDriveZipArchive,
  isZipFile,
  listDriveFolderFiles,
  type DriveFileEntry,
  type ExtractedZipEntry,
  type InspectedArchiveSummary,
} from '@/src/services/driveService';
import {
  clearDriveAccessToken,
  googleDriveLogout,
  googleDriveSignIn,
  initGoogleDriveAuth,
} from '@/src/services/googleAuth';

export function DriveArchivesView() {
  const [isCheckingAuth, setIsCheckingAuth] = useState(true);
  const [needsAuth, setNeedsAuth] = useState(true);
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [isLoggingIn, setIsLoggingIn] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  const [folderInput, setFolderInput] = useState(
    `https://drive.google.com/drive/folders/${DEFAULT_SWI_DRIVE_FOLDER_ID}`,
  );
  const [files, setFiles] = useState<DriveFileEntry[]>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [driveError, setDriveError] = useState<string | null>(null);

  const [inspectingId, setInspectingId] = useState<string | null>(null);
  const [inspected, setInspected] = useState<InspectedArchiveSummary | null>(null);
  const [selectedEntry, setSelectedEntry] = useState<ExtractedZipEntry | null>(null);

  const fetchFiles = async (accessToken: string, inputVal: string) => {
    const folderId = extractDriveFolderId(inputVal);
    if (!folderId) {
      setDriveError('Enter a valid Google Drive folder URL or folder ID.');
      return;
    }
    setLoadingFiles(true);
    setDriveError(null);
    try {
      const list = await listDriveFolderFiles(folderId, accessToken);
      setFiles(list);
    } catch (err) {
      if (err instanceof DriveAuthError) {
        clearDriveAccessToken();
        setToken(null);
        setNeedsAuth(true);
        setAuthNotice(err.message);
      } else {
        setDriveError(err instanceof Error ? err.message : 'Could not read Google Drive folder.');
      }
    } finally {
      setLoadingFiles(false);
    }
  };

  useEffect(() => {
    const unsub = initGoogleDriveAuth(
      (signedInUser, accessToken) => {
        setUser(signedInUser);
        setToken(accessToken);
        setNeedsAuth(false);
        setIsCheckingAuth(false);
        void fetchFiles(accessToken, folderInput);
      },
      () => {
        setUser(null);
        setToken(null);
        setNeedsAuth(true);
        setIsCheckingAuth(false);
      },
    );
    return unsub;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleLogin = async () => {
    setIsLoggingIn(true);
    setAuthNotice(null);
    try {
      const res = await googleDriveSignIn();
      setUser(res.user);
      setToken(res.accessToken);
      setNeedsAuth(false);
      await fetchFiles(res.accessToken, folderInput);
    } catch (err) {
      setAuthNotice(
        err instanceof Error
          ? err.message
          : 'Sign-in was cancelled or blocked. Allow pop-ups and try again.',
      );
    } finally {
      setIsLoggingIn(false);
    }
  };

  const handleSignOut = async () => {
    await googleDriveLogout();
    setFiles([]);
    setInspected(null);
    setSelectedEntry(null);
    setToken(null);
    setUser(null);
    setNeedsAuth(true);
  };

  const handleInspectZip = async (file: DriveFileEntry) => {
    if (!token) return;
    setInspectingId(file.id);
    setDriveError(null);
    setSelectedEntry(null);
    try {
      const summary = await inspectDriveZipArchive(file, token);
      setInspected(summary);
      const firstReadable = summary.entries.find((e) => e.isTextReadable && e.textContent);
      if (firstReadable) setSelectedEntry(firstReadable);
    } catch (err) {
      if (err instanceof DriveAuthError) {
        clearDriveAccessToken();
        setToken(null);
        setNeedsAuth(true);
        setAuthNotice(err.message);
      } else {
        setDriveError(err instanceof Error ? err.message : 'Failed to extract archive.');
      }
    } finally {
      setInspectingId(null);
    }
  };

  if (isCheckingAuth) {
    return (
      <div className="flex min-h-[280px] items-center justify-center rounded-lg border border-slate-200 bg-white text-sm text-slate-500 dark:border-slate-800 dark:bg-slate-900">
        Checking Google Drive connection...
      </div>
    );
  }

  if (needsAuth) {
    return (
      <div className="mx-auto max-w-xl rounded-lg border border-slate-200 bg-white p-8 text-center dark:border-slate-800 dark:bg-slate-900">
        <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-sky-50 text-[#0F4C81] dark:bg-sky-950/50 dark:text-sky-400">
          <FileArchive className="h-5 w-5" aria-hidden="true" />
        </div>
        <h1 className="mt-4 text-lg font-bold text-slate-900 dark:text-slate-100">
          Google Drive Evidence Archive Inspector
        </h1>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          Connect your Google account with read-only Google Drive access to list files in your shared SWI folder and unpack <span className="font-mono">.zip</span> evidence archives directly in your browser (compute SHA-256 hashes, browse extracted files, and review warnings/findings). Nothing is uploaded to a third-party server.
        </p>

        {authNotice && (
          <div className="mt-4 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200">
            {authNotice}
          </div>
        )}

        <div className="mt-6 flex justify-center">
          <button
            type="button"
            disabled={isLoggingIn}
            onClick={() => void handleLogin()}
            className="inline-flex items-center gap-3 rounded-md border border-slate-300 bg-white px-5 py-2.5 text-sm font-medium text-slate-800 shadow-xs transition-colors hover:bg-slate-50 disabled:opacity-60 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">
              <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z" />
              <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z" />
              <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z" />
              <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z" />
            </svg>
            <span>{isLoggingIn ? 'Signing in...' : 'Sign in with Google'}</span>
          </button>
        </div>
        <p className="mt-4 text-[11px] text-slate-400">
          Read-only permission (`drive.readonly`). Access token stays strictly in memory.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100">
            Google Drive SWI Evidence Archives
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Live read-only view for <span className="font-medium text-slate-900 dark:text-slate-100">{user?.email}</span>. Click <span className="font-semibold">Unpack &amp; Inspect</span> on any <span className="font-mono">.zip</span> archive to analyze its contents in-browser.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleSignOut()}
          className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
        >
          <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
          Sign out
        </button>
      </div>

      {/* Folder Input */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <label htmlFor="swi-drive-folder" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
          Google Drive Folder URL or ID
        </label>
        <div className="mt-1.5 flex flex-wrap gap-2">
          <input
            id="swi-drive-folder"
            type="text"
            value={folderInput}
            onChange={(e) => setFolderInput(e.target.value)}
            className="min-w-0 flex-1 rounded-md border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
          <button
            type="button"
            disabled={loadingFiles || !token}
            onClick={() => token && void fetchFiles(token, folderInput)}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-4 py-2 text-xs font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingFiles ? 'animate-spin' : ''}`} aria-hidden="true" />
            Load Folder
          </button>
        </div>
        {driveError && (
          <div className="mt-3 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-900 dark:border-red-900/60 dark:bg-red-950/30 dark:text-red-200">
            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            <span>{driveError}</span>
          </div>
        )}
      </section>

      {/* Real Files List */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
          <FolderOpen className="h-4 w-4 text-[#0F4C81] dark:text-sky-400" aria-hidden="true" />
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Files in Folder ({files.length})
          </h2>
        </div>

        {loadingFiles ? (
          <div className="space-y-2 p-5">
            <div className="h-9 animate-pulse rounded bg-slate-100 dark:bg-slate-800" />
            <div className="h-9 animate-pulse rounded bg-slate-100 dark:bg-slate-800" />
            <div className="h-9 animate-pulse rounded bg-slate-100 dark:bg-slate-800" />
          </div>
        ) : files.length === 0 ? (
          <div className="px-5 py-8 text-center text-xs text-slate-500">
            No files found in this folder (or your account does not have read permission for it).
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {files.map((file) => {
              const sizeKb = file.size ? (Number(file.size) / 1024).toFixed(1) : '—';
              const zip = isZipFile(file);
              return (
                <div key={file.id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 text-xs">
                  <div className="min-w-0">
                    <div className="truncate font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {file.name}
                    </div>
                    <div className="mt-0.5 text-slate-500 tabular-nums">
                      {sizeKb} KB · Modified {file.modifiedTime ? new Date(file.modifiedTime).toLocaleString() : '—'}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {zip && (
                      <button
                        type="button"
                        disabled={inspectingId === file.id}
                        onClick={() => void handleInspectZip(file)}
                        className="inline-flex items-center gap-1.5 rounded-md bg-[#0F4C81] px-3 py-1.5 font-semibold text-white hover:bg-[#0c3d68] disabled:opacity-50"
                      >
                        <FileArchive className="h-3.5 w-3.5" aria-hidden="true" />
                        {inspectingId === file.id ? 'Extracting...' : 'Unpack & Inspect'}
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Extracted Archive Inspection Panel */}
      {inspected && (
        <section className="space-y-4 rounded-lg border border-slate-200 bg-white p-5 text-xs dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
            <div>
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">{inspected.fileName}</h2>
              <div className="mt-1 font-mono text-[11px] text-slate-500 break-all">
                SHA-256: {inspected.archiveSha256}
              </div>
            </div>
            <button
              type="button"
              onClick={() =>
                triggerBlobDownload(
                  new Blob(
                    [
                      JSON.stringify(
                        {
                          ...inspected,
                          entries: inspected.entries.map(({ path, sizeBytes, extension }) => ({
                            path,
                            sizeBytes,
                            extension,
                          })),
                        },
                        null,
                        2,
                      ),
                    ],
                    { type: 'application/json' },
                  ),
                  `${inspected.fileName}-inspection-summary.json`,
                )
              }
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export Summary JSON
            </button>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950">
              <div className="font-semibold text-slate-900 dark:text-slate-100">Key Findings &amp; Highlights</div>
              <ul className="mt-2 space-y-1 text-slate-700 dark:text-slate-300">
                {inspected.keyHighlights.map((h, i) => (
                  <li key={i}>• {h}</li>
                ))}
              </ul>
              {inspected.statusMentions.length > 0 && (
                <>
                  <div className="mt-3 font-semibold text-slate-900 dark:text-slate-100">Notable Status Lines</div>
                  <div className="mt-1 max-h-36 space-y-1 overflow-y-auto font-mono text-[10px] text-slate-600 dark:text-slate-400">
                    {inspected.statusMentions.map((s, i) => (
                      <div key={i} className="break-words">{s}</div>
                    ))}
                  </div>
                </>
              )}
            </div>

            <div className="rounded-md border border-amber-200 bg-amber-50/50 p-3.5 dark:border-amber-900/60 dark:bg-amber-950/20">
              <div className="font-semibold text-amber-900 dark:text-amber-200">
                Errors, Warnings, Refusals &amp; Missing Mentions ({inspected.errorWarningsFound.length})
              </div>
              {inspected.errorWarningsFound.length === 0 ? (
                <p className="mt-2 text-slate-600 dark:text-slate-400">No error/fail/refuse keywords detected in readable text files.</p>
              ) : (
                <div className="mt-2 max-h-48 space-y-1 overflow-y-auto font-mono text-[10px] text-amber-950 dark:text-amber-100">
                  {inspected.errorWarningsFound.map((w, i) => (
                    <div key={i} className="break-words">{w}</div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-3">
            <div className="max-h-96 overflow-y-auto rounded-md border border-slate-200 divide-y divide-slate-200 dark:border-slate-800 dark:divide-slate-800">
              {inspected.entries.map((entry) => (
                <button
                  key={entry.path}
                  type="button"
                  onClick={() => setSelectedEntry(entry)}
                  className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors ${
                    selectedEntry?.path === entry.path
                      ? 'bg-[#0F4C81] text-white'
                      : 'hover:bg-slate-50 dark:hover:bg-slate-800/70'
                  }`}
                >
                  <span className="truncate font-mono text-[11px]">{entry.path}</span>
                  <span className="shrink-0 font-mono text-[10px] opacity-80 tabular-nums">
                    {(entry.sizeBytes / 1024).toFixed(1)} KB
                  </span>
                </button>
              ))}
            </div>

            <div className="lg:col-span-2 rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
              {selectedEntry ? (
                <>
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2 dark:border-slate-800">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 break-all">
                      {selectedEntry.path}
                    </span>
                    <span className="font-mono text-[10px] text-slate-500">
                      {(selectedEntry.sizeBytes / 1024).toFixed(1)} KB
                      {selectedEntry.truncated ? ' (preview truncated)' : ''}
                    </span>
                  </div>
                  {selectedEntry.isTextReadable && selectedEntry.textContent !== undefined ? (
                    <pre className="max-h-80 overflow-auto font-mono text-[11px] leading-relaxed text-slate-800 whitespace-pre-wrap break-words dark:text-slate-200">
                      {selectedEntry.textContent}
                    </pre>
                  ) : (
                    <p className="py-6 text-center text-slate-500">Binary or oversized file—metadata only shown in preview.</p>
                  )}
                </>
              ) : (
                <p className="py-6 text-center text-slate-500">Select an extracted file on the left to inspect it.</p>
              )}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
