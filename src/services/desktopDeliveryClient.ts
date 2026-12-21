import { getAgentSessionToken, validateLoopbackAgentUrl, DEFAULT_AGENT_URL } from '@/src/services/deviceAgentClient';
import type { GeneratedReportBundle } from '@/src/engine/reportEngine';

export async function saveReportToWindowsDesktop(
  bundle: GeneratedReportBundle,
  rawAgentUrl = DEFAULT_AGENT_URL,
): Promise<{ ok: boolean; savedPath?: string; error?: string }> {
  const token = getAgentSessionToken();
  if (!token) {
    return {
      ok: false,
      error: 'No local Windows Device Agent is paired. Connect under Device Agent to write directly to Desktop/SWI-REPORTS/. Download the ZIP manually in the meantime.',
    };
  }

  const origin = validateLoopbackAgentUrl(rawAgentUrl);
  const qrBase64 = bundle.qrDataUrl.split(',')[1] ?? '';
  const pdfBase64 = btoa(
    Array.from(bundle.pdfBytes, (b) => String.fromCharCode(b)).join(''),
  );

  try {
    const res = await fetch(`${origin}/v1/reports/save-desktop`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({
        runId: bundle.runId,
        textFiles: bundle.textFiles,
        pdfBase64,
        qrBase64,
      }),
    });

    const data = (await res.json().catch(() => ({}))) as { ok?: boolean; savedPath?: string; error?: string };
    if (!res.ok || !data.ok) {
      return { ok: false, error: data.error || `Desktop delivery refused (HTTP ${res.status}).` };
    }
    return { ok: true, savedPath: data.savedPath };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to deliver report to Windows Desktop.',
    };
  }
}
