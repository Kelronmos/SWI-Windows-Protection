import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';

const firebaseConfigPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
const firebaseConfig = JSON.parse(fs.readFileSync(firebaseConfigPath, 'utf8')) as { apiKey: string };

const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

async function verifyAdminBearerToken(req: express.Request): Promise<{ ok: boolean; email?: string; error?: string; status?: number }> {
  const adminEmail = (process.env.SWI_ADMIN_EMAIL || '').trim().toLowerCase();
  if (!adminEmail) {
    return {
      ok: false,
      status: 403,
      error: 'SWI_ADMIN_EMAIL is not configured in server Secrets. Refusing privileged integration access.',
    };
  }

  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return { ok: false, status: 401, error: 'Missing Authorization Bearer token.' };
  }
  const idToken = authHeader.slice(7).trim();
  if (!idToken) {
    return { ok: false, status: 401, error: 'Empty bearer token.' };
  }

  try {
    const lookupUrl = `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(firebaseConfig.apiKey)}`;
    const res = await fetch(lookupUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ idToken }),
    });
    if (!res.ok) {
      return { ok: false, status: 401, error: 'Invalid or expired Firebase sign-in token.' };
    }
    const data = (await res.json()) as { users?: Array<{ email?: string; emailVerified?: boolean }> };
    const user = data.users?.[0];
    if (!user?.email || !user.emailVerified || user.email.toLowerCase() !== adminEmail) {
      return { ok: false, status: 403, error: 'Signed-in account does not match SWI_ADMIN_EMAIL.' };
    }
    return { ok: true, email: user.email };
  } catch {
    return { ok: false, status: 502, error: 'Unable to verify sign-in token right now.' };
  }
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '64kb' }));

  // Safe boolean-only status endpoint — NEVER returns any token value or secret prefix.
  app.get('/api/integrations/status', (_req, res) => {
    res.json({
      githubConfigured: Boolean(process.env.GITHUB_TOKEN?.trim()),
      hostingerConfigured: Boolean(process.env.HOSTINGER_API_TOKEN?.trim()),
      adminEmailConfigured: Boolean(process.env.SWI_ADMIN_EMAIL?.trim()),
      secretStorage: 'SERVER_SIDE_ENV',
      exposedToDeviceAgent: false,
      unapprovedDeployment: 'REFUSE',
      unapprovedGitPush: 'REFUSE',
    });
  });

  // Read-only GitHub repositories proxy (fixed upstream URL, admin-verified).
  app.get('/api/integrations/github/repos', async (req, res) => {
    const auth = await verifyAdminBearerToken(req);
    if (!auth.ok) {
      return res.status(auth.status ?? 401).json({ error: auth.error });
    }
    const token = process.env.GITHUB_TOKEN?.trim();
    if (!token) {
      return res.status(503).json({ status: 'NOT_CONFIGURED', error: 'GITHUB_TOKEN is not set in server Secrets.' });
    }
    try {
      const ghRes = await fetch('https://api.github.com/user/repos?per_page=10&sort=updated', {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/vnd.github+json',
          'User-Agent': 'SWI-Governance-Server/0.2',
        },
      });
      if (!ghRes.ok) {
        return res.status(ghRes.status).json({ error: `GitHub API returned HTTP ${ghRes.status}.` });
      }
      const repos = (await ghRes.json()) as Array<{
        id: number;
        full_name: string;
        private: boolean;
        updated_at: string;
        default_branch: string;
        html_url: string;
      }>;
      return res.json({
        source: 'GITHUB_API_READONLY',
        repos: repos.map((r) => ({
          id: r.id,
          fullName: r.full_name,
          isPrivate: r.private,
          updatedAt: r.updated_at,
          defaultBranch: r.default_branch,
          url: r.html_url,
        })),
      });
    } catch {
      return res.status(502).json({ error: 'Failed to reach GitHub API.' });
    }
  });

  // Read-only Hostinger websites proxy (fixed upstream URL, admin-verified).
  app.get('/api/integrations/hostinger/websites', async (req, res) => {
    const auth = await verifyAdminBearerToken(req);
    if (!auth.ok) {
      return res.status(auth.status ?? 401).json({ error: auth.error });
    }
    const token = process.env.HOSTINGER_API_TOKEN?.trim();
    if (!token) {
      return res.status(503).json({ status: 'NOT_CONFIGURED', error: 'HOSTINGER_API_TOKEN is not set in server Secrets.' });
    }
    try {
      const hRes = await fetch('https://developers.hostinger.com/api/hosting/v1/websites', {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
        },
      });
      if (!hRes.ok) {
        return res.status(hRes.status).json({ error: `Hostinger API returned HTTP ${hRes.status}.` });
      }
      const data = await hRes.json();
      return res.json({
        source: 'HOSTINGER_API_READONLY',
        data,
      });
    } catch {
      return res.status(502).json({ error: 'Failed to reach Hostinger API.' });
    }
  });

  if (!isProduction) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output missing.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SWI server running on http://localhost:${PORT}`);
  });
}

void startServer();
