import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const UPLOADS_DIR = path.resolve(DATA_DIR, 'uploads');
const AUTH_FILE = path.resolve(DATA_DIR, 'admin-auth.json');

const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB
const TOKEN_TTL_MS = 1000 * 60 * 60 * 8; // 8 hours
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

interface StoredAuthRecord {
  salt: string;
  hash: string;
  updatedAt: string;
}

fs.mkdirSync(UPLOADS_DIR, { recursive: true });

function readStoredAuth(): StoredAuthRecord | null {
  try {
    if (!fs.existsSync(AUTH_FILE)) return null;
    const raw = fs.readFileSync(AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredAuthRecord>;
    if (typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
      return {
        salt: parsed.salt,
        hash: parsed.hash,
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
      };
    }
    return null;
  } catch {
    return null;
  }
}

function writeStoredAuth(password: string): StoredAuthRecord {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  const record: StoredAuthRecord = {
    salt,
    hash: derived,
    updatedAt: new Date().toISOString(),
  };
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(AUTH_FILE, JSON.stringify(record, null, 2), { mode: 0o600 });
  return record;
}

function timingSafeMatchString(input: string, expected: string): boolean {
  const a = crypto.createHash('sha256').update(input).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

function verifyPasswordAgainstHash(password: string, record: StoredAuthRecord): boolean {
  const derived = crypto.scryptSync(password, record.salt, 64);
  const storedBuf = Buffer.from(record.hash, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

function verifyAdminPassword(candidate: string): { valid: boolean; source: 'env' | 'stored' | 'none' } {
  const envPass = process.env.ADMIN_PASSWORD?.trim();
  if (envPass) {
    return { valid: timingSafeMatchString(candidate, envPass), source: 'env' };
  }
  const stored = readStoredAuth();
  if (!stored) {
    return { valid: false, source: 'none' };
  }
  return { valid: verifyPasswordAgainstHash(candidate, stored), source: 'stored' };
}

function createSessionToken(): { token: string; expiresAt: number } {
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  const payload = Buffer.from(
    JSON.stringify({ role: 'admin', exp: expiresAt, nonce: crypto.randomBytes(12).toString('hex') })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return { token: `${payload}.${sig}`, expiresAt };
}

function verifySessionToken(token: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  if (!payload || !sig) return false;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return false;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as {
      role?: string;
      exp?: number;
    };
    return parsed.role === 'admin' && typeof parsed.exp === 'number' && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

function requireAdminSession(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Admin authentication required.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  if (!verifySessionToken(token)) {
    res.status(401).json({ error: 'Session expired or invalid. Please log in again.' });
    return;
  }
  next();
}

function detectImageFormat(buffer: Buffer): 'webp' | 'png' | null {
  if (buffer.length < 12) return null;
  // PNG magic bytes: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'png';
  }
  // WebP magic bytes: RIFF....WEBP
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }
  return null;
}

// Simple in-memory rate limit for login attempts
const loginAttempts = new Map<string, { count: number; resetAt: number }>();

function checkLoginRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    loginAttempts.set(ip, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  if (entry.count >= 12) {
    return false;
  }
  entry.count += 1;
  return true;
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  // Admin auth status
  app.get('/api/admin/status', (_req, res) => {
    const envConfigured = Boolean(process.env.ADMIN_PASSWORD?.trim());
    const stored = readStoredAuth();
    res.json({
      configured: envConfigured || Boolean(stored),
      envOverride: envConfigured,
      updatedAt: stored?.updatedAt ?? null,
    });
  });

  // First-run one-time admin password claim (locked once set or when ADMIN_PASSWORD env var exists)
  app.post('/api/admin/setup', (req, res) => {
    const envConfigured = Boolean(process.env.ADMIN_PASSWORD?.trim());
    if (envConfigured || readStoredAuth()) {
      res.status(409).json({ error: 'Admin password is already configured.' });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (password.length < 4 || password.length > 128) {
      res.status(400).json({ error: 'Password must be between 4 and 128 characters.' });
      return;
    }
    writeStoredAuth(password);
    const { token, expiresAt } = createSessionToken();
    res.status(201).json({ token, expiresAt, message: 'Admin password configured.' });
  });

  // Password-only admin login
  app.post('/api/admin/login', (req, res) => {
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    if (!checkLoginRateLimit(ip)) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a minute and try again.' });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    if (!password) {
      res.status(400).json({ error: 'Please enter your admin password.' });
      return;
    }
    const check = verifyAdminPassword(password);
    if (check.source === 'none') {
      res.status(409).json({ error: 'No admin password is set yet. Please set one first.', needsSetup: true });
      return;
    }
    if (!check.valid) {
      res.status(401).json({ error: 'Incorrect password. Please try again.' });
      return;
    }
    const { token, expiresAt } = createSessionToken();
    res.json({ token, expiresAt, envOverride: check.source === 'env' });
  });

  // Verify existing in-memory session token
  app.get('/api/admin/verify', requireAdminSession, (_req, res) => {
    const envOverride = Boolean(process.env.ADMIN_PASSWORD?.trim());
    res.json({ valid: true, envOverride });
  });

  // Change admin password
  app.post('/api/admin/change-password', requireAdminSession, (req, res) => {
    const envConfigured = Boolean(process.env.ADMIN_PASSWORD?.trim());
    if (envConfigured) {
      res.status(400).json({
        error: 'ADMIN_PASSWORD is set in server environment secrets. Update it in Settings -> Secrets.',
      });
      return;
    }
    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
    if (!currentPassword || !newPassword) {
      res.status(400).json({ error: 'Both current and new passwords are required.' });
      return;
    }
    if (newPassword.length < 4 || newPassword.length > 128) {
      res.status(400).json({ error: 'New password must be between 4 and 128 characters.' });
      return;
    }
    const check = verifyAdminPassword(currentPassword);
    if (!check.valid) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }
    writeStoredAuth(newPassword);
    const { token, expiresAt } = createSessionToken();
    res.json({ token, expiresAt, message: 'Admin password updated securely.' });
  });

  // Upload validated raw binary WebP or PNG sticker image (admin session required)
  app.post(
    '/api/admin/upload',
    requireAdminSession,
    express.raw({ type: ['image/webp', 'image/png', 'application/octet-stream'], limit: MAX_UPLOAD_BYTES }),
    (req, res) => {
      const buffer = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
      if (buffer.length === 0) {
        res.status(400).json({ error: 'No image data received.' });
        return;
      }
      if (buffer.length > MAX_UPLOAD_BYTES) {
        res.status(413).json({ error: 'File exceeds maximum allowed size of 5 MB.' });
        return;
      }
      const detectedFormat = detectImageFormat(buffer);
      if (!detectedFormat) {
        res.status(400).json({ error: 'Invalid file format. Only genuine WebP and PNG files are allowed.' });
        return;
      }
      const fileName = `${crypto.randomUUID()}.${detectedFormat}`;
      const targetPath = path.resolve(UPLOADS_DIR, fileName);
      if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
        res.status(400).json({ error: 'Invalid upload path.' });
        return;
      }
      fs.writeFileSync(targetPath, buffer);
      res.status(201).json({
        url: `/api/uploads/${fileName}`,
        storagePath: `local:${fileName}`,
        format: detectedFormat,
        fileSizeBytes: buffer.length,
      });
    }
  );

  // Delete an uploaded local sticker file (admin session required)
  app.delete('/api/admin/upload/:fileName', requireAdminSession, (req, res) => {
    const fileName = path.basename(req.params.fileName || '');
    if (!/^[a-f0-9-]+\.(webp|png)$/i.test(fileName)) {
      res.status(400).json({ error: 'Invalid filename.' });
      return;
    }
    const targetPath = path.resolve(UPLOADS_DIR, fileName);
    if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
      res.status(400).json({ error: 'Invalid path.' });
      return;
    }
    if (fs.existsSync(targetPath)) {
      fs.unlinkSync(targetPath);
    }
    res.json({ deleted: true });
  });

  // Serve validated uploaded WebP/PNG files safely
  app.get('/api/uploads/:fileName', (req, res) => {
    const fileName = path.basename(req.params.fileName || '');
    if (!/^[a-f0-9-]+\.(webp|png)$/i.test(fileName)) {
      res.status(404).json({ error: 'Sticker file not found.' });
      return;
    }
    const targetPath = path.resolve(UPLOADS_DIR, fileName);
    if (!targetPath.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(targetPath)) {
      res.status(404).json({ error: 'Sticker file not found.' });
      return;
    }
    const ext = path.extname(fileName).toLowerCase();
    const mime = ext === '.png' ? 'image/png' : 'image/webp';
    res.setHeader('Content-Type', mime);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    if (req.query.download === '1') {
      const cleanName = typeof req.query.name === 'string'
        ? req.query.name.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 60)
        : path.basename(fileName, ext);
      res.setHeader('Content-Disposition', `attachment; filename="${cleanName}${ext}"`);
    }
    res.sendFile(targetPath);
  });

  if (!IS_PROD) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`WhatsApp Stickers Hub server running on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
