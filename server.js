import http from "node:http";
import path from "node:path";
import { promises as fs, createReadStream, createWriteStream, existsSync } from "node:fs";

import { Store } from "./lib/store.js";
import { SessionStore, LoginLimiter, SESSION_COOKIE, csrfOk } from "./lib/auth.js";
import { hashPassword, verifyPassword, randomToken } from "./lib/crypto.js";
import { ROLES } from "./lib/defaults.js";
import {
  sanitizeContent,
  sanitizeLink,
  sanitizeUsername,
  cleanRole,
  validatePassword
} from "./lib/sanitize.js";

const PORT = Number(process.env.PORT || 8080);
function getStaticRoot() {
  const candidates = [
    path.resolve(import.meta.dirname, "frontend"),
    path.resolve(process.cwd(), "frontend"),
    path.resolve(import.meta.dirname, "..", "frontend"),
    path.resolve(process.cwd(), "backend", "frontend")
  ];
  for (const c of candidates) {
    if (existsSync(path.join(c, "index.html"))) return c;
  }
  return candidates[0];
}

function getDownloadsRoot() {
  const candidates = [
    path.resolve(import.meta.dirname, "downloads"),
    path.resolve(process.cwd(), "downloads"),
    path.resolve(import.meta.dirname, "..", "downloads"),
    path.resolve(process.cwd(), "backend", "downloads")
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return candidates[0];
}

const STATIC_ROOT = getStaticRoot();
const DOWNLOADS_ROOT = getDownloadsRoot();
const MAX_BODY = 256 * 1024;

const store = new Store();
const sessions = new SessionStore();
const limiter = new LoginLimiter(5, 15 * 60 * 1000);

/* ---------------------------------- helpers ---------------------------------- */

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".apk": "application/vnd.android.package-archive",
  ".map": "application/json; charset=utf-8"
};

const BLOCKED_SEGMENTS = new Set(["server.js", "lib", "data", ".git", "node_modules"]);

function isHttps(req) {
  return (
    (req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https" ||
    req.socket.encrypted === true
  );
}

function setSecurityHeaders(req, res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
      "img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
  );
  if (isHttps(req)) {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
}

function sendJson(res, status, data, headers = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    ...headers
  });
  res.end(body);
}

function sendText(res, status, text, headers = {}) {
  res.writeHead(status, {
    "Content-Type": "text/plain; charset=utf-8",
    "Content-Length": Buffer.byteLength(text),
    "Cache-Control": "no-cache",
    ...headers
  });
  res.end(text);
}

function sendNoContent(res) {
  res.writeHead(204, { "Cache-Control": "no-cache" });
  res.end();
}

function send404(res) {
  sendText(res, 404, "Not Found");
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i > -1) {
      try {
        out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
      }
    }
  }
  return out;
}

function setSessionCookie(res, token, req) {
  const secure = isHttps(req) || process.env.SECURE_COOKIE === "1" ? "; Secure" : "";
  const value =
    `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${7 * 24 * 60 * 60}` + secure;
  res.setHeader("Set-Cookie", value);
}

function clientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd) return fwd.split(",")[0].trim();
  return req.socket.remoteAddress || "0.0.0.0";
}

function originOk(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  const host = req.headers.host;
  try {
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}

function currentSession(req) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (!token) return null;
  return sessions.get(token);
}

async function readJsonBody(req) {
  const len = Number(req.headers["content-length"] || 0);
  if (len > MAX_BODY) return { status: 413, body: null };
  let raw = "";
  try {
    for await (const chunk of req) {
      raw += chunk;
      if (Buffer.byteLength(raw) > MAX_BODY) return { status: 413, body: null };
    }
  } catch {
    return { status: 400, body: null };
  }
  if (!raw) return { status: 400, body: null };
  try {
    return { status: 200, body: JSON.parse(raw) };
  } catch {
    return { status: 400, body: null };
  }
}

function rank(user) {
  return user && ROLES[user.role] ? ROLES[user.role] : 0;
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    active: user.active,
    createdAt: user.createdAt,
    lastLogin: user.lastLogin
  };
}

async function requireSession(req, res) {
  const session = currentSession(req);
  if (!session) {
    sendJson(res, 401, { error: "Not authenticated" });
    return null;
  }
  const users = await store.users();
  const user = users.find((u) => u.id === session.userId);
  if (!user || !user.active) {
    sessions.destroyByUser(session.userId);
    sendJson(res, 401, { error: "Not authenticated" });
    return null;
  }
  return { session, user };
}

function requireCsrf(req, res, session) {
  if (!csrfOk(session, req.headers["x-csrf-token"])) {
    sendJson(res, 403, { error: "Invalid or missing CSRF token" });
    return false;
  }
  return true;
}

/* ----------------------------------- static ----------------------------------- */

async function serveStatic(req, res, pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return sendText(res, 400, "Bad Request");
  }
  if (decoded.includes("\0")) return send404(res);

  // APK builds — served from backend/downloads (protected from path traversal).
  if (decoded === "/downloads" || decoded.startsWith("/downloads/") || decoded === "/download" || decoded.startsWith("/download/")) {
    const prefix = decoded.startsWith("/downloads") ? "/downloads" : "/download";
    const rel = decoded.slice(prefix.length).replace(/^\/+/, "");
    if (!rel) return send404(res);
    const target = path.resolve(DOWNLOADS_ROOT, rel);
    if (target !== DOWNLOADS_ROOT && !target.startsWith(DOWNLOADS_ROOT + path.sep)) {
      return send404(res);
    }
    return serveFile(res, target, req, true);
  }

  // Admin shell — served ONLY at /0301560/admin (history fallback for SPA routes).
  if (decoded === "/admin" || decoded.startsWith("/admin/")) return send404(res);
  if (decoded === "/0301560/admin" || decoded.startsWith("/0301560/admin")) {
    return serveFile(res, path.join(STATIC_ROOT, "admin", "index.html"), req);
  }

  const rel = decoded === "/" ? "/index.html" : decoded;
  const target = path.resolve(STATIC_ROOT, "." + rel);
  if (target !== STATIC_ROOT && !target.startsWith(STATIC_ROOT + path.sep)) {
    return send404(res);
  }
  const segs = rel.split("/").filter(Boolean);
  if (segs.some((s) => BLOCKED_SEGMENTS.has(s))) return send404(res);

  return serveFile(res, target, req);
}

async function serveFile(res, target, req, asDownload = false) {
  let stat;
  try {
    stat = await fs.stat(target);
  } catch {
    return send404(res);
  }
  if (!stat.isFile()) return send404(res);
  const ext = path.extname(target).toLowerCase();
  const type = MIME[ext] || "application/octet-stream";
  const isHtml = ext === ".html";
  const headers = {
    "Content-Type": type,
    "Cache-Control": isHtml ? "no-cache" : "public, max-age=3600",
    "Content-Length": stat.size
  };
  if (asDownload || ext === ".apk") {
    headers["Content-Disposition"] = `attachment; filename="${path.basename(target)}"`;
  }
  res.writeHead(200, headers);
  if (req.method === "HEAD") return res.end();
  createReadStream(target).pipe(res);
}

/* ---------------------------------- public API --------------------------------- */

async function handlePublicContent(res) {
  const content = await store.content();
  const links = await store.links();
  const active = links
    .filter((l) => l.active)
    .map((l) => ({
      id: l.id,
      platform: l.platform,
      version: l.version,
      url: l.url,
      note: l.note,
      primary: !!l.primary,
      count: l.count || 0
    }));
  const primary = active.find((l) => l.primary) || active[0] || null;
  const totalDownloads = active.reduce((sum, l) => sum + (l.count || 0), 0);
  sendJson(res, 200, { content, download: { primary, links: active, totalDownloads } });
}

/* ---------------------------- live download counts ---------------------------- */

const downloadListeners = new Set();
const trackHits = new Map();
const TRACK_WINDOW = 60 * 1000;
const TRACK_MAX = 30;

function trackAllowed(ip) {
  const now = Date.now();
  const rec = trackHits.get(ip);
  if (!rec || now > rec.reset) {
    trackHits.set(ip, { n: 1, reset: now + TRACK_WINDOW });
    return true;
  }
  rec.n += 1;
  return rec.n <= TRACK_MAX;
}

setInterval(() => {
  const now = Date.now();
  for (const [ip, rec] of trackHits) if (now > rec.reset) trackHits.delete(ip);
}, TRACK_WINDOW).unref?.();

function downloadSnapshot(links) {
  const active = links.filter((l) => l.active).map((l) => ({ id: l.id, platform: l.platform, count: l.count || 0 }));
  const total = active.reduce((sum, l) => sum + l.count, 0);
  return { links: active, total };
}

async function notifyDownloads() {
  const links = await store.links();
  const payload = JSON.stringify(downloadSnapshot(links));
  for (const fn of downloadListeners) fn(payload);
}

async function handleTrackDownload(req, res) {
  if (!trackAllowed(clientIp(req))) return sendJson(res, 429, { error: "Too many requests" });
  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, 400, { error: "Invalid request body" });
  if (!body || typeof body !== "object") return sendJson(res, 400, { error: "Invalid request body" });

  const links = await store.links();
  let target = null;
  if (typeof body.id === "string" && body.id) target = links.find((l) => l.id === body.id);
  if (!target && typeof body.url === "string" && body.url) {
    target = links.find((l) => l.active && l.url === body.url);
  }
  if (!target) return sendJson(res, 404, { error: "Download link not found" });

  target.count = (target.count || 0) + 1;
  await store.saveLinks(links);
  const snapshot = downloadSnapshot(links);
  const payload = JSON.stringify(snapshot);
  for (const fn of downloadListeners) fn(payload);
  sendJson(res, 200, { ok: true, ...snapshot });
}

function handleDownloadsStream(req, res) {
  res.writeHead(200, {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-store, no-cache",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no"
  });
  res.write(": connected\n\n");
  const send = () => {
    store
      .links()
      .then((links) => {
        res.write(`event: downloads\ndata: ${JSON.stringify(downloadSnapshot(links))}\n\n`);
      })
      .catch(() => {});
  };
  const listener = (payload) => {
    res.write(`event: downloads\ndata: ${payload}\n\n`);
  };
  downloadListeners.add(listener);
  const heartbeat = setInterval(() => res.write(": ping\n\n"), 25000);
  res.on("close", () => {
    downloadListeners.delete(listener);
    clearInterval(heartbeat);
  });
  send();
}

/* --------------------------------- admin auth --------------------------------- */

async function handleLogin(req, res) {
  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, status === 413 ? 413 : 400, { error: "Invalid request body" });
  const username = sanitizeUsername(body?.username);
  const password = String(body?.password ?? "");
  if (!username || !password) {
    return sendJson(res, 400, { error: "Username and password are required" });
  }

  const key = limiter.key(clientIp(req), username);
  const pre = limiter.status(key);
  if (!pre.allowed) {
    return sendJson(res, 429, {
      error: "Too many failed attempts. Try again later.",
      retryInMinutes: Math.ceil(pre.retryInMs / 60000)
    });
  }

  const users = await store.users();
  const user = users.find((u) => u.username === username);
  const ok =
    user && user.active && verifyPassword(password, user.salt, user.passwordHash);

  if (!ok) {
    limiter.recordFailure(key);
    const after = limiter.status(key);
    if (!after.allowed) {
      return sendJson(res, 429, {
        error: "Too many failed attempts. Try again later.",
        retryInMinutes: Math.ceil(after.retryInMs / 60000)
      });
    }
    return sendJson(res, 401, { error: "Invalid username or password" });
  }

  limiter.clear(key);
  user.lastLogin = new Date().toISOString();
  await store.saveUsers(users);

  const token = sessions.create(user.id);
  const session = sessions.get(token);
  setSessionCookie(res, token, req);
  sendJson(res, 200, {
    user: publicUser(user),
    csrf: session.csrf,
    canManageUsers: rank(user) >= 2
  });
}

async function handleMe(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  sendJson(res, 200, {
    user: publicUser(auth.user),
    csrf: auth.session.csrf,
    canManageUsers: rank(auth.user) >= 2
  });
}

function handleLogout(req, res) {
  const token = parseCookies(req)[SESSION_COOKIE];
  if (token) sessions.destroy(token);
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
  sendJson(res, 200, { ok: true });
}

async function handlePassword(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (!requireCsrf(req, res, auth.session)) return;

  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, status === 413 ? 413 : 400, { error: "Invalid request body" });
  const { current, password, confirm } = body || {};

  if (!verifyPassword(String(current ?? ""), auth.user.salt, auth.user.passwordHash)) {
    return sendJson(res, 400, { error: "Current password is incorrect" });
  }
  if (!validatePassword(password)) {
    return sendJson(res, 400, { error: "New password must be 8–128 characters" });
  }
  if (password !== confirm) {
    return sendJson(res, 400, { error: "Passwords do not match" });
  }

  const { salt, hash } = hashPassword(password);
  const users = await store.users();
  const me = users.find((u) => u.id === auth.user.id);
  if (!me) return sendJson(res, 401, { error: "Account not found" });
  me.salt = salt;
  me.passwordHash = hash;
  await store.saveUsers(users);
  sessions.destroyByUser(auth.user.id, auth.session.tokenHash);
  sendJson(res, 200, { ok: true });
}

/* --------------------------------- admin content ------------------------------- */

async function handleGetContent(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  sendJson(res, 200, { content: await store.content() });
}

async function handlePutContent(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (!requireCsrf(req, res, auth.session)) return;
  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, status === 413 ? 413 : 400, { error: "Invalid request body" });
  const clean = sanitizeContent(body?.content || body);
  await store.saveContent(clean);
  sendJson(res, 200, { ok: true, content: clean });
}

/* ---------------------------------- downloads --------------------------------- */

async function handleGetDownloads(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  sendJson(res, 200, { links: await store.links() });
}

async function handleCreateDownload(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (!requireCsrf(req, res, auth.session)) return;
  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, status === 413 ? 413 : 400, { error: "Invalid request body" });
  const clean = sanitizeLink(body);
  if (!clean) return sendJson(res, 400, { error: "Platform and a valid http(s) URL are required" });

  const links = await store.links();
  if (clean.primary) for (const l of links) l.primary = false;
  const link = { id: randomToken(8), ...clean };
  links.push(link);
  await store.saveLinks(links);
  notifyDownloads().catch(() => {});
  sendJson(res, 201, { link });
}

async function handleUpdateDownload(req, res, id) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (!requireCsrf(req, res, auth.session)) return;
  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, status === 413 ? 413 : 400, { error: "Invalid request body" });

  const links = await store.links();
  const idx = links.findIndex((l) => l.id === id);
  if (idx === -1) return sendJson(res, 404, { error: "Download link not found" });

  // Partial update: allow editing the count alone without resubmitting the URL.
  const hasCount = body && typeof body.count === "number" && Number.isFinite(body.count);
  const hasFields = body && (body.platform !== undefined || body.url !== undefined);
  if (hasCount && !hasFields) {
    links[idx].count = Math.max(0, Math.floor(body.count));
    await store.saveLinks(links);
    notifyDownloads().catch(() => {});
    return sendJson(res, 200, { link: links[idx] });
  }

  const clean = sanitizeLink(body);
  if (!clean) return sendJson(res, 400, { error: "Platform and a valid http(s) URL are required" });
  if (clean.primary) for (const l of links) l.primary = false;
  clean.count = hasCount ? Math.max(0, Math.floor(body.count)) : links[idx].count || 0;
  links[idx] = { ...links[idx], ...clean };
  await store.saveLinks(links);
  notifyDownloads().catch(() => {});
  sendJson(res, 200, { link: links[idx] });
}

async function handleDeleteDownload(req, res, id) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (!requireCsrf(req, res, auth.session)) return;
  const links = await store.links();
  const next = links.filter((l) => l.id !== id);
  if (next.length === links.length) return sendJson(res, 404, { error: "Download link not found" });
  await store.saveLinks(next);
  notifyDownloads().catch(() => {});
  sendJson(res, 200, { ok: true });
}

async function handleUploadApk(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (!requireCsrf(req, res, auth.session)) return;

  const rawName = req.headers["x-file-name"] || "strikeup-build.apk";
  let filename = path.basename(decodeURIComponent(String(rawName))).replace(/[^a-zA-Z0-9._-]/g, "_");
  if (!filename.toLowerCase().endsWith(".apk")) filename += ".apk";
  if (!filename || filename === ".apk") filename = `strikeup-v${Date.now()}.apk`;

  const targetPath = path.resolve(DOWNLOADS_ROOT, filename);
  if (targetPath !== DOWNLOADS_ROOT && !targetPath.startsWith(DOWNLOADS_ROOT + path.sep)) {
    return sendJson(res, 400, { error: "Invalid filename" });
  }

  const MAX_FILE_SIZE = 200 * 1024 * 1024; // 200MB max
  let uploadedSize = 0;

  try {
    await fs.mkdir(DOWNLOADS_ROOT, { recursive: true });
    const writeStream = createWriteStream(targetPath);
    let isAborted = false;

    req.on("data", (chunk) => {
      uploadedSize += chunk.length;
      if (uploadedSize > MAX_FILE_SIZE) {
        isAborted = true;
        req.destroy();
        writeStream.destroy();
        fs.unlink(targetPath).catch(() => {});
      }
    });

    req.pipe(writeStream);

    writeStream.on("finish", () => {
      if (isAborted) return sendJson(res, 413, { error: "File exceeds 200MB limit" });
      const publicUrl = `/download/${filename}`;
      sendJson(res, 200, {
        ok: true,
        url: publicUrl,
        filename,
        size: uploadedSize
      });
    });

    writeStream.on("error", (err) => {
      console.error("[upload-apk] write error:", err);
      sendJson(res, 500, { error: "Failed to save file" });
    });
  } catch (err) {
    console.error("[upload-apk] error:", err);
    sendJson(res, 500, { error: "Upload failed" });
  }
}

/* ----------------------------------- users ------------------------------------ */

async function handleListUsers(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (rank(auth.user) < 2) return sendJson(res, 403, { error: "Forbidden" });
  const users = (await store.users()).map(publicUser);
  sendJson(res, 200, { users });
}

async function handleCreateUser(req, res) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (rank(auth.user) < 2) return sendJson(res, 403, { error: "Forbidden" });
  if (!requireCsrf(req, res, auth.session)) return;
  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, status === 413 ? 413 : 400, { error: "Invalid request body" });

  const username = sanitizeUsername(body?.username);
  const password = String(body?.password ?? "");
  const role = cleanRole(body?.role, rank(auth.user) === 3);
  if (!username) return sendJson(res, 400, { error: "Username must be 3–64 letters, numbers, or . _ + @ -" });
  if (!validatePassword(password)) return sendJson(res, 400, { error: "Password must be 8–128 characters" });
  if (!role) return sendJson(res, 400, { error: "Invalid role" });
  if (role === "owner" && rank(auth.user) !== 3) return sendJson(res, 403, { error: "Only owners can grant the owner role" });

  const users = await store.users();
  if (users.some((u) => u.username === username)) {
    return sendJson(res, 409, { error: "Username already exists" });
  }

  const { salt, hash } = hashPassword(password);
  const now = new Date().toISOString();
  const user = {
    id: randomToken(8),
    username,
    role,
    active: true,
    salt,
    passwordHash: hash,
    createdAt: now,
    lastLogin: null
  };
  users.push(user);
  await store.saveUsers(users);
  sendJson(res, 201, { user: publicUser(user) });
}

async function handleUpdateUser(req, res, id) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (rank(auth.user) < 2) return sendJson(res, 403, { error: "Forbidden" });
  if (!requireCsrf(req, res, auth.session)) return;
  const { status, body } = await readJsonBody(req);
  if (status !== 200) return sendJson(res, status === 413 ? 413 : 400, { error: "Invalid request body" });

  const users = await store.users();
  const user = users.find((u) => u.id === id);
  if (!user) return sendJson(res, 404, { error: "User not found" });

  const actor = auth.user;
  const isSelf = user.id === actor.id;
  const actorRank = rank(actor);

  if (rank(user) === 3 && actorRank !== 3) {
    return sendJson(res, 403, { error: "Only owners can modify owner accounts" });
  }

  if (body.active !== undefined && typeof body.active === "boolean") {
    if (isSelf) return sendJson(res, 400, { error: "You cannot deactivate your own account" });
    if (body.active) {
      user.active = true;
    } else {
      if (rank(user) === 3 && users.filter((u) => u.role === "owner" && u.active).length <= 1) {
        return sendJson(res, 400, { error: "Cannot deactivate the last owner" });
      }
      user.active = false;
      sessions.destroyByUser(user.id);
    }
  }

  if (body.role !== undefined) {
    if (isSelf) return sendJson(res, 400, { error: "You cannot change your own role" });
    const role = cleanRole(body.role, actorRank === 3);
    if (!role) return sendJson(res, 400, { error: "Invalid role" });
    if (role === "owner" && actorRank !== 3) return sendJson(res, 403, { error: "Only owners can grant the owner role" });
    if (rank(user) === 3 && role !== "owner" && users.filter((u) => u.role === "owner").length <= 1) {
      return sendJson(res, 400, { error: "Cannot remove the last owner" });
    }
    user.role = role;
  }

  if (body.password !== undefined) {
    if (isSelf) return sendJson(res, 400, { error: "Change your own password in Settings" });
    if (!validatePassword(body.password)) return sendJson(res, 400, { error: "Password must be 8–128 characters" });
    const { salt, hash } = hashPassword(body.password);
    user.salt = salt;
    user.passwordHash = hash;
    sessions.destroyByUser(user.id);
  }

  await store.saveUsers(users);
  sendJson(res, 200, { user: publicUser(user) });
}

async function handleDeleteUser(req, res, id) {
  const auth = await requireSession(req, res);
  if (!auth) return;
  if (rank(auth.user) < 3) return sendJson(res, 403, { error: "Forbidden" });
  if (!requireCsrf(req, res, auth.session)) return;

  const users = await store.users();
  const idx = users.findIndex((u) => u.id === id);
  if (idx === -1) return sendJson(res, 404, { error: "User not found" });
  const user = users[idx];
  if (user.id === auth.user.id) return sendJson(res, 400, { error: "You cannot delete your own account" });
  if (user.role === "owner" && users.filter((u) => u.role === "owner").length <= 1) {
    return sendJson(res, 400, { error: "Cannot delete the last owner" });
  }
  sessions.destroyByUser(user.id);
  users.splice(idx, 1);
  await store.saveUsers(users);
  sendJson(res, 200, { ok: true });
}

/* --------------------------------- admin router -------------------------------- */

async function handleAdminApi(req, res, method, pathname) {
  switch (pathname) {
    case "/api/admin/login":
      if (method === "POST") return handleLogin(req, res);
      break;
    case "/api/admin/me":
      if (method === "GET") return handleMe(req, res);
      break;
    case "/api/admin/logout":
      if (method === "POST") return handleLogout(req, res);
      break;
    case "/api/admin/password":
      if (method === "PUT") return handlePassword(req, res);
      break;
    case "/api/admin/content":
      if (method === "GET") return handleGetContent(req, res);
      if (method === "PUT") return handlePutContent(req, res);
      break;
    case "/api/admin/downloads":
      if (method === "GET") return handleGetDownloads(req, res);
      if (method === "POST") return handleCreateDownload(req, res);
      break;
    case "/api/admin/upload-apk":
      if (method === "POST") return handleUploadApk(req, res);
      break;
    case "/api/admin/users":
      if (method === "GET") return handleListUsers(req, res);
      if (method === "POST") return handleCreateUser(req, res);
      break;
  }

  const match = pathname.match(/^\/api\/admin\/(downloads|users)\/([^/]+)$/);
  if (match) {
    const [, resource, id] = match;
    if (resource === "downloads") {
      if (method === "PUT") return handleUpdateDownload(req, res, id);
      if (method === "DELETE") return handleDeleteDownload(req, res, id);
    } else {
      if (method === "PUT") return handleUpdateUser(req, res, id);
      if (method === "DELETE") return handleDeleteUser(req, res, id);
    }
  }

  return sendJson(res, 404, { error: "Not found" });
}

/* ----------------------------------- connection & server ----------------------------------- */

let isConnected = false;
let connectPromise = null;

export async function ensureBackendConnected() {
  if (isConnected) return;
  if (!connectPromise) {
    connectPromise = (async () => {
      await store.ensureSeed();
      isConnected = true;
    })();
  }
  return connectPromise;
}

const server = http.createServer(async (req, res) => {
  await ensureBackendConnected();
  setSecurityHeaders(req, res);
  if (!originOk(req)) return sendJson(res, 403, { error: "Cross-origin request rejected" });

  let pathname;
  try {
    pathname = new URL(req.url, "http://localhost").pathname;
  } catch {
    return sendJson(res, 400, { error: "Bad request" });
  }

  try {
    if (req.method === "GET" && pathname === "/health") {
      return sendJson(res, 200, { ok: true });
    }
    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/favicon.ico") {
      return sendNoContent(res);
    }
    // Google Search Console site verification
    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/googledbc01363c0f9e1c3.html") {
      const body = "google-site-verification: googledbc01363c0f9e1c3.html";
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": Buffer.byteLength(body),
        "Cache-Control": "no-cache"
      });
      return res.end(req.method === "HEAD" ? "" : body);
    }
    // Sitemap
    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/sitemap.xml") {
      const BASE = "https://strikeuparena.vercel.app";
      const now = new Date().toISOString().split("T")[0];
      const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>${BASE}/</loc>
    <lastmod>${now}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>${BASE}/#how</loc>
    <lastmod>${now}</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.7</priority>
  </url>
  <url>
    <loc>${BASE}/#features</loc>
    <lastmod>${now}</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.7</priority>
  </url>
  <url>
    <loc>${BASE}/#ranks</loc>
    <lastmod>${now}</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.6</priority>
  </url>
  <url>
    <loc>${BASE}/#faq</loc>
    <lastmod>${now}</lastmod>
    <changefreq>monthly</changefreq>
    <priority>0.6</priority>
  </url>
  <url>
    <loc>${BASE}/#download</loc>
    <lastmod>${now}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.9</priority>
  </url>
</urlset>`;
      res.writeHead(200, {
        "Content-Type": "application/xml; charset=utf-8",
        "Content-Length": Buffer.byteLength(xml),
        "Cache-Control": "public, max-age=86400"
      });
      return res.end(req.method === "HEAD" ? "" : xml);
    }
    // Robots
    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/robots.txt") {
      const robots = `User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /0301560/\nSitemap: https://strikeuparena.vercel.app/sitemap.xml\n`;
      res.writeHead(200, {
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Length": Buffer.byteLength(robots),
        "Cache-Control": "public, max-age=86400"
      });
      return res.end(req.method === "HEAD" ? "" : robots);
    }
    if (pathname.startsWith("/api/")) {
      if (pathname === "/api/content") {
        if (req.method !== "GET") return sendJson(res, 405, { error: "Method Not Allowed" });
        return await handlePublicContent(res);
      }
      if (pathname === "/api/track-download") {
        if (req.method !== "POST") return sendJson(res, 405, { error: "Method Not Allowed" });
        return await handleTrackDownload(req, res);
      }
      if (pathname === "/api/stream/downloads") {
        if (req.method !== "GET") return sendJson(res, 405, { error: "Method Not Allowed" });
        return handleDownloadsStream(req, res);
      }
      return await handleAdminApi(req, res, req.method, pathname);
    }
    if (req.method === "GET" || req.method === "HEAD") {
      return await serveStatic(req, res, pathname);
    }
    return sendJson(res, 405, { error: "Method Not Allowed" });
  } catch (err) {
    console.error("[server] unhandled error:", err);
    if (!res.headersSent) sendJson(res, 500, { error: "Internal server error" });
  }
});

if (!process.env.VERCEL) {
  server.listen(PORT, () => {
    console.log(`Strike Up backend running → http://localhost:${PORT}`);
    console.log(`  Public site : http://localhost:${PORT}/`);
    console.log(`  Admin panel : http://localhost:${PORT}/0301560/admin`);
  });
}

export default server;
