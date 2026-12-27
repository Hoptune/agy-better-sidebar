/**
 * Better Sidebar for Antigravity — 独立无边框窗口与本地回环 HTTP 服务模块
 *
 * 零外部依赖（不引入 sidecar_sdk），用于在 Antigravity 侧边栏之外以独立 Chrome/Chromium
 * `--app` 无边框窗口运行 Better Sidebar 前端与全部 /api/* 路由。
 */
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync } from 'node:fs';
import http from 'node:http';
import { homedir, tmpdir } from 'node:os';
import { basename, join } from 'node:path';

/**
 * 与 sidecar_sdk 的 Response 兼容的轻量响应容器，便于路由在 SidecarApp 与
 * Node http.createServer 之间共用。
 */
export class RouteResponse {
  constructor(body, { status = 200, contentType = 'text/plain; charset=utf-8', headers = {} } = {}) {
    this.body = body;
    this.status = status;
    this.contentType = contentType;
    this.headers = headers;
  }
}

/**
 * 常量时间字符串比较，避免时序侧信道。
 */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * 解析 HTTP Cookie 请求头为键值对象。
 */
function parseCookies(cookieHeader) {
  const cookies = {};
  if (typeof cookieHeader !== 'string' || !cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      try {
        cookies[key] = decodeURIComponent(val);
      } catch {
        cookies[key] = val;
      }
    }
  }
  return cookies;
}

/**
 * 校验 Host 请求头是否严格匹配 `127.0.0.1:<port>` 或 `localhost:<port>`。
 */
function isValidHostHeader(hostHeader, port) {
  if (typeof hostHeader !== 'string' || !hostHeader) return false;
  const lower = hostHeader.trim().toLowerCase();
  return lower === `127.0.0.1:${port}` || lower === `localhost:${port}`;
}

/**
 * 校验 Origin 请求头（若存在）是否严格匹配本地回环服务自身来源。
 */
function isValidOriginHeader(originHeader, port) {
  if (originHeader === undefined || originHeader === null || originHeader === '') return true;
  if (typeof originHeader !== 'string') return false;
  const lower = originHeader.trim().toLowerCase();
  return lower === `http://127.0.0.1:${port}` || lower === `http://localhost:${port}`;
}

/**
 * 校验并清洗 `/__bs_auth?next=...` 跳转路径，防止开放重定向或响应头注入。
 */
function sanitizeNextPath(rawNext) {
  if (typeof rawNext !== 'string' || !rawNext) return '/?standalone=1';
  if (!rawNext.startsWith('/') || rawNext.startsWith('//')) return '/?standalone=1';
  if (/[\r\n]/.test(rawNext)) return '/?standalone=1';
  return rawNext;
}

/**
 * 查找本机可用的 Chrome/Chromium 系列浏览器可执行文件。
 */
export function findChromiumBrowser({
  platform = process.platform,
  env = process.env,
  existsSyncFn = existsSync,
  homedirFn = homedir,
  execFileSyncFn = execFileSync,
} = {}) {
  const customBrowser = env.BETTER_SIDEBAR_BROWSER;
  if (customBrowser && typeof customBrowser === 'string' && existsSyncFn(customBrowser)) {
    return { name: basename(customBrowser), path: customBrowser };
  }

  if (platform === 'darwin') {
    const roots = ['/Applications', join(homedirFn(), 'Applications')];
    const candidates = [
      { name: 'Google Chrome', rel: 'Google Chrome.app/Contents/MacOS/Google Chrome' },
      { name: 'Google Chrome Canary', rel: 'Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary' },
      { name: 'Chromium', rel: 'Chromium.app/Contents/MacOS/Chromium' },
      { name: 'Brave Browser', rel: 'Brave Browser.app/Contents/MacOS/Brave Browser' },
      { name: 'Microsoft Edge', rel: 'Microsoft Edge.app/Contents/MacOS/Microsoft Edge' },
    ];
    for (const root of roots) {
      for (const c of candidates) {
        const full = join(root, c.rel);
        if (existsSyncFn(full)) {
          return { name: c.name, path: full };
        }
      }
    }
    return null;
  }

  if (platform === 'linux') {
    const bins = [
      { name: 'Google Chrome', bin: 'google-chrome' },
      { name: 'Google Chrome', bin: 'google-chrome-stable' },
      { name: 'Chromium', bin: 'chromium' },
      { name: 'Chromium', bin: 'chromium-browser' },
      { name: 'Brave Browser', bin: 'brave-browser' },
      { name: 'Microsoft Edge', bin: 'microsoft-edge' },
    ];
    for (const c of bins) {
      try {
        const out = execFileSyncFn('which', [c.bin], { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'ignore'] });
        const found = String(out || '').trim().split('\n')[0];
        if (found && existsSyncFn(found)) {
          return { name: c.name, path: found };
        }
      } catch {
        // 忽略未安装的候选浏览器
      }
    }
    return null;
  }

  if (platform === 'win32') {
    const roots = [env.PROGRAMFILES, env['PROGRAMFILES(X86)'], env.LOCALAPPDATA].filter(Boolean);
    const candidates = [
      { name: 'Google Chrome', rel: join('Google', 'Chrome', 'Application', 'chrome.exe') },
      { name: 'Microsoft Edge', rel: join('Microsoft', 'Edge', 'Application', 'msedge.exe') },
      { name: 'Brave Browser', rel: join('BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe') },
      { name: 'Chromium', rel: join('Chromium', 'Application', 'chromium.exe') },
    ];
    for (const root of roots) {
      for (const c of candidates) {
        const full = join(root, c.rel);
        if (existsSyncFn(full)) {
          return { name: c.name, path: full };
        }
      }
    }
    return null;
  }

  return null;
}

/**
 * 获取独立的 Chrome user-data-dir，用于持久化独立窗口尺寸、位置与前端 localStorage。
 */
export function getChromeProfileDir({
  homedirFn = homedir,
  tmpdirFn = tmpdir,
  mkdirSyncFn = mkdirSync,
} = {}) {
  const primary = join(homedirFn(), '.cache', 'agy-better-sidebar', 'chrome-profile');
  try {
    mkdirSyncFn(primary, { recursive: true });
    return primary;
  } catch {
    const fallback = join(tmpdirFn(), 'agy-better-sidebar-chrome-profile');
    try {
      mkdirSyncFn(fallback, { recursive: true });
    } catch {
      // 若仍失败则返回路径交由 Chrome 自行处理
    }
    return fallback;
  }
}

/**
 * 构建 Chrome/Chromium 无边框 `--app` 窗口启动参数。
 */
export function buildChromiumAppArgs(url, { profileDir, width = 1280, height = 860 } = {}) {
  return [
    `--app=${url}`,
    ...(profileDir ? [`--user-data-dir=${profileDir}`] : []),
    '--no-first-run',
    '--no-default-browser-check',
    `--window-size=${width},${height}`,
  ];
}

/**
 * 以独立无边框 Chrome/Chromium App 窗口打开指定 URL；未检测到 Chromium 系浏览器时回退到系统默认浏览器。
 */
export function launchFramelessWindow(url, opts = {}) {
  const browser = findChromiumBrowser(opts);
  const platform = opts.platform || process.platform;
  const spawnFn = opts.spawnFn || spawn;

  if (browser) {
    const profileDir = getChromeProfileDir(opts);
    const args = buildChromiumAppArgs(url, {
      profileDir,
      width: opts.width,
      height: opts.height,
    });
    const child = spawnFn(browser.path, args, { detached: true, stdio: 'ignore' });
    child.unref?.();
    return { ok: true, mode: 'app-window', browser: browser.name, url };
  }

  let cmd;
  let args;
  if (platform === 'darwin') {
    cmd = 'open';
    args = [url];
  } else if (platform === 'win32') {
    cmd = 'cmd';
    args = ['/c', 'start', '', url];
  } else {
    cmd = 'xdg-open';
    args = [url];
  }
  const child = spawnFn(cmd, args, { detached: true, stdio: 'ignore' });
  child.unref?.();
  return { ok: true, mode: 'browser-fallback', browser: 'default', url };
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    let finished = false;
    req.on('data', (chunk) => {
      if (finished) return;
      total += chunk.length;
      if (total > maxBytes) {
        finished = true;
        const err = new Error('Payload too large');
        err.status = 413;
        req.resume();
        rejectPromise(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (finished) return;
      finished = true;
      resolvePromise(Buffer.concat(chunks).toString('utf-8'));
    });
    req.on('error', (err) => {
      if (finished) return;
      finished = true;
      rejectPromise(err);
    });
  });
}

function writeJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function listenOnLoopback(server, port) {
  return new Promise((resolvePromise, rejectPromise) => {
    const onError = (err) => {
      server.removeListener('listening', onListening);
      rejectPromise(err);
    };
    const onListening = () => {
      server.removeListener('error', onError);
      resolvePromise(server.address());
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, '127.0.0.1');
  });
}

/**
 * 创建仅绑定 `127.0.0.1` 的令牌认证本地 HTTP 服务，复用与 SidecarApp 相同的路由表。
 */
export async function createStandaloneServer({
  routes,
  token,
  preferredPort = 47921,
  maxBodyBytes = 10 * 1024 * 1024,
} = {}) {
  const sessionToken = token || randomBytes(32).toString('hex');
  const routeMap = routes instanceof Map ? routes : new Map();
  let actualPort = preferredPort;

  const server = http.createServer(async (req, res) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
      const pathname = parsedUrl.pathname;

      if (!isValidHostHeader(req.headers.host, actualPort)) {
        writeJson(res, 403, { error: 'Forbidden host' });
        return;
      }

      // 令牌换取 HttpOnly SameSite=Strict 会话 Cookie
      if (method === 'GET' && pathname === '/__bs_auth') {
        const providedToken = parsedUrl.searchParams.get('token') || '';
        if (!safeEqual(providedToken, sessionToken)) {
          writeJson(res, 403, { error: 'Invalid session token' });
          return;
        }
        const nextPath = sanitizeNextPath(parsedUrl.searchParams.get('next'));
        res.writeHead(302, {
          Location: nextPath,
          'Set-Cookie': `bs_session=${sessionToken}; HttpOnly; SameSite=Strict; Path=/`,
          'Cache-Control': 'no-store',
        });
        res.end();
        return;
      }

      // 其余所有路由均要求有效 Cookie 或 Bearer 令牌
      const cookies = parseCookies(req.headers.cookie);
      const cookieToken = cookies.bs_session || '';
      const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
      const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      if (!safeEqual(cookieToken, sessionToken) && !safeEqual(bearerToken, sessionToken)) {
        const accept = typeof req.headers.accept === 'string' ? req.headers.accept : '';
        if (method === 'GET' && pathname === '/' && accept.includes('text/html')) {
          res.writeHead(401, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
          });
          res.end(
            '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>Better Sidebar</title></head>' +
              '<body style="font-family:system-ui,sans-serif;padding:40px;line-height:1.6;">' +
              '<h2>会话已过期或未授权</h2>' +
              '<p>请回到 Antigravity 的 Better Sidebar 侧边栏，重新点击顶部「独立窗口打开」按钮。</p>' +
              '</body></html>'
          );
          return;
        }
        writeJson(res, 401, { error: 'Unauthorized' });
        return;
      }

      // 写操作额外校验 Origin 与 Sec-Fetch-Site 防御 CSRF
      if (method !== 'GET' && method !== 'HEAD') {
        if (!isValidOriginHeader(req.headers.origin, actualPort)) {
          writeJson(res, 403, { error: 'Forbidden origin' });
          return;
        }
        const fetchSite = req.headers['sec-fetch-site'];
        if (typeof fetchSite === 'string' && fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
          writeJson(res, 403, { error: 'Forbidden cross-site request' });
          return;
        }
      }

      // 独立窗口无需 Antigravity preload 脚本，提供空桩避免 404
      if (method === 'GET' && pathname === '/preload.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-cache',
        });
        res.end('/* Better Sidebar standalone mode */\n');
        return;
      }

      const entry = routeMap.get(`${method} ${pathname}`);
      if (!entry) {
        writeJson(res, 404, { error: 'Not found' });
        return;
      }

      let data = {};
      if (method === 'GET' || method === 'HEAD') {
        data = Object.fromEntries(parsedUrl.searchParams.entries());
      } else {
        let rawBody = '';
        try {
          rawBody = await readRequestBody(req, maxBodyBytes);
        } catch (err) {
          const status = err.status || 400;
          writeJson(
            res,
            status,
            { error: err.message || 'Failed to read body' },
            status === 413 ? { Connection: 'close' } : {}
          );
          return;
        }
        if (rawBody.trim()) {
          try {
            data = JSON.parse(rawBody);
          } catch {
            writeJson(res, 400, { error: 'Invalid JSON body' });
            return;
          }
        }
      }

      const result = await entry.handler(data);
      if (result instanceof RouteResponse) {
        res.writeHead(result.status || 200, {
          'Content-Type': result.contentType || 'application/octet-stream',
          ...result.headers,
        });
        res.end(result.body);
        return;
      }

      if (entry.isPage && typeof result === 'string') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache',
        });
        res.end(result);
        return;
      }

      if (typeof result === 'string') {
        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
        });
        res.end(result);
        return;
      }

      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
      });
      res.end(JSON.stringify(result ?? {}));
    } catch (err) {
      if (!res.headersSent) {
        writeJson(res, 500, { error: err?.message || 'Internal server error' });
      } else {
        res.end();
      }
    }
  });

  let addr;
  try {
    addr = await listenOnLoopback(server, preferredPort);
  } catch (err) {
    if (preferredPort !== 0 && err?.code === 'EADDRINUSE') {
      addr = await listenOnLoopback(server, 0);
    } else {
      throw err;
    }
  }

  actualPort = typeof addr === 'object' && addr ? addr.port : preferredPort;
  const baseUrl = `http://127.0.0.1:${actualPort}`;

  return {
    server,
    port: actualPort,
    token: sessionToken,
    baseUrl,
    buildAuthUrl(nextPath = '/?standalone=1') {
      const qs = new URLSearchParams({
        token: sessionToken,
        next: sanitizeNextPath(nextPath),
      });
      return `${baseUrl}/__bs_auth?${qs.toString()}`;
    },
    close() {
      return new Promise((resolvePromise) => {
        server.close(() => resolvePromise());
      });
    },
  };
}
