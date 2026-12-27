/**
 * Better Sidebar 独立无边框窗口与本地回环 HTTP 服务单元测试/集成测试
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';

import {
  RouteResponse,
  buildChromiumAppArgs,
  createStandaloneServer,
  findChromiumBrowser,
} from './standalone.mjs';

function httpRequest({ port, method = 'GET', path = '/', headers = {}, body = null }) {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolvePromise({
            status: res.statusCode,
            headers: res.headers,
            bodyBuffer: Buffer.concat(chunks),
            body: Buffer.concat(chunks).toString('utf-8'),
          });
        });
      }
    );
    req.on('error', rejectPromise);
    if (body !== null) {
      req.write(body);
    }
    req.end();
  });
}

describe('findChromiumBrowser 与启动参数构建', () => {
  it('1. 优先使用 BETTER_SIDEBAR_BROWSER 环境变量', () => {
    const found = findChromiumBrowser({
      platform: 'darwin',
      env: { BETTER_SIDEBAR_BROWSER: '/custom/bin/chromium-custom' },
      existsSyncFn: (p) => p === '/custom/bin/chromium-custom',
      homedirFn: () => '/Users/tester',
    });
    assert.deepEqual(found, {
      name: 'chromium-custom',
      path: '/custom/bin/chromium-custom',
    });
  });

  it('2. macOS 下按优先级检测 Google Chrome 与 Microsoft Edge，均不存在时返回 null', () => {
    const chromePath = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
    const edgePath = '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge';

    const foundChrome = findChromiumBrowser({
      platform: 'darwin',
      env: {},
      existsSyncFn: (p) => p === chromePath || p === edgePath,
      homedirFn: () => '/Users/tester',
    });
    assert.deepEqual(foundChrome, { name: 'Google Chrome', path: chromePath });

    const foundEdge = findChromiumBrowser({
      platform: 'darwin',
      env: {},
      existsSyncFn: (p) => p === edgePath,
      homedirFn: () => '/Users/tester',
    });
    assert.deepEqual(foundEdge, { name: 'Microsoft Edge', path: edgePath });

    const foundNone = findChromiumBrowser({
      platform: 'darwin',
      env: {},
      existsSyncFn: () => false,
      homedirFn: () => '/Users/tester',
    });
    assert.equal(foundNone, null);
  });

  it('3. buildChromiumAppArgs 生成完整的无边框 --app 启动参数', () => {
    const args = buildChromiumAppArgs('http://127.0.0.1:47921/__bs_auth?token=abc', {
      profileDir: '/tmp/bs-profile',
      width: 1400,
      height: 900,
    });
    assert.deepEqual(args, [
      '--app=http://127.0.0.1:47921/__bs_auth?token=abc',
      '--user-data-dir=/tmp/bs-profile',
      '--no-first-run',
      '--no-default-browser-check',
      '--window-size=1400,900',
    ]);
  });
});

describe('createStandaloneServer 安全校验与路由分发', () => {
  function createSampleRoutes() {
    const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    return new Map([
      ['GET /', { isPage: true, handler: () => '<!DOCTYPE html><html><body>OK</body></html>' }],
      [
        'GET /styles.css',
        {
          isPage: false,
          handler: () => new RouteResponse('body{margin:0}', { contentType: 'text/css; charset=utf-8' }),
        },
      ],
      ['GET /api/ping', { isPage: false, handler: (data) => ({ ok: true, msg: data.msg || '' }) }],
      [
        'GET /api/bin',
        {
          isPage: false,
          handler: () => new RouteResponse(pngHeader, { contentType: 'image/png' }),
        },
      ],
      ['POST /api/echo', { isPage: false, handler: (data) => ({ echoed: data }) }],
    ]);
  }

  it('4. 校验 Host、未授权拦截、令牌交换 Cookie 与开放重定向清洗', async () => {
    const srv = await createStandaloneServer({
      routes: createSampleRoutes(),
      token: 'secret-token-123',
      preferredPort: 0,
      maxBodyBytes: 1024,
    });
    try {
      // 伪造 Host 头 -> 403
      const badHost = await httpRequest({
        port: srv.port,
        path: '/api/ping',
        headers: { Host: 'evil.example:80' },
      });
      assert.equal(badHost.status, 403);

      // 未认证访问 API 与 HTML 首页 -> 401
      const unauthApi = await httpRequest({ port: srv.port, path: '/api/ping' });
      assert.equal(unauthApi.status, 401);

      const unauthHtml = await httpRequest({
        port: srv.port,
        path: '/',
        headers: { Accept: 'text/html' },
      });
      assert.equal(unauthHtml.status, 401);
      assert.ok(unauthHtml.body.includes('会话已过期'));

      // 错误 token -> 403
      const badToken = await httpRequest({ port: srv.port, path: '/__bs_auth?token=wrong' });
      assert.equal(badToken.status, 403);

      // 合法 token 交换 Cookie -> 302 + HttpOnly; SameSite=Strict
      const authRes = await httpRequest({
        port: srv.port,
        path: '/__bs_auth?token=secret-token-123&next=/?standalone=1',
      });
      assert.equal(authRes.status, 302);
      assert.equal(authRes.headers.location, '/?standalone=1');
      const setCookie = String(authRes.headers['set-cookie']?.[0] || '');
      assert.ok(setCookie.includes('bs_session=secret-token-123'));
      assert.ok(setCookie.includes('HttpOnly'));
      assert.ok(setCookie.includes('SameSite=Strict'));
      const cookiePair = setCookie.split(';')[0];

      // 开放重定向清洗 //evil.example -> /?standalone=1
      const openRedir = await httpRequest({
        port: srv.port,
        path: '/__bs_auth?token=secret-token-123&next=//evil.example',
      });
      assert.equal(openRedir.status, 302);
      assert.equal(openRedir.headers.location, '/?standalone=1');

      // 携带 Cookie 请求页面、带 query string 的静态资源、preload.js、JSON 与二进制响应
      const pageRes = await httpRequest({
        port: srv.port,
        path: '/?standalone=1',
        headers: { Cookie: cookiePair },
      });
      assert.equal(pageRes.status, 200);
      assert.ok(String(pageRes.headers['content-type']).includes('text/html'));
      assert.ok(pageRes.body.includes('OK'));

      const cssRes = await httpRequest({
        port: srv.port,
        path: '/styles.css?v=123',
        headers: { Cookie: cookiePair },
      });
      assert.equal(cssRes.status, 200);
      assert.ok(String(cssRes.headers['content-type']).includes('text/css'));
      assert.equal(cssRes.body, 'body{margin:0}');

      const preloadRes = await httpRequest({
        port: srv.port,
        path: '/preload.js',
        headers: { Cookie: cookiePair },
      });
      assert.equal(preloadRes.status, 200);
      assert.ok(String(preloadRes.headers['content-type']).includes('javascript'));

      const pingRes = await httpRequest({
        port: srv.port,
        path: '/api/ping?msg=hello',
        headers: { Cookie: cookiePair },
      });
      assert.equal(pingRes.status, 200);
      assert.deepEqual(JSON.parse(pingRes.body), { ok: true, msg: 'hello' });

      const binRes = await httpRequest({
        port: srv.port,
        path: '/api/bin',
        headers: { Cookie: cookiePair },
      });
      assert.equal(binRes.status, 200);
      assert.equal(binRes.headers['content-type'], 'image/png');
      assert.deepEqual(
        binRes.bodyBuffer,
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
      );

      // CSRF 防护：跨站 Origin 或 Sec-Fetch-Site -> 403
      const badOrigin = await httpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/echo',
        headers: {
          Cookie: cookiePair,
          Origin: 'https://evil.example',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ a: 1 }),
      });
      assert.equal(badOrigin.status, 403);

      const badFetchSite = await httpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/echo',
        headers: {
          Cookie: cookiePair,
          'Sec-Fetch-Site': 'cross-site',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ a: 1 }),
      });
      assert.equal(badFetchSite.status, 403);

      // 同源 POST 正常返回
      const goodPost = await httpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/echo',
        headers: {
          Cookie: cookiePair,
          Origin: `http://127.0.0.1:${srv.port}`,
          'Sec-Fetch-Site': 'same-origin',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ hello: 'world' }),
      });
      assert.equal(goodPost.status, 200);
      assert.deepEqual(JSON.parse(goodPost.body), { echoed: { hello: 'world' } });

      // 非法 JSON -> 400
      const badJson = await httpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/echo',
        headers: { Cookie: cookiePair, 'Content-Type': 'application/json' },
        body: '{bad',
      });
      assert.equal(badJson.status, 400);

      // 请求体超限 -> 413
      const tooBig = await httpRequest({
        port: srv.port,
        method: 'POST',
        path: '/api/echo',
        headers: { Cookie: cookiePair, 'Content-Type': 'application/json' },
        body: JSON.stringify({ data: 'x'.repeat(2048) }),
      });
      assert.equal(tooBig.status, 413);
    } finally {
      await srv.close();
    }
  });

  it('5. 首选端口被占用时自动回退到随机空闲端口', async () => {
    const first = await createStandaloneServer({
      routes: new Map(),
      preferredPort: 0,
    });
    const second = await createStandaloneServer({
      routes: new Map(),
      preferredPort: first.port,
    });
    try {
      assert.ok(first.port > 0);
      assert.ok(second.port > 0);
      assert.notEqual(second.port, first.port);
    } finally {
      await second.close();
      await first.close();
    }
  });
});
