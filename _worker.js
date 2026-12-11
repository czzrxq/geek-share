const ALLOWED_ACCOUNT_ORIGINS = new Set([
  'https://rjct.top',
  'https://www.rjct.top',
  'https://id.rjct.top',
  'https://id-data.pages.dev'
]);

const MAX_ACCOUNT_BODY_BYTES = 256 * 1024;

function getAccountCorsHeaders(request) {
  const origin = request.headers.get('Origin') || '';
  const allowOrigin = ALLOWED_ACCOUNT_ORIGINS.has(origin) ? origin : 'https://rjct.top';
  return {
    'Content-Type': 'application/json;charset=utf-8',
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Vary': 'Origin'
  };
}

function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const bufA = enc.encode(a);
  const bufB = enc.encode(b);
  if (bufA.length !== bufB.length) return false;
  let diff = 0;
  for (let i = 0; i < bufA.length; i++) {
    diff |= bufA[i] ^ bufB[i];
  }
  return diff === 0;
}

function sanitizeAccounts(rawList) {
  if (!Array.isArray(rawList)) return [];
  const now = new Date().toLocaleString('zh-CN', { hour12: false }).replace(/\//g, '-');
  const allowedStatus = new Set(['', '正常', '拥挤', '失效']);

  return rawList.slice(0, 200).map((item) => {
    const obj = item && typeof item === 'object' ? item : {};
    const s = typeof obj.s === 'string' ? obj.s.trim() : '';
    return {
      r: typeof obj.r === 'string' ? obj.r.trim().slice(0, 60) : '',
      u: typeof obj.u === 'string' ? obj.u.trim().slice(0, 120) : '',
      p: typeof obj.p === 'string' ? obj.p.trim().slice(0, 120) : '',
      s: allowedStatus.has(s) ? s : '',
      pin: Boolean(obj.pin),
      t: typeof obj.t === 'string' && obj.t.trim() ? obj.t.trim().slice(0, 40) : now
    };
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (path === '/admin' || path === '/admin/') {
      return Response.redirect(`${url.origin}/apple-tools#admin`, 302);
    }

    if (path === '/apple-tools' && env.ASSETS) {
      const pageUrl = new URL('/apple-tools.html', request.url);
      const assetRes = await env.ASSETS.fetch(new Request(pageUrl.toString(), request));
      const headers = new Headers(assetRes.headers);
      headers.set('Cache-Control', 'no-cache, no-store, must-revalidate');
      return new Response(assetRes.body, {
        status: assetRes.status,
        statusText: assetRes.statusText,
        headers
      });
    }

    if (path === '/api') {
      const accHeaders = getAccountCorsHeaders(request);

      if (method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: accHeaders });
      }

      if (!env.ACCOUNT_KV) {
        return new Response(JSON.stringify({ error: '未绑定 ACCOUNT_KV 存储' }), {
          status: 500,
          headers: accHeaders
        });
      }

      if (method === 'GET') {
        try {
          const data = await env.ACCOUNT_KV.get('accounts_data', { type: 'json' });
          return new Response(JSON.stringify(Array.isArray(data) ? data : []), {
            status: 200,
            headers: {
              ...accHeaders,
              'Cache-Control': 'no-store'
            }
          });
        } catch (err) {
          return new Response(JSON.stringify({ error: '读取账号失败' }), {
            status: 500,
            headers: accHeaders
          });
        }
      }

      if (method === 'POST') {
        const expectedPwd = typeof env.ADMIN_PASSWORD === 'string' ? env.ADMIN_PASSWORD.trim() : '';
        if (!expectedPwd) {
          return new Response(JSON.stringify({ error: '服务端未配置 ADMIN_PASSWORD' }), {
            status: 500,
            headers: accHeaders
          });
        }

        const contentLength = Number(request.headers.get('Content-Length') || '0');
        if (contentLength > MAX_ACCOUNT_BODY_BYTES) {
          return new Response(JSON.stringify({ error: '请求体过大' }), {
            status: 413,
            headers: accHeaders
          });
        }

        let body;
        try {
          const rawText = await request.text();
          if (new TextEncoder().encode(rawText).length > MAX_ACCOUNT_BODY_BYTES) {
            return new Response(JSON.stringify({ error: '请求体过大' }), {
              status: 413,
              headers: accHeaders
            });
          }
          body = JSON.parse(rawText);
        } catch (err) {
          return new Response(JSON.stringify({ error: '请求格式错误，需为 JSON' }), {
            status: 400,
            headers: accHeaders
          });
        }

        const providedPwd = typeof body?.password === 'string' ? body.password.trim() : '';
        if (!providedPwd || !constantTimeEqual(providedPwd, expectedPwd)) {
          return new Response(JSON.stringify({ error: '后台密码错误' }), {
            status: 401,
            headers: accHeaders
          });
        }

        if (!Array.isArray(body?.accounts)) {
          return new Response(JSON.stringify({ error: 'accounts 参数必须为数组' }), {
            status: 400,
            headers: accHeaders
          });
        }

        const cleanAccounts = sanitizeAccounts(body.accounts);
        await env.ACCOUNT_KV.put('accounts_data', JSON.stringify(cleanAccounts));

        return new Response(JSON.stringify({ ok: true, count: cleanAccounts.length }), {
          status: 200,
          headers: accHeaders
        });
      }

      return new Response(JSON.stringify({ error: '不支持的请求方法' }), {
        status: 405,
        headers: accHeaders
      });
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response('Not Found', { status: 404 });
  }
};
