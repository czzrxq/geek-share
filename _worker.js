const ALLOWED_ACCOUNT_ORIGINS = new Set([
  'https://rjct.top',
  'https://www.rjct.top',
  'https://id.rjct.top',
  'https://id-data.pages.dev'
]);

const MAX_ACCOUNT_BODY_BYTES = 512 * 1024;
const MAX_CONFIG_BODY_BYTES = 45 * 1024 * 1024;
const MAX_SINGLE_MEDIA_CHARS = 35 * 1024 * 1024;
const MAX_POSTS_BODY_BYTES = 45 * 1024 * 1024;
const MAX_AUTH_BODY_BYTES = 32 * 1024;
const MAX_CODE_ATTEMPTS = 5;

// 子域名强制登录开关（true = 除 PUBLIC_SUBDOMAINS 外所有 *.rjct.top 子域名必须先在 rjct.top 登录）
const SUBDOMAIN_REQUIRE_AUTH = true;
const PUBLIC_SUBDOMAINS = new Set(['www.rjct.top']);

const DEFAULT_SITE_CONFIG = {
  alertHtml: '🔴 <b>重要提醒：</b>使用共享账号必须从 <b>App Store（应用商店）</b> 登录，千万不要在手机【设置 / iCloud】中登录，否则可能导致锁机或隐私泄露！',
  brandName: '软件茶谈',
  fontKey: 'system',
  textColor: '',
  bgImageUrl: '',
  logoUrl: '',
  heroTitle: '优质应用分享',
  heroSubtitle: 'PC软件 · MAC精选 · 玩机教程 · 共享账号',
  wxTitle: '📱 关注微信公众号：MacOS管家',
  wxDesc: '微信扫一扫或长按识别右侧二维码关注，获取最新可用海外苹果 ID 通知、Mac 精品软件与实用教程，防失联必备！',
  wxQrUrl: '',
  wxQrMaxWidth: 320,
  wxQrMaxHeight: 110,
  regionQrUrl: '',
  regionQrMaxWidth: 260,
  regionQrMaxHeight: 320,
  guideImgUrl: '',
  guideImgMaxWidth: 560,
  guideImgMaxHeight: 520,
  faqItems: []
};

const DEFAULT_POSTS = [
  {
    id: 1,
    cat: '玩机教程',
    date: '2026-12-10',
    title: '海外共享 Apple ID 正确登录与 App Store 换区完整教程',
    desc: '详细图文说明如何安全在 App Store 商店内登录共享账号下载海外应用，避免在系统设置登录引发风险。',
    content: '<p><b>重要提醒：</b>使用共享账号务必只在 <b>App Store（应用商店）</b> 右上角头像处登录，切勿在系统【设置 / iCloud】登录。</p><p>点击顶部导航栏「共享账号」即可实时查看可用账号状态，或使用换区助手直达各国家/地区商店。</p>',
    imgUrl: '',
    mediaMaxWidth: 640,
    mediaMaxHeight: 360,
    panLinks: [
      { name: '站内共享账号与换区工具', url: '/apple-tools', code: '' }
    ]
  },
  {
    id: 2,
    cat: 'Mac精选',
    date: '2026-12-09',
    title: 'macOS 装机必备效率工具合集（轻量纯净版）',
    desc: '精选窗口管理、菜单栏清理、截图贴图与解压缩工具，不占后台资源，提升日常办公效率。',
    content: '<p>推荐组合：Raycast（启动器）+ Rectangle（分屏）+ Shottr（截图）+ Keka（解压）。</p>',
    imgUrl: '',
    mediaMaxWidth: 640,
    mediaMaxHeight: 360,
    panLinks: []
  },
  {
    id: 3,
    cat: 'PC软件',
    date: '2026-12-08',
    title: 'Windows 常用开源免费装机软件推荐清单',
    desc: '无广告捆绑的本地搜索、视频播放、系统清理与下载工具整理，装机一键配齐。',
    content: '<p>推荐清单：Everything（秒搜文件）、PotPlayer（本地解码播放）、7-Zip（高压缩比解压）、Motrix（多线程下载）。</p>',
    imgUrl: '',
    mediaMaxWidth: 640,
    mediaMaxHeight: 360,
    panLinks: []
  }
];

function getAccountCorsHeaders(request) {
  const origin = request.headers.get('Origin') || '';
  let isAllowedSubdomain = false;
  try {
    if (origin) {
      const u = new URL(origin);
      isAllowedSubdomain = u.hostname === 'rjct.top' || u.hostname.endsWith('.rjct.top');
    }
  } catch (e) {
    isAllowedSubdomain = false;
  }
  const allowOrigin = ALLOWED_ACCOUNT_ORIGINS.has(origin) || isAllowedSubdomain
    ? origin
    : 'https://rjct.top';
  return {
    'Content-Type': 'application/json;charset=utf-8',
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Credentials': 'true',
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

function sanitizeSafeHtml(rawHtml, maxLen = 80000) {
  let html = typeof rawHtml === 'string' ? rawHtml.trim().slice(0, maxLen) : '';
  if (!html) return '';
  html = html.replace(/<\s*(script|style|iframe|object|embed|form|meta|link)[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi, '');
  html = html.replace(/<\s*(script|style|iframe|object|embed|form|meta|link)[^>]*\/?>/gi, '');
  html = html.replace(/\s+on[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  html = html.replace(/(href|src)\s*=\s*(['"]?)\s*javascript:[^'">\s]*\2/gi, '$1="#"');
  return html;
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

function clampNum(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(Math.max(Math.round(n), min), max);
}

function sanitizeFaqItems(rawFaqs) {
  if (!Array.isArray(rawFaqs)) return [];
  return rawFaqs.slice(0, 50).map((it) => {
    const obj = it && typeof it === 'object' ? it : {};
    return {
      q: typeof obj.q === 'string' ? obj.q.trim().slice(0, 300) : '',
      a: typeof obj.a === 'string' ? obj.a.trim().slice(0, 2000) : ''
    };
  }).filter(it => it.q || it.a);
}

function sanitizeSiteConfig(raw) {
  const obj = raw && typeof raw === 'object' ? raw : {};
  const cleanAlert = sanitizeSafeHtml(obj.alertHtml, 1500);
  const allowedFonts = new Set(['system', 'serif', 'mono', 'rounded']);
  const fontKey = typeof obj.fontKey === 'string' && allowedFonts.has(obj.fontKey) ? obj.fontKey : 'system';
  return {
    alertHtml: cleanAlert || DEFAULT_SITE_CONFIG.alertHtml,
    brandName: typeof obj.brandName === 'string' && obj.brandName.trim() ? obj.brandName.trim().slice(0, 60) : DEFAULT_SITE_CONFIG.brandName,
    fontKey,
    textColor: typeof obj.textColor === 'string' ? obj.textColor.trim().slice(0, 40) : '',
    bgImageUrl: typeof obj.bgImageUrl === 'string' ? obj.bgImageUrl.trim().slice(0, MAX_SINGLE_MEDIA_CHARS) : '',
    logoUrl: typeof obj.logoUrl === 'string' ? obj.logoUrl.trim().slice(0, MAX_SINGLE_MEDIA_CHARS) : '',
    heroTitle: typeof obj.heroTitle === 'string' && obj.heroTitle.trim() ? obj.heroTitle.trim().slice(0, 100) : DEFAULT_SITE_CONFIG.heroTitle,
    heroSubtitle: typeof obj.heroSubtitle === 'string' && obj.heroSubtitle.trim() ? obj.heroSubtitle.trim().slice(0, 200) : DEFAULT_SITE_CONFIG.heroSubtitle,
    wxTitle: typeof obj.wxTitle === 'string' && obj.wxTitle.trim() ? obj.wxTitle.trim().slice(0, 150) : DEFAULT_SITE_CONFIG.wxTitle,
    wxDesc: typeof obj.wxDesc === 'string' && obj.wxDesc.trim() ? obj.wxDesc.trim().slice(0, 600) : DEFAULT_SITE_CONFIG.wxDesc,
    wxQrUrl: typeof obj.wxQrUrl === 'string' ? obj.wxQrUrl.trim().slice(0, MAX_SINGLE_MEDIA_CHARS) : '',
    wxQrMaxWidth: clampNum(obj.wxQrMaxWidth, 40, 1200, DEFAULT_SITE_CONFIG.wxQrMaxWidth),
    wxQrMaxHeight: clampNum(obj.wxQrMaxHeight, 40, 1200, DEFAULT_SITE_CONFIG.wxQrMaxHeight),
    regionQrUrl: typeof obj.regionQrUrl === 'string' ? obj.regionQrUrl.trim().slice(0, MAX_SINGLE_MEDIA_CHARS) : '',
    regionQrMaxWidth: clampNum(obj.regionQrMaxWidth, 40, 1200, DEFAULT_SITE_CONFIG.regionQrMaxWidth),
    regionQrMaxHeight: clampNum(obj.regionQrMaxHeight, 40, 1200, DEFAULT_SITE_CONFIG.regionQrMaxHeight),
    guideImgUrl: typeof obj.guideImgUrl === 'string' ? obj.guideImgUrl.trim().slice(0, MAX_SINGLE_MEDIA_CHARS) : '',
    guideImgMaxWidth: clampNum(obj.guideImgMaxWidth, 40, 1200, DEFAULT_SITE_CONFIG.guideImgMaxWidth),
    guideImgMaxHeight: clampNum(obj.guideImgMaxHeight, 40, 1200, DEFAULT_SITE_CONFIG.guideImgMaxHeight),
    faqItems: sanitizeFaqItems(obj.faqItems)
  };
}

function sanitizeSafeUrl(raw) {
  const s = typeof raw === 'string' ? raw.trim().slice(0, 800) : '';
  if (!s) return '';
  if (s.startsWith('/') && !s.startsWith('//')) return s;
  if (/^https?:\/\//i.test(s)) return s;
  return '';
}

function sanitizePanLinks(obj) {
  let rawLinks = Array.isArray(obj.panLinks) ? obj.panLinks : [];
  if (!rawLinks.length && obj.panUrl) {
    rawLinks = [{ name: obj.panName || '', url: obj.panUrl, code: obj.panCode || '' }];
  }
  return rawLinks.slice(0, 20).map((lk) => {
    const item = lk && typeof lk === 'object' ? lk : {};
    return {
      name: typeof item.name === 'string' ? item.name.trim().slice(0, 50) : '',
      url: sanitizeSafeUrl(item.url),
      code: typeof item.code === 'string' ? item.code.trim().slice(0, 40) : ''
    };
  }).filter(lk => lk.url);
}

function sanitizePosts(rawList) {
  if (!Array.isArray(rawList)) return [];
  const today = new Date().toISOString().slice(0, 10);
  return rawList.slice(0, 100).map((item, idx) => {
    const obj = item && typeof item === 'object' ? item : {};
    const panLinks = sanitizePanLinks(obj);
    return {
      id: Number(obj.id) || (Date.now() + idx),
      cat: typeof obj.cat === 'string' && obj.cat.trim() ? obj.cat.trim().slice(0, 30) : '玩机教程',
      date: typeof obj.date === 'string' && obj.date.trim() ? obj.date.trim().slice(0, 20) : today,
      title: typeof obj.title === 'string' ? obj.title.trim().slice(0, 160) : '',
      desc: typeof obj.desc === 'string' ? obj.desc.trim().slice(0, 400) : '',
      content: sanitizeSafeHtml(obj.content, 80000),
      imgUrl: typeof obj.imgUrl === 'string' ? obj.imgUrl.trim().slice(0, MAX_SINGLE_MEDIA_CHARS) : '',
      mediaMaxWidth: clampNum(obj.mediaMaxWidth, 40, 1200, 640),
      mediaMaxHeight: clampNum(obj.mediaMaxHeight, 40, 1200, 360),
      panLinks
    };
  }).filter(p => p.title);
}

/* ================= 🔐 跨子域 Cookie 与登录态校验 ================= */
function getCookieValue(request, name) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const parts = cookieHeader.split(';');
  for (const part of parts) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return '';
}

function buildSessionCookie(token, maxAgeSeconds = 60 * 60 * 24 * 7) {
  return `rjct_session=${encodeURIComponent(token)}; Domain=.rjct.top; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

async function getAuthenticatedUser(request, env) {
  if (!env.ACCOUNT_KV) return null;
  const authHeader = request.headers.get('Authorization') || '';
  const bearerToken = authHeader.replace(/^Bearer\s+/i, '').trim();
  const cookieToken = getCookieValue(request, 'rjct_session');
  const token = bearerToken || cookieToken;
  if (!token) return null;

  const sess = await env.ACCOUNT_KV.get(`auth:session:${token}`, { type: 'json' });
  if (!sess || !sess.email) return null;
  return { email: sess.email, token };
}

/* ================= 👤 用户注册 / 登录 / 注销 / 找回密码 ================= */
async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{1,2}/g).map(b => parseInt(b, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  const saltOut = [...salt].map(b => b.toString(16).padStart(2, '0')).join('');
  const hashOut = [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `${saltOut}:${hashOut}`;
}

async function verifyPassword(password, stored) {
  const [saltHex, expectedHash] = String(stored || '').split(':');
  if (!saltHex || !expectedHash) return false;
  const computed = (await hashPassword(password, saltHex)).split(':')[1];
  return constantTimeEqual(computed, expectedHash);
}

function generateToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
}

function generate6DigitCode() {
  const num = crypto.getRandomValues(new Uint32Array(1))[0] % 1000000;
  return String(num).padStart(6, '0');
}

async function recordAndCheckCodeFailure(env, failKey, codeKey) {
  const prev = Number((await env.ACCOUNT_KV.get(failKey)) || '0') || 0;
  const next = prev + 1;
  if (next >= MAX_CODE_ATTEMPTS) {
    await env.ACCOUNT_KV.delete(codeKey);
    await env.ACCOUNT_KV.delete(failKey);
    return true;
  }
  await env.ACCOUNT_KV.put(failKey, String(next), { expirationTtl: 900 });
  return false;
}

async function sendCodeEmail(env, toEmail, code, sceneText = '账户验证') {
  const apiKey = typeof env.RESEND_API_KEY === 'string' ? env.RESEND_API_KEY.trim() : '';
  if (!apiKey) {
    throw new Error('服务器尚未配置邮件服务密钥（RESEND_API_KEY）');
  }
  const mailFrom = typeof env.MAIL_FROM === 'string' && env.MAIL_FROM.trim()
    ? env.MAIL_FROM.trim()
    : 'RJCT <noreply@rjct.top>';

  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${apiKey}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      from: mailFrom,
      to: [toEmail],
      subject: `【rjct.top】${sceneText}验证码`,
      html: `<p>您好，您正在进行 <b>rjct.top</b> ${sceneText}。</p>
             <p>您的 6 位验证码为：<b style="font-size:20px;color:#2563eb;">${code}</b></p>
             <p>验证码 15 分钟内有效，如非本人操作请忽略此邮件。</p>`
    })
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`邮件发送失败：${errText}`);
  }
}

async function handleAuthRoutes(request, env, accHeaders) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  const jsonRes = (obj, status = 200, extraHeaders = {}) => new Response(JSON.stringify(obj), {
    status,
    headers: { ...accHeaders, 'Cache-Control': 'no-store', ...extraHeaders }
  });

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: accHeaders });
  }

  const readJsonBody = async () => {
    const rawText = await request.text();
    if (new TextEncoder().encode(rawText).length > MAX_AUTH_BODY_BYTES) {
      throw new Error('BODY_TOO_LARGE');
    }
    return JSON.parse(rawText);
  };

  if (path === '/api/auth/send-reg-code' && method === 'POST') {
    let body;
    try { body = await readJsonBody(); } catch (e) { return jsonRes({ error: '请求格式错误' }, 400); }
    const email = String(body?.email || '').trim().toLowerCase().slice(0, 120);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return jsonRes({ error: '邮箱格式不正确' }, 400);

    const existing = await env.ACCOUNT_KV.get(`auth:user:${email}`);
    if (existing) return jsonRes({ error: '该邮箱已注册，请直接登录' }, 409);

    const rateKey = `auth:regrate:${email}`;
    if (await env.ACCOUNT_KV.get(rateKey)) {
      return jsonRes({ error: '发送过于频繁，请 60 秒后再试' }, 429);
    }

    const code = generate6DigitCode();
    await env.ACCOUNT_KV.put(`auth:regcode:${email}`, code, { expirationTtl: 900 });
    await env.ACCOUNT_KV.delete(`auth:regfail:${email}`);
    await env.ACCOUNT_KV.put(rateKey, '1', { expirationTtl: 60 });

    try {
      await sendCodeEmail(env, email, code, '账号注册');
      return jsonRes({ ok: true, message: '注册验证码已发送至邮箱，15 分钟内有效' }, 200);
    } catch (err) {
      return jsonRes({ error: err.message || '邮件发送失败' }, 500);
    }
  }

  if (path === '/api/auth/register' && method === 'POST') {
    let body;
    try { body = await readJsonBody(); } catch (e) { return jsonRes({ error: '请求格式错误' }, 400); }
    const email = String(body?.email || '').trim().toLowerCase().slice(0, 120);
    const code = String(body?.code || '').trim();
    const password = String(body?.password || '');

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return jsonRes({ error: '邮箱格式不正确' }, 400);
    if (!code) return jsonRes({ error: '请输入邮箱验证码' }, 400);
    if (password.length < 6 || password.length > 128) return jsonRes({ error: '密码长度需在 6~128 位之间' }, 400);

    const codeKey = `auth:regcode:${email}`;
    const failKey = `auth:regfail:${email}`;
    const savedCode = await env.ACCOUNT_KV.get(codeKey);
    if (!savedCode || !constantTimeEqual(savedCode, code)) {
      const locked = savedCode ? await recordAndCheckCodeFailure(env, failKey, codeKey) : false;
      return jsonRes({ error: locked ? '输错次数过多，验证码已失效，请重新获取' : '注册验证码错误或已过期' }, 400);
    }

    const userKey = `auth:user:${email}`;
    const existing = await env.ACCOUNT_KV.get(userKey);
    if (existing) return jsonRes({ error: '该邮箱已注册，请直接登录' }, 409);

    const passwordHash = await hashPassword(password);
    const userObj = { email, passwordHash, createdAt: new Date().toISOString() };
    await env.ACCOUNT_KV.put(userKey, JSON.stringify(userObj));
    await env.ACCOUNT_KV.delete(codeKey);
    await env.ACCOUNT_KV.delete(failKey);

    const token = generateToken();
    await env.ACCOUNT_KV.put(`auth:session:${token}`, JSON.stringify({ email }), { expirationTtl: 60 * 60 * 24 * 7 });
    return jsonRes({ token, user: { email } }, 200, { 'Set-Cookie': buildSessionCookie(token) });
  }

  if (path === '/api/auth/login' && method === 'POST') {
    let body;
    try { body = await readJsonBody(); } catch (e) { return jsonRes({ error: '请求格式错误' }, 400); }
    const email = String(body?.email || '').trim().toLowerCase().slice(0, 120);
    const password = String(body?.password || '');

    const rawUser = await env.ACCOUNT_KV.get(`auth:user:${email}`, { type: 'json' });
    if (!rawUser || !rawUser.passwordHash) return jsonRes({ error: '邮箱或密码错误' }, 401);

    const ok = await verifyPassword(password, rawUser.passwordHash);
    if (!ok) return jsonRes({ error: '邮箱或密码错误' }, 401);

    const token = generateToken();
    await env.ACCOUNT_KV.put(`auth:session:${token}`, JSON.stringify({ email }), { expirationTtl: 60 * 60 * 24 * 7 });
    return jsonRes({ token, user: { email } }, 200, { 'Set-Cookie': buildSessionCookie(token) });
  }

  if (path === '/api/auth/me' && method === 'GET') {
    const authUser = await getAuthenticatedUser(request, env);
    if (!authUser) return jsonRes({ error: '未登录或登录已过期' }, 401);
    return jsonRes({ user: { email: authUser.email } }, 200);
  }

  if (path === '/api/auth/logout' && method === 'POST') {
    const authUser = await getAuthenticatedUser(request, env);
    if (authUser?.token) await env.ACCOUNT_KV.delete(`auth:session:${authUser.token}`);
    return jsonRes({ ok: true }, 200, { 'Set-Cookie': buildSessionCookie('', 0) });
  }

  if (path === '/api/auth/forgot' && method === 'POST') {
    let body;
    try { body = await readJsonBody(); } catch (e) { return jsonRes({ error: '请求格式错误' }, 400); }
    const email = String(body?.email || '').trim().toLowerCase().slice(0, 120);
    if (!email) return jsonRes({ error: '请输入注册邮箱' }, 400);

    const rawUser = await env.ACCOUNT_KV.get(`auth:user:${email}`);
    if (!rawUser) return jsonRes({ error: '该邮箱尚未注册' }, 404);

    const rateKey = `auth:rate:${email}`;
    if (await env.ACCOUNT_KV.get(rateKey)) {
      return jsonRes({ error: '发送过于频繁，请 60 秒后再试' }, 429);
    }

    const code = generate6DigitCode();
    await env.ACCOUNT_KV.put(`auth:reset:${email}`, code, { expirationTtl: 900 });
    await env.ACCOUNT_KV.delete(`auth:resetfail:${email}`);
    await env.ACCOUNT_KV.put(rateKey, '1', { expirationTtl: 60 });

    try {
      await sendCodeEmail(env, email, code, '找回密码');
      return jsonRes({ ok: true, message: '验证码已发送至邮箱，15 分钟内有效' }, 200);
    } catch (err) {
      return jsonRes({ error: err.message || '邮件发送失败' }, 500);
    }
  }

  if (path === '/api/auth/reset' && method === 'POST') {
    let body;
    try { body = await readJsonBody(); } catch (e) { return jsonRes({ error: '请求格式错误' }, 400); }
    const email = String(body?.email || '').trim().toLowerCase().slice(0, 120);
    const code = String(body?.code || '').trim();
    const newPassword = String(body?.newPassword || '');

    if (!email || !code) return jsonRes({ error: '请填写邮箱和验证码' }, 400);
    if (newPassword.length < 6 || newPassword.length > 128) return jsonRes({ error: '新密码长度需在 6~128 位之间' }, 400);

    const codeKey = `auth:reset:${email}`;
    const failKey = `auth:resetfail:${email}`;
    const savedCode = await env.ACCOUNT_KV.get(codeKey);
    if (!savedCode || !constantTimeEqual(savedCode, code)) {
      const locked = savedCode ? await recordAndCheckCodeFailure(env, failKey, codeKey) : false;
      return jsonRes({ error: locked ? '输错次数过多，验证码已失效，请重新获取' : '验证码错误或已过期' }, 400);
    }

    const userKey = `auth:user:${email}`;
    const rawUser = await env.ACCOUNT_KV.get(userKey, { type: 'json' });
    if (!rawUser) return jsonRes({ error: '用户不存在' }, 404);

    rawUser.passwordHash = await hashPassword(newPassword);
    rawUser.updatedAt = new Date().toISOString();
    await env.ACCOUNT_KV.put(userKey, JSON.stringify(rawUser));
    await env.ACCOUNT_KV.delete(codeKey);
    await env.ACCOUNT_KV.delete(failKey);

    return jsonRes({ ok: true }, 200);
  }

  return jsonRes({ error: '不支持的请求方法' }, 405);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const hostname = url.hostname.toLowerCase();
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

    // 未登录访问 *.rjct.top 子域名页面时，拦截并跳转到主域 https://rjct.top/?login=1 登录（放行 /api/ 接口）
    const isSubdomain = hostname.endsWith('.rjct.top') && !PUBLIC_SUBDOMAINS.has(hostname);
    if (SUBDOMAIN_REQUIRE_AUTH && isSubdomain && !path.startsWith('/api/')) {
      const authUser = await getAuthenticatedUser(request, env);
      if (!authUser) {
        const loginUrl = new URL('https://rjct.top/');
        loginUrl.searchParams.set('login', '1');
        loginUrl.searchParams.set('redirect', url.toString());
        return Response.redirect(loginUrl.toString(), 302);
      }
    }

    if (path === '/admin' || path === '/admin/') {
      return Response.redirect(`${url.origin}/#admin`, 302);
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

    if (path === '/api' || path === '/api/config' || path === '/api/posts' || path.startsWith('/api/auth/')) {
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

      if (path.startsWith('/api/auth/')) {
        return handleAuthRoutes(request, env, accHeaders);
      }

      if (path === '/api/config') {
        if (method === 'GET') {
          const saved = await env.ACCOUNT_KV.get('site_config', { type: 'json' });
          const merged = sanitizeSiteConfig(saved);
          return new Response(JSON.stringify(merged), {
            status: 200,
            headers: { ...accHeaders, 'Cache-Control': 'no-store' }
          });
        }

        if (method === 'POST') {
          const expectedPwd = typeof env.ADMIN_PASSWORD === 'string' ? env.ADMIN_PASSWORD.trim() : '';
          if (!expectedPwd) {
            return new Response(JSON.stringify({ error: '服务端未配置 ADMIN_PASSWORD' }), { status: 500, headers: accHeaders });
          }
          let body;
          try {
            const rawText = await request.text();
            if (new TextEncoder().encode(rawText).length > MAX_CONFIG_BODY_BYTES) {
              return new Response(JSON.stringify({ error: '配置与媒体总大小超出限制，请精简后再保存' }), { status: 413, headers: accHeaders });
            }
            body = JSON.parse(rawText);
          } catch (err) {
            return new Response(JSON.stringify({ error: '请求格式错误' }), { status: 400, headers: accHeaders });
          }
          const providedPwd = typeof body?.password === 'string' ? body.password.trim() : '';
          if (!providedPwd || !constantTimeEqual(providedPwd, expectedPwd)) {
            return new Response(JSON.stringify({ error: '后台密码错误' }), { status: 401, headers: accHeaders });
          }
          const cleanConfig = sanitizeSiteConfig(body?.config);
          await env.ACCOUNT_KV.put('site_config', JSON.stringify(cleanConfig));
          return new Response(JSON.stringify({ ok: true, config: cleanConfig }), { status: 200, headers: accHeaders });
        }
      }

      if (path === '/api/posts') {
        if (method === 'GET') {
          const saved = await env.ACCOUNT_KV.get('blog_posts', { type: 'json' });
          const posts = Array.isArray(saved) && saved.length ? sanitizePosts(saved) : DEFAULT_POSTS;
          return new Response(JSON.stringify(posts), {
            status: 200,
            headers: { ...accHeaders, 'Cache-Control': 'no-store' }
          });
        }

        if (method === 'POST') {
          const expectedPwd = typeof env.ADMIN_PASSWORD === 'string' ? env.ADMIN_PASSWORD.trim() : '';
          if (!expectedPwd) {
            return new Response(JSON.stringify({ error: '服务端未配置 ADMIN_PASSWORD' }), { status: 500, headers: accHeaders });
          }
          let body;
          try {
            const rawText = await request.text();
            if (new TextEncoder().encode(rawText).length > MAX_POSTS_BODY_BYTES) {
              return new Response(JSON.stringify({ error: '文章与媒体数据过大，请精简后再保存' }), { status: 413, headers: accHeaders });
            }
            body = JSON.parse(rawText);
          } catch (err) {
            return new Response(JSON.stringify({ error: '请求格式错误' }), { status: 400, headers: accHeaders });
          }
          const providedPwd = typeof body?.password === 'string' ? body.password.trim() : '';
          if (!providedPwd || !constantTimeEqual(providedPwd, expectedPwd)) {
            return new Response(JSON.stringify({ error: '后台密码错误' }), { status: 401, headers: accHeaders });
          }
          const cleanPosts = sanitizePosts(body?.posts);
          await env.ACCOUNT_KV.put('blog_posts', JSON.stringify(cleanPosts));
          return new Response(JSON.stringify({ ok: true, posts: cleanPosts }), { status: 200, headers: accHeaders });
        }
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
