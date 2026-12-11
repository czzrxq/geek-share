const ALLOWED_ORIGINS = new Set([
  'https://id.rjct.top',
  'https://id-data.pages.dev'
]);

const MAX_BODY_BYTES = 256 * 1024;

// 英文缩写前后均要求非字母/数字/下划线（兼容中英文标点、空格、括号及字符串首尾）
const REGION_PATTERNS = [
  { label: '美区', regex: /(美区|美国|美服|(?<![A-Za-z0-9_])US(?![A-Za-z0-9_]))/i },
  { label: '港服', regex: /(港服|香港|港区|(?<![A-Za-z0-9_])HK(?![A-Za-z0-9_]))/i },
  { label: '台区', regex: /(台区|台湾|台服|(?<![A-Za-z0-9_])TW(?![A-Za-z0-9_]))/i },
  { label: '日区', regex: /(日区|日本|日服|(?<![A-Za-z0-9_])JP(?![A-Za-z0-9_]))/i },
  { label: '韩区', regex: /(韩区|韩国|韩服|(?<![A-Za-z0-9_])KR(?![A-Za-z0-9_]))/i },
  { label: '英区', regex: /(英区|英国|英服|(?<![A-Za-z0-9_])UK(?![A-Za-z0-9_]))/i },
  { label: '加区', regex: /(加区|加拿大|加服|(?<![A-Za-z0-9_])CA(?![A-Za-z0-9_]))/i },
  { label: '澳区', regex: /(澳区|澳洲|澳大利亚|(?<![A-Za-z0-9_])AU(?![A-Za-z0-9_]))/i },
  { label: '新加坡', regex: /(新加坡|新服|(?<![A-Za-z0-9_])SG(?![A-Za-z0-9_]))/i },
  { label: '德国', regex: /(德区|德国|德服|(?<![A-Za-z0-9_])DE(?![A-Za-z0-9_]))/i },
  { label: '法国', regex: /(法区|法国|法服|(?<![A-Za-z0-9_])FR(?![A-Za-z0-9_]))/i }
];

function getCorsHeaders(request) {
  const origin = request.headers.get('Origin') || '';
  const allowOrigin = ALLOWED_ORIGINS.has(origin) ? origin : 'https://id.rjct.top';
  return {
    'Content-Type': 'application/json;charset=UTF-8',
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Vary': 'Origin'
  };
}

function jsonResponse(data, status, headers) {
  return new Response(JSON.stringify(data), { status, headers });
}

// 恒定时间字符串比对，防止时序猜测攻击
function timingSafeEqual(a, b) {
  const encoder = new TextEncoder();
  const bufA = encoder.encode(a);
  const bufB = encoder.encode(b);
  if (bufA.byteLength !== bufB.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < bufA.byteLength; i++) {
    diff |= bufA[i] ^ bufB[i];
  }
  return diff === 0;
}

// 仅从 title 和 name 字段中提取地区标签，避免 account 邮箱字符触发误判
function extractRegion(item) {
  if (item.r && String(item.r).trim()) {
    return String(item.r).trim();
  }
  if (item.region && String(item.region).trim()) {
    return String(item.region).trim();
  }

  const text = `${item.title || ''} ${item.name || ''}`;
  const matches = [...text.matchAll(/【([^】]+)】/g)].map(m => m[1].trim());
  const validRegion = matches.find(
    tag =>
      !tag.includes('骗子') &&
      !tag.includes('被锁') &&
      !tag.includes('联系') &&
      !tag.includes('设置') &&
      tag.length <= 8
  );
  if (validRegion) {
    return validRegion;
  }

  for (const { label, regex } of REGION_PATTERNS) {
    if (regex.test(text)) {
      return label;
    }
  }

  return '其他';
}

export default {
  async fetch(request, env) {
    const headers = getCorsHeaders(request);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers });
    }

    // 1. 公开读取账号列表
    if (request.method === 'GET') {
      const data = await env.ACCOUNT_KV.get('list');
      return new Response(data || '[]', {
        status: 200,
        headers: {
          ...headers,
          // 禁用强缓存，确保管理员同步后访客刷新即可看到最新账号
          'Cache-Control': 'no-cache, no-store, must-revalidate'
        }
      });
    }

    // 2. 管理员写入账号列表
    if (request.method === 'POST') {
      const encoder = new TextEncoder();
      const rawText = await request.text();
      const byteLength = encoder.encode(rawText).byteLength;

      if (byteLength > MAX_BODY_BYTES) {
        return jsonResponse({ error: '请求体过大' }, 413, headers);
      }

      let body;
      try {
        body = JSON.parse(rawText);
      } catch {
        return jsonResponse({ error: '请求格式错误' }, 400, headers);
      }

      if (!body || typeof body !== 'object') {
        return jsonResponse({ error: '无效的请求体' }, 400, headers);
      }

      const inputPwd = String(body.password || '').trim();
      const serverPwd = String(env.ADMIN_PWD || '').trim();

      if (!serverPwd || !timingSafeEqual(inputPwd, serverPwd)) {
        return jsonResponse({ error: '管理员密码错误' }, 401, headers);
      }

      if (!Array.isArray(body.accounts)) {
        return jsonResponse({ error: 'accounts 必须是数组' }, 400, headers);
      }

      // 清洗无效项并兼容标准字段，最多保留 200 条
      const cleanAccounts = body.accounts
        .filter(item => item && typeof item === 'object' && !Array.isArray(item))
        .slice(0, 200)
        .map(item => {
          const r = String(item.r ?? item.region ?? '').trim();
          const u = String(item.u ?? item.username ?? item.account ?? '').trim();
          const p = String(item.p ?? item.password ?? '').trim();
          const s = String(item.s ?? item.status ?? '').trim();
          const t = String(item.t ?? item.time ?? '').trim();
          const pin = Boolean(item.pin);
          const resolvedRegion = r || extractRegion(item);
          return {
            ...item,
            r: resolvedRegion,
            region: resolvedRegion,
            u,
            p,
            s,
            t,
            pin
          };
        })
        .filter(item => item.r || item.u || item.p);

      // 防止爬虫抓取失败时传入空数组把现有线上数据清空
      if (cleanAccounts.length === 0 && body.allowEmpty !== true) {
        return jsonResponse(
          { error: '拒绝写入空列表（若确实要清空，请传 allowEmpty: true）' },
          400,
          headers
        );
      }

      await env.ACCOUNT_KV.put('list', JSON.stringify(cleanAccounts));
      return jsonResponse(
        { success: true, count: cleanAccounts.length },
        200,
        headers
      );
    }

    return new Response('Method Not Allowed', { status: 405, headers });
  }
};
