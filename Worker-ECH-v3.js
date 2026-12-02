import { connect } from 'cloudflare:sockets';

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const WS_BUFFER_HIGH_WATER = 1024 * 1024;
const WS_BUFFER_DRAIN_TIMEOUT_MS = 30000;
const CONNECT_TIMEOUT_MS = 15000;
const AUTH_TIMEOUT_MS = 5000;
const WRITE_TIMEOUT_MS = 30000;
const MAX_PENDING_WS_BYTES = 4 * 1024 * 1024;
const MAX_CONTROL_FRAME_CHARS = 512;
const AUTH_PREFIX = 'AUTH:';
const CONNECT_PREFIX = 'CONNECT:';

// 仅 443 端口在连接失败时使用的备用地址（cm维护）
const CF_FALLBACK_HOSTS = Object.freeze(['ProxyIP.CMLiussss.net']);

// 允许发送给客户端的错误码，其余统一为 TUNNEL_ERROR，避免泄露内部细节
const PUBLIC_ERROR_CODES = new Set([
  'AUTH_REQUIRED',
  'UNAUTHORIZED',
  'BAD_FRAME',
  'FRAME_TOO_LARGE',
  'BACKLOG',
  'INVALID_TARGET',
  'TARGET_NOT_ALLOWED',
  'CONNECT_TIMEOUT',
  'CONNECT_FAILED',
  'REMOTE_WRITE_TIMEOUT',
  'WS_DRAIN_TIMEOUT',
  'WS_DRAIN_CLOSED',
]);

const encoder = new TextEncoder();
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// ------------------------------------------------------------
// 工具函数
// ------------------------------------------------------------

function fail(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function debugLog(enabled, ...args) {
  if (enabled) console.log(...args);
}

function normalizeIPv6(host) {
  try {
    const normalized = new URL(`http://[${host}]/`).hostname;
    return normalized.slice(1, -1).toLowerCase();
  } catch {
    throw new Error('Invalid IPv6 address');
  }
}

function withTimeout(promise, timeoutMs, message, code) {
  let timer;
  return Promise.race([
    Promise.resolve(promise),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(fail(code, message)), timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function safeCloseRemoteSocket(socket) {
  if (!socket) return;
  try {
    const result = socket.close();
    if (result && typeof result.catch === 'function') result.catch(() => {});
  } catch {}
}

function safeCloseWebSocket(ws) {
  try {
    if (ws.readyState === WS_READY_STATE_OPEN || ws.readyState === WS_READY_STATE_CLOSING) {
      ws.close(1000, 'Server closed');
    }
  } catch {}
}

// ------------------------------------------------------------
// 白名单 ALLOWED_TARGETS：解析并缓存，格式错误时整体拒绝
// ------------------------------------------------------------

let targetRulesCache = { source: undefined, rules: [] };

function parseTargetRules(source) {
  if (typeof source !== 'string' || !source.trim()) return [];
  return source
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
    .map((raw) => {
      const s = raw.toLowerCase();
      let host;
      let portText = null;
      let wildcard = false;

      if (s.startsWith('[')) {
        const end = s.indexOf(']');
        if (end < 0) throw new Error('Invalid IPv6 whitelist rule');
        host = s.slice(1, end);
        const rest = s.slice(end + 1);
        if (rest && !rest.startsWith(':')) throw new Error('Invalid whitelist rule');
        portText = rest ? rest.slice(1) : null;
        if (!host.includes(':') || !/^[0-9a-f:.]+$/.test(host)) {
          throw new Error('Invalid IPv6 whitelist rule');
        }
        host = normalizeIPv6(host);
      } else {
        const parts = s.split(':');
        if (parts.length > 2) throw new Error('IPv6 rules must use brackets');
        let name = parts[0].replace(/\.$/, '');
        portText = parts.length === 2 ? parts[1] : null;
        wildcard = name.startsWith('*.');
        if (wildcard) name = name.slice(2);
        if (!name || name.length > 253 || !name.split('.').every((label) => HOST_LABEL.test(label))) {
          throw new Error('Invalid hostname whitelist rule');
        }
        host = name;
      }

      let port = null;
      if (portText !== null) {
        if (!/^[0-9]{1,5}$/.test(portText)) throw new Error('Invalid whitelist port');
        port = Number(portText);
        if (port < 1 || port > 65535) throw new Error('Invalid whitelist port');
      }
      return { host, wildcard, port };
    });
}

function getTargetRules(source) {
  if (source !== targetRulesCache.source) {
    targetRulesCache = { source, rules: parseTargetRules(source) };
  }
  return targetRulesCache.rules;
}

function isAllowedTarget(rules, host, port) {
  return rules.some((rule) =>
    (rule.port === null || rule.port === port) &&
    (rule.wildcard
      ? host.length > rule.host.length && host.endsWith('.' + rule.host)
      : host === rule.host)
  );
}

// ------------------------------------------------------------
// 入口
// ------------------------------------------------------------

export default {
  async fetch(request, env) {
    try {
      const token = typeof env.TOKEN === 'string' ? env.TOKEN.trim() : '';
      if (!token) {
        return new Response('Worker TOKEN is not configured', { status: 503 });
      }
      if (token.length > MAX_CONTROL_FRAME_CHARS - AUTH_PREFIX.length) {
        return new Response('Worker TOKEN exceeds the authentication frame limit', { status: 503 });
      }

      const upgrade = request.headers.get('Upgrade');
      if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
        return new URL(request.url).pathname === '/'
          ? new Response('WebSocket Proxy Server', { status: 200 })
          : new Response('Expected WebSocket', { status: 426 });
      }

      let rules;
      try {
        rules = getTargetRules(env.ALLOWED_TARGETS);
      } catch {
        return new Response('Invalid ALLOWED_TARGETS configuration', { status: 503 });
      }
      if (rules.length === 0) {
        return new Response('ALLOWED_TARGETS is not configured', { status: 503
