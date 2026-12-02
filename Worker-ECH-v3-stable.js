import { connect } from 'cloudflare:sockets';

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const WS_BUFFER_HIGH_WATER = 1024 * 1024;
const WS_BUFFER_DRAIN_TIMEOUT_MS = 30000;
const CONNECT_TIMEOUT_MS = 15000;
const AUTH_TIMEOUT_MS = 5000;
const WRITE_TIMEOUT_MS = 30000;
const MAX_PENDING_WS_BYTES = 4 * 1024 * 1024;
const MAX_CONTROL_FRAME_BYTES = 512;
const CF_FALLBACK_HOSTS = Object.freeze(['ProxyIP.CMLiussss.net']); // cm维护
const AUTH_PREFIX = 'AUTH:';
const CONNECT_PREFIX = 'CONNECT:';
const PUBLIC_ERROR_CODES = new Set([
  'AUTH_REQUIRED', 'UNAUTHORIZED', 'BAD_FRAME', 'BAD_CONNECT_FRAME',
  'FRAME_TOO_LARGE', 'BACKLOG', 'INVALID_TARGET', 'TARGET_NOT_ALLOWED',
  'CONNECT_TIMEOUT', 'CONNECT_FAILED', 'REMOTE_WRITE_TIMEOUT',
  'WS_DRAIN_TIMEOUT', 'WS_DRAIN_CLOSED',
]);

// 复用 TextEncoder，避免重复创建
const encoder = new TextEncoder();

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
function normalizeIPv6(host) {
  try {
    const normalized = new URL(`http://[${host}]/`).hostname;
    return normalized.slice(1, -1).toLowerCase();
  } catch {
    throw new Error('Invalid IPv6 address');
  }
}
let targetRulesCache = { source: undefined, rules: [] };
function parseTargetRules(source) {
  if (typeof source !== 'string' || !source.trim()) return [];
  const entries = source.split(',');
  if (entries.some((entry) => !entry.trim())) {
    throw new Error('Empty ALLOWED_TARGETS rule');
  }
  return entries.map((v) => v.trim()).map((raw) => {
    const s = raw.toLowerCase();
    let host, portText = null, wildcard = false;
    if (s.startsWith('[')) {
      const end = s.indexOf(']');
      if (end < 0) throw new Error('Invalid IPv6 whitelist rule');
      host = s.slice(1, end);
      const rest = s.slice(end + 1);
      if (rest && !rest.startsWith(':')) throw new Error('Invalid whitelist rule');
      portText = rest ? rest.slice(1) : null;
      if (!host.includes(':') || !/^[0-9a-f:.]+$/.test(host)) throw new Error('Invalid IPv6 whitelist rule');
      host = normalizeIPv6(host);
    } else {
      const parts = s.split(':');
      if (parts.length > 2) throw new Error('IPv6 rules must use brackets');
      let name = parts[0].replace(/\.$/, '');
      portText = parts.length === 2 ? parts[1] : null;
      wildcard = name.startsWith('*.');
      if (wildcard) name = name.slice(2);
      if (!name || name.length > 253 || !name.split('.').every(label => HOST_LABEL.test(label))) throw new Error('Invalid hostname whitelist rule');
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
  if (source !== targetRulesCache.source) targetRulesCache = { source, rules: parseTargetRules(source) };
  return targetRulesCache.rules;
}
function isAllowedTarget(rules, host, port) {
  return rules.some(rule => (rule.port === null || rule.port === port) &&
    (rule.wildcard ? host.length > rule.host.length && host.endsWith('.' + rule.host) : host === rule.host));
}
function debugLog(enabled, ...args) {
  if (enabled) console.log(...args);
}

function fail(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
}

// SHA-256 摘要长度固定；逐字节比较，避免直接比较 token 字符串。
// JavaScript 运行时不保证此循环具备严格的恒定时间特性。
function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export default {
  async fetch(request, env, ctx) {
    try {
      const token = typeof env.TOKEN === 'string' ? env.TOKEN.trim() : '';
      if (!token) {
        return new Response('Worker TOKEN is not configured', { status: 503 });
      }
      if (encoder.encode(token).byteLength + AUTH_PREFIX.length > MAX_CONTROL_FRAME_BYTES) {
        return new Response('Worker TOKEN exceeds the authentication frame limit', { status: 503 });
      }
      const upgradeHeader = request.headers.get('Upgrade');
      
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
        return new URL(request.url).pathname === '/' 
          ? new Response('WebSocket Proxy Server', { status: 200 })
          : new Response('Expected WebSocket', { status: 426 });
      }

      // Token 在升级后通过首条应用层消息认证，不放入 WebSocket 子协议头。
      let rules;
      try { rules = getTargetRules(env.ALLOWED_TARGETS); }
      catch { return new Response('Invalid ALLOWED_TARGETS configuration', { status: 503 }); }
      if (!rules.length) return new Response('ALLOWED_TARGETS is not configured', { status: 503 });
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      handleSession(server, token, env, rules).catch(() => safeCloseWebSocket(server));
      return new Response(null, { status: 101, webSocket: client });
      
    } catch {
      return new Response('Internal Server Error', { status: 500 });
    }
  },
};

async function handleSession(webSocket, token, env, rules) {
  const debug = typeof env.DEBUG === 'string' && ['1', 'true'].includes(env.DEBUG.trim().toLowerCase());
  let authenticated = false;
  const authTimer = setTimeout(() => safeCloseWebSocket(webSocket), AUTH_TIMEOUT_MS);
  let remoteSocket, remoteWriter, remoteReader;
  let isClosed = false;
  let connectStarted = false;
  let messageQueue = Promise.resolve();
  let pendingMessageBytes = 0;
  // ===== 诊断计数（2026-11-22 排查 ZCode 中流断连）：tail 时定位死因用 =====
  let curTarget = '';
  let upBytes = 0;   // 客户端 → 目标（已写入远端 socket 的字节）
  let downBytes = 0; // 目标 → 客户端（已从远端读出的字节）

  const cleanup = () => {
    if (isClosed) return;
    isClosed = true;
    clearTimeout(authTimer);

    // Web Streams write() 没有取消接口。超时后关闭 socket 以终止底层 I/O；
    // 若 writer 仍有 pending write，releaseLock() 可能失败，后续由 socket close 收尾。
    try { remoteWriter?.releaseLock(); } catch {}
    try { remoteReader?.releaseLock(); } catch {}
    safeCloseRemoteSocket(remoteSocket);
    
    remoteWriter = remoteReader = remoteSocket = null;
    safeCloseWebSocket(webSocket);
  };

  const waitForWebSocketDrain = async () => {
    const deadline = Date.now() + WS_BUFFER_DRAIN_TIMEOUT_MS;
    let delayMs = 10;
    while (webSocket.bufferedAmount > WS_BUFFER_HIGH_WATER) {
      if (isClosed || webSocket.readyState !== WS_READY_STATE_OPEN) {
        const error = new Error('WebSocket closed while waiting for buffer drain');
        error.code = 'WS_DRAIN_CLOSED';
        throw error;
      }
      if (Date.now() >= deadline) {
        const error = new Error('WebSocket send buffer drain timeout');
        error.code = 'WS_DRAIN_TIMEOUT';
        throw error;
      }
      // Workers WebSocket has no documented drain event; use adaptive polling
      // to reduce timer churn under heavy backlog and react quickly near drain.
      await new Promise(resolve => setTimeout(resolve, delayMs));
      delayMs = Math.min(delayMs + 10, 50);
    }
  };

  const pumpRemoteToWebSocket = async () => {
    try {
      while (!isClosed && remoteReader) {
        const { done, value } = await remoteReader.read();

        if (done) break;
        if (webSocket.readyState !== WS_READY_STATE_OPEN) break;
        if (value?.byteLength > 0) {
          await waitForWebSocketDrain();
          downBytes += value.byteLength;
          webSocket.send(value);
        }
      }
    } catch (err) {
      if (err?.code === 'WS_DRAIN_TIMEOUT') {
        debugLog(debug, `[ECH] WS SEND BUFFER TIMEOUT ${curTarget} up=${upBytes} down=${downBytes} code=${err.code}`);
      } else if (err?.code === 'WS_DRAIN_CLOSED') {
        debugLog(debug, `[ECH] WS CLOSED DURING SEND ${curTarget} up=${upBytes} down=${downBytes}`);
      } else {
        // 远端读取异常（对端 RST / 网络中断）
        debugLog(debug, `[ECH] REMOTE READ FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err}`);
      }
    }

    if (!isClosed) {
      if (remoteReader) {
        debugLog(debug, `[ECH] REMOTE EOF ${curTarget} up=${upBytes} down=${downBytes}`);
      }
      try { webSocket.send('CLOSE'); } catch {}
      cleanup();
    }
  };

  const parseAddress = (addr) => {
    const invalid = () => Object.assign(new Error('Invalid target address'), { code: 'INVALID_TARGET' });
    if (typeof addr !== 'string' || !addr || addr.length > 300 || !/^[\x21-\x7e]+$/.test(addr)) throw invalid();
    const value = addr.toLowerCase();
    let host, portText;
    if (value.startsWith('[')) {
      const end = value.indexOf(']');
      if (end <= 1 || value[end + 1] !== ':') throw invalid();
      host = value.slice(1, end);
      portText = value.slice(end + 2);
      if (!host.includes(':') || !/^[0-9a-f:.]+$/.test(host)) throw invalid();
      try { host = normalizeIPv6(host); } catch { throw invalid(); }
    } else {
      const sep = value.lastIndexOf(':');
      if (sep <= 0 || value.indexOf(':') !== sep) throw invalid();
      host = value.slice(0, sep).replace(/\.$/, '');
      portText = value.slice(sep + 1);
      if (!host || host.length > 253 || !host.split('.').every(label => HOST_LABEL.test(label))) throw invalid();
    }
    if (!/^[0-9]{1,5}$/.test(portText)) throw invalid();
    const port = Number(portText);
    if (port < 1 || port > 65535) throw invalid();
    return { host, port };
  };

  const isConnectFailure = (err) => err?.code === 'CONNECT_TIMEOUT' || err?.code === 'CONNECT_FAILED';



  const connectToRemote = async (targetAddr) => {
    curTarget = targetAddr;
    debugLog(debug, `[ECH] CONNECT ${targetAddr}`);
    const { host, port } = parseAddress(targetAddr);
    if (!isAllowedTarget(rules, host, port)) {
      const error = new Error('Target is not allowed by ALLOWED_TARGETS');
      error.code = 'TARGET_NOT_ALLOWED';
      throw error;
    }
    // The fixed ProxyIP fallback is only valid for HTTPS targets.
    const attempts = port === 443 ? [null, ...CF_FALLBACK_HOSTS] : [null];

    for (let i = 0; i < attempts.length; i++) {
      try {
        try {
          remoteSocket = connect({ hostname: attempts[i] || host, port });
        } catch (dialErr) {
          const error = new Error('Remote connect failed');
          error.code = 'CONNECT_FAILED';
          error.cause = dialErr;
          throw error;
        }
        if (remoteSocket.opened) {
          try {
            await withTimeout(remoteSocket.opened, CONNECT_TIMEOUT_MS, 'Remote connect timeout', 'CONNECT_TIMEOUT');
          } catch (openErr) {
            if (openErr.code === 'CONNECT_TIMEOUT') throw openErr;
            const error = new Error('Remote connect failed');
            error.code = 'CONNECT_FAILED';
            error.cause = openErr;
            throw error;
          }
        }

        remoteWriter = remoteSocket.writable.getWriter();
        remoteReader = remoteSocket.readable.getReader();
        debugLog(debug, `[ECH] CONNECTED ${targetAddr} attempt=${i + 1}/${attempts.length}${attempts[i] ? ' (via ProxyIP)' : ''}`);

        webSocket.send('CONNECTED');
        pumpRemoteToWebSocket();
        return;

      } catch (err) {
        debugLog(debug, `[ECH] CONNECT FAIL ${targetAddr} attempt=${i + 1}/${attempts.length} err=${err?.message || err}`);
        // 清理失败的连接
        try { remoteWriter?.releaseLock(); } catch {}
        try { remoteReader?.releaseLock(); } catch {}
        safeCloseRemoteSocket(remoteSocket);
        remoteWriter = remoteReader = remoteSocket = null;

        // 仅连接建立阶段的明确失败才尝试 ProxyIP fallback。
        if (!isConnectFailure(err) || i === attempts.length - 1) {
          throw err;
        }
      }
    }
  };

  // WebSocket message 事件可能在前一个 async handler 尚未完成时再次触发。
  // 用 Promise 队列串行执行，避免 CONNECT/DATA/CLOSE 并发修改 socket 状态。
  webSocket.addEventListener('message', (event) => {
    const data = event.data;
    if (typeof data !== 'string' && !(data instanceof ArrayBuffer)) {
      debugLog(debug, '[ECH] REJECT unsupported WebSocket frame type');
      try {
        if (webSocket.readyState === WS_READY_STATE_OPEN) webSocket.send('ERROR:BAD_FRAME');
      } catch {}
      cleanup();
      return;
    }
    const encodedData = typeof data === 'string' ? encoder.encode(data) : null;
    const messageBytes = encodedData ? encodedData.byteLength : data.byteLength;
    if (encodedData && messageBytes > MAX_CONTROL_FRAME_BYTES) {
      debugLog(debug, '[ECH] REJECT oversized control frame');
      try {
        if (webSocket.readyState === WS_READY_STATE_OPEN) webSocket.send('ERROR:FRAME_TOO_LARGE');
      } catch {}
      cleanup();
      return;
    }
    pendingMessageBytes += messageBytes;
    if (pendingMessageBytes > MAX_PENDING_WS_BYTES) {
      debugLog(debug, `[ECH] WS INPUT BACKLOG ${curTarget} pending=${pendingMessageBytes}`);
      try { if (webSocket.readyState === WS_READY_STATE_OPEN) webSocket.send('ERROR:BACKLOG'); } catch {}
      cleanup();
      return;
    }
    messageQueue = messageQueue.then(async () => {
      try {
        if (isClosed) return;

      if (!authenticated) {
        if (typeof data !== 'string' || !data.startsWith(AUTH_PREFIX)) {
          throw fail('AUTH_REQUIRED', 'Authentication required');
        }
        // TOKEN 配置和客户端认证值统一按首尾空白规范化。
        // TOKEN 环境变量在入口处已 trim；此处对客户端值执行相同规则。
        const supplied = data.slice(AUTH_PREFIX.length).trim();
        const [expected, actual] = await Promise.all([sha256(token), sha256(supplied)]);
        if (!constantTimeEqual(expected, actual)) {
          throw fail('UNAUTHORIZED', 'Unauthorized');
        }
        authenticated = true;
        clearTimeout(authTimer);
        webSocket.send('AUTHENTICATED');
        return;
      }

      if (typeof data === 'string') {
        if (data.startsWith(CONNECT_PREFIX)) {
          if (connectStarted) throw fail('BAD_FRAME', 'Duplicate CONNECT is not allowed');
          const targetField = data.slice(CONNECT_PREFIX.length);
          const sep = targetField.indexOf('|');
          // Accept both CONNECT:<target> and the legacy
          // CONNECT:<target>| form. If a separator is present, it must occur
          // exactly once at the end; no trailing text or extra fields allowed.
          if (sep !== -1 && (sep !== targetField.length - 1 || targetField.indexOf('|', sep + 1) !== -1)) {
            throw fail('BAD_CONNECT_FRAME', 'CONNECT frame contains an invalid target separator');
          }
          const target = sep === -1 ? targetField : targetField.slice(0, sep);
          if (!target) throw fail('BAD_CONNECT_FRAME', 'CONNECT target is empty');
          connectStarted = true;
          // CONNECT is control metadata only. All tunnel payload bytes must use
          // subsequent WebSocket binary frames, never UTF-8 text encoding.
          await connectToRemote(target);
        } else if (data === 'CLOSE') {
          cleanup();
        } else {
          throw fail('BAD_FRAME', 'Unknown control frame');
        }
      } else if (data instanceof ArrayBuffer) {
        if (!remoteWriter) throw fail('BAD_FRAME', 'Binary data received before CONNECTED');
        upBytes += data.byteLength;
        await withTimeout(remoteWriter.write(new Uint8Array(data)), WRITE_TIMEOUT_MS, 'Remote write timeout', 'REMOTE_WRITE_TIMEOUT');
      }
      } finally {
        pendingMessageBytes = Math.max(0, pendingMessageBytes - messageBytes);
      }
    }).catch((err) => {
      debugLog(debug, `[ECH] SESSION FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err} stack=${err?.stack?.split('\n')[0] || ''}`);
      try {
        if (webSocket.readyState === WS_READY_STATE_OPEN) {
          const code = PUBLIC_ERROR_CODES.has(err?.code) ? err.code : 'TUNNEL_ERROR';
          webSocket.send('ERROR:' + code);
        }
      } catch {}
      cleanup();
    });
  });

  webSocket.addEventListener('close', () => { clearTimeout(authTimer); cleanup(); });
  webSocket.addEventListener('error', () => { clearTimeout(authTimer); cleanup(); });
}

function withTimeout(promise, timeoutMs, message, code) {
  let timer;
  return Promise.race([
    Promise.resolve(promise),
    new Promise((_, reject) => {
      timer = setTimeout(() => {
        const error = new Error(message);
        if (code) error.code = code;
        reject(error);
      }, timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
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
    if (ws.readyState === WS_READY_STATE_OPEN || 
        ws.readyState === WS_READY_STATE_CLOSING) {
      ws.close(1000, 'Server closed');
    }
  } catch {}
}