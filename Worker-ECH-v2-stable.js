const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const WS_BUFFER_HIGH_WATER = 1024 * 1024;
const WS_BUFFER_DRAIN_TIMEOUT_MS = 30000;
const CONNECT_TIMEOUT_MS = 15000;
const AUTH_TIMEOUT_MS = 5000;
const WRITE_TIMEOUT_MS = 30000;
const MAX_PENDING_WS_BYTES = 4 * 1024 * 1024;
const MAX_CONTROL_FRAME_CHARS = 512;
const CF_FALLBACK_IPS = ['ProxyIP.CMLiussss.net'];// cm维护

// 环境变量 TOKEN 必须配置为非空值；不提供匿名代理。
const DEFAULT_TOKEN = '';

// 复用 TextEncoder，避免重复创建
const encoder = new TextEncoder();

import { connect } from 'cloudflare:sockets';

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
  return source.split(',').map(v => v.trim()).filter(Boolean).map(raw => {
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
function debugLog(enabled, ...args) { if (enabled) console.log(...args); }

export default {
  async fetch(request, env, ctx) {
    try {
      const token = typeof env.TOKEN === 'string' ? env.TOKEN : DEFAULT_TOKEN;
      if (!token || !token.trim()) {
        return new Response('Worker TOKEN is not configured', { status: 503 });
      }
      if (token.length > MAX_CONTROL_FRAME_CHARS - 5) {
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
      
    } catch (err) {
      return new Response(err.toString(), { status: 500 });
    }
  },
};

async function handleSession(webSocket, token, env, rules) {
  const debug = typeof env.DEBUG === 'string' && ['1', 'true'].includes(env.DEBUG.trim().toLowerCase());
  let authenticated = false;
  let authTimer = setTimeout(() => safeCloseWebSocket(webSocket), AUTH_TIMEOUT_MS);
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
        debugLog(debug, `[ECH] WS SEND BUFFER TIMEOUT ${curTarget} up=${upBytes} down=${downBytes} err=${err.message}`);
      } else if (err?.code === 'WS_DRAIN_CLOSED') {
        debugLog(debug, `[ECH] WS CLOSED DURING SEND ${curTarget} up=${upBytes} down=${downBytes}`);
      } else {
        // 远端读取异常（对端 RST / 网络中断）
        debugLog(debug, `[ECH] REMOTE READ FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err}`);
      }
    }

    if (!isClosed) {
      if (!isClosed && remoteReader) {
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



  const connectToRemote = async (targetAddr, firstFrameData) => {
    curTarget = targetAddr;
    debugLog(debug, `[ECH] CONNECT ${targetAddr} first=${firstFrameData ? firstFrameData.byteLength : 0}B`);
    const { host, port } = parseAddress(targetAddr);
    if (!isAllowedTarget(rules, host, port)) {
      const error = new Error('Target is not allowed by ALLOWED_TARGETS');
      error.code = 'TARGET_NOT_ALLOWED';
      throw error;
    }
    // The fixed ProxyIP fallback is only valid for HTTPS targets.
    const attempts = port === 443 ? [null, ...CF_FALLBACK_IPS] : [null];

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

        // 发送首帧数据
        if (firstFrameData) {
          await withTimeout(remoteWriter.write(firstFrameData), WRITE_TIMEOUT_MS, 'Initial remote write timeout', 'INITIAL_WRITE_TIMEOUT');
        }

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

        // 首帧写入超时后不重试 ProxyIP：写操作可能仍未完成，避免重复发送首帧。
        // 连接建立阶段的超时仍可按 Cloudflare 错误策略尝试 fallback。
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
    if (typeof data === 'string' && data.length > MAX_CONTROL_FRAME_CHARS) { cleanup(); return; }
    const encodedData = typeof data === 'string' ? encoder.encode(data) : null;
    const messageBytes = encodedData ? encodedData.byteLength : data instanceof ArrayBuffer ? data.byteLength : 0;
    pendingMessageBytes += messageBytes;
    if (pendingMessageBytes > MAX_PENDING_WS_BYTES) {
      debugLog(debug, `[ECH] WS INPUT BACKLOG ${curTarget} pending=${pendingMessageBytes}`);
      try { if (webSocket.readyState === WS_READY_STATE_OPEN) webSocket.send('ERROR:Input backlog limit exceeded'); } catch {}
      cleanup();
      return;
    }
    messageQueue = messageQueue.then(async () => {
      try {
        if (isClosed) return;

      if (!authenticated) {
        if (typeof data !== 'string' || !data.startsWith('AUTH:')) throw new Error('Authentication required');
        const supplied = data.slice(5);
        const expectedHash = await crypto.subtle.digest('SHA-256', encoder.encode(token));
        const suppliedHash = await crypto.subtle.digest('SHA-256', encoder.encode(supplied));
        const expected = new Uint8Array(expectedHash);
        const actual = new Uint8Array(suppliedHash);
        let diff = expected.length ^ actual.length;
        for (let i = 0; i < expected.length; i++) diff |= expected[i] ^ actual[i];
        if (diff !== 0) throw new Error('Unauthorized');
        authenticated = true;
        clearTimeout(authTimer);
        webSocket.send('AUTHENTICATED');
        return;
      }

      if (typeof data === 'string') {
        if (data.startsWith('CONNECT:')) {
          if (connectStarted) throw new Error('Duplicate CONNECT is not allowed');
          const sep = data.indexOf('|', 8);
          if (sep < 0) throw new Error('Malformed CONNECT frame');
          connectStarted = true;
          const firstFrameOffset = encodedData.indexOf(124, 8) + 1;
          await connectToRemote(data.substring(8, sep), encodedData.subarray(firstFrameOffset));
        } else if (data === 'CLOSE') {
          cleanup();
        } else {
          const error = new Error('Unknown control frame');
          error.code = 'BAD_FRAME';
          throw error;
        }
      } else if (data instanceof ArrayBuffer) {
        if (!remoteWriter) throw new Error('Binary data received before CONNECTED');
        upBytes += data.byteLength;
        await withTimeout(remoteWriter.write(new Uint8Array(data)), WRITE_TIMEOUT_MS, 'Remote write timeout');
      }
      } finally {
        pendingMessageBytes = Math.max(0, pendingMessageBytes - messageBytes);
      }
    }).catch((err) => {
      debugLog(debug, `[ECH] SESSION FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err} stack=${err?.stack?.split('\n')[0] || ''}`);
      try {
        if (webSocket.readyState === WS_READY_STATE_OPEN) webSocket.send('ERROR:' + (err?.code || 'TUNNEL_ERROR'));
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
