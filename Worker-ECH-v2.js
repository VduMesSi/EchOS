const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const WS_BUFFER_HIGH_WATER = 1024 * 1024;
const WS_BUFFER_DRAIN_TIMEOUT_MS = 30000;
const CONNECT_TIMEOUT_MS = 15000;
const AUTH_TIMEOUT_MS = 5000;
const WRITE_TIMEOUT_MS = 30000;
const MAX_PENDING_WS_BYTES = 4 * 1024 * 1024;
const CF_FALLBACK_IPS = ['ProxyIP.CMLiussss.net'];// cm维护

// 环境变量 TOKEN 必须配置为非空值；不提供匿名代理。
const DEFAULT_TOKEN = '';

// 复用 TextEncoder，避免重复创建
const encoder = new TextEncoder();

import { connect } from 'cloudflare:sockets';

export default {
  async fetch(request, env, ctx) {
    try {
      const token = typeof env.TOKEN === 'string' ? env.TOKEN : DEFAULT_TOKEN;
      if (!token || !token.trim()) {
        return new Response('Worker TOKEN is not configured', { status: 503 });
      }
      const upgradeHeader = request.headers.get('Upgrade');
      
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
        return new URL(request.url).pathname === '/' 
          ? new Response('WebSocket Proxy Server', { status: 200 })
          : new Response('Expected WebSocket', { status: 426 });
      }

      // Token 在升级后通过首条应用层消息认证，不放入 WebSocket 子协议头。
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      handleSession(server, token, env).catch(() => safeCloseWebSocket(server));
      return new Response(null, { status: 101, webSocket: client });
      
    } catch (err) {
      return new Response(err.toString(), { status: 500 });
    }
  },
};

async function handleSession(webSocket, token, env) {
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
        console.log(`[ECH] WS SEND BUFFER TIMEOUT ${curTarget} up=${upBytes} down=${downBytes} err=${err.message}`);
      } else if (err?.code === 'WS_DRAIN_CLOSED') {
        console.log(`[ECH] WS CLOSED DURING SEND ${curTarget} up=${upBytes} down=${downBytes}`);
      } else {
        // 远端读取异常（对端 RST / 网络中断）
        console.log(`[ECH] REMOTE READ FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err}`);
      }
    }

    if (!isClosed) {
      if (!isClosed && remoteReader) {
        console.log(`[ECH] REMOTE EOF ${curTarget} up=${upBytes} down=${downBytes}`);
      }
      try { webSocket.send('CLOSE'); } catch {}
      cleanup();
    }
  };

  const parseAddress = (addr) => {
    if (typeof addr !== 'string' || !addr || /[\s|]/.test(addr)) {
      throw new Error('Invalid target address');
    }

    let host, portText;
    if (addr.startsWith('[')) {
      const end = addr.indexOf(']');
      if (end <= 1 || addr[end + 1] !== ':' || addr.indexOf(']', end + 1) !== -1) {
        throw new Error('Invalid IPv6 target address');
      }
      host = addr.slice(1, end);
      portText = addr.slice(end + 2);
      if (!host.includes(':')) throw new Error('Invalid bracketed IP address');
    } else {
      const sep = addr.lastIndexOf(':');
      if (sep <= 0 || addr.indexOf(':') !== sep) {
        throw new Error('Target must be host:port or [IPv6]:port');
      }
      host = addr.slice(0, sep);
      portText = addr.slice(sep + 1);
    }

    if (!host || !/^[0-9]{1,5}$/.test(portText)) {
      throw new Error('Invalid target host or port');
    }
    const port = Number(portText);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('Target port must be between 1 and 65535');
    }
    return { host, port };
  };

  const isConnectFailure = (err) => err?.code === 'CONNECT_TIMEOUT' || err?.code === 'CONNECT_FAILED';

  const isAllowedTarget = (host, port) => {
    const rules = typeof env.ALLOWED_TARGETS === 'string'
      ? env.ALLOWED_TARGETS.split(',').map(v => v.trim().toLowerCase()).filter(Boolean)
      : [];
    if (!rules.length) return false; // 默认拒绝所有目标，必须显式配置
    const normalizedHost = host.toLowerCase().replace(/\\.$/, '');
    return rules.some(rule => {
      const [ruleHost, rulePort] = rule.startsWith('[')
        ? [rule.slice(1, rule.indexOf(']')), rule.slice(rule.indexOf(']') + 2)]
        : rule.split(':');
      if (rulePort && Number(rulePort) !== port) return false;
      if (ruleHost.startsWith('*.')) {
        const suffix = ruleHost.slice(1);
        return normalizedHost.endsWith(suffix) && normalizedHost.length > suffix.length;
      }
      return normalizedHost === ruleHost;
    });
  };

  const connectToRemote = async (targetAddr, firstFrameData) => {
    curTarget = targetAddr;
    console.log(`[ECH] CONNECT ${targetAddr} first=${firstFrameData ? firstFrameData.byteLength : 0}B`);
    const { host, port } = parseAddress(targetAddr);
    if (!isAllowedTarget(host, port)) {
      const error = new Error('Target is not allowed by ALLOWED_TARGETS');
      error.code = 'TARGET_NOT_ALLOWED';
      throw error;
    }
    const attempts = [null, ...CF_FALLBACK_IPS];

    for (let i = 0; i < attempts.length; i++) {
      try {
        remoteSocket = connect({ hostname: attempts[i] || host, port });
        if (remoteSocket.opened) {
          try {
            await withTimeout(remoteSocket.opened, CONNECT_TIMEOUT_MS, 'Remote connect timeout', 'CONNECT_TIMEOUT');
          } catch (openErr) {
            if (!openErr.code) openErr.code = 'CONNECT_FAILED';
            throw openErr;
          }
        }

        remoteWriter = remoteSocket.writable.getWriter();
        remoteReader = remoteSocket.readable.getReader();
        console.log(`[ECH] CONNECTED ${targetAddr} attempt=${i + 1}/${attempts.length}${attempts[i] ? ' (via ProxyIP)' : ''}`);

        // 发送首帧数据
        if (firstFrameData) {
          await withTimeout(remoteWriter.write(firstFrameData), WRITE_TIMEOUT_MS, 'Initial remote write timeout', 'INITIAL_WRITE_TIMEOUT');
        }

        webSocket.send('CONNECTED');
        pumpRemoteToWebSocket();
        return;

      } catch (err) {
        console.log(`[ECH] CONNECT FAIL ${targetAddr} attempt=${i + 1}/${attempts.length} err=${err?.message || err}`);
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
    const encodedData = typeof data === 'string' ? encoder.encode(data) : null;
    const messageBytes = encodedData ? encodedData.byteLength : data instanceof ArrayBuffer ? data.byteLength : 0;
    pendingMessageBytes += messageBytes;
    if (pendingMessageBytes > MAX_PENDING_WS_BYTES) {
      console.log(`[ECH] WS INPUT BACKLOG ${curTarget} pending=${pendingMessageBytes}`);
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
        } else if (data.startsWith('DATA:')) {
          if (!remoteWriter) throw new Error('DATA received before CONNECTED');
          const payload = encodedData.subarray(5);
          upBytes += payload.byteLength;
          await withTimeout(remoteWriter.write(payload), WRITE_TIMEOUT_MS, 'Remote write timeout', 'REMOTE_WRITE_TIMEOUT');
        } else if (data === 'CLOSE') {
          cleanup();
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
      console.log(`[ECH] SESSION FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err} stack=${err?.stack?.split('\n')[0] || ''}`);
      try {
        if (webSocket.readyState === WS_READY_STATE_OPEN) webSocket.send('ERROR:' + (err?.message || 'Tunnel error'));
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
