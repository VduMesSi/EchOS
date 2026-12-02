const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const MAX_WS_BUFFERED_BYTES = 1024 * 1024;
const WS_DRAIN_TIMEOUT_MS = 30000;
const TCP_CONNECT_TIMEOUT_MS = 10000;
const TCP_WRITE_TIMEOUT_MS = 10000;
const MAX_PENDING_CLIENT_BYTES = 4 * 1024 * 1024;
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

      // 客户端提交的 Token 必须与服务端非空 Token 完全一致。
      if ((request.headers.get('Sec-WebSocket-Protocol') || '') !== token) {
        return new Response('Unauthorized', { status: 401 });
      }

      const [client, server] = Object.values(new WebSocketPair());
      // 保持二进制帧以 ArrayBuffer 交付，兼容客户端现有处理逻辑。
      server.binaryType = 'arraybuffer';
      server.accept();
      
      handleSession(server).catch(() => safeCloseWebSocket(server));

      // 修复 spread 类型错误
      const responseInit = {
        status: 101,
        webSocket: client
      };
      
      if (token) {
        responseInit.headers = { 'Sec-WebSocket-Protocol': token };
      }

      return new Response(null, responseInit);
      
    } catch (err) {
      return new Response(err.toString(), { status: 500 });
    }
  },
};

async function handleSession(webSocket) {
  let remoteSocket, remoteWriter, remoteReader;
  let isClosed = false;
  let connectStarted = false;
  let messageQueue = Promise.resolve();
  let pendingClientBytes = 0;
  // ===== 诊断计数（2026-11-22 排查 ZCode 中流断连）：tail 时定位死因用 =====
  let curTarget = '';
  let upBytes = 0;   // 客户端 → 目标（已写入远端 socket 的字节）
  let downBytes = 0; // 目标 → 客户端（已从远端读出的字节）

  const waitForWebSocketDrain = async () => {
    const deadline = Date.now() + WS_DRAIN_TIMEOUT_MS;
    while (!isClosed && webSocket.readyState === WS_READY_STATE_OPEN &&
           webSocket.bufferedAmount > MAX_WS_BUFFERED_BYTES) {
      if (Date.now() >= deadline) throw new Error('WebSocket send buffer drain timeout');
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    if (isClosed || webSocket.readyState !== WS_READY_STATE_OPEN) {
      throw new Error('WebSocket is not open');
    }
  };

  const cleanup = () => {
    if (isClosed) return;
    isClosed = true;
    
    try { remoteWriter?.releaseLock(); } catch {}
    try { remoteReader?.releaseLock(); } catch {}
    try { Promise.resolve(remoteSocket?.close()).catch(() => {}); } catch {}
    
    remoteWriter = remoteReader = remoteSocket = null;
    safeCloseWebSocket(webSocket);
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
      // 远端读取异常（对端 RST / 网络中断）：此前被静默吞掉，tail 看不到死因
      console.log(`[ECH] REMOTE READ FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err}`);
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

  const isCFError = (err) => {
    const msg = err?.message?.toLowerCase() || '';
    return msg.includes('proxy request') || 
           msg.includes('cannot connect') || 
           msg.includes('cloudflare');
  };

  const connectToRemote = async (targetAddr, firstFrameData) => {
    curTarget = targetAddr;
    console.log(`[ECH] CONNECT ${targetAddr} first=${firstFrameData ? firstFrameData.length : 0}B`);
    const { host, port } = parseAddress(targetAddr);
    const attempts = [null, ...CF_FALLBACK_IPS];

    for (let i = 0; i < attempts.length; i++) {
      try {
        remoteSocket = connect({
          hostname: attempts[i] || host,
          port
        });

        if (remoteSocket.opened) await withTimeout(remoteSocket.opened, TCP_CONNECT_TIMEOUT_MS, 'TCP connect timeout');

        remoteWriter = remoteSocket.writable.getWriter();
        remoteReader = remoteSocket.readable.getReader();
        console.log(`[ECH] CONNECTED ${targetAddr} attempt=${i + 1}/${attempts.length}${attempts[i] ? ' (via ProxyIP)' : ''}`);

        // 发送首帧数据
        if (firstFrameData) {
          await withTimeout(remoteWriter.write(encoder.encode(firstFrameData)), TCP_WRITE_TIMEOUT_MS, 'TCP first-frame write timeout');
        }

        webSocket.send('CONNECTED');
        pumpRemoteToWebSocket();
        return;

      } catch (err) {
        console.log(`[ECH] CONNECT FAIL ${targetAddr} attempt=${i + 1}/${attempts.length} err=${err?.message || err}`);
        // 清理失败的连接
        try { remoteWriter?.releaseLock(); } catch {}
        try { remoteReader?.releaseLock(); } catch {}
        try { remoteSocket?.close(); } catch {}
        remoteWriter = remoteReader = remoteSocket = null;

        // 如果不是 CF 错误或已是最后尝试，抛出错误
        if (!isCFError(err) || i === attempts.length - 1) {
          throw err;
        }
      }
    }
  };

  // WebSocket message 事件可能在前一个 async handler 尚未完成时再次触发。
  // 用 Promise 队列串行执行，避免 CONNECT/DATA/CLOSE 并发修改 socket 状态。
  webSocket.addEventListener('message', (event) => {
    const incoming = event.data;
    const incomingBytes = typeof incoming === 'string'
      ? encoder.encode(incoming).byteLength
      : incoming instanceof ArrayBuffer ? incoming.byteLength : 0;
    pendingClientBytes += incomingBytes;
    if (pendingClientBytes > MAX_PENDING_CLIENT_BYTES) {
      console.log(`[ECH] CLIENT BACKLOG LIMIT ${curTarget} pending=${pendingClientBytes}`);
      cleanup();
      return;
    }
    messageQueue = messageQueue.then(async () => {
      if (isClosed) return;
      const data = incoming;

      if (typeof data === 'string') {
        if (data.startsWith('CONNECT:')) {
          if (connectStarted) throw new Error('Duplicate CONNECT is not allowed');
          const sep = data.indexOf('|', 8);
          if (sep < 0) throw new Error('Malformed CONNECT frame');
          connectStarted = true;
          await connectToRemote(data.substring(8, sep), data.substring(sep + 1));
        } else if (data.startsWith('DATA:')) {
          if (!remoteWriter) throw new Error('DATA received before CONNECTED');
          const payload = encoder.encode(data.substring(5));
          upBytes += payload.byteLength;
          await withTimeout(remoteWriter.write(payload), TCP_WRITE_TIMEOUT_MS, 'TCP write timeout');
        } else if (data === 'CLOSE') {
          cleanup();
        }
      } else if (data instanceof ArrayBuffer) {
        if (!remoteWriter) throw new Error('Binary data received before CONNECTED');
        upBytes += data.byteLength;
        await withTimeout(remoteWriter.write(new Uint8Array(data)), TCP_WRITE_TIMEOUT_MS, 'TCP write timeout');
      }
    }).catch((err) => {
      console.log(`[ECH] SESSION FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err} stack=${err?.stack?.split('\n')[0] || ''}`);
      try {
        if (webSocket.readyState === WS_READY_STATE_OPEN) webSocket.send('ERROR:' + (err?.message || 'Tunnel error'));
      } catch {}
      cleanup();
    }).finally(() => {
      pendingClientBytes = Math.max(0, pendingClientBytes - incomingBytes);
    });
  });

  webSocket.addEventListener('close', cleanup);
  webSocket.addEventListener('error', cleanup);
}

function safeCloseWebSocket(ws) {
  try {
    if (ws.readyState === WS_READY_STATE_OPEN || 
        ws.readyState === WS_READY_STATE_CLOSING) {
      ws.close(1000, 'Server closed');
    }
  } catch {}
}


function withTimeout(promise, timeoutMs, message) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), timeoutMs);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
