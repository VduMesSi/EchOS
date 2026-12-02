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

// Generic public TCP target policy. Resolve names through DoH, validate every
// returned address, then dial the selected IP to prevent a second DNS lookup
// from rebinding the target between validation and connect().
const DEFAULT_ALLOWED_PORTS = '80,443';
let allowedPortsCache = { source: Symbol('unset'), ports: new Set() };

function parseAllowedPorts(source) {
  const value = typeof source === 'string' && source.trim()
    ? source.trim() : DEFAULT_ALLOWED_PORTS;
  const items = value.split(',').map(x => x.trim());
  if (!items.length || items.some(x => !/^[0-9]{1,5}$/.test(x))) {
    throw new Error('Invalid ALLOWED_PORTS');
  }
  const ports = new Set(items.map(Number));
  if ([...ports].some(p => p < 1 || p > 65535)) throw new Error('Invalid ALLOWED_PORTS');
  return ports;
}
function getAllowedPorts(source) {
  if (source !== allowedPortsCache.source) {
    allowedPortsCache = { source, ports: parseAllowedPorts(source) };
  }
  return allowedPortsCache.ports;
}
function ipv4ToNumber(address) {
  if (typeof address !== 'string') return null;
  const parts = address.split('.');
  if (parts.length !== 4 || parts.some(x => !/^(0|[1-9][0-9]{0,2})$/.test(x))) return null;
  const nums = parts.map(Number);
  if (nums.some(x => x > 255)) return null;
  return (((nums[0] * 256 + nums[1]) * 256 + nums[2]) * 256 + nums[3]) >>> 0;
}
function inIPv4Range(ip, network, prefix) {
  const value = ipv4ToNumber(ip);
  const base = ipv4ToNumber(network);
  if (value === null || base === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (value & mask) === (base & mask);
}
function isPublicIPv4(ip) {
  if (ipv4ToNumber(ip) === null) return false;
  const blocked = [
    ['0.0.0.0',8], ['10.0.0.0',8], ['100.64.0.0',10], ['127.0.0.0',8],
    ['169.254.0.0',16], ['172.16.0.0',12], ['192.0.0.0',24],
    ['192.0.2.0',24], ['192.88.99.0',24], ['192.168.0.0',16],
    ['198.18.0.0',15], ['198.51.100.0',24], ['203.0.113.0',24],
    ['224.0.0.0',4], ['240.0.0.0',4],
  ];
  return !blocked.some(([network, prefix]) => inIPv4Range(ip, network, prefix));
}
function ipv6ToBigInt(input) {
  let value = input.toLowerCase();
  if (value.includes('.')) {
    const index = value.lastIndexOf(':');
    const v4 = ipv4ToNumber(value.slice(index + 1));
    if (v4 === null) return null;
    value = value.slice(0, index) + ':' + ((v4 >>> 16) & 0xffff).toString(16) + ':' + (v4 & 0xffff).toString(16);
  }
  if ((value.match(/::/g) || []).length > 1) return null;
  const halves = value.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  if ([...left, ...right].some(x => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  let groups;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    groups = left;
  } else {
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  }
  return groups.reduce((acc, part) => (acc << 16n) | BigInt(parseInt(part, 16)), 0n);
}
function inIPv6Range(value, network, prefix) {
  const base = ipv6ToBigInt(network);
  if (base === null) return false;
  const bits = BigInt(prefix);
  const mask = ((1n << bits) - 1n) << (128n - bits);
  return (value & mask) === (base & mask);
}
function isPublicIPv6(ip) {
  const value = ipv6ToBigInt(ip);
  if (value === null) return false;
  // Accept only global-unicast space, then exclude special-purpose,
  // transition, private, link-local, multicast and documentation ranges.
  if (!inIPv6Range(value, '2000::', 3)) return false;
  const blocked = [
    ['2001::', 23],       // IETF special-purpose assignments
    ['2001:db8::', 32],   // documentation
    ['2002::', 16],       // 6to4
    ['3fff::', 20],       // documentation
  ];
  return !blocked.some(([network, prefix]) => inIPv6Range(value, network, prefix));
}
function isIPAddress(host) {
  return host.includes(':') || ipv4ToNumber(host) !== null;
}
function isPublicAddress(address) {
  return address.includes(':') ? isPublicIPv6(address) : isPublicIPv4(address);
}
async function queryDNS(host, type) {
  const url = 'https://cloudflare-dns.com/dns-query?name=' +
    encodeURIComponent(host) + '&type=' + type;
  const response = await fetch(url, { headers: { accept: 'application/dns-json' } });
  if (!response.ok) throw new Error('DNS query failed');
  const data = await response.json();
  if (data.Status !== 0 && data.Status !== 3) throw new Error('DNS lookup failed');
  if (!Array.isArray(data.Answer)) return [];
  const wanted = type === 'A' ? 1 : 28;
  return data.Answer.filter(item => item.type === wanted && typeof item.data === 'string')
    .map(item => item.data.replace(/^\[|\]$/g, '').replace(/\.$/, ''));
}
async function resolvePublicTargets(host) {
  if (isIPAddress(host)) {
    if (!isPublicAddress(host)) throw fail('TARGET_NOT_ALLOWED', 'Non-public IP target is blocked');
    return [host];
  }
  const [v4, v6] = await Promise.all([queryDNS(host, 'A'), queryDNS(host, 'AAAA')]);
  const addresses = [...new Set([...v4, ...v6])];
  if (!addresses.length) throw fail('CONNECT_FAILED', 'Target hostname has no address records');
  if (addresses.some(address => !isPublicAddress(address))) {
    throw fail('TARGET_NOT_ALLOWED', 'Hostname resolves to a non-public IP address');
  }
  return addresses;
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
      let allowedPorts;
      try { allowedPorts = getAllowedPorts(env.ALLOWED_PORTS); }
      catch { return new Response('Invalid ALLOWED_PORTS configuration', { status: 503 }); }
      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      handleSession(server, token, env, allowedPorts).catch(() => safeCloseWebSocket(server));
      return new Response(null, { status: 101, webSocket: client });
      
    } catch {
      return new Response('Internal Server Error', { status: 500 });
    }
  },
};

async function handleSession(webSocket, token, env, allowedPorts) {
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

  const reportSessionError = (err) => {
    debugLog(debug, `[ECH] SESSION FAIL ${curTarget} up=${upBytes} down=${downBytes} err=${err?.message || err}`);
    try {
      if (webSocket.readyState === WS_READY_STATE_OPEN) {
        const code = PUBLIC_ERROR_CODES.has(err?.code) ? err.code : 'TUNNEL_ERROR';
        webSocket.send('ERROR:' + code);
      }
    } catch {}
    cleanup();
  };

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
    if (!allowedPorts.has(port)) {
      throw fail('TARGET_NOT_ALLOWED', 'Target port is not allowed');
    }
    const targets = await resolvePublicTargets(host);
    let lastError;
    for (let i = 0; i < targets.length; i++) {
      const address = targets[i];
      try {
        try {
          remoteSocket = connect({ hostname: address, port });
        } catch (dialErr) {
          const error = fail('CONNECT_FAILED', 'Remote connect failed');
          error.cause = dialErr;
          throw error;
        }
        if (remoteSocket.opened) {
          try {
            await withTimeout(remoteSocket.opened, CONNECT_TIMEOUT_MS, 'Remote connect timeout', 'CONNECT_TIMEOUT');
          } catch (openErr) {
            if (openErr.code === 'CONNECT_TIMEOUT') throw openErr;
            const error = fail('CONNECT_FAILED', 'Remote connect failed');
            error.cause = openErr;
            throw error;
          }
        }
        remoteWriter = remoteSocket.writable.getWriter();
        remoteReader = remoteSocket.readable.getReader();
        debugLog(debug, `[ECH] CONNECTED ${targetAddr} via=${address} address=${i + 1}/${targets.length}`);
        webSocket.send('CONNECTED');
        pumpRemoteToWebSocket();
        return;
      } catch (err) {
        lastError = err;
        debugLog(debug, `[ECH] CONNECT FAIL ${targetAddr} via=${address} err=${err?.message || err}`);
        try { remoteWriter?.releaseLock(); } catch {}
        try { remoteReader?.releaseLock(); } catch {}
        safeCloseRemoteSocket(remoteSocket);
        remoteWriter = remoteReader = remoteSocket = null;
        if (err?.code === 'TARGET_NOT_ALLOWED' || i === targets.length - 1) throw err;
      }
    }
    throw lastError || fail('CONNECT_FAILED', 'Remote connect failed');
  };

  // 所有消息（包括帧类型、长度和积压错误）都进入同一队列。
  // 不能在 message 事件同步分支直接 cleanup()，否则会与队列中尚未完成的
  // remoteWriter.write() 并发释放 writer/socket。
  webSocket.addEventListener('message', (event) => {
    const data = event.data;
    const supportedFrame = typeof data === 'string' || data instanceof ArrayBuffer;
    const messageBytes = typeof data === 'string'
      ? encoder.encode(data).byteLength
      : data instanceof ArrayBuffer ? data.byteLength : 0;
    pendingMessageBytes += messageBytes;
    const backlogExceeded = pendingMessageBytes > MAX_PENDING_WS_BYTES;

    messageQueue = messageQueue.then(async () => {
      try {
        if (isClosed) return;
        if (!supportedFrame) {
          throw fail('BAD_FRAME', 'Unsupported WebSocket frame type');
        }
        if (typeof data === 'string' && messageBytes > MAX_CONTROL_FRAME_BYTES) {
          throw fail('FRAME_TOO_LARGE', 'Control frame exceeds the byte limit');
        }
        if (backlogExceeded) {
          throw fail('BACKLOG', 'WebSocket input backlog exceeded');
        }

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
        } else {
          if (!remoteWriter) throw fail('BAD_FRAME', 'Binary data received before CONNECTED');
          upBytes += data.byteLength;
          await withTimeout(remoteWriter.write(new Uint8Array(data)), WRITE_TIMEOUT_MS, 'Remote write timeout', 'REMOTE_WRITE_TIMEOUT');
        }
      } finally {
        // 包括 BACKLOG 超限帧在内，所有入队帧都会在 finally 中回退计数。
        pendingMessageBytes = Math.max(0, pendingMessageBytes - messageBytes);
      }
    }).catch(reportSessionError);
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