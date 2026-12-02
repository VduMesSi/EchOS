// ============================================================
// Cloudflare Worker：WebSocket TCP 隧道
//
// 协议
//   客户端 → 服务端
//     文本 "AUTH:<token>"            首条消息。收到 AUTHENTICATED 之前不得发送其他消息。
//     文本 "CONNECT:<host>:<port>"   认证后发送一次。收到 CONNECTED 后才可发送数据。
//     二进制帧                        上行数据（仅在 CONNECTED 之后发送）
//     文本 "CLOSE"                    主动关闭
//   服务端 → 客户端
//     文本 "AUTHENTICATED" / "CONNECTED" / "CLOSE" / "ERROR:<msg>"
//     二进制帧                        下行数据
//
// 环境变量
//   TOKEN            必填，非空。客户端 AUTH 时提交的凭据（自动去除首尾空白）。
//   ALLOWED_TARGETS  必填，逗号分隔的目标白名单，默认拒绝所有目标。
//                    规则格式：host | *.suffix | host:port | *.suffix:port | [ipv6]:port
//                    "*.example.com" 匹配任意层级的子域名，不匹配 example.com 本身。
//   DEBUG            可选。"1" 或 "true" 时输出详细诊断日志；否则只输出脱敏后的错误日志。
// ============================================================

import { connect } from 'cloudflare:sockets';

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;

const LIMITS = Object.freeze({
  AUTH_TIMEOUT_MS: 5000,
  CONNECT_TIMEOUT_MS: 15000,
  WRITE_TIMEOUT_MS: 30000,
  WS_BUFFER_HIGH_WATER: 1024 * 1024,
  WS_BUFFER_DRAIN_TIMEOUT_MS: 30000,
  MAX_PENDING_WS_BYTES: 4 * 1024 * 1024,
  MAX_CONTROL_FRAME_CHARS: 512,
});

// 连接阶段失败时依次尝试的备用地址（cm维护）
const CF_FALLBACK_HOSTS = Object.freeze(['ProxyIP.CMLiussss.net']);

const HOSTNAME_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)*$/;
const IPV6_RE = /^[0-9a-f:.]+$/;
const PORT_RE = /^[0-9]{1,5}$/;

const encoder = new TextEncoder();

// ------------------------------------------------------------
// 错误类型
// ------------------------------------------------------------

// 面向客户端的错误。message 会通过 ERROR: 帧发送，因此只能是固定的、不含内部细节的文本。
class SessionError extends Error {
  constructor(message, code = 'TUNNEL_ERROR') {
    super(message);
    this.name = 'SessionError';
    this.code = code;
  }
}

// 配置错误，仅用于服务端日志。
class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

// ------------------------------------------------------------
// 入口
// ------------------------------------------------------------

export default {
  async fetch(request, env) {
    try {
      const upgrade = request.headers.get('Upgrade');
      if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
        return new URL(request.url).pathname === '/'
          ? textResponse('WebSocket Proxy Server', 200)
          : textResponse('Expected WebSocket', 426);
      }

      const token = typeof env.TOKEN === 'string' ? env.TOKEN.trim() : '';
      if (!token) {
        return textResponse('Worker TOKEN is not configured', 503);
      }

      let rules;
      try {
        rules = getTargetRules(env.ALLOWED_TARGETS);
      } catch (err) {
        console.log(`[ECH] CONFIG ERROR ${err.message}`);
        return textResponse('Invalid ALLOWED_TARGETS configuration', 503);
      }
      if (rules.length === 0) {
        return textResponse('ALLOWED_TARGETS is not configured', 503);
      }

      const [client, server] = Object.values(new WebSocketPair());
      server.accept();
      new TunnelSession(server, {
        token,
        rules,
        debug: isDebugEnabled(env.DEBUG),
      }).start();

      return new Response(null, { status: 101, webSocket: client });
    } catch (err) {
      console.log(`[ECH] FETCH ERROR ${err?.message || err}`);
      return textResponse('Internal error', 500);
    }
  },
};

function textResponse(body, status) {
  return new Response(body, { status });
}

function isDebugEnabled(value) {
  return typeof value === 'string' && ['1', 'true'].includes(value.trim().toLowerCase());
}

// ------------------------------------------------------------
// 白名单：解析一次并缓存，配置变化时重新解析
// ------------------------------------------------------------

let rulesCache = { source: undefined, rules: [] };

function getTargetRules(source) {
  if (source !== rulesCache.source) {
    rulesCache = { source, rules: parseTargetRules(source) };
  }
  return rulesCache.rules;
}

function parseTargetRules(source) {
  if (typeof source !== 'string') return [];
  return source
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
    .map(parseTargetRule);
}

function parseTargetRule(raw) {
  const invalid = () => new ConfigError(`ALLOWED_TARGETS 规则无效: ${raw}`);
  const s = raw.toLowerCase();
  const isBracketed = s.startsWith('[');

  let hostPart;
  let portText = null;

  if (isBracketed) {
    const end = s.indexOf(']');
    if (end < 0) throw invalid();
    hostPart = s.slice(1, end);
    const rest = s.slice(end + 1);
    if (rest) {
      if (rest[0] !== ':') throw invalid();
      portText = rest.slice(1);
    }
    if (!hostPart.includes(':') || !IPV6_RE.test(hostPart)) throw invalid();
    return buildRule(hostPart, false, portText, invalid);
  }

  const parts = s.split(':');
  if (parts.length > 2) throw invalid();
  hostPart = parts[0];
  portText = parts.length === 2 ? parts[1] : null;

  const wildcard = hostPart.startsWith('*.');
  const host = (wildcard ? hostPart.slice(2) : hostPart).replace(/\.$/, '');
  if (!HOSTNAME_RE.test(host)) throw invalid();
  return buildRule(host, wildcard, portText, invalid);
}

function buildRule(host, wildcard, portText, invalid) {
  let port = null;
  if (portText !== null) {
    if (!PORT_RE.test(portText)) throw invalid();
    port = Number(portText);
    if (port < 1 || port > 65535) throw invalid();
  }
  return { host, wildcard, port };
}

function isAllowedTarget(rules, host, port) {
  return rules.some((rule) => {
    if (rule.port !== null && rule.port !== port) return false;
    if (rule.wildcard) {
      return host.length > rule.host.length && host.endsWith(`.${rule.host}`);
    }
    return host === rule.host;
  });
}

// 解析 CONNECT 目标，格式为 host:port 或 [ipv6]:port。只接受可打印 ASCII。
function parseTarget(spec) {
  const invalid = () => new SessionError('Invalid target address', 'INVALID_TARGET');
  if (typeof spec !== 'string' || spec.length === 0 || spec.length > 300 || !/^[\x21-\x7e]+$/.test(spec)) {
    throw invalid();
  }

  const s = spec.toLowerCase();
  let host;
  let portText;

  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end <= 1 || s[end + 1] !== ':') throw invalid();
    host = s.slice(1, end);
    portText = s.slice(end + 2);
    if (!host.includes(':') || !IPV6_RE.test(host)) throw invalid();
  } else {
    const sep = s.lastIndexOf(':');
    if (sep <= 0 || s.indexOf(':') !== sep) throw invalid();
    host = s.slice(0, sep).replace(/\.$/, '');
    portText = s.slice(sep + 1);
    if (!HOSTNAME_RE.test(host)) throw invalid();
  }

  if (!PORT_RE.test(portText)) throw invalid();
  const port = Number(portText);
  if (port < 1 || port > 65535) throw invalid();
  return { host, port };
}

// ------------------------------------------------------------
// 认证辅助
// ------------------------------------------------------------

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ------------------------------------------------------------
// 工具函数
// ------------------------------------------------------------

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// 超时后抛出带 code 的 SessionError。底层 Promise 不会被取消，由调用方关闭 socket 收尾。
function withTimeout(promise, ms, message, code) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new SessionError(message, code)), ms);
  });
  return Promise.race([Promise.resolve(promise), timeout]).finally(() => clearTimeout(timer));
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
// 会话
// ------------------------------------------------------------

class TunnelSession {
  constructor(ws, { token, rules, debug }) {
    this.ws = ws;
    this.token = token;
    this.rules = rules;
    this.debug = debug;

    this.authenticated = false;
    this.authFrameSeen = false;
    this.connectStarted = false;
    this.closed = false;

    // 消息按序串行处理，避免 CONNECT / 数据 / CLOSE 并发修改连接状态
    this.queue = Promise.resolve();
    this.pendingBytes = 0;
    this.authTimer = null;

    this.remote = null; // { socket, writer, reader }
    this.target = '';   // 仅用于调试日志
    this.up = 0;        // 客户端 → 目标 字节数
    this.down = 0;      // 目标 → 客户端 字节数
  }

  // ---------- 日志 ----------

  label() {
    return this.debug ? this.target || '-' : '<redacted>';
  }

  log(msg) {
    if (this.debug) console.log(`[ECH] ${msg}`);
  }

  logError(msg) {
    console.log(`[ECH] ${msg}`);
  }

  // ---------- 生命周期 ----------

  start() {
    this.authTimer = setTimeout(() => this.close('auth timeout'), LIMITS.AUTH_TIMEOUT_MS);
    this.ws.addEventListener('message', (event) => this.onMessage(event.data));
    this.ws.addEventListener('close', () => this.close('ws close'));
    this.ws.addEventListener('error', () => this.close('ws error'));
  }

  close(reason) {
    if (this.closed) return;
    this.closed = true;
    this.log(`CLOSE ${reason} ${this.label()} up=${this.up} down=${this.down}`);

    if (this.authTimer) {
      clearTimeout(this.authTimer);
      this.authTimer = null;
    }

    if (this.remote) {
      const { socket, writer, reader } = this.remote;
      // Web Streams 的 pending read/write 无法取消。releaseLock 可能因此抛错，
      // 随后关闭 socket 会终止底层 I/O。
      try { writer.releaseLock(); } catch {}
      try { reader.releaseLock(); } catch {}
      safeCloseRemoteSocket(socket);
      this.remote = null;
    }

    safeCloseWebSocket(this.ws);
  }

  fail(err) {
    if (this.closed) return;
    const publicMessage = err instanceof SessionError ? err.message : 'Tunnel error';
    this.logError(
      `SESSION FAIL ${this.label()} up=${this.up} down=${this.down} ` +
      `code=${err?.code || 'UNKNOWN'} err=${err?.message || err}`
    );
    try {
      if (this.ws.readyState === WS_READY_STATE_OPEN) {
        this.ws.send(`ERROR:${publicMessage}`);
      }
    } catch {}
    this.close('failure');
  }

  // ---------- 入站消息 ----------

  onMessage(data) {
    if (this.closed) return;

    let bytes;
    if (typeof data === 'string') {
      if (data.length > LIMITS.MAX_CONTROL_FRAME_CHARS) {
        return this.fail(new SessionError('Control frame too large', 'FRAME_TOO_LARGE'));
      }
      // 控制帧最长 512 字符，编码开销可以忽略，因此可以得到准确的字节数
      bytes = encoder.encode(data).byteLength;
    } else if (data instanceof ArrayBuffer) {
      bytes = data.byteLength;
    } else {
      return this.fail(new SessionError('Unsupported frame type', 'BAD_FRAME'));
    }

    // 认证前只接受一条 AUTH: 文本帧。客户端必须等待 AUTHENTICATED 后再发送其他消息。
    // 这样未认证连接的资源消耗是固定的，不会因大量消息占用 CPU 或内存。
    if (!this.authenticated) {
      if (this.authFrameSeen) {
        return this.fail(new SessionError('Message received before AUTHENTICATED', 'AUTH_REQUIRED'));
      }
      this.authFrameSeen = true;
      if (typeof data !== 'string' || !data.startsWith('AUTH:')) {
        return this.fail(new SessionError('Authentication required', 'AUTH_REQUIRED'));
      }
    }

    if (this.pendingBytes + bytes > LIMITS.MAX_PENDING_WS_BYTES) {
      return this.fail(new SessionError('Input backlog limit exceeded', 'BACKLOG'));
    }

    this.pendingBytes += bytes;
    this.queue = this.queue
      .then(() => this.handle(data))
      .catch((err) => this.fail(err))
      .finally(() => {
        this.pendingBytes -= bytes;
      });
  }

  async handle(data) {
    if (this.closed) return;

    if (typeof data === 'string') {
      if (data.startsWith('AUTH:')) return this.handleAuth(data.slice(5));
      if (!this.authenticated) {
        throw new SessionError('Authentication required', 'AUTH_REQUIRED');
      }
      if (data.startsWith('CONNECT:')) return this.handleConnect(data.slice(8));
      if (data === 'CLOSE') return this.close('client close');
      throw new SessionError('Unknown control frame', 'BAD_FRAME');
    }

    // 二进制帧：上行数据，原样写入远端，不经过文本编码
    if (!this.authenticated) {
      throw new SessionError('Authentication required', 'AUTH_REQUIRED');
    }
    if (!this.remote) {
      throw new SessionError('Binary data received before CONNECTED', 'BAD_FRAME');
    }
    const payload = new Uint8Array(data);
    this.up += payload.byteLength;
    await this.writeRemote(payload);
  }

  // ---------- 认证 ----------

  async handleAuth(supplied) {
    if (this.authenticated) {
      throw new SessionError('Already authenticated', 'BAD_FRAME');
    }
    // 两边都先做 SHA-256，使比较时间与长度无关，且得到定长输入
    const [expected, actual] = await Promise.all([sha256(this.token), sha256(supplied)]);
    if (!constantTimeEqual(expected, actual)) {
      throw new SessionError('Unauthorized', 'UNAUTHORIZED');
    }
    this.authenticated = true;
    clearTimeout(this.authTimer);
    this.authTimer = null;
    this.ws.send('AUTHENTICATED');
  }

  // ---------- 连接 ----------

  async handleConnect(spec) {
    if (this.connectStarted) {
      throw new SessionError('Duplicate CONNECT is not allowed', 'BAD_FRAME');
    }
    this.connectStarted = true;
    this.target = typeof spec === 'string' ? spec : '';

    const { host, port } = parseTarget(spec);
    if (!isAllowedTarget(this.rules, host, port)) {
      throw new SessionError('Target is not allowed', 'TARGET_NOT_ALLOWED');
    }

    this.log(`CONNECT ${this.target}`);
    await this.openRemote(host, port);
  }

  // 只有连接阶段的失败才会触发备用地址重试。
  // 首帧和数据写入不在这里进行，因此写超时不会导致重复发送。
  async openRemote(host, port) {
    const hostnames = [host, ...CF_FALLBACK_HOSTS];

    for (let i = 0; i < hostnames.length; i++) {
      let socket = null;
      try {
        socket = connect({ hostname: hostnames[i], port });
        if (socket.opened) {
          await withTimeout(
            socket.opened,
            LIMITS.CONNECT_TIMEOUT_MS,
            'Remote connect timeout',
            'CONNECT_TIMEOUT'
          );
        }

        const writer = socket.writable.getWriter();
        const reader = socket.readable.getReader();
        this.remote = { socket, writer, reader };

        this.log(
          `CONNECTED ${this.label()} attempt=${i + 1}/${hostnames.length}` +
          `${i > 0 ? ' (via fallback)' : ''}`
        );
        this.ws.send('CONNECTED');
        this.pumpRemote();
        return;
      } catch (err) {
        this.logError(
          `CONNECT FAIL ${this.label()} attempt=${i + 1}/${hostnames.length} ` +
          `err=${err?.message || err}`
        );
        safeCloseRemoteSocket(socket);
      }
    }

    throw new SessionError('Remote connect failed', 'CONNECT_FAILED');
  }

  // ---------- 数据转发 ----------

  async writeRemote(payload) {
    await withTimeout(
      this.remote.writer.write(payload),
      LIMITS.WRITE_TIMEOUT_MS,
      'Remote write timeout',
      'REMOTE_WRITE_TIMEOUT'
    );
  }

  async waitForDrain() {
    if (this.ws.bufferedAmount <= LIMITS.WS_BUFFER_HIGH_WATER) return;

    // Workers 的 WebSocket 没有可用的 drain 事件，只能轮询 bufferedAmount。
    // 间隔从 10ms 逐步增长到 50ms，减少积压时的定时器开销。
    const deadline = Date.now() + LIMITS.WS_BUFFER_DRAIN_TIMEOUT_MS;
    let delayMs = 10;
    while (this.ws.bufferedAmount > LIMITS.WS_BUFFER_HIGH_WATER) {
      if (this.closed || this.ws.readyState !== WS_READY_STATE_OPEN) {
        throw new SessionError('WebSocket closed while waiting for buffer drain', 'WS_DRAIN_CLOSED');
      }
      if (Date.now() >= deadline) {
        throw new SessionError('WebSocket send buffer drain timeout', 'WS_DRAIN_TIMEOUT');
      }
      await sleep(delayMs);
      delayMs = Math.min(delayMs + 10, 50);
    }
  }

  async pumpRemote() {
    const remote = this.remote;
    try {
      while (!this.closed) {
        const { done, value } = await remote.reader.read();

        if (done) {
          this.log(`REMOTE EOF ${this.label()} up=${this.up} down=${this.down}`);
          break;
        }
        if (!value || value.byteLength === 0) continue;

        await this.waitForDrain();
        if (this.closed || this.ws.readyState !== WS_READY_STATE_OPEN) break;

        this.down += value.byteLength;
        this.ws.send(value);
      }
    } catch (err) {
      if (err?.code === 'WS_DRAIN_TIMEOUT') {
        this.logError(`WS SEND BUFFER TIMEOUT ${this.label()} up=${this.up} down=${this.down}`);
      } else if (err?.code === 'WS_DRAIN_CLOSED') {
        this.log(`WS CLOSED DURING SEND ${this.label()} up=${this.up} down=${this.down}`);
      } else if (!this.closed) {
        this.logError(
          `REMOTE READ FAIL ${this.label()} up=${this.up} down=${this.down} ` +
          `err=${err?.message || err}`
        );
      }
    }

    if (!this.closed) {
      try { this.ws.send('CLOSE'); } catch {}
      this.close('remote ended');
    }
  }
}
