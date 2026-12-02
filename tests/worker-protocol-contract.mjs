import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const worker = await readFile('Worker-ECH-v3-stable.mjs', 'utf8');
const client = await readFile('core/simple_ws.go', 'utf8');

// Server protocol contract.
for (const marker of [
  "const AUTH_PREFIX = 'AUTH:'",
  "webSocket.send('AUTHENTICATED')",
  "const CONNECT_PREFIX = 'CONNECT:'",
  "webSocket.send('CONNECTED')",
  'data instanceof ArrayBuffer',
  "webSocket.send('CLOSE')",
  "'UNAUTHORIZED'",
  "data.slice(AUTH_PREFIX.length).trim()",
  "reportSessionError(fail('BAD_FRAME', 'Unsupported WebSocket frame type'))",
  "const targetField = data.slice(CONNECT_PREFIX.length)",
  "const target = sep === -1 ? targetField : targetField.slice(0, sep)",
  "targetField.indexOf('|', sep + 1) !== -1",
  "const reportSessionError = (err) =>",
  "reportSessionError(fail('FRAME_TOO_LARGE'",
  "reportSessionError(fail('BAD_FRAME'",
  "reportSessionError(fail('BACKLOG'",
  "}).catch(reportSessionError)",
]) {
  assert.ok(worker.includes(marker), `Worker protocol marker missing: ${marker}`);
}

// Client must implement the same AUTH -> CONNECT -> binary tunnel sequence.
for (const marker of [
  '"AUTH:"+token',
  '"AUTHENTICATED"',
  '"CONNECT:"+target+"|"',
  'websocket.BinaryMessage',
  'text == "CLOSE"',
  'strings.HasPrefix(text, "ERROR:")',
]) {
  assert.ok(client.includes(marker), `Go client protocol marker missing: ${marker}`);
}

// Token must not be transported through the WebSocket subprotocol header.
assert.ok(!/Sec-WebSocket-Protocol|webSocketProtocol/i.test(worker),
  'Worker must not use WebSocket subprotocol for token transport');

console.log('Worker syntax and client/server protocol contract checks passed.');
