import { createHash } from 'node:crypto';
import http from 'node:http';
import { runCiVerify } from './ci-verify.mjs';
import { createSwarmManager, DaemonHttpError, loadSandboxModule } from './swarm.mjs';

export const DAEMON_VERSION = '3.5.0';
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const LOCAL_ORIGIN_RE = /^(?:https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?|vscode-webview:\/\/.+)$/i;

function applyCorsHeaders(req, res) {
  const origin = req.headers.origin;
  if (typeof origin === 'string' && LOCAL_ORIGIN_RE.test(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Authorization');
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function sendError(res, statusCode, code, message, extraHeaders = {}) {
  sendJson(
    res,
    statusCode,
    {
      error: code,
      message,
    },
    extraHeaders
  );
}

async function readJsonBody(req) {
  const contentLengthHeader = req.headers['content-length'];
  if (contentLengthHeader !== undefined) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) {
      throw new DaemonHttpError(413, 'payload_too_large', `Request body exceeds ${MAX_BODY_BYTES} bytes.`);
    }
  }

  const chunks = [];
  let total = 0;

  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      req.destroy();
      throw new DaemonHttpError(413, 'payload_too_large', `Request body exceeds ${MAX_BODY_BYTES} bytes.`);
    }
    chunks.push(chunk);
  }

  if (total === 0) return {};
  const raw = Buffer.concat(chunks).toString('utf8');
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new DaemonHttpError(400, 'invalid_json', `Invalid JSON request body: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new DaemonHttpError(400, 'invalid_body', 'Request body must be a JSON object.');
  }
  return parsed;
}

function safeDecodeParam(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new DaemonHttpError(400, 'invalid_path_param', `Malformed URL path parameter: "${value}"`);
  }
}

function formatSseEvent(event) {
  return `id: ${event.seq}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
}

function encodeWsFrame(opcode, payloadBuffer) {
  const len = payloadBuffer.length;
  let header;
  if (len <= 125) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payloadBuffer]);
}

function encodeWsTextFrame(text) {
  return encodeWsFrame(0x1, Buffer.from(text, 'utf8'));
}

function encodeWsCloseFrame(code = 1000) {
  const payload = Buffer.alloc(2);
  payload.writeUInt16BE(code, 0);
  return encodeWsFrame(0x8, payload);
}

function encodeWsPongFrame(payload) {
  return encodeWsFrame(0xa, payload);
}

function createWsFrameDecoder(onFrame) {
  let buffer = Buffer.alloc(0);

  return (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 2) {
      const byte0 = buffer[0];
      const byte1 = buffer[1];
      const opcode = byte0 & 0x0f;
      const masked = (byte1 & 0x80) !== 0;
      let payloadLen = byte1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (buffer.length < 4) return;
        payloadLen = buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (buffer.length < 10) return;
        const bigLen = buffer.readBigUInt64BE(2);
        if (bigLen > BigInt(MAX_BODY_BYTES)) {
          onFrame(0x8, Buffer.alloc(0));
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      const maskLen = masked ? 4 : 0;
      if (buffer.length < offset + maskLen + payloadLen) return;

      let payload = buffer.subarray(offset + maskLen, offset + maskLen + payloadLen);
      if (masked) {
        const maskKey = buffer.subarray(offset, offset + 4);
        const unmasked = Buffer.alloc(payloadLen);
        for (let i = 0; i < payloadLen; i += 1) {
          unmasked[i] = payload[i] ^ maskKey[i & 3];
        }
        payload = unmasked;
      }

      buffer = buffer.subarray(offset + maskLen + payloadLen);
      onFrame(opcode, payload);
    }
  };
}

function matchPath(pathname) {
  if (pathname === '/v1/health') return { route: 'health' };
  if (pathname === '/v1/sessions') return { route: 'sessions' };
  if (pathname === '/v1/swarm') return { route: 'swarm' };
  if (pathname === '/v1/ci/verify') return { route: 'ci_verify' };

  const sessionEvents = pathname.match(/^\/v1\/sessions\/([^/]+)\/events$/);
  if (sessionEvents) {
    return { route: 'session_events', id: safeDecodeParam(sessionEvents[1]) };
  }

  const sessionById = pathname.match(/^\/v1\/sessions\/([^/]+)$/);
  if (sessionById) {
    return { route: 'session_by_id', id: safeDecodeParam(sessionById[1]) };
  }

  const hunkApprove = pathname.match(/^\/v1\/hunks\/([^/]+)\/approve$/);
  if (hunkApprove) {
    return { route: 'hunk_approve', id: safeDecodeParam(hunkApprove[1]) };
  }

  return { route: 'not_found' };
}

/**
 * Starts the headless SSANJ Code HTTP + SSE + RFC 6455 WebSocket daemon.
 */
export async function createDaemonServer({
  repoRoot,
  port = 0,
  host = '127.0.0.1',
  allowHosts = [],
  sandbox,
  verifier,
} = {}) {
  const swarm = createSwarmManager({ repoRoot, allowHosts, sandbox });
  const openSseResponses = new Set();
  const openWsSockets = new Set();
  let closing = false;
  let closePromise = null;

  async function getSandboxHealth() {
    try {
      const mod = await loadSandboxModule(sandbox);
      if (typeof mod.probeSandboxCapabilities === 'function') {
        return mod.probeSandboxCapabilities();
      }
      return { mode: 'unknown', notes: ['probeSandboxCapabilities not exported'] };
    } catch (err) {
      return { mode: 'unavailable', notes: [err.message] };
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      applyCorsHeaders(req, res);

      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }

      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      const matched = matchPath(url.pathname);

      if (matched.route === 'health') {
        if (req.method !== 'GET') {
          sendError(res, 405, 'method_not_allowed', 'Use GET for /v1/health.', { Allow: 'GET, OPTIONS' });
          return;
        }
        const sandboxCaps = await getSandboxHealth();
        sendJson(res, 200, {
          status: 'ok',
          version: DAEMON_VERSION,
          sessions: swarm.getSessionCount(),
          sandbox: sandboxCaps,
        });
        return;
      }

      if (matched.route === 'sessions') {
        if (req.method !== 'POST') {
          sendError(res, 405, 'method_not_allowed', 'Use POST for /v1/sessions.', { Allow: 'POST, OPTIONS' });
          return;
        }
        const body = await readJsonBody(req);
        const session = swarm.createSession({
          name: body.name,
          repoRoot: body.repoRoot,
          allowHosts: body.allowHosts,
          metadata: body.metadata,
        });
        sendJson(res, 201, session);
        return;
      }

      if (matched.route === 'session_by_id') {
        if (req.method !== 'GET') {
          sendError(res, 405, 'method_not_allowed', 'Use GET for /v1/sessions/:id.', { Allow: 'GET, OPTIONS' });
          return;
        }
        const session = swarm.getSession(matched.id);
        if (!session) {
          sendError(res, 404, 'session_not_found', `Session not found: "${matched.id}"`);
          return;
        }
        sendJson(res, 200, session);
        return;
      }

      if (matched.route === 'swarm') {
        if (req.method !== 'POST') {
          sendError(res, 405, 'method_not_allowed', 'Use POST for /v1/swarm.', { Allow: 'POST, OPTIONS' });
          return;
        }
        const body = await readJsonBody(req);
        const result = await swarm.dispatchSwarm({
          sessionId: body.sessionId,
          lanes: body.lanes,
        });
        sendJson(res, 200, result);
        return;
      }

      if (matched.route === 'session_events') {
        if (req.method !== 'GET') {
          sendError(res, 405, 'method_not_allowed', 'Use GET for /v1/sessions/:id/events.', { Allow: 'GET, OPTIONS' });
          return;
        }
        const since = Number(url.searchParams.get('since') ?? 0);
        const existingEvents = swarm.getSessionEvents(matched.id, { since });
        if (existingEvents === null) {
          sendError(res, 404, 'session_not_found', `Session not found: "${matched.id}"`);
          return;
        }

        if (url.searchParams.get('format') === 'json') {
          sendJson(res, 200, {
            sessionId: matched.id,
            events: existingEvents,
          });
          return;
        }

        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        res.flushHeaders();
        openSseResponses.add(res);

        for (const event of existingEvents) {
          res.write(formatSseEvent(event));
        }

        const unsubscribe = swarm.subscribe(matched.id, (event) => {
          if (closing || res.destroyed || res.writableEnded) return;
          res.write(formatSseEvent(event));
        });

        const cleanup = () => {
          unsubscribe();
          openSseResponses.delete(res);
        };
        req.on('close', cleanup);
        res.on('close', cleanup);
        return;
      }

      if (matched.route === 'hunk_approve') {
        if (req.method !== 'POST') {
          sendError(res, 405, 'method_not_allowed', 'Use POST for /v1/hunks/:id/approve.', { Allow: 'POST, OPTIONS' });
          return;
        }
        const body = await readJsonBody(req);
        const updated = swarm.approveHunk({
          hunkId: matched.id,
          approved: body.approved,
          apply: body.apply !== undefined ? Boolean(body.apply) : true,
        });
        sendJson(res, 200, updated);
        return;
      }

      if (matched.route === 'ci_verify') {
        if (req.method !== 'POST') {
          sendError(res, 405, 'method_not_allowed', 'Use POST for /v1/ci/verify.', { Allow: 'POST, OPTIONS' });
          return;
        }
        const body = await readJsonBody(req);
        const result = await runCiVerify({
          repoRoot: body.repoRoot ?? repoRoot,
          diffText: body.diffText,
          diffFile: body.diffFile,
          allowHosts: body.allowHosts ?? allowHosts,
          testCommand: body.testCommand,
          outputDir: body.outputDir,
          privateKeyPem: body.privateKeyPem,
          publicKeyPem: body.publicKeyPem,
          timeoutMs: body.timeoutMs,
          requireStrict: body.requireStrict,
          verifier,
          sandbox,
        });
        sendJson(res, 200, result);
        return;
      }

      sendError(res, 404, 'not_found', `Route not found: ${req.method} ${url.pathname}`);
    } catch (err) {
      if (res.headersSent) {
        res.end();
        return;
      }
      if (err instanceof DaemonHttpError) {
        sendError(res, err.status, err.code, err.message);
        return;
      }
      sendError(res, 500, 'internal_error', err.message || 'Internal daemon error.');
    }
  });

  server.on('upgrade', (req, socket, head) => {
    try {
      const upgradeHeader = String(req.headers.upgrade ?? '').toLowerCase();
      const wsKey = req.headers['sec-websocket-key'];
      if (upgradeHeader !== 'websocket' || typeof wsKey !== 'string' || !wsKey.trim()) {
        socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      const matched = matchPath(url.pathname);
      if (matched.route !== 'session_events') {
        socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const since = Number(url.searchParams.get('since') ?? 0);
      const existingEvents = swarm.getSessionEvents(matched.id, { since });
      if (existingEvents === null) {
        socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return;
      }

      const acceptKey = createHash('sha1').update(`${wsKey.trim()}${WS_GUID}`).digest('base64');
      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${acceptKey}`,
          '\r\n',
        ].join('\r\n')
      );

      openWsSockets.add(socket);

      for (const event of existingEvents) {
        if (socket.destroyed) break;
        socket.write(encodeWsTextFrame(JSON.stringify(event)));
      }

      const unsubscribe = swarm.subscribe(matched.id, (event) => {
        if (closing || socket.destroyed) return;
        socket.write(encodeWsTextFrame(JSON.stringify(event)));
      });

      const cleanup = () => {
        unsubscribe();
        openWsSockets.delete(socket);
      };

      const decode = createWsFrameDecoder((opcode, payload) => {
        if (socket.destroyed) return;
        if (opcode === 0x8) {
          socket.write(encodeWsCloseFrame(1000));
          socket.end();
        } else if (opcode === 0x9) {
          socket.write(encodeWsPongFrame(payload));
        }
      });

      if (head && head.length > 0) {
        decode(head);
      }

      socket.on('data', decode);
      socket.on('close', cleanup);
      socket.on('end', cleanup);
      socket.on('error', cleanup);
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      socket.destroy();
    }
  });

  await new Promise((resolve, reject) => {
    const onError = (err) => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const formattedHost = host.includes(':') ? `[${host}]` : host;
  const url = `http://${formattedHost}:${actualPort}`;

  function close({ cleanupWorktrees = false } = {}) {
    if (closePromise) return closePromise;
    closing = true;
    closePromise = new Promise((resolve) => {
      for (const res of openSseResponses) {
        try {
          if (!res.writableEnded) res.end();
          res.socket?.destroy();
        } catch {
          // Ignore teardown errors on closed sockets.
        }
      }
      openSseResponses.clear();

      for (const socket of openWsSockets) {
        try {
          if (!socket.destroyed) {
            socket.write(encodeWsCloseFrame(1001));
          }
          socket.destroy();
        } catch {
          // Ignore teardown errors on closed sockets.
        }
      }
      openWsSockets.clear();

      if (cleanupWorktrees) {
        swarm.cleanupPendingWorktrees();
      }

      server.closeAllConnections?.();
      server.close(() => {
        resolve();
      });
    });
    return closePromise;
  }

  return {
    server,
    url,
    port: actualPort,
    close,
  };
}
