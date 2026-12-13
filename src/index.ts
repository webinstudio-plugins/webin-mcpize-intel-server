import http, { type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  MCP_PROTOCOL_VERSION,
  MCP_SERVER_INSTRUCTIONS,
  SUPPORTED_PROTOCOL_VERSIONS,
  executeMcpTool,
  getMcpToolDefinitions,
  isKnownMcpTool,
} from './engine/mcp_tools.js';
import {
  HOMEPAGE_URL,
  PUBLISHER_FULL,
  PUBLISHER_NAME,
  REPO_URL,
  SERVER_NAME,
  SERVER_VERSION,
  SUPPORT_EMAIL,
  getMcpizeBillingInfo,
} from './engine/pricing_catalog.js';

const MAX_BODY_BYTES = 1024 * 1024; // 1 MB safety guard
const MAX_SESSIONS = 2000;
const SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour
const START_TIME_MS = Date.now();

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept, Mcp-Session-Id, MCP-Protocol-Version',
  'Access-Control-Expose-Headers': 'Mcp-Session-Id, MCP-Protocol-Version',
};

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResult {
  httpStatus: number;
  body: Record<string, unknown> | null;
  sessionId?: string;
  protocolVersion?: string;
}

const activeSessions = new Map<string, { createdAt: number; protocolVersion: string }>();

function pruneSessions(): void {
  const now = Date.now();
  for (const [id, info] of activeSessions.entries()) {
    if (now - info.createdAt > SESSION_TTL_MS) {
      activeSessions.delete(id);
    }
  }
  while (activeSessions.size > MAX_SESSIONS) {
    const oldest = activeSessions.keys().next().value;
    if (!oldest) break;
    activeSessions.delete(oldest);
  }
}

function writeJson(
  res: ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {}
): void {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(Buffer.byteLength(body)),
    ...CORS_HEADERS,
    ...extraHeaders,
  });
  res.end(body);
}

async function readRequestBody(req: IncomingMessage): Promise<{ ok: true; text: string } | { ok: false; status: number; message: string }> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      return { ok: false, status: 413, message: `Request body exceeds ${MAX_BODY_BYTES} byte limit` };
    }
    chunks.push(buf);
  }

  return { ok: true, text: Buffer.concat(chunks).toString('utf-8') };
}

function getHeader(req: IncomingMessage, name: string): string {
  const val = req.headers[name.toLowerCase()];
  if (Array.isArray(val)) return val[0] || '';
  return val || '';
}

async function dispatchJsonRpc(
  rpc: JsonRpcRequest,
  incomingSessionId: string
): Promise<JsonRpcResult> {
  if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) {
    return {
      httpStatus: 400,
      body: {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request: expected JSON-RPC object' },
      },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(rpc, 'id');
  const id = hasId ? (rpc.id ?? null) : null;
  const method = typeof rpc.method === 'string' ? rpc.method : '';
  const params = (rpc.params && typeof rpc.params === 'object' ? rpc.params : {}) as Record<string, unknown>;

  if (!method) {
    return {
      httpStatus: 400,
      body: {
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request: missing method' },
      },
    };
  }

  // 1. initialize
  if (method === 'initialize') {
    const requestedVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
    const negotiatedVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requestedVersion)
      ? requestedVersion
      : MCP_PROTOCOL_VERSION;

    const sessionId = incomingSessionId || crypto.randomUUID();
    pruneSessions();
    activeSessions.set(sessionId, {
      createdAt: Date.now(),
      protocolVersion: negotiatedVersion,
    });

    return {
      httpStatus: 200,
      sessionId,
      protocolVersion: negotiatedVersion,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: negotiatedVersion,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: SERVER_NAME,
            version: SERVER_VERSION,
            websiteUrl: HOMEPAGE_URL,
          },
          instructions: MCP_SERVER_INSTRUCTIONS,
        },
      },
    };
  }

  // 2. notifications/* and ping
  if (method.startsWith('notifications/')) {
    if (!hasId) {
      return {
        httpStatus: 202,
        sessionId: incomingSessionId || undefined,
        body: null,
      };
    }
    return {
      httpStatus: 200,
      sessionId: incomingSessionId || undefined,
      body: { jsonrpc: '2.0', id, result: {} },
    };
  }

  if (method === 'ping') {
    return {
      httpStatus: 200,
      sessionId: incomingSessionId || undefined,
      body: { jsonrpc: '2.0', id, result: {} },
    };
  }

  // 3. tools/list (works statelessly even before initialize — required for Cloud Run & MCPize health checks)
  if (method === 'tools/list') {
    return {
      httpStatus: 200,
      sessionId: incomingSessionId || undefined,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          tools: getMcpToolDefinitions(),
        },
      },
    };
  }

  // 4. tools/call (zero double-charging: MCPize Gateway handles Stripe + x402 billing upstream)
  if (method === 'tools/call') {
    const toolName = typeof params.name === 'string' ? params.name : '';
    const toolArgs = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Record<string, unknown>;

    if (!toolName || !isKnownMcpTool(toolName)) {
      return {
        httpStatus: 200,
        sessionId: incomingSessionId || undefined,
        body: {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32602,
            message: `Unknown MCP tool: ${toolName || '(empty)'}`,
          },
        },
      };
    }

    try {
      const data = await executeMcpTool(toolName, toolArgs);
      return {
        httpStatus: 200,
        sessionId: incomingSessionId || undefined,
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(data) }],
            structuredContent: data,
            isError: false,
          },
        },
      };
    } catch (err: unknown) {
      const errorObj = err as { statusCode?: number; code?: string; message?: string };
      const isBadInput = errorObj?.statusCode === 400;
      const message = errorObj?.message || String(err);
      return {
        httpStatus: 200,
        sessionId: incomingSessionId || undefined,
        body: {
          jsonrpc: '2.0',
          id,
          error: {
            code: isBadInput ? -32602 : -32000,
            message: isBadInput ? message : `Tool execution failed: ${message}`,
          },
        },
      };
    }
  }

  return {
    httpStatus: 200,
    sessionId: incomingSessionId || undefined,
    body: {
      jsonrpc: '2.0',
      id,
      error: {
        code: -32601,
        message: `Method not found: ${method}`,
      },
    },
  };
}

export function createMcpHttpServer(): Server {
  const toolsCount = getMcpToolDefinitions().length;

  return http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const method = (req.method || 'GET').toUpperCase();
      const rawUrl = req.url || '/';
      const pathname = new URL(rawUrl, 'http://localhost').pathname.replace(/\/+$/, '') || '/';

      // CORS preflight
      if (method === 'OPTIONS') {
        res.writeHead(204, CORS_HEADERS);
        res.end();
        return;
      }

      // Health endpoint (Cloud Run + MCPize readiness/liveness)
      if (method === 'GET' && pathname === '/health') {
        writeJson(res, 200, {
          status: 'ok',
          service: SERVER_NAME,
          version: SERVER_VERSION,
          tools: toolsCount,
          provider: PUBLISHER_NAME,
          uptimeSeconds: Math.floor((Date.now() - START_TIME_MS) / 1000),
        });
        return;
      }

      // Service metadata root
      if (method === 'GET' && pathname === '/') {
        writeJson(res, 200, {
          service: SERVER_NAME,
          version: SERVER_VERSION,
          provider: PUBLISHER_FULL,
          homepage: HOMEPAGE_URL,
          repository: REPO_URL,
          support: SUPPORT_EMAIL,
          transport: 'streamable-http',
          protocolVersion: MCP_PROTOCOL_VERSION,
          endpoints: {
            mcp: '/mcp',
            health: '/health',
          },
          tools: toolsCount,
          billing: getMcpizeBillingInfo(),
        });
        return;
      }

      // MCP Streamable HTTP: GET /mcp (SSE stream or JSON info)
      if (method === 'GET' && pathname === '/mcp') {
        const accept = getHeader(req, 'accept').toLowerCase();
        const incomingSessionId = getHeader(req, 'mcp-session-id');

        if (accept.includes('text/event-stream')) {
          const headers: Record<string, string> = {
            'Content-Type': 'text/event-stream; charset=utf-8',
            'Cache-Control': 'no-cache, no-transform',
            Connection: 'keep-alive',
            ...CORS_HEADERS,
          };
          if (incomingSessionId) headers['Mcp-Session-Id'] = incomingSessionId;
          res.writeHead(200, headers);
          res.write(`: connected to ${SERVER_NAME} v${SERVER_VERSION}\n\n`);

          const keepalive = setInterval(() => {
            if (!res.writableEnded) {
              res.write(': keepalive\n\n');
            }
          }, 25000);

          req.on('close', () => {
            clearInterval(keepalive);
          });
          return;
        }

        writeJson(res, 200, {
          service: SERVER_NAME,
          version: SERVER_VERSION,
          provider: PUBLISHER_FULL,
          transport: 'streamable-http',
          protocolVersion: MCP_PROTOCOL_VERSION,
          tools: toolsCount,
          freeTools: ['list_gateway_capabilities', 'webin_free_sample'],
          healthEndpoint: '/health',
          mcpEndpoint: '/mcp',
        });
        return;
      }

      // MCP Streamable HTTP: DELETE /mcp (session close)
      if (method === 'DELETE' && pathname === '/mcp') {
        const incomingSessionId = getHeader(req, 'mcp-session-id');
        const existed = incomingSessionId ? activeSessions.delete(incomingSessionId) : false;
        writeJson(res, 200, {
          ok: true,
          closed: true,
          sessionId: incomingSessionId || null,
          existed,
        });
        return;
      }

      // MCP Streamable HTTP: POST /mcp (JSON-RPC 2.0 single & batch)
      if (method === 'POST' && pathname === '/mcp') {
        const bodyRead = await readRequestBody(req);
        if (!bodyRead.ok) {
          writeJson(res, bodyRead.status, {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32600, message: bodyRead.message },
          });
          return;
        }

        let parsed: unknown;
        try {
          parsed = JSON.parse(bodyRead.text);
        } catch {
          writeJson(res, 400, {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error: invalid JSON' },
          });
          return;
        }

        const incomingSessionId = getHeader(req, 'mcp-session-id');

        // JSON-RPC 2.0 batch support
        if (Array.isArray(parsed)) {
          if (parsed.length === 0) {
            writeJson(res, 400, {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32600, message: 'Invalid Request: empty JSON-RPC batch' },
            });
            return;
          }

          const results = await Promise.all(
            parsed.map((item) => dispatchJsonRpc(item as JsonRpcRequest, incomingSessionId))
          );
          const responseBodies = results.map((r) => r.body).filter((b) => b !== null);
          const sessionOut = results.find((r) => r.sessionId)?.sessionId || incomingSessionId;
          const extraHeaders: Record<string, string> = {};
          if (sessionOut) extraHeaders['Mcp-Session-Id'] = sessionOut;

          if (responseBodies.length === 0) {
            res.writeHead(202, { ...CORS_HEADERS, ...extraHeaders });
            res.end();
            return;
          }

          writeJson(res, 200, responseBodies, extraHeaders);
          return;
        }

        const outcome = await dispatchJsonRpc(parsed as JsonRpcRequest, incomingSessionId);
        const extraHeaders: Record<string, string> = {};
        if (outcome.sessionId) extraHeaders['Mcp-Session-Id'] = outcome.sessionId;
        if (outcome.protocolVersion) extraHeaders['MCP-Protocol-Version'] = outcome.protocolVersion;

        if (outcome.body === null) {
          res.writeHead(outcome.httpStatus, { ...CORS_HEADERS, ...extraHeaders });
          res.end();
          return;
        }

        writeJson(res, outcome.httpStatus, outcome.body, extraHeaders);
        return;
      }

      writeJson(res, 404, {
        error: 'Not Found',
        path: pathname,
        endpoints: { health: '/health', mcp: '/mcp' },
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!res.headersSent) {
        writeJson(res, 500, { error: 'Internal Server Error', message: msg });
      } else if (!res.writableEnded) {
        res.end();
      }
    }
  });
}

// Start standalone HTTP server when executed directly
const entryHref = process.argv[1] ? pathToFileURL(path.resolve(process.argv[1])).href : '';
if (entryHref && import.meta.url === entryHref) {
  const port = parseInt(process.env.PORT || '8080', 10);
  const server = createMcpHttpServer();

  server.listen(port, '0.0.0.0', () => {
    console.log(
      `[${PUBLISHER_NAME}] ${SERVER_NAME} v${SERVER_VERSION} listening on http://0.0.0.0:${port} (/health, /mcp, ${getMcpToolDefinitions().length} tools)`
    );
  });

  const shutdown = (signal: string) => {
    console.log(`[${SERVER_NAME}] Received ${signal}, shutting down gracefully...`);
    server.close(() => {
      process.exit(0);
    });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}
