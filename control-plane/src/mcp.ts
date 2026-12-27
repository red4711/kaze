import { CALLER_MCP_OPERATIONS } from './ops/catalog.ts';
import { executeOperation } from './ops/handlers.ts';
import { AppError, type Actor, type Env } from './types.ts';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_PROTOCOL_VERSION = '2025-03-26';

const MCP_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

function jsonRpcResponse(
  id: string | number | null,
  result: unknown,
  status = 200,
): Response {
  return new Response(JSON.stringify({ jsonrpc: '2.0', id, result }), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...MCP_SECURITY_HEADERS,
    },
  });
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown,
  httpStatus = 200,
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: '2.0',
      id,
      error: data !== undefined ? { code, message, data } : { code, message },
    }),
    {
      status: httpStatus,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        ...MCP_SECURITY_HEADERS,
      },
    },
  );
}

export async function handleMcpRequest(
  req: Request,
  actor: Actor,
  env: Env,
  nowSec: number,
): Promise<Response> {
  if (actor.kind !== 'caller') {
    throw new AppError(
      'FORBIDDEN',
      'caller_token_required',
      'Remote MCP endpoint accepts caller API tokens only',
      403,
    );
  }

  let body: JsonRpcRequest;
  try {
    body = (await req.json()) as JsonRpcRequest;
  } catch {
    return jsonRpcError(null, -32700, 'Parse error', undefined, 400);
  }

  if (!body || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
    return jsonRpcError(body?.id ?? null, -32600, 'Invalid Request', undefined, 400);
  }

  const id = body.id ?? null;

  switch (body.method) {
    case 'initialize': {
      return jsonRpcResponse(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: {
          name: 'kaze-control-plane',
          version: '1.0.0',
        },
      });
    }

    case 'notifications/initialized': {
      return new Response(null, { status: 202, headers: { ...MCP_SECURITY_HEADERS } });
    }

    case 'ping': {
      return jsonRpcResponse(id, {});
    }

    case 'tools/list': {
      // Strictly expose ONLY caller-safe tools (never admin tools)
      const tools = CALLER_MCP_OPERATIONS.map((op) => ({
        name: op.mcp!.name,
        description: op.mcp!.description,
        inputSchema: op.inputSchema,
        annotations: op.mcp!.annotations,
      }));
      return jsonRpcResponse(id, { tools });
    }

    case 'tools/call': {
      const params = body.params ?? {};
      const toolName = typeof params['name'] === 'string' ? params['name'] : '';
      const args = params['arguments'] ?? {};

      const op = CALLER_MCP_OPERATIONS.find((o) => o.mcp?.name === toolName);
      if (!op) {
        return jsonRpcError(id, -32602, `Unknown or unauthorized tool "${toolName}"`);
      }

      try {
        const result = await executeOperation(op.id, actor, args, env, nowSec);
        return jsonRpcResponse(id, {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
          isError: false,
        });
      } catch (err) {
        const appErr =
          err instanceof AppError
            ? err
            : new AppError('INTERNAL', 'internal_error', 'Internal error', 500);
        const errPayload = {
          error: {
            code: appErr.code,
            message: appErr.message,
          },
        };
        return jsonRpcResponse(id, {
          content: [{ type: 'text', text: JSON.stringify(errPayload) }],
          structuredContent: errPayload,
          isError: true,
        });
      }
    }

    default:
      return jsonRpcError(id, -32601, `Method not found: ${body.method}`);
  }
}
