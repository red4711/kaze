import {
  AppError,
  GLOBAL_MAX_TTL_SEC,
  GLOBAL_MIN_TTL_SEC,
} from '../types.ts';

export type JsonSchemaType = 'object' | 'string' | 'number' | 'integer' | 'boolean' | 'array' | 'null';

export interface JsonSchema {
  type?: JsonSchemaType | readonly JsonSchemaType[];
  description?: string;
  properties?: Record<string, JsonSchema>;
  required?: readonly string[];
  additionalProperties?: boolean;
  items?: JsonSchema;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  default?: unknown;
}

export interface McpToolMetadata {
  name: string;
  description: string;
  annotations: {
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
}

export interface OperationDescriptor {
  id: string;
  summary: string;
  description: string;
  auth: 'caller' | 'caller_or_admin' | 'admin';
  mutating: boolean;
  destructive: boolean;
  supportsDryRun: boolean;
  http: {
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    path: string;
    openApiPath: string;
  };
  mcp?: McpToolMetadata;
  inputSchema: JsonSchema;
}

const DOMAIN_PATTERN = '^(\\*\\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$';

export const OPERATION_CATALOG: readonly OperationDescriptor[] = [
  {
    id: 'lease.mint',
    summary: 'Mint a short-lived proxy lease',
    description:
      'Issues a short-lived proxy credential bounded by the caller policy (TTL, active lease ceiling, hourly rate, port 80 policy, and optional domain allowlist). Returns both TLS-to-proxy (`proxy_url`, `https://`, preferred) and plain HTTP CONNECT (`proxy_url_http` / `proxy_http`, `http://`, when enabled for clients that cannot speak TLS-to-proxy). Supports dry_run.',
    auth: 'caller',
    mutating: true,
    destructive: false,
    supportsDryRun: true,
    http: {
      method: 'POST',
      path: '/api/v1/leases',
      openApiPath: '/api/v1/leases',
    },
    mcp: {
      name: 'mint_proxy_lease',
      description:
        'Mint a short-lived proxy credential returning `proxy_url` (`https://`, preferred TLS-to-proxy) and `proxy_url_http` / `proxy_http` (`http://`, plain HTTP CONNECT for clients/solvers that cannot speak TLS-to-proxy). Always revoke the lease immediately after use.',
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        ttl_seconds: {
          type: 'integer',
          minimum: GLOBAL_MIN_TTL_SEC,
          maximum: GLOBAL_MAX_TTL_SEC,
          description: 'Lease duration in seconds (60..7200, bounded by caller max_ttl_sec).',
        },
        reason: {
          type: 'string',
          maxLength: 120,
          description: 'Short human/agent note describing why the lease is needed.',
        },
        allow_http_80: {
          type: 'boolean',
          description: 'Request destination TCP/80 in addition to TCP/443 (requires caller policy permission).',
        },
        allowed_domains: {
          type: 'array',
          items: { type: 'string', minLength: 3, maxLength: 253, pattern: DOMAIN_PATTERN },
          description: 'Optional destination domain allowlist (e.g. ["example.com", "*.example.com"]).',
        },
        dry_run: {
          type: 'boolean',
          description: 'Validate policy and preview planned lease without writing to D1 or signing a credential.',
        },
      },
    },
  },
  {
    id: 'lease.revoke',
    summary: 'Revoke a proxy lease',
    description:
      'Revokes new proxy connections within <=10s; existing open tunnels drain at idle timeout (120s). Callers can revoke only their own leases. Idempotent; supports dry_run.',
    auth: 'caller_or_admin',
    mutating: true,
    destructive: true,
    supportsDryRun: true,
    http: {
      method: 'DELETE',
      path: '/api/v1/leases/:leaseId',
      openApiPath: '/api/v1/leases/{leaseId}',
    },
    mcp: {
      name: 'revoke_proxy_lease',
      description:
        'Revokes new proxy connections within <=10s; existing open tunnels drain at idle timeout (120s).',
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['lease_id'],
      properties: {
        lease_id: {
          type: 'string',
          minLength: 4,
          maxLength: 64,
          pattern: '^[A-Za-z0-9_-]+$',
          description: 'Lease identifier returned by mint_proxy_lease (without the l_ username prefix).',
        },
        dry_run: {
          type: 'boolean',
          description: 'Validate ownership and preview revocation without mutating state.',
        },
      },
    },
  },
  {
    id: 'lease.list',
    summary: 'List leases',
    description:
      'Lists active (and optionally expired/revoked) leases without ever returning proxy passwords. Callers see only their own leases; admins see all leases.',
    auth: 'caller_or_admin',
    mutating: false,
    destructive: false,
    supportsDryRun: false,
    http: {
      method: 'GET',
      path: '/api/v1/leases',
      openApiPath: '/api/v1/leases',
    },
    mcp: {
      name: 'list_my_leases',
      description:
        'List your active (or all recent) proxy leases. Never returns previously minted proxy passwords.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        include_expired: {
          type: 'boolean',
          description: 'Include expired and revoked leases in the response.',
        },
      },
    },
  },
  {
    id: 'lease.activity',
    summary: 'Get sanitized traffic and deny activity for a lease',
    description:
      'Returns sanitized per-connection allow/deny events and 10s incremental byte deltas for a lease (never secrets). Callers may inspect only their own leases (returns 404 for unknown leases or leases owned by another caller).',
    auth: 'caller_or_admin',
    mutating: false,
    destructive: false,
    supportsDryRun: false,
    http: {
      method: 'GET',
      path: '/api/v1/leases/:leaseId/activity',
      openApiPath: '/api/v1/leases/{leaseId}/activity',
    },
    mcp: {
      name: 'get_lease_activity',
      description:
        'Inspect sanitized connection attempts, policy denials (port/SSRF/domain/auth), and 10s incremental byte counters for one of your leases. Returns 404 for leases you do not own.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['lease_id'],
      properties: {
        lease_id: {
          type: 'string',
          minLength: 4,
          maxLength: 64,
          pattern: '^[A-Za-z0-9_-]+$',
          description: 'Lease identifier returned by mint_proxy_lease (without the l_ username prefix).',
        },
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 200,
          description: 'Maximum number of recent activity events to return (default 50, max 200).',
        },
        verdict: {
          type: 'string',
          minLength: 1,
          maxLength: 64,
          pattern: '^[a-z0-9_]+$',
          description: 'Optional filter by verdict ("allow" | "deny") or event name (e.g. "allow_connect", "deny_ssrf", "deny_port", "observer_stats").',
        },
      },
    },
  },
  {
    id: 'proxy.status',
    summary: 'Get proxy control-plane and data-plane health status',
    description:
      'Returns proxy relay hostname/port, kill-switch status, data-plane sync freshness, and caller lease quota usage. Never discloses the home WAN IP.',
    auth: 'caller_or_admin',
    mutating: false,
    destructive: false,
    supportsDryRun: false,
    http: {
      method: 'GET',
      path: '/api/v1/status',
      openApiPath: '/api/v1/status',
    },
    mcp: {
      name: 'get_proxy_status',
      description:
        'Inspect proxy health, kill-switch state, data-plane sync age, relay endpoint, and your active lease quota.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      },
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
  },
  {
    id: 'admin.caller.create',
    summary: 'Create a caller API token (Admin only)',
    description:
      'Creates a new caller record with per-caller TTL, concurrency, rate, port, and domain ceilings. Returns the plaintext caller token exactly once.',
    auth: 'admin',
    mutating: true,
    destructive: false,
    supportsDryRun: true,
    http: {
      method: 'POST',
      path: '/internal/admin/callers',
      openApiPath: '/internal/admin/callers',
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['name'],
      properties: {
        name: { type: 'string', minLength: 2, maxLength: 64, pattern: '^[a-zA-Z0-9._-]+$' },
        default_ttl_sec: { type: 'integer', minimum: GLOBAL_MIN_TTL_SEC, maximum: GLOBAL_MAX_TTL_SEC },
        max_ttl_sec: { type: 'integer', minimum: GLOBAL_MIN_TTL_SEC, maximum: GLOBAL_MAX_TTL_SEC },
        max_active_leases: { type: 'integer', minimum: 1, maximum: 50 },
        max_mints_per_hour: { type: 'integer', minimum: 1, maximum: 500 },
        allow_http_80: { type: 'boolean' },
        allowed_domains: {
          type: 'array',
          items: { type: 'string', minLength: 3, maxLength: 253, pattern: DOMAIN_PATTERN },
        },
        expires_at: { type: ['integer', 'null'], minimum: 1 },
        dry_run: { type: 'boolean' },
      },
    },
  },
  {
    id: 'admin.caller.list',
    summary: 'List all callers (Admin only)',
    description: 'Lists all caller accounts and policy settings (never returns token hashes or secrets).',
    auth: 'admin',
    mutating: false,
    destructive: false,
    supportsDryRun: false,
    http: {
      method: 'GET',
      path: '/internal/admin/callers',
      openApiPath: '/internal/admin/callers',
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
  },
  {
    id: 'admin.caller.update',
    summary: 'Update caller policy ceilings (Admin only)',
    description: 'Updates enabled state, TTL caps, active lease cap, hourly rate cap, port 80 flag, or domain allowlist.',
    auth: 'admin',
    mutating: true,
    destructive: false,
    supportsDryRun: true,
    http: {
      method: 'PATCH',
      path: '/internal/admin/callers/:callerId',
      openApiPath: '/internal/admin/callers/{callerId}',
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['caller_id'],
      properties: {
        caller_id: { type: 'string', minLength: 4, maxLength: 32, pattern: '^[a-z0-9]+$' },
        enabled: { type: 'boolean' },
        default_ttl_sec: { type: 'integer', minimum: GLOBAL_MIN_TTL_SEC, maximum: GLOBAL_MAX_TTL_SEC },
        max_ttl_sec: { type: 'integer', minimum: GLOBAL_MIN_TTL_SEC, maximum: GLOBAL_MAX_TTL_SEC },
        max_active_leases: { type: 'integer', minimum: 1, maximum: 50 },
        max_mints_per_hour: { type: 'integer', minimum: 1, maximum: 500 },
        allow_http_80: { type: 'boolean' },
        allowed_domains: {
          type: ['array', 'null'],
          items: { type: 'string', minLength: 3, maxLength: 253, pattern: DOMAIN_PATTERN },
        },
        expires_at: { type: ['integer', 'null'], minimum: 1 },
        dry_run: { type: 'boolean' },
      },
    },
  },
  {
    id: 'admin.caller.revoke',
    summary: 'Revoke a caller API key and all active leases (Admin only)',
    description: 'Permanently revokes a caller, disables token authentication, and cascades revocation to all active leases.',
    auth: 'admin',
    mutating: true,
    destructive: true,
    supportsDryRun: true,
    http: {
      method: 'DELETE',
      path: '/internal/admin/callers/:callerId',
      openApiPath: '/internal/admin/callers/{callerId}',
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['caller_id'],
      properties: {
        caller_id: { type: 'string', minLength: 4, maxLength: 32, pattern: '^[a-z0-9]+$' },
        dry_run: { type: 'boolean' },
      },
    },
  },
  {
    id: 'admin.kill_switch.set',
    summary: 'Toggle global proxy kill-switch (Admin only)',
    description:
      'Enables or disables the global kill-switch. Enabling increments sync_version so kaze-agent blocks all new auth and severs active TCP tunnels within <=10s.',
    auth: 'admin',
    mutating: true,
    destructive: true,
    supportsDryRun: true,
    http: {
      method: 'PUT',
      path: '/internal/admin/kill-switch',
      openApiPath: '/internal/admin/kill-switch',
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['enabled'],
      properties: {
        enabled: { type: 'boolean' },
        reason: { type: 'string', maxLength: 200 },
        dry_run: { type: 'boolean' },
      },
    },
  },
  {
    id: 'admin.audit.list',
    summary: 'List recent control-plane audit events (Admin only)',
    description: 'Returns recent control-plane audit events (mint, revoke, caller CRUD, kill-switch) without secrets.',
    auth: 'admin',
    mutating: false,
    destructive: false,
    supportsDryRun: false,
    http: {
      method: 'GET',
      path: '/internal/admin/audit',
      openApiPath: '/internal/admin/audit',
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 200 },
      },
    },
  },
  {
    id: 'admin.traffic.list',
    summary: 'List recent data-plane traffic and deny events (Admin only)',
    description:
      'Returns recent sanitized proxy traffic/deny events enriched with caller_name and filtered 24-hour aggregate statistics.',
    auth: 'admin',
    mutating: false,
    destructive: false,
    supportsDryRun: false,
    http: {
      method: 'GET',
      path: '/internal/admin/traffic',
      openApiPath: '/internal/admin/traffic',
    },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 500 },
        caller_id: { type: 'string', minLength: 1, maxLength: 64, pattern: '^[A-Za-z0-9_-]+$' },
        lease_id: { type: 'string', minLength: 1, maxLength: 64, pattern: '^[A-Za-z0-9_-]+$' },
        verdict: { type: 'string', minLength: 1, maxLength: 64, pattern: '^[a-z0-9_]+$' },
        host: { type: 'string', minLength: 1, maxLength: 253 },
      },
    },
  },
];

export const OPERATIONS_BY_ID: ReadonlyMap<string, OperationDescriptor> = new Map(
  OPERATION_CATALOG.map((op) => [op.id, op]),
);

export const CALLER_MCP_OPERATIONS: readonly OperationDescriptor[] = OPERATION_CATALOG.filter(
  (op) => op.auth !== 'admin' && op.mcp !== undefined,
);

function matchesType(value: unknown, type: JsonSchemaType): boolean {
  switch (type) {
    case 'null':
      return value === null;
    case 'boolean':
      return typeof value === 'boolean';
    case 'string':
      return typeof value === 'string';
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'array':
      return Array.isArray(value);
    case 'object':
      return value !== null && typeof value === 'object' && !Array.isArray(value);
  }
}

function validateNode(schema: JsonSchema, value: unknown, path: string): void {
  if (schema.type !== undefined) {
    const allowed = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowed.some((t) => matchesType(value, t))) {
      throw new AppError('VALIDATION', 'invalid_payload', `${path || 'input'} must be ${allowed.join(' | ')}`, 400);
    }
  }
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      throw new AppError('VALIDATION', 'invalid_payload', `${path} must be at least ${schema.minLength} chars`, 400);
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      throw new AppError('VALIDATION', 'invalid_payload', `${path} must be at most ${schema.maxLength} chars`, 400);
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) {
      throw new AppError('VALIDATION', 'invalid_payload', `${path} has invalid format`, 400);
    }
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      throw new AppError('VALIDATION', 'invalid_payload', `${path} must be >= ${schema.minimum}`, 400);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      throw new AppError('VALIDATION', 'invalid_payload', `${path} must be <= ${schema.maximum}`, 400);
    }
  }
  if (Array.isArray(value) && schema.items) {
    if (value.length > 64) {
      throw new AppError('VALIDATION', 'invalid_payload', `${path} exceeds max array length (64)`, 400);
    }
    for (let i = 0; i < value.length; i++) {
      validateNode(schema.items, value[i], `${path}[${i}]`);
    }
  }
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    if (schema.required) {
      for (const key of schema.required) {
        if (obj[key] === undefined) {
          throw new AppError('VALIDATION', 'missing_field', `Missing required field "${key}"`, 400);
        }
      }
    }
    if (schema.properties) {
      for (const [k, propSchema] of Object.entries(schema.properties)) {
        if (obj[k] !== undefined) {
          validateNode(propSchema, obj[k], path ? `${path}.${k}` : k);
        }
      }
      if (schema.additionalProperties === false) {
        for (const k of Object.keys(obj)) {
          if (!Object.prototype.hasOwnProperty.call(schema.properties, k)) {
            throw new AppError('VALIDATION', 'unknown_field', `Unknown field "${k}"`, 400);
          }
        }
      }
    }
  }
}

export function validateOperationInput(op: OperationDescriptor, input: unknown): Record<string, unknown> {
  const safeInput = input === undefined || input === null ? {} : input;
  if (typeof safeInput !== 'object' || Array.isArray(safeInput)) {
    throw new AppError('VALIDATION', 'invalid_payload', 'Input must be a JSON object', 400);
  }
  validateNode(op.inputSchema, safeInput, '');
  const obj = safeInput as Record<string, unknown>;
  if (obj['dry_run'] === true && !op.supportsDryRun) {
    throw new AppError('VALIDATION', 'dry_run_not_supported', `Operation "${op.id}" does not support dry_run`, 400);
  }
  return obj;
}

export function buildOpenApiDocument(
  controlPlaneUrl: string,
  proxyHost: string,
  proxyPort: number,
  proxyHttpPort: number | null = null,
): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};

  // Caller-only OpenAPI specification: strictly omit all admin operations and admin auth schemes.
  for (const op of OPERATION_CATALOG) {
    if (op.auth === 'admin') continue;
    const pathKey = op.http.openApiPath;
    if (!paths[pathKey]) paths[pathKey] = {};
    const methodKey = op.http.method.toLowerCase();

    const parameters: Array<Record<string, unknown>> = [];
    const pathParamMatches = [...pathKey.matchAll(/\{([^}]+)\}/g)];
    const pathParamNames = new Set(pathParamMatches.map((m) => m[1]!));
    for (const pName of pathParamNames) {
      parameters.push({
        name: pName,
        in: 'path',
        required: true,
        schema: { type: 'string' },
      });
    }

    if (op.http.method === 'GET' || op.http.method === 'DELETE') {
      for (const [k, s] of Object.entries(op.inputSchema.properties ?? {})) {
        if (k === 'lease_id' || k === 'caller_id') continue;
        parameters.push({
          name: k,
          in: 'query',
          required: false,
          schema: s,
        });
      }
    }

    const operationObj: Record<string, unknown> = {
      operationId: op.id,
      summary: op.summary,
      description: op.description,
      security: [{ callerBearer: [] }],
      ...(parameters.length > 0 ? { parameters } : {}),
      responses: {
        '200': {
          description: 'Success',
          content: { 'application/json': { schema: { type: 'object' } } },
        },
        '400': { description: 'Validation error' },
        '401': { description: 'Unauthorized' },
        '403': { description: 'Forbidden' },
        ...(pathParamNames.size > 0 ? { '404': { description: 'Not found' } } : {}),
      },
    };

    if (op.http.method === 'POST' || op.http.method === 'PUT' || op.http.method === 'PATCH') {
      operationObj['requestBody'] = {
        required: false,
        content: {
          'application/json': {
            schema: op.inputSchema,
          },
        },
      };
    }

    paths[pathKey]![methodKey] = operationObj;
  }

  const endpointSummary =
    proxyHttpPort !== null
      ? `TLS-to-proxy ${proxyHost}:${proxyPort} (preferred) and plain HTTP CONNECT ${proxyHost}:${proxyHttpPort}`
      : `${proxyHost}:${proxyPort}`;

  return {
    openapi: '3.1.0',
    info: {
      title: 'kaze Control Plane API',
      version: '1.1.0',
      description: `On-demand short-lived egress proxy control plane (${endpointSummary}).`,
      license: { name: 'LicenseRef-MIT-NC' },
    },
    servers: [{ url: controlPlaneUrl }],
    components: {
      securitySchemes: {
        callerBearer: {
          type: 'http',
          scheme: 'bearer',
          description: 'Caller API Bearer token.',
        },
      },
    },
    paths,
  };
}

export function buildLlmsTxt(
  controlPlaneUrl: string,
  proxyHost: string,
  proxyPort: number,
  proxyHttpPort: number | null = null,
): string {
  const httpSection =
    proxyHttpPort !== null
      ? `
## Proxy Endpoints (One Lease Works on Both)
- **Preferred — TLS-to-proxy HTTPS (\`proxy_url\` / \`proxy\`):** \`https://l_<id>:<sig>@${proxyHost}:${proxyPort}\`
  - Encrypts outer \`Proxy-Authorization\` and \`CONNECT\` headers with TLS. Use for all browsers and clients that support HTTPS proxies.
- **Compatibility — Plain HTTP CONNECT (\`proxy_url_http\` / \`proxy_http\`):** \`http://l_<id>:<sig>@${proxyHost}:${proxyHttpPort}\`
  - Use ONLY for clients or solvers that speak plain HTTP \`CONNECT\` without outer TLS.
  - Enforces identical lease auth, TTL, revocation, kill-switch, port-443, and SSRF protections. Outer \`Proxy-Authorization\` travels in cleartext on the wire; rely on short TTLs and immediate revocation.
  - Structured object returned in \`proxy_http\`: \`{ host, port, scheme: "http", username, password }\`.
`
      : '';

  return `# kaze — On-Demand Egress Proxy (Authorized Caller Guide)

> Mint short-lived proxy credentials for \`${proxyHost}:${proxyPort}\`${proxyHttpPort !== null ? ` (TLS-to-proxy) and \`${proxyHost}:${proxyHttpPort}\` (plain HTTP CONNECT)` : ''} on demand.

## Authentication
- Caller endpoints and Remote MCP require an \`Authorization: Bearer <token>\` header.
- Caller tokens can ONLY mint, list, inspect activity for, and revoke their own leases and inspect proxy status.
- Treat every minted \`proxy_url\`, \`proxy_url_http\`, and \`password\` field as a secret. Never log or print them to shared transcripts.
- Always revoke your lease immediately when done instead of waiting for TTL expiry.
${httpSection}
## Remote MCP (Streamable HTTP)
- Endpoint: \`POST ${controlPlaneUrl}/mcp\` (JSON-RPC 2.0, \`Content-Type: application/json\`)
- Tools:
  - \`mint_proxy_lease\` (\`ttl_seconds\`, \`reason\`, \`allow_http_80\`, \`allowed_domains\`, \`dry_run\`)
  - \`revoke_proxy_lease\` (\`lease_id\`, \`dry_run\`)
  - \`list_my_leases\` (\`include_expired\`)
  - \`get_lease_activity\` (\`lease_id\`, \`limit\`, \`verdict\`)
  - \`get_proxy_status\`

## REST API
- OpenAPI 3.1: \`GET ${controlPlaneUrl}/openapi.json\`
- Mint lease: \`POST ${controlPlaneUrl}/api/v1/leases\` (\`Content-Type: application/json\`)
- List leases: \`GET ${controlPlaneUrl}/api/v1/leases\`
- Lease activity: \`GET ${controlPlaneUrl}/api/v1/leases/{leaseId}/activity\` (\`?limit=50&verdict=allow|deny\`)
- Revoke lease: \`DELETE ${controlPlaneUrl}/api/v1/leases/{leaseId}\`
- Status: \`GET ${controlPlaneUrl}/api/v1/status\`

## Usage Notes
- Destination ports and domain allowlists follow your caller policy (TCP/443 by default).
- Revokes new proxy connections within <=10s; existing open tunnels drain at idle timeout (120s).
- \`/api/v1/leases/{leaseId}/activity\` returns sanitized per-connection allow/deny decisions and 10s incremental byte deltas (no secrets; no \`source_ip\`).
`;
}
