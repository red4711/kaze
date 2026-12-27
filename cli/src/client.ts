import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024; // 8 MiB
export const EXAMPLE_API_URL = 'https://kaze-api.example.invalid';
export const EXAMPLE_PROXY_HOST = 'kaze.example.invalid';

/**
 * Scrubs bearer tokens, Basic auth headers, `kz_` tokens, signed lease credentials,
 * and inline `https://user:pass@host` passwords from strings before printing or logging.
 */
export function redactString(input: string, extraSecrets?: readonly string[]): string {
  let out = input
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/Basic\s+[A-Za-z0-9+/=]+/gi, 'Basic [REDACTED]')
    .replace(/(https?:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1$2:[REDACTED]@')
    .replace(/\bkz_[A-Za-z0-9._-]{4,}\b/g, '[REDACTED_TOKEN]')
    .replace(/\bv1\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}\b/g, '[REDACTED_CREDENTIAL]');

  if (extraSecrets) {
    for (const secret of extraSecrets) {
      if (secret && secret.length >= 4 && out.includes(secret)) {
        out = out.split(secret).join('[REDACTED]');
      }
    }
  }
  return out;
}

export function sanitizeErrorMessage(err: unknown, extraSecrets?: readonly string[]): string {
  if (err instanceof Error) {
    return redactString(err.message, extraSecrets);
  }
  if (typeof err === 'string') {
    return redactString(err, extraSecrets);
  }
  return 'Unexpected error';
}

export class KazeClientError extends Error {
  public readonly errorCode: string;
  public readonly exitCode: number;
  public readonly statusCode: number | null;
  public readonly details?: Record<string, unknown>;

  constructor(
    errorCode: string,
    message: string,
    exitCode: number,
    statusCode: number | null = null,
    details?: Record<string, unknown>,
    extraSecrets?: readonly string[],
  ) {
    super(redactString(message, extraSecrets));
    this.name = 'KazeClientError';
    this.errorCode = errorCode;
    this.exitCode = exitCode;
    this.statusCode = statusCode;
    this.details = details;
  }
}

/**
 * Deterministic HTTP status -> CLI exit code mapping:
 *   0: success (2xx)
 *   1: unexpected internal error (500, other unmapped errors)
 *   2: validation / bad request (400, 413, 422)
 *   3: authentication or authorization failure (401, 403)
 *   4: resource not found (404)
 *   5: conflict / rate-limit / kill-switch / upstream unavailable (409, 429, 502, 503, 504)
 */
export function httpStatusToExitCode(status: number): number {
  if (status >= 200 && status < 300) return 0;
  if (status === 400 || status === 413 || status === 422) return 2;
  if (status === 401 || status === 403) return 3;
  if (status === 404) return 4;
  if (status === 409 || status === 429 || status === 502 || status === 503 || status === 504) {
    return 5;
  }
  return 1;
}

export function readTokenFileChecked(
  filePath: string,
  opts: { allowInsecurePerms?: boolean; label?: string } = {},
): string {
  const label = opts.label ?? 'Token file';
  if (!fs.existsSync(filePath)) {
    throw new KazeClientError('token_file_missing', `${label} does not exist: ${filePath}`, 2);
  }
  const st = fs.statSync(filePath);
  if (!st.isFile()) {
    throw new KazeClientError('token_file_invalid', `${label} is not a regular file: ${filePath}`, 2);
  }
  if (!opts.allowInsecurePerms && process.platform !== 'win32') {
    const mode = st.mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new KazeClientError(
        'insecure_token_file_perms',
        `${label} ${filePath} has overly permissive mode 0${mode.toString(8)} (expected 0600 or 0400; run chmod 600 or pass --allow-insecure-perms)`,
        2,
      );
    }
  }
  const value = fs.readFileSync(filePath, 'utf8').trim();
  if (!value) {
    throw new KazeClientError('token_file_empty', `${label} is empty: ${filePath}`, 2);
  }
  return value;
}

export interface ReservedSecretFile {
  filePath: string;
  writeAndClose(secret: string): void;
  abortAndCleanup(): void;
}

/**
 * Atomically creates an `--out-file` using `O_WRONLY | O_CREAT | O_EXCL` with mode `0600`
 * BEFORE calling the control plane, so existing files are never overwritten and collisions
 * never orphan a minted lease.
 */
export function reserveSecretFileExclusive(filePath: string): ReservedSecretFile {
  const dir = path.dirname(path.resolve(filePath));
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let fd: number;
  try {
    fd = fs.openSync(
      filePath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
      0o600,
    );
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (code === 'EEXIST') {
      throw new KazeClientError(
        'out_file_exists',
        `Refusing to overwrite existing output file: ${filePath}`,
        2,
      );
    }
    throw new KazeClientError(
      'out_file_open_failed',
      `Failed to create output file ${filePath}: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }

  let closed = false;
  return {
    filePath,
    writeAndClose(secret: string): void {
      if (closed) return;
      try {
        fs.writeFileSync(fd, `${secret.trim()}\n`, { encoding: 'utf8' });
        if (process.platform !== 'win32') {
          fs.fchmodSync(fd, 0o600);
        }
      } finally {
        closed = true;
        fs.closeSync(fd);
      }
    },
    abortAndCleanup(): void {
      if (!closed) {
        closed = true;
        try {
          fs.closeSync(fd);
        } catch {
          // ignore cleanup close errors
        }
      }
      try {
        fs.unlinkSync(filePath);
      } catch {
        // ignore cleanup unlink errors
      }
    },
  };
}

export interface StoredCliConfig {
  url?: string;
  tokenFile?: string;
}

export function getDefaultConfigPath(
  env: Record<string, string | undefined> = process.env,
): string | null {
  const home = env['HOME']?.trim() || os.homedir();
  if (!home) return null;
  return path.join(home, '.config', 'kaze', 'config.json');
}

function assertSecureConfigPath(cfgPath: string): boolean {
  let fileStat: fs.Stats;
  try {
    fileStat = fs.lstatSync(cfgPath);
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return false;
    }
    throw new KazeClientError(
      'insecure_cli_config',
      `Unable to inspect CLI config ${cfgPath}: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }

  if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
    throw new KazeClientError(
      'insecure_cli_config',
      `CLI config ${cfgPath} must be a regular file (symlinks are forbidden)`,
      2,
    );
  }

  if (process.platform !== 'win32') {
    const euid = typeof process.geteuid === 'function' ? process.geteuid() : null;
    if (euid !== null && fileStat.uid !== euid) {
      throw new KazeClientError(
        'insecure_cli_config',
        `CLI config ${cfgPath} must be owned by current user (uid ${euid})`,
        2,
      );
    }
    const fileMode = fileStat.mode & 0o777;
    if ((fileMode & 0o022) !== 0) {
      throw new KazeClientError(
        'insecure_cli_config',
        `CLI config ${cfgPath} has insecure permissions 0${fileMode.toString(8)} (group/world write forbidden; run chmod 600)`,
        2,
      );
    }
  }

  return true;
}

export function readOptionalUserConfig(
  env: Record<string, string | undefined> = process.env,
): StoredCliConfig | null {
  const cfgPath = getDefaultConfigPath(env);
  if (!cfgPath || !assertSecureConfigPath(cfgPath)) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as unknown;
  } catch (err) {
    throw new KazeClientError(
      'invalid_cli_config',
      `Failed to parse ${cfgPath}: ${sanitizeErrorMessage(err)}`,
      2,
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new KazeClientError(
      'invalid_cli_config',
      `Invalid CLI config in ${cfgPath}: expected a JSON object`,
      2,
    );
  }

  const obj = parsed as Record<string, unknown>;
  if (
    Object.hasOwn(obj, 'token') ||
    Object.hasOwn(obj, 'bearerToken') ||
    Object.hasOwn(obj, 'apiToken') ||
    Object.hasOwn(obj, 'secret')
  ) {
    throw new KazeClientError(
      'secret_in_config_forbidden',
      `Refusing raw token field in ${cfgPath}; store secrets only in a 0600 file referenced by "tokenFile" or KAZE_TOKEN_FILE`,
      2,
    );
  }

  const out: StoredCliConfig = {};
  if (obj['url'] !== undefined) {
    if (typeof obj['url'] !== 'string' || !obj['url'].trim()) {
      throw new KazeClientError('invalid_cli_config', `Invalid "url" field in ${cfgPath}`, 2);
    }
    out.url = obj['url'].trim();
  }
  if (obj['tokenFile'] !== undefined) {
    if (typeof obj['tokenFile'] !== 'string' || !obj['tokenFile'].trim()) {
      throw new KazeClientError('invalid_cli_config', `Invalid "tokenFile" field in ${cfgPath}`, 2);
    }
    out.tokenFile = obj['tokenFile'].trim();
  }
  return out;
}

export interface ResolveClientOptions {
  url?: string;
  tokenFile?: string;
  tokenFromStdin?: string;
  allowInsecurePerms?: boolean;
  timeoutMs?: number;
  env?: Record<string, string | undefined>;
}

export interface ResolvedClientConfig {
  baseUrl: string;
  bearerToken?: string;
  timeoutMs: number;
}

function normalizeApiUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new KazeClientError(
      'invalid_api_url',
      `Invalid API URL "${rawUrl}". Expected an http:// or https:// URL such as ${EXAMPLE_API_URL}.`,
      2,
    );
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new KazeClientError(
      'invalid_api_url',
      `Unsupported API URL scheme "${parsed.protocol}". Expected http:// or https://.`,
      2,
    );
  }
  return parsed.toString().replace(/\/+$/, '');
}

function loadBearerToken(
  opts: ResolveClientOptions,
  env: Record<string, string | undefined>,
  fallbackTokenFile?: string,
): string | undefined {
  // 1. --token-file <path>
  if (opts.tokenFile) {
    return readTokenFileChecked(opts.tokenFile, {
      allowInsecurePerms: opts.allowInsecurePerms,
      label: 'Token file',
    });
  }
  // 2. --token-stdin
  if (opts.tokenFromStdin !== undefined) {
    const trimmed = opts.tokenFromStdin.trim();
    if (!trimmed) {
      throw new KazeClientError('empty_token_stdin', 'No token received on stdin', 2);
    }
    return trimmed;
  }
  // 3. KAZE_API_TOKEN env var
  const envToken = env['KAZE_API_TOKEN']?.trim();
  if (envToken) {
    return envToken;
  }
  // 4. KAZE_TOKEN_FILE env var
  const envTokenFile = env['KAZE_TOKEN_FILE']?.trim();
  if (envTokenFile) {
    return readTokenFileChecked(envTokenFile, {
      allowInsecurePerms: opts.allowInsecurePerms,
      label: 'KAZE_TOKEN_FILE',
    });
  }
  // 5. Optional tokenFile from ~/.config/kaze/config.json
  const cfgTokenFile = fallbackTokenFile?.trim();
  if (cfgTokenFile) {
    return readTokenFileChecked(cfgTokenFile, {
      allowInsecurePerms: opts.allowInsecurePerms,
      label: 'Token file (config.json)',
    });
  }
  return undefined;
}

export function resolveClientConfig(opts: ResolveClientOptions = {}): ResolvedClientConfig {
  const env = opts.env ?? process.env;
  const timeoutMs =
    opts.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : DEFAULT_TIMEOUT_MS;

  const explicitUrl = opts.url?.trim() || env['KAZE_API_URL']?.trim();
  let userCfg: StoredCliConfig | null = null;
  if (!explicitUrl) {
    userCfg = readOptionalUserConfig(env);
  } else if (
    !opts.tokenFile &&
    opts.tokenFromStdin === undefined &&
    !env['KAZE_API_TOKEN']?.trim() &&
    !env['KAZE_TOKEN_FILE']?.trim()
  ) {
    userCfg = readOptionalUserConfig(env);
  }

  const rawUrl = explicitUrl || userCfg?.url;
  if (!rawUrl) {
    throw new KazeClientError(
      'missing_api_url',
      `No kaze API URL configured. Pass --url ${EXAMPLE_API_URL}, set KAZE_API_URL, or configure ~/.config/kaze/config.json.`,
      2,
    );
  }

  const baseUrl = normalizeApiUrl(rawUrl);
  const cfgUrlNormalized = userCfg?.url ? normalizeApiUrl(userCfg.url) : undefined;
  const fallbackTokenFile =
    userCfg?.tokenFile && (!cfgUrlNormalized || cfgUrlNormalized === baseUrl)
      ? userCfg.tokenFile
      : undefined;

  const bearerToken = loadBearerToken(opts, env, fallbackTokenFile);
  return { baseUrl, bearerToken, timeoutMs };
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  path: string;
  query?: Record<string, string | number | boolean | undefined>;
  body?: Record<string, unknown>;
  omitAuth?: boolean;
}

export class KazeApiClient {
  public readonly baseUrl: string;
  public readonly bearerToken?: string;
  public readonly timeoutMs: number;

  constructor(config: ResolvedClientConfig) {
    this.baseUrl = config.baseUrl;
    this.bearerToken = config.bearerToken;
    this.timeoutMs = config.timeoutMs;
  }

  public static fromOptions(opts: ResolveClientOptions = {}): KazeApiClient {
    return new KazeApiClient(resolveClientConfig(opts));
  }

  public request<T = Record<string, unknown>>(opts: ApiRequestOptions): Promise<T> {
    const method = opts.method ?? 'GET';
    const qs = new URLSearchParams();
    if (opts.query) {
      for (const [k, v] of Object.entries(opts.query)) {
        if (v !== undefined) qs.set(k, String(v));
      }
    }
    const querySuffix = qs.toString() ? `?${qs.toString()}` : '';
    const targetUrl = new URL(`${this.baseUrl}${opts.path}${querySuffix}`);

    const bodyStr =
      opts.body !== undefined && method !== 'GET' ? JSON.stringify(opts.body) : undefined;

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': 'kaze-cli/0.2.0',
    };
    if (bodyStr !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(bodyStr, 'utf8'));
    }
    if (this.bearerToken && !opts.omitAuth) {
      headers['Authorization'] = `Bearer ${this.bearerToken}`;
    }

    const extraSecrets = this.bearerToken ? [this.bearerToken] : undefined;

    return new Promise<T>((resolve, reject) => {
      const transport = targetUrl.protocol === 'https:' ? https : http;
      let settled = false;
      const done = (fn: () => void) => {
        if (settled) return;
        settled = true;
        fn();
      };

      const req = transport.request(
        targetUrl,
        {
          method,
          headers,
          timeout: this.timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          let totalBytes = 0;

          res.on('data', (chunk: Buffer) => {
            if (settled) return;
            totalBytes += chunk.byteLength;
            if (totalBytes > MAX_RESPONSE_BYTES) {
              res.destroy();
              req.destroy();
              done(() =>
                reject(
                  new KazeClientError(
                    'response_too_large',
                    `API response exceeded ${MAX_RESPONSE_BYTES} byte limit`,
                    5,
                    res.statusCode ?? null,
                    undefined,
                    extraSecrets,
                  ),
                ),
              );
              return;
            }
            chunks.push(chunk);
          });

          res.on('end', () => {
            if (settled) return;
            const status = res.statusCode ?? 0;
            const rawText = Buffer.concat(chunks).toString('utf8');
            let parsed: unknown = undefined;
            if (rawText.trim() !== '') {
              try {
                parsed = JSON.parse(rawText) as unknown;
              } catch {
                parsed = undefined;
              }
            }

            if (status >= 200 && status < 300) {
              if (parsed === undefined) {
                done(() =>
                  reject(
                    new KazeClientError(
                      'invalid_json_response',
                      `Control plane returned non-JSON response (HTTP ${status})`,
                      5,
                      status,
                      undefined,
                      extraSecrets,
                    ),
                  ),
                );
                return;
              }
              done(() => resolve(parsed as T));
              return;
            }

            const { code, message } = extractApiError(parsed, status, rawText);
            done(() =>
              reject(
                new KazeClientError(
                  code,
                  message,
                  httpStatusToExitCode(status),
                  status,
                  undefined,
                  extraSecrets,
                ),
              ),
            );
          });

          res.on('error', (err) => {
            done(() =>
              reject(
                new KazeClientError(
                  'network_error',
                  `HTTP response error: ${sanitizeErrorMessage(err, extraSecrets)}`,
                  5,
                  res.statusCode ?? null,
                  undefined,
                  extraSecrets,
                ),
              ),
            );
          });
        },
      );

      req.on('timeout', () => {
        req.destroy();
        done(() =>
          reject(
            new KazeClientError(
              'request_timeout',
              `Request timed out after ${this.timeoutMs}ms`,
              5,
              null,
              undefined,
              extraSecrets,
            ),
          ),
        );
      });

      req.on('error', (err) => {
        done(() =>
          reject(
            new KazeClientError(
              'network_error',
              `Failed to connect to control plane: ${sanitizeErrorMessage(err, extraSecrets)}`,
              5,
              null,
              undefined,
              extraSecrets,
            ),
          ),
        );
      });

      if (bodyStr !== undefined) {
        req.write(bodyStr);
      }
      req.end();
    });
  }
}

function extractApiError(
  parsed: unknown,
  status: number,
  rawText: string,
): { code: string; message: string } {
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    const errField = obj['error'];
    if (errField && typeof errField === 'object' && !Array.isArray(errField)) {
      const nested = errField as Record<string, unknown>;
      const code =
        typeof nested['code'] === 'string' && nested['code'].trim()
          ? nested['code'].trim()
          : defaultErrorCodeForStatus(status);
      const message =
        typeof nested['message'] === 'string' && nested['message'].trim()
          ? nested['message'].trim()
          : `HTTP ${status}`;
      return { code, message };
    }
    if (typeof errField === 'string' && errField.trim()) {
      const message =
        typeof obj['message'] === 'string' && obj['message'].trim()
          ? obj['message'].trim()
          : errField.trim();
      return { code: errField.trim(), message };
    }
    if (typeof obj['message'] === 'string' && obj['message'].trim()) {
      return { code: defaultErrorCodeForStatus(status), message: obj['message'].trim() };
    }
  }
  const snippet = rawText.trim().slice(0, 200);
  return {
    code: defaultErrorCodeForStatus(status),
    message: snippet ? `HTTP ${status}: ${snippet}` : `HTTP ${status}`,
  };
}

function defaultErrorCodeForStatus(status: number): string {
  if (status === 400 || status === 422) return 'validation_error';
  if (status === 401) return 'unauthorized';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'not_found';
  if (status === 409) return 'conflict';
  if (status === 429) return 'rate_limited';
  if (status === 502 || status === 503 || status === 504) return 'upstream_unavailable';
  return 'http_error';
}
