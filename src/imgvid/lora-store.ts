import { request as httpRequest } from 'node:http';
import type { IncomingMessage } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { TrueOpenError } from '../errors/errors';
import { sharedPinnedHttpsAgent } from '../transport/nexus-tls';
import type { ImgvidLoraStoreMeta } from './lora';

/**
 * The Task Builders' LoRA store (wire docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1), Node only:
 *
 *   PUT /v1/loras/{sha256}       canonical file, Authorization: Bearer <upload token>,
 *                                X-Lora-Checked-Registrations: <hex>[,<hex>...]
 *                                -> 200 {"sha256","size","checked"}
 *   GET /v1/loras/{sha256}/meta  -> 200 {"sha256","size","checked"} or 404
 *
 * A Builder serves it with its self-signed certificate: give `tlsPubkeyHash` (the descriptor's
 * tls_pubkey_hash, `0x` + 64 hex) to trust only that key, as the SDK does for the IngressAPI; `ca`
 * for a private CA; neither for the system CAs. A pin or a CA with a plain http URL is refused
 * (SDK_LOCAL_LORA_STORE_URL), not ignored. Plain http is for a local network: a PUT sends the upload
 * token in the clear, so it needs `allowInsecureHttp` unless the host is a loopback address.
 */
export interface ImgvidLoraStoreTarget {
  /** The store's base URL, e.g. https://builder.example:9443 (the path /v1/loras/... is appended). */
  readonly baseUrl: string;
  /** sha256 of the certificate's SubjectPublicKeyInfo (Hash32 text): trust only this key. */
  readonly tlsPubkeyHash?: string;
  /** PEM of a CA to trust instead of the system CAs (ignored with tlsPubkeyHash). */
  readonly ca?: string;
  readonly timeoutMs?: number;
  /** Send the upload token over plain http to a non-loopback host (a PUT refuses it otherwise). */
  readonly allowInsecureHttp?: boolean;
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);
const isLoopback = (host: string): boolean => LOOPBACK.has(host) || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);

const META_MAX_BYTES = 64 * 1024;
const HEX64 = /^[0-9a-f]{64}$/;
const caAgents = new Map<string, HttpsAgent>();

function storeError(code: string, message: string, details: Record<string, unknown> = {}, category: 'transport' | 'invalid' | 'auth' = 'transport'): TrueOpenError {
  return new TrueOpenError('SDK_LOCAL', code, `LoRA store: ${message}`, { details, category });
}

function call(t: ImgvidLoraStoreTarget, method: 'GET' | 'PUT', path: string, headers: Record<string, string>, body?: Uint8Array):
  Promise<{ status: number; body: Buffer }> {
  const url = new URL(path, t.baseUrl.replace(/\/*$/, '/'));
  const https = url.protocol === 'https:';
  if (!https && url.protocol !== 'http:') return Promise.reject(storeError('SDK_LOCAL_LORA_STORE_URL', `${t.baseUrl} is not an http(s) URL`, {}, 'invalid'));
  if (!https && (t.tlsPubkeyHash || t.ca)) {
    return Promise.reject(storeError('SDK_LOCAL_LORA_STORE_URL', `${t.baseUrl} is plain http: a tlsPubkeyHash or ca needs an https URL`, {}, 'invalid'));
  }
  if (!https && headers['authorization'] !== undefined && t.allowInsecureHttp !== true && !isLoopback(url.hostname)) {
    return Promise.reject(storeError('SDK_LOCAL_LORA_STORE_URL',
      `${t.baseUrl} is plain http: the upload token would be sent in the clear (use https, or set allowInsecureHttp)`, {}, 'invalid'));
  }
  let agent: HttpsAgent | undefined;
  if (https && t.tlsPubkeyHash) agent = sharedPinnedHttpsAgent(t.tlsPubkeyHash);
  else if (https && t.ca) {
    agent = caAgents.get(t.ca);
    if (agent === undefined) caAgents.set(t.ca, (agent = new HttpsAgent({ keepAlive: true, ca: t.ca })));
  }
  const send = https ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const req = send(url, {
      method,
      headers: { ...headers, ...(body !== undefined ? { 'content-length': String(body.length), 'content-type': 'application/octet-stream' } : {}) },
      ...(agent !== undefined ? { agent } : {}),
      timeout: t.timeoutMs ?? 120_000,
    }, (res: IncomingMessage) => {
      const chunks: Buffer[] = [];
      let n = 0;
      res.on('data', (c: Buffer) => {
        n += c.length;
        if (n > META_MAX_BYTES) {
          res.destroy();
          reject(storeError('SDK_LOCAL_LORA_STORE_ANSWER', `${method} ${url.pathname}: answer above ${META_MAX_BYTES} bytes`));
          return;
        }
        chunks.push(c);
      });
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) }));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(storeError('SDK_LOCAL_LORA_STORE_TIMEOUT', `${method} ${url.pathname}: no answer in time`)));
    req.on('error', (e) => reject(e instanceof TrueOpenError ? e : storeError('SDK_LOCAL_LORA_STORE_UNREACHABLE', `${method} ${url.host}: ${e.message}`, { cause: e.message })));
    req.end(body === undefined ? undefined : Buffer.from(body.buffer, body.byteOffset, body.byteLength));
  });
}

function readMeta(raw: Buffer, sha256: string): ImgvidLoraStoreMeta {
  let v: unknown;
  try {
    v = JSON.parse(raw.toString('utf8'));
  } catch {
    v = null;
  }
  const o = v as Record<string, unknown> | null;
  if (o === null || typeof o !== 'object' || o['sha256'] !== sha256 || typeof o['size'] !== 'number' || !Number.isSafeInteger(o['size']) ||
      !Array.isArray(o['checked']) || !o['checked'].every((c) => typeof c === 'string')) {
    throw storeError('SDK_LOCAL_LORA_STORE_ANSWER', `meta of ${sha256} is malformed`);
  }
  return { sha256, size: o['size'], checked: (o['checked'] as string[]).map((c) => c.toLowerCase().replace(/^0x/, '')) };
}

function name(sha256: string): string {
  if (!HEX64.test(sha256)) throw storeError('SDK_LOCAL_LORA_STORE_NAME', `${JSON.stringify(sha256)} is not 64 lowercase hex`, {}, 'invalid');
  return sha256;
}

/**
 * The store's meta of a file, or undefined when it does not hold it (404). A store answers the meta
 * of a file it holds only to the uploader (`token`, the upload token) or to a Worker / Auditor of a
 * profile the file was checked against; without either it is 401.
 */
export async function fetchImgvidLoraMeta(t: ImgvidLoraStoreTarget & { readonly sha256: string; readonly token?: string }): Promise<ImgvidLoraStoreMeta | undefined> {
  const sha = name(t.sha256);
  const r = await call(t, 'GET', `v1/loras/${sha}/meta`, { accept: 'application/json', ...(t.token !== undefined ? { authorization: `Bearer ${t.token}` } : {}) });
  if (r.status === 404) return undefined;
  if (r.status !== 200) throw storeError('SDK_LOCAL_LORA_STORE_STATUS', `GET meta of ${sha}: HTTP ${r.status}`, { status: r.status });
  return readMeta(r.body, sha);
}

/**
 * Puts a canonical LoRA file in the store under its SHA-256, naming the registration hashes (model
 * ids) the caller checked it against with the full file rules (section 3). The store adds them to
 * the file's `checked` list; uploading bytes it already holds only adds registrations.
 */
export async function putImgvidLora(t: ImgvidLoraStoreTarget & {
  readonly sha256: string;
  readonly file: Uint8Array;
  readonly token: string;
  readonly checked: readonly string[];
  /**
   * Who the upload is for (X-Lora-Uploader, at most 128 printable ASCII characters): the store
   * counts a new file against that uploader's quota. A platform uploading for many users names each
   * one (an opaque id); omitted, every upload shares the store's quota for the empty uploader.
   */
  readonly uploader?: string;
}): Promise<ImgvidLoraStoreMeta> {
  const sha = name(t.sha256);
  if (t.uploader !== undefined && (t.uploader.length === 0 || t.uploader.length > 128 || !/^[\x21-\x7e]+$/.test(t.uploader))) {
    throw storeError('SDK_LOCAL_LORA_STORE_NAME', 'uploader must be 1 to 128 printable ASCII characters without spaces', {}, 'invalid');
  }
  const checked = t.checked.map((c) => c.toLowerCase().replace(/^0x/, ''));
  if (checked.length === 0 || !checked.every((c) => HEX64.test(c))) {
    throw storeError('SDK_LOCAL_LORA_STORE_NAME', 'checked registrations must be 64 hex digits each', {}, 'invalid');
  }
  const r = await call(t, 'PUT', `v1/loras/${sha}`, {
    authorization: `Bearer ${t.token}`,
    'x-lora-checked-registrations': checked.join(','),
    ...(t.uploader !== undefined ? { 'x-lora-uploader': t.uploader } : {}),
    accept: 'application/json',
  }, t.file);
  if (r.status !== 200) {
    const why = r.status === 401 ? 'upload token refused' : r.status === 413 ? 'file too large' : r.status === 400 ? 'body does not hash to the name'
      : r.status === 429 ? 'too many uploads for this uploader' : r.status === 507 ? "the uploader's quota is used" : `HTTP ${r.status}`;
    throw storeError('SDK_LOCAL_LORA_STORE_STATUS', `PUT ${sha}: ${why}`, { status: r.status }, r.status === 401 ? 'auth' : r.status === 400 || r.status === 413 ? 'invalid' : 'transport');
  }
  return readMeta(r.body, sha);
}
