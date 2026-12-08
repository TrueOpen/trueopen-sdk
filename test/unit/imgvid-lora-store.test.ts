import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fetchImgvidLoraMeta, putImgvidLora } from '../../src/node';
import { imgvidLoraSha256, uploadImgvidLora } from '../../src/imgvid';

/** A stand-in for the Builders' store (wire ANCHOR_DIFFUSION_LORA_V1 section 5.1) on plain http. */
describe('LoRA store client', () => {
  const files = new Map<string, { size: number; checked: string[] }>();
  const seen: Record<string, string | undefined>[] = [];
  const srv = createServer((req, res) => {
    const m = /^\/v1\/loras\/([0-9a-f]{64})(\/meta)?$/.exec(req.url ?? '');
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const send = (code: number, body: unknown) => res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(body));
      if (!m) return send(404, {});
      const sha = m[1]!;
      // as the Builder's store: a missing file is 404 to anyone; a held file's meta only to the uploader (or a Worker)
      if (req.method === 'GET' && m[2]) return !files.has(sha) ? send(404, {}) : req.headers.authorization === 'Bearer t0k' ? send(200, { sha256: sha, ...files.get(sha) }) : send(401, {});
      if (req.method !== 'PUT' || m[2]) return send(405, {});
      seen.push({ auth: req.headers.authorization, checked: req.headers['x-lora-checked-registrations'] as string | undefined, ...(req.headers['x-lora-uploader'] !== undefined ? { uploader: req.headers['x-lora-uploader'] as string } : {}) });
      if (req.headers.authorization !== 'Bearer t0k') return send(401, {});
      const body = Buffer.concat(chunks);
      if (imgvidLoraSha256(body) !== sha) return send(400, {});
      const old = files.get(sha)?.checked ?? [];
      const add = String(req.headers['x-lora-checked-registrations']).split(',');
      files.set(sha, { size: body.length, checked: [...new Set([...old, ...add])].sort() });
      return send(200, { sha256: sha, ...files.get(sha) });
    });
  });
  let baseUrl = '';
  beforeAll(async () => {
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
    baseUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  });
  afterAll(() => new Promise<void>((r) => srv.close(() => r())));

  const file = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  const sha = imgvidLoraSha256(file);
  const reg = 'ab'.repeat(32);

  it('meta is undefined before the upload; PUT names the checked registrations; meta then has them', async () => {
    expect(await fetchImgvidLoraMeta({ baseUrl, sha256: sha })).toBeUndefined();
    const put = await putImgvidLora({ baseUrl, sha256: sha, file, token: 't0k', checked: [`0x${reg}`] });
    expect(put).toEqual({ sha256: sha, size: 8, checked: [reg] });
    expect(seen.at(-1)).toEqual({ auth: 'Bearer t0k', checked: reg });
    expect(await fetchImgvidLoraMeta({ baseUrl: `${baseUrl}/`, sha256: sha, token: 't0k' })).toEqual({ sha256: sha, size: 8, checked: [reg] });
    await expect(fetchImgvidLoraMeta({ baseUrl, sha256: sha })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_STATUS', details: { status: 401 } });
  });

  it('refusals are typed errors', async () => {
    await expect(putImgvidLora({ baseUrl, sha256: sha, file, token: 'bad', checked: [reg] })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_STATUS', category: 'auth' });
    await expect(putImgvidLora({ baseUrl, sha256: '00'.repeat(32), file, token: 't0k', checked: [reg] })).rejects.toMatchObject({ category: 'invalid' });
    await expect(putImgvidLora({ baseUrl, sha256: sha, file, token: 't0k', checked: [] })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_NAME' });
    await expect(fetchImgvidLoraMeta({ baseUrl, sha256: sha.toUpperCase() })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_NAME' });
  });

  it('names the uploader when given; refuses an uploader the store would refuse', async () => {
    await putImgvidLora({ baseUrl, sha256: sha, file, token: 't0k', checked: [reg], uploader: 'acct-0123abcd' });
    expect(seen.at(-1)).toEqual({ auth: 'Bearer t0k', checked: reg, uploader: 'acct-0123abcd' });
    for (const uploader of ['', 'has space', 'x'.repeat(129), 'caf\u00e9']) {
      await expect(putImgvidLora({ baseUrl, sha256: sha, file, token: 't0k', checked: [reg], uploader })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_NAME' });
    }
  });

  it('plain http: no token to a non-loopback host without allowInsecureHttp; a pin or CA needs https (audit 2026-12-08 round 3 S5)', async () => {
    const before = seen.length;
    // a non-loopback address (TEST-NET-1, nothing answers): refused before any connection
    const far = 'http://192.0.2.1:9';
    const tried = expect.objectContaining({ code: expect.stringMatching(/^SDK_LOCAL_LORA_STORE_(UNREACHABLE|TIMEOUT)$/) });
    await expect(putImgvidLora({ baseUrl: far, sha256: sha, file, token: 't0k', checked: [reg] })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_URL', category: 'invalid' });
    await expect(putImgvidLora({ baseUrl: far, sha256: sha, file, token: 't0k', checked: [reg], allowInsecureHttp: true, timeoutMs: 200 })).rejects.toEqual(tried);
    await expect(fetchImgvidLoraMeta({ baseUrl, sha256: sha, tlsPubkeyHash: `0x${'ab'.repeat(32)}` })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_URL' });
    await expect(putImgvidLora({ baseUrl, sha256: sha, file, token: 't0k', checked: [reg], ca: 'PEM' })).rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_STORE_URL' });
    expect(seen.length).toBe(before);
    // meta carries no token: plain http to any host is fine
    await expect(fetchImgvidLoraMeta({ baseUrl: far, sha256: sha, timeoutMs: 200 })).rejects.toEqual(tried);
  });

  it('uploadImgvidLora posts multipart to the platform API', async () => {
    let got: FormData | undefined;
    const fake = (async (url: string, init: { headers: Record<string, string>; body: FormData }) => {
      expect(url).toBe('https://api.example/v1/loras');
      expect(init.headers['authorization']).toBe('Bearer sk-1');
      got = init.body;
      return new Response(JSON.stringify({ id: sha, object: 'lora', bytes: 8, model: 'm', layers: 1, ranks: [4], created_at: 1 }), { status: 200 });
    }) as unknown as typeof fetch;
    const up = await uploadImgvidLora({ apiBaseUrl: 'https://api.example/v1/', apiKey: 'sk-1', model: 'm', file, consent: true, textEncoder: 'drop', fetch: fake });
    expect(up.id).toBe(sha);
    expect(got!.get('model')).toBe('m');
    expect(got!.get('consent')).toBe('true');
    expect(got!.get('text_encoder')).toBe('drop');
    expect(new Uint8Array(await (got!.get('file') as Blob).arrayBuffer())).toEqual(file);
    const refuse = (async () => new Response(JSON.stringify({ error: { message: 'lora_key: x', code: 'lora_key' } }), { status: 400 })) as unknown as typeof fetch;
    await expect(uploadImgvidLora({ apiBaseUrl: 'https://api.example/v1', apiKey: 'k', model: 'm', file, consent: true, fetch: refuse }))
      .rejects.toMatchObject({ code: 'SDK_LOCAL_LORA_UPLOAD_FAILED', category: 'invalid' });
  });
});
