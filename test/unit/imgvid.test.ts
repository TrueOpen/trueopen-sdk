import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import {
  IMGVID_LEAF,
  imgvidLeafHash,
  imgvidRoot,
  imgvidAuditPath,
  imgvidRootFromPath,
  imgvidLeafCount,
  imgvidLeafPosition,
  imgvidRegistryFromJson,
  checkImgvidRequest,
  assertImgvidRequest,
  imgvidFileProofFromJson,
  checkImgvidDeliveredFile,
  verifyImgvidDeliveredFile,
  imgvidSampleSteps,
  imgvidWorkUnits,
  imgvidModelId,
  imgvidModelForRegistration,
  imgvidRequestId,
  randomImgvidSeed,
  assembleImgvidRequest,
  imgvidRequestJson,
} from '../../src/imgvid/index';
import type { ImgvidLeafType, ImgvidRequest } from '../../src/imgvid/index';
import { fromHex, toHex } from '../../src/util/bytes';

/**
 * Anchor: test/fixtures/vectors/imgvid_v1.json, generated from the Python reference of
 * TrueOpen/imgvid-check (scripts/gen-imgvid-vectors.py) with the reference's own functions.
 */
const V = JSON.parse(readFileSync('test/fixtures/vectors/imgvid_v1.json', 'utf8'));

const reg = imgvidRegistryFromJson(V.registry);

function requestOf(r: Record<string, unknown>): ImgvidRequest {
  return {
    requestId: r['request_id'] as string,
    model: r['model'] as string,
    prompt: r['prompt'] as string,
    negativePrompt: r['negative_prompt'] as string | null,
    // The vectors write seed as a decimal string; a non-integer one (1.5) stays a number, which
    // the check refuses like the reference refuses a float.
    seed: (typeof r['seed'] === 'string' ? BigInt(r['seed'] as string) : r['seed']) as bigint,
    steps: r['steps'] as number,
    width: r['width'] as number,
    height: r['height'] as number,
    frames: r['frames'] as number | null,
    guidance: r['guidance'] as number,
  };
}

describe('image/video Merkle commitment (ivc/merkle.py)', () => {
  it('reproduces every leaf hash', () => {
    expect(V.leaf_hash.length).toBe(8);
    for (const c of V.leaf_hash) {
      expect(toHex(imgvidLeafHash(c.type as ImgvidLeafType, c.request_id, c.index, fromHex(c.payload_hex)))).toBe(c.leaf_hex);
    }
  });

  it('reproduces roots and audit paths, and recomputes the root from each path', () => {
    for (const t of V.trees) {
      const leaves = (t.leaves as string[]).map(fromHex);
      expect(toHex(imgvidRoot(leaves)), `n=${t.n}`).toBe(t.root);
      for (const p of t.paths) {
        expect(imgvidAuditPath(leaves, p.index).map(toHex), `n=${t.n} m=${p.index}`).toEqual(p.path);
        const r = imgvidRootFromPath(leaves[p.index]!, p.index, t.n, (p.path as string[]).map(fromHex));
        expect(r && toHex(r)).toBe(t.root);
      }
    }
  });

  it('refuses a path that does not fit the position, as the reference does', () => {
    for (const c of V.root_from_path_none) {
      expect(imgvidRootFromPath(fromHex(c.leaf), c.index, c.n, (c.path as string[]).map(fromHex)), c.name).toBeUndefined();
    }
  });

  it('lays out the leaves of every registered spec', () => {
    for (const c of V.layout) {
      expect(imgvidLeafCount(c.steps, c.calls_per_step)).toBe(c.n_leaves);
      expect(imgvidLeafPosition(IMGVID_LEAF.FILE, 0, c.steps, c.calls_per_step)).toBe(c.file_position);
      expect(imgvidLeafPosition(IMGVID_LEAF.FRAMES, 0, c.steps, c.calls_per_step)).toBe(c.frames_position);
    }
    expect(() => imgvidLeafPosition(IMGVID_LEAF.FILE, 1, 30, 1)).toThrow(RangeError);
  });
});

describe('image/video request checks (registry.check_request)', () => {
  it('reads the registry', () => {
    expect(reg.envClassId).toBe(V.registry.env_class_id);
    expect(Object.keys(reg.models).sort()).toEqual(Object.keys(V.registry.models).sort());
    expect(reg.models['wan1.3b']).toMatchObject({ kind: 'video', callsPerStep: 2, modelId: V.registry.model_ids['wan1.3b'] });
    expect(reg.models['sdxl']!.specs[0]).toEqual({ width: 1024, height: 1024, frames: null, steps: 30, batchCap: 4, workUnits: 420 });
    expect(() => imgvidRegistryFromJson({ ...V.registry, env_class_id: 'xyz' })).toThrow(/env_class_id/);
    // A future format is refused rather than half-read, as registry.load refuses it.
    expect(() => imgvidRegistryFromJson({ ...V.registry, format: 'ivc-registry-2' })).toThrow(/format/);
  });

  it('returns the reference errors for every case', () => {
    expect(V.check_request.length).toBeGreaterThanOrEqual(20);
    for (const c of V.check_request) {
      expect(checkImgvidRequest(reg, requestOf(c.request)), c.name).toEqual(c.errors);
    }
  });

  it('assertImgvidRequest throws SDK_LOCAL_IMGVID_REQUEST_INVALID with the errors', () => {
    const bad = V.check_request.find((c: { name: string }) => c.name === 'several_errors');
    expect(() => assertImgvidRequest(reg, requestOf(bad.request))).toThrow(expect.objectContaining({
      code: 'SDK_LOCAL_IMGVID_REQUEST_INVALID', details: { errors: bad.errors },
    }));
    const ok = V.check_request.find((c: { name: string }) => c.name === 'valid_sdxl');
    expect(() => assertImgvidRequest(reg, requestOf(ok.request))).not.toThrow();
  });
});

describe('request ids that are not well-formed Unicode', () => {
  const base = requestOf(V.check_request.find((c: { name: string }) => c.name === 'valid_sdxl').request);
  it('are refused: their UTF-8 bytes are not defined (TextEncoder would substitute U+FFFD)', () => {
    for (const rid of ['a\ud800', '\udc00b', 'x\ud800\ud800']) {
      expect(checkImgvidRequest(reg, { ...base, requestId: rid })).toEqual(['request_id must be well-formed Unicode (no lone surrogate)']);
      expect(() => imgvidLeafHash(IMGVID_LEAF.FILE, rid, 0, new Uint8Array(32))).toThrow(RangeError);
      expect(() => imgvidSampleSteps('00'.repeat(32), rid, 30)).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_REQUEST_INVALID' }));
    }
    // A proper pair (an astral character) is fine.
    expect(checkImgvidRequest(reg, { ...base, requestId: 'img-\ud83d\ude00' })).toEqual([]);
  });
});

describe('work units W (ADR-0046: the order\'s max_output_tokens)', () => {
  const base = requestOf(V.check_request.find((c: { name: string }) => c.name === 'valid_sdxl').request);
  it('reads W from the registry for every open spec', () => {
    for (const [name, m] of Object.entries(V.registry.models as Record<string, { specs: { width: number; height: number; frames: number | null; steps: number; work_units?: number | null }[] }>)) {
      for (const s of m.specs) {
        const req = { ...base, model: name, width: s.width, height: s.height, frames: s.frames, steps: s.steps };
        if (typeof s.work_units === 'number') expect(imgvidWorkUnits(reg, req), `${name} ${s.width}x${s.height}`).toBe(s.work_units);
        else expect(() => imgvidWorkUnits(reg, req)).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_SPEC_NOT_OPEN' }));
      }
    }
    expect(imgvidWorkUnits(reg, base)).toBe(420);
  });

  it('refuses a request outside the registration', () => {
    expect(() => imgvidWorkUnits(reg, { ...base, steps: 25 })).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_REQUEST_INVALID' }));
  });
});

describe('delivered file against the root (gateway.check_file)', () => {
  it('matches the reference on every case, including the receipt', () => {
    expect(V.check_file.length).toBe(14);
    for (const c of V.check_file) {
      const out = checkImgvidDeliveredFile({
        registry: reg, request: requestOf(c.request), root: c.root, file: fromHex(c.file_hex), proof: imgvidFileProofFromJson(c.proof),
      });
      expect(out.ok, c.name).toBe(c.ok);
      if (c.ok) {
        expect(out.receipt).toEqual({ requestId: c.receipt.request_id, root: c.receipt.root, fileSha256: c.receipt.file_sha256, size: c.receipt.size });
      } else {
        expect(out.receipt).toBeUndefined();
      }
    }
  });

  it('accepts the root as bytes or 0x hex; verify throws on a mismatch and checks the gateway receipt', () => {
    const c = V.check_file.find((x: { name: string }) => x.name === 'sdxl/ok');
    const base = { registry: reg, request: requestOf(c.request), file: fromHex(c.file_hex), proof: imgvidFileProofFromJson(c.proof) };
    expect(checkImgvidDeliveredFile({ ...base, root: fromHex(c.root) }).ok).toBe(true);
    expect(checkImgvidDeliveredFile({ ...base, root: '0x' + c.root.toUpperCase() }).ok).toBe(true);
    const receipt = verifyImgvidDeliveredFile({ ...base, root: c.root });
    expect(receipt.fileSha256).toBe(c.receipt.file_sha256);
    expect(verifyImgvidDeliveredFile({ ...base, root: c.root, receipt })).toEqual(receipt);
    expect(() => verifyImgvidDeliveredFile({ ...base, root: c.root, receipt: { ...receipt, size: receipt.size + 1 } }))
      .toThrow(expect.objectContaining({ code: 'DATA_IMGVID_RECEIPT_MISMATCH' }));
    const other = V.check_file.find((x: { name: string }) => x.name === 'sdxl/other_file');
    expect(() => verifyImgvidDeliveredFile({ ...base, root: c.root, file: fromHex(other.file_hex) }))
      .toThrow(expect.objectContaining({ code: 'DATA_IMGVID_FILE_MISMATCH', family: 'DATA' }));
    expect(() => checkImgvidDeliveredFile({ ...base, root: c.root, request: { ...base.request, model: 'flux' } }))
      .toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_REQUEST_INVALID' }));
  });

  it('refuses a malformed proof', () => {
    expect(() => imgvidFileProofFromJson({ request_id: 'a', n_leaves: 3, index: 2, path: ['xyz'] })).toThrow(/path/);
    expect(() => imgvidFileProofFromJson({ request_id: 'a', n_leaves: 0, index: 0, path: [] })).toThrow(/n_leaves/);
  });
});

describe('sampled steps (verifier.derive_sample)', () => {
  it('reproduces every case', () => {
    expect(V.derive_sample.length).toBe(30);
    for (const c of V.derive_sample) {
      expect(imgvidSampleSteps(c.beacon, c.request_id, c.steps), `${c.request_id} S=${c.steps}`).toEqual(c.sample);
    }
  });

  it('needs at least 2 steps', () => {
    expect(() => imgvidSampleSteps('00'.repeat(32), 'r', 1)).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_STEPS_INVALID' }));
  });
});

describe('request assembly from the order and chain facts (ADR-0046 decision 4)', () => {
  const raw = V.registry_raw;

  it('recomputes every model id from the published entry, as registry.h does', () => {
    for (const c of V.model_id) expect(imgvidModelId(raw.env_class_id, raw.models[c.name]), c.name).toBe(c.model_id);
    const ch = V.model_id_changed;
    expect(imgvidModelId(raw.env_class_id, ch.entry)).toBe(ch.model_id);
    expect(ch.model_id).not.toBe(raw.model_ids[ch.name]);
  });

  it('finds the entry by registration_hash, not by the model_ids table', () => {
    const m = imgvidModelForRegistration(raw, '0x' + raw.model_ids.sdxl.toUpperCase());
    expect(m.name).toBe('sdxl');
    // A table naming an id the entry does not hash to is not trusted.
    const forged = { ...raw, models: { ...raw.models, sdxl: V.model_id_changed.entry } };
    expect(() => imgvidModelForRegistration(forged, raw.model_ids.sdxl)).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_MODEL_NOT_REGISTERED' }));
    expect(() => imgvidModelForRegistration(raw, 'ab'.repeat(32))).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_MODEL_NOT_REGISTERED' }));
    expect(() => imgvidModelForRegistration({ ...raw, models: { x: { a: 1.5 } } }, raw.model_ids.sdxl)).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_REGISTRY_INVALID' }));
  });

  it('assembles the reference request for every open spec, and writes its JSON byte for byte', () => {
    expect(V.assemble.length).toBeGreaterThanOrEqual(4);
    for (const c of V.assemble) {
      const { request } = assembleImgvidRequest({
        registryJson: raw,
        registrationHash: c.registration_hash,
        workUnits: c.work_units,
        taskId: c.task_id,
        input: { prompt: c.input.prompt, negativePrompt: c.input.negative_prompt, seed: BigInt(c.input.seed), guidance: c.input.guidance },
      });
      expect(request).toEqual(requestOf(c.request));
      expect(imgvidRequestJson(request)).toBe(c.request_json);
    }
  });

  it('refuses a W no spec has, and a task id that is not 32 bytes', () => {
    const c = V.assemble[0];
    const base = { registryJson: raw, registrationHash: c.registration_hash, workUnits: c.work_units, taskId: c.task_id, input: { prompt: 'p', guidance: 5 } };
    expect(() => assembleImgvidRequest({ ...base, workUnits: 1 })).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_SPEC_NOT_OPEN' }));
    expect(() => assembleImgvidRequest({ ...base, taskId: '0x1234' })).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_REQUEST_INVALID' }));
    expect(() => assembleImgvidRequest({ ...base, input: { prompt: 'p', guidance: 1 } })).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_REQUEST_INVALID' }));
    expect(imgvidRequestId('0x' + 'AB'.repeat(32))).toBe('ab'.repeat(32));
  });

  it('draws a seed in [0, 2^63) when the input has none', () => {
    const seeds = new Set<bigint>();
    for (let i = 0; i < 64; i++) {
      const s = randomImgvidSeed();
      expect(s >= 0n && s < 1n << 63n).toBe(true);
      seeds.add(s);
    }
    expect(seeds.size).toBe(64);
    const c = V.assemble[0];
    const { request } = assembleImgvidRequest({ registryJson: raw, registrationHash: c.registration_hash, workUnits: c.work_units, taskId: c.task_id, input: { prompt: 'p', guidance: 5 } });
    expect(request.negativePrompt).toBe('');
    expect(imgvidRequestJson(request)).toContain(`"seed":${request.seed}`);
  });
});
