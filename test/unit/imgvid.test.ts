import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  IMGVID_LEAF,
  IVC4_LEAF,
  ASR1_LEAF,
  imgvidLeafHash,
  ivc4LeafHash,
  ivc4FileLeafHash,
  ivc4ChunkCount,
  ivc4LeafCount,
  ivc4LeafPosition,
  asr1LeafHash,
  asr1FileLeafHash,
  asr1LeafCount,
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
  checkAsrDeliveredFile,
  verifyAsrDeliveredFile,
  imgvidSampleSteps,
  imgvidWorkUnits,
  imgvidModelId,
  imgvidModelForRegistration,
  imgvidRequestId,
  randomImgvidSeed,
  assembleImgvidRequest,
  imgvidRequestJson,
  parseImgvidOrderInput,
  imgvidOrderInputJson,
} from '../../src/imgvid/index';
import type { ImgvidLeafType, ImgvidOrderInput, ImgvidRequest, ImgvidTaskType } from '../../src/imgvid/index';
import { fromHex, toHex } from '../../src/util/bytes';
import { sha256 } from '../../src/codec/hash';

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

describe('request assembly from the order and chain facts (ADR-0046 decision 4, wire#69 §4.3)', () => {
  const raw = V.registry_raw;
  const inputOf = (i: Record<string, unknown>): ImgvidOrderInput => ({
    prompt: i['prompt'] as string, negativePrompt: i['negative_prompt'] as string, seed: BigInt(i['seed'] as string), guidanceMilli: i['guidance_milli'] as number,
  });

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

  it('assembles the request for every open spec; its JSON is checker canonical JSON', () => {
    expect(V.assemble.length).toBeGreaterThanOrEqual(4);
    for (const c of V.assemble) {
      const { request } = assembleImgvidRequest({
        registryJson: raw, registrationHash: c.registration_hash, taskType: c.task_type, workUnits: c.work_units, taskId: c.task_id, input: inputOf(c.input),
      });
      expect(request).toEqual(requestOf(c.request));
      expect(imgvidRequestJson(request)).toBe(c.request_json);
    }
  });

  it('refuses a W no spec has, a spec of the other task type, a bad task id and a bad input', () => {
    const c = V.assemble.find((x: { task_type: number }) => x.task_type === 5);
    const base = { registryJson: raw, registrationHash: c.registration_hash, taskType: 5 as ImgvidTaskType, workUnits: c.work_units, taskId: c.task_id, input: inputOf(c.input) };
    const code = (k: string) => expect.objectContaining({ code: k });
    expect(() => assembleImgvidRequest({ ...base, workUnits: 1 })).toThrow(code('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN'));
    expect(() => assembleImgvidRequest({ ...base, taskType: 7 })).toThrow(code('SDK_LOCAL_IMGVID_SPEC_NOT_OPEN'));
    expect(() => assembleImgvidRequest({ ...base, taskId: '0x1234' })).toThrow(code('SDK_LOCAL_IMGVID_REQUEST_INVALID'));
    expect(() => assembleImgvidRequest({ ...base, input: { ...base.input, guidanceMilli: 1000 } }))
      .toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_INPUT_INVALID', details: { reason: 'guidance_range' } }));
    expect(imgvidRequestId('0x' + 'AB'.repeat(32))).toBe('ab'.repeat(32));
  });

  it('draws a seed in [0, 2^63)', () => {
    const seeds = new Set<bigint>();
    for (let i = 0; i < 64; i++) {
      const s = randomImgvidSeed();
      expect(s >= 0n && s < 1n << 63n).toBe(true);
      seeds.add(s);
    }
    expect(seeds.size).toBe(64);
  });
});

describe('order input (wire#69 §4.2)', () => {
  const ok = { prompt: 'a cat', negativePrompt: '', seed: 42n, guidanceMilli: 7500 };
  it('writes compact JSON with sorted members and seed as a decimal string, and reads it back', () => {
    const json = imgvidOrderInputJson(ok);
    expect(json).toBe('{"guidance_milli":7500,"negative_prompt":"","prompt":"a cat","seed":"42"}');
    expect(parseImgvidOrderInput(new TextEncoder().encode(json))).toEqual({ ok: true, input: ok });
    const big = { ...ok, prompt: '猫 \u2028 "q"', seed: (1n << 63n) - 1n };
    expect(parseImgvidOrderInput(new TextEncoder().encode(imgvidOrderInputJson(big)))).toEqual({ ok: true, input: big });
  });

  it('nesting deeper than 64 is not_json, and very deep nesting does not overflow the stack (audit 2026-12-08 round 3 S5)', () => {
    const enc = (s: string) => new TextEncoder().encode(s);
    const nest = (n: number) => '['.repeat(n) + ']'.repeat(n);
    // 64 levels (the object plus 63 arrays) is JSON; the value is just the wrong type
    expect(parseImgvidOrderInput(enc(`{"prompt":${nest(63)}}`))).toMatchObject({ ok: false });
    expect(parseImgvidOrderInput(enc(`{"prompt":${nest(63)}}`))).not.toMatchObject({ reason: 'not_json' });
    expect(parseImgvidOrderInput(enc(`{"prompt":${nest(64)}}`))).toMatchObject({ ok: false, reason: 'not_json' });
    expect(parseImgvidOrderInput(enc(nest(200_000)))).toMatchObject({ ok: false, reason: 'not_json' });
    expect(parseImgvidOrderInput(enc('{"a":'.repeat(200_000)))).toMatchObject({ ok: false, reason: 'not_json' });
  });

  it('refuses an input a reader would refuse', () => {
    const reason = (i: ImgvidOrderInput) => { try { imgvidOrderInputJson(i); return undefined; } catch (e) { return (e as { details: { reason: string } }).details.reason; } };
    expect(reason({ ...ok, prompt: '' })).toBe('prompt_empty');
    expect(reason({ ...ok, prompt: 'a\ud800' })).toBe('invalid_utf8');
    expect(reason({ ...ok, seed: 1n << 63n })).toBe('seed_range');
    expect(reason({ ...ok, seed: -1n })).toBe('seed_range');
    expect(reason({ ...ok, guidanceMilli: 20001 })).toBe('guidance_range');
    expect(reason({ ...ok, guidanceMilli: 7500.5 })).toBe('wrong_type');
  });
});

/** Anchor: wire testdata/v1/task/anchor_diffusion_v1.json (docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md). */
describe('wire diffusion vectors', () => {
  const W = JSON.parse(readFileSync('third_party/wire/testdata/v1/task/anchor_diffusion_v1.json', 'utf8'));
  const reg69 = JSON.parse(W.registry_file_utf8);
  const inputBytes = (c: { input_hex: string }) => fromHex(c.input_hex);

  it('reproduces the registry hash and model ids (raw U+2028 included)', () => {
    expect(toHex(sha256(new TextEncoder().encode(W.registry_file_utf8)))).toBe(W.registry_sha256_hex);
    for (const c of W.model_ids) expect(imgvidModelId(c.env_class_id, reg69.models[c.entry]), c.entry).toBe(c.model_id_hex);
  });

  it('applies the input rules in the contract order', () => {
    expect(W.input_cases.length).toBe(25);
    for (const c of W.input_cases) {
      const r = parseImgvidOrderInput(inputBytes(c));
      expect(r.ok ? 'valid' : r.reason, c.name).toBe(c.valid ? 'valid' : c.reason);
      expect(toHex(sha256(inputBytes(c)))).toBe(c.input_hash_hex);
    }
    // The SDK's own encoding of a valid input is the compact case byte for byte.
    const compact = W.input_cases.find((c: { name: string }) => c.name === 'valid_compact');
    const r = parseImgvidOrderInput(inputBytes(compact));
    expect(r.ok && imgvidOrderInputJson(r.input)).toBe(new TextDecoder().decode(inputBytes(compact)));
  });

  it('builds every full request, and refuses the cases with none', () => {
    for (const c of W.request_cases) {
      const ic = W.input_cases.find((x: { name: string }) => x.name === c.input_case);
      const r = parseImgvidOrderInput(inputBytes(ic));
      if (!r.ok) throw new Error(c.name);
      const taskType = (c.task_type === 'VIDEO_GENERATION' ? 7 : 5) as ImgvidTaskType;
      const build = () => assembleImgvidRequest({
        registryJson: reg69, registrationHash: c.registration_hash_hex, taskType, workUnits: c.max_output_tokens, taskId: c.task_id_hex, input: r.input,
      });
      if (c.request_json === null) {
        expect(build, c.name).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_SPEC_NOT_OPEN' }));
      } else {
        expect(imgvidRequestJson(build().request), c.name).toBe(c.request_json);
      }
    }
  });

  it('maps the sample positions to steps and recomputes the file paths', () => {
    for (const c of W.sample_cases) expect(imgvidSampleSteps(c.sample_beacon_hex, c.task_id_hex, c.steps), c.name).toEqual(c.sampled_steps);
    for (const c of W.file_path_cases) {
      const leaf = imgvidLeafHash(IMGVID_LEAF.FILE, c.task_id_hex, 0, sha256(fromHex(c.file_hex)));
      expect(toHex(leaf), c.name).toBe(c.file_leaf_hash_hex);
      expect(imgvidLeafCount(c.steps, c.calls_per_step)).toBe(c.leaf_count);
      expect(imgvidLeafPosition(IMGVID_LEAF.FILE, 0, c.steps, c.calls_per_step)).toBe(c.file_leaf_index);
      const root = imgvidRootFromPath(leaf, c.file_leaf_index, c.leaf_count, (c.output_file_path_hex as string[]).map(fromHex));
      expect(root && toHex(root), c.name).toBe(c.anchor_root_hex);
    }
  });
});

describe('[AS-11] IVC4 and ASR1 delivered-file Merkle commitments', () => {
  it('verifies IVC4 chunked 3D-VAE video trees (IVC4 prefix, steps*cps + 1 + chunks + 1 leaves) and rejects IVC1 or tampered files', () => {
    expect(ivc4ChunkCount(121, 2)).toBe(15); // T_lat = 31, firstLat = 3, rem = 28 -> 1 + 14 = 15 chunks
    expect(ivc4LeafCount(4, 1, 121, 2)).toBe(21); // 4 DEN + 1 ZLAT + 15 CHUNK_FRAMES + 1 FILE = 21
    expect(ivc4LeafPosition(IVC4_LEAF.FILE, 0, 4, 1, 121, 2)).toBe(20);
    expect(() => ivc4ChunkCount(120, 2)).toThrow(RangeError);

    const requestId = 'ab'.repeat(32);
    const mp4Bytes = new TextEncoder().encode('fake-ivc4-mp4-stream-payload');
    const mp4Sha = sha256(mp4Bytes);

    const leaves: Uint8Array[] = [];
    for (let i = 0; i < 4; i++) {
      leaves.push(ivc4LeafHash(IVC4_LEAF.DEN, requestId, i, sha256(new Uint8Array([0x10, i]))));
    }
    leaves.push(ivc4LeafHash(IVC4_LEAF.ZLAT, requestId, 0, sha256(new Uint8Array([0x20]))));
    for (let c = 0; c < 15; c++) {
      leaves.push(ivc4LeafHash(IVC4_LEAF.CHUNK_FRAMES, requestId, c, sha256(new Uint8Array([0x30, c]))));
    }
    const fileLeaf = ivc4FileLeafHash(requestId, mp4Sha);
    leaves.push(fileLeaf);
    expect(leaves).toHaveLength(21);

    const root = imgvidRoot(leaves);
    const path = imgvidAuditPath(leaves, 20).map(toHex);

    const ivc4Reg = imgvidRegistryFromJson({
      format: 'ivc-registry-1',
      env_class_id: '11'.repeat(32),
      model_ids: { 'wan2.2-ivc4': '22'.repeat(32) },
      models: {
        'wan2.2-ivc4': {
          kind: 'video',
          profile: 'ivc4',
          cfg_rule: 'none',
          b_lat: 2,
          calls_per_step: 1,
          specs: [{ width: 832, height: 480, frames: 121, steps: 4, batch_cap: 1, work_units: 850 }],
        },
      },
    });
    expect(ivc4Reg.models['wan2.2-ivc4']?.bLat).toBe(2);

    const proof = { requestId, nLeaves: 21, index: 20, path };

    // Verifies both with explicit frames and with frames resolved from the registered spec:
    const receipt = verifyImgvidDeliveredFile({
      registry: ivc4Reg,
      request: { requestId, model: 'wan2.2-ivc4', steps: 4, frames: 121 },
      root,
      file: mp4Bytes,
      proof,
    });
    expect(receipt).toEqual({
      requestId,
      root: toHex(root),
      fileSha256: toHex(mp4Sha),
      size: mp4Bytes.length,
    });
    expect(
      checkImgvidDeliveredFile({
        registry: ivc4Reg,
        request: { requestId, model: 'wan2.2-ivc4', steps: 4 },
        root: '0x' + toHex(root),
        file: mp4Bytes,
        proof,
      }).ok,
    ).toBe(true);

    // Rejects tampered MP4 or a tree built with IVC1 FILE leaf prefix:
    expect(() =>
      verifyImgvidDeliveredFile({
        registry: ivc4Reg,
        request: { requestId, model: 'wan2.2-ivc4', steps: 4, frames: 121 },
        root,
        file: new Uint8Array([0xff]),
        proof,
      }),
    ).toThrow(expect.objectContaining({ code: 'DATA_IMGVID_FILE_MISMATCH' }));

    const wrongTagLeaves = [...leaves.slice(0, 20), imgvidLeafHash(IMGVID_LEAF.FILE, requestId, 0, mp4Sha)];
    const wrongTagRoot = imgvidRoot(wrongTagLeaves);
    expect(
      checkImgvidDeliveredFile({
        registry: ivc4Reg,
        request: { requestId, model: 'wan2.2-ivc4', steps: 4, frames: 121 },
        root: wrongTagRoot,
        file: mp4Bytes,
        proof: { requestId, nLeaves: 21, index: 20, path: imgvidAuditPath(wrongTagLeaves, 20).map(toHex) },
      }).ok,
    ).toBe(false);
  });

  it('verifies SPEECH_TRANSCRIBE_V1 ASR1 delivered .transcript.json trees (ASR1 prefix, K + 2 leaves) and enforces segments count', () => {
    expect(asr1LeafCount(3)).toBe(5);
    expect(() => asr1LeafCount(0)).toThrow(RangeError);

    const requestId = 'cd'.repeat(32);
    const transcriptJson = JSON.stringify({
      audio_sha256: 'ef'.repeat(32),
      language: 'en',
      model: 'whisper-large-v3-turbo',
      segments: [
        { id: 0, start_milli: 0, end_milli: 30000, text: 'chunk zero' },
        { id: 1, start_milli: 30000, end_milli: 60000, text: 'chunk one' },
        { id: 2, start_milli: 60000, end_milli: 75000, text: 'chunk two' },
      ],
      task: 'transcribe',
      text: 'chunk zero chunk one chunk two',
    });
    const transcriptBytes = new TextEncoder().encode(transcriptJson);
    const transcriptSha = sha256(transcriptBytes);

    const leaves: Uint8Array[] = [
      asr1LeafHash(ASR1_LEAF.HEAD, requestId, 0, sha256(new Uint8Array([0x01]))),
      asr1LeafHash(ASR1_LEAF.CHUNK, requestId, 0, sha256(new Uint8Array([0x02, 0]))),
      asr1LeafHash(ASR1_LEAF.CHUNK, requestId, 1, sha256(new Uint8Array([0x02, 1]))),
      asr1LeafHash(ASR1_LEAF.CHUNK, requestId, 2, sha256(new Uint8Array([0x02, 2]))),
      asr1FileLeafHash(requestId, transcriptSha),
    ];
    const root = imgvidRoot(leaves);
    const path = imgvidAuditPath(leaves, 4).map(toHex);

    const verified = verifyAsrDeliveredFile({
      requestId,
      root,
      file: transcriptBytes,
      proof: { requestId, nLeaves: 5, index: 4, path },
      maxChunks: 4,
    });
    expect(verified.chunks).toBe(3);
    expect(verified.receipt).toEqual({
      requestId,
      root: toHex(root),
      fileSha256: toHex(transcriptSha),
      size: transcriptBytes.length,
    });

    // Also accepts raw sibling path array directly:
    expect(
      checkAsrDeliveredFile({
        requestId,
        root: '0x' + toHex(root),
        file: transcriptBytes,
        path,
      }),
    ).toMatchObject({ ok: true, chunks: 3 });

    // Rejects maxChunks violation, segment-count mismatch, or tampered transcript bytes:
    expect(
      checkAsrDeliveredFile({
        requestId,
        root,
        file: transcriptBytes,
        path,
        maxChunks: 2,
      }).ok,
    ).toBe(false);

    expect(
      checkAsrDeliveredFile({
        requestId,
        root,
        file: transcriptBytes,
        path,
        chunks: 2,
      }).ok,
    ).toBe(false);

    expect(() =>
      verifyAsrDeliveredFile({
        requestId,
        root,
        file: new TextEncoder().encode(transcriptJson + ' '),
        path,
      }),
    ).toThrow(expect.objectContaining({ code: 'DATA_ASR_FILE_MISMATCH' }));
  });

  it('[CX-F3] reproduces wire cross-language golden vectors (multimodal_adr0047_vectors_v1.json) for IVC4 and ASR1 Merkle roots & file proofs', () => {
    const localFixturePath = resolve(__dirname, '../fixtures/multimodal_adr0047_vectors_v1.json');
    expect(existsSync(localFixturePath)).toBe(true);
    const localBytes = new Uint8Array(readFileSync(localFixturePath));

    const siblingWireVectorPath = resolve(
      __dirname,
      '../../../wire/dispatch/testdata/multimodal_adr0047_vectors_v1.json',
    );
    if (existsSync(siblingWireVectorPath)) {
      const wireBytes = new Uint8Array(readFileSync(siblingWireVectorPath));
      expect(toHex(sha256(wireBytes))).toBe(toHex(sha256(localBytes)));
    }

    const vectors = JSON.parse(new TextDecoder().decode(localBytes)) as {
      readonly ivc4_merkle: {
        readonly request_id: string;
        readonly steps: number;
        readonly calls_per_step: number;
        readonly frames: number;
        readonly b_lat: number;
        readonly num_chunks: number;
        readonly leaf_count: number;
        readonly file_leaf_index: number;
        readonly file_utf8: string;
        readonly file_sha256_hex: string;
        readonly leaves_hex: readonly string[];
        readonly file_leaf_hash_hex: string;
        readonly output_file_path_hex: readonly string[];
        readonly anchor_root_hex: string;
      };
      readonly asr1_merkle: {
        readonly request_id: string;
        readonly chunks: number;
        readonly leaf_count: number;
        readonly file_leaf_index: number;
        readonly transcript_json_utf8: string;
        readonly file_sha256_hex: string;
        readonly leaves_hex: readonly string[];
        readonly file_leaf_hash_hex: string;
        readonly output_file_path_hex: readonly string[];
        readonly anchor_root_hex: string;
      };
    };

    // 1. IVC4 golden vector parity
    const ivc4 = vectors.ivc4_merkle;
    expect(ivc4ChunkCount(ivc4.frames, ivc4.b_lat)).toBe(ivc4.num_chunks);
    expect(ivc4LeafCount(ivc4.steps, ivc4.calls_per_step, ivc4.frames, ivc4.b_lat)).toBe(ivc4.leaf_count);
    expect(
      ivc4LeafPosition(IVC4_LEAF.FILE, 0, ivc4.steps, ivc4.calls_per_step, ivc4.frames, ivc4.b_lat),
    ).toBe(ivc4.file_leaf_index);

    const ivc4FileBytes = new TextEncoder().encode(ivc4.file_utf8);
    const ivc4FileSha = sha256(ivc4FileBytes);
    expect(toHex(ivc4FileSha)).toBe(ivc4.file_sha256_hex);
    const ivc4FileLeaf = ivc4FileLeafHash(ivc4.request_id, ivc4FileSha);
    expect(toHex(ivc4FileLeaf)).toBe(ivc4.file_leaf_hash_hex);

    const ivc4Leaves = ivc4.leaves_hex.map(fromHex);
    expect(toHex(imgvidRoot(ivc4Leaves))).toBe(ivc4.anchor_root_hex);
    expect(imgvidAuditPath(ivc4Leaves, ivc4.file_leaf_index).map(toHex)).toEqual(
      ivc4.output_file_path_hex,
    );

    const ivc4GoldenReg = imgvidRegistryFromJson({
      format: 'ivc-registry-1',
      env_class_id: '11'.repeat(32),
      model_ids: { 'wan-ivc4-golden': '22'.repeat(32) },
      models: {
        'wan-ivc4-golden': {
          kind: 'video',
          profile: 'ivc4',
          cfg_rule: 'none',
          b_lat: ivc4.b_lat,
          calls_per_step: ivc4.calls_per_step,
          specs: [
            {
              width: 832,
              height: 480,
              frames: ivc4.frames,
              steps: ivc4.steps,
              batch_cap: 1,
              work_units: 100,
            },
          ],
        },
      },
    });
    const ivc4Receipt = verifyImgvidDeliveredFile({
      registry: ivc4GoldenReg,
      request: {
        requestId: ivc4.request_id,
        model: 'wan-ivc4-golden',
        steps: ivc4.steps,
        frames: ivc4.frames,
      },
      root: ivc4.anchor_root_hex,
      file: ivc4FileBytes,
      proof: {
        requestId: ivc4.request_id,
        nLeaves: ivc4.leaf_count,
        index: ivc4.file_leaf_index,
        path: [...ivc4.output_file_path_hex],
      },
    });
    expect(ivc4Receipt.root).toBe(ivc4.anchor_root_hex);
    expect(ivc4Receipt.fileSha256).toBe(ivc4.file_sha256_hex);

    // 2. ASR1 golden vector parity
    const asr1 = vectors.asr1_merkle;
    expect(asr1LeafCount(asr1.chunks)).toBe(asr1.leaf_count);
    const asr1FileBytes = new TextEncoder().encode(asr1.transcript_json_utf8);
    const asr1FileSha = sha256(asr1FileBytes);
    expect(toHex(asr1FileSha)).toBe(asr1.file_sha256_hex);
    const asr1FileLeaf = asr1FileLeafHash(asr1.request_id, asr1FileSha);
    expect(toHex(asr1FileLeaf)).toBe(asr1.file_leaf_hash_hex);

    const asr1Leaves = asr1.leaves_hex.map(fromHex);
    expect(toHex(imgvidRoot(asr1Leaves))).toBe(asr1.anchor_root_hex);
    expect(imgvidAuditPath(asr1Leaves, asr1.file_leaf_index).map(toHex)).toEqual(
      asr1.output_file_path_hex,
    );

    const asr1Verified = verifyAsrDeliveredFile({
      requestId: asr1.request_id,
      root: asr1.anchor_root_hex,
      file: asr1FileBytes,
      proof: {
        requestId: asr1.request_id,
        nLeaves: asr1.leaf_count,
        index: asr1.file_leaf_index,
        path: [...asr1.output_file_path_hex],
      },
    });
    expect(asr1Verified.chunks).toBe(asr1.chunks);
    expect(asr1Verified.receipt.root).toBe(asr1.anchor_root_hex);
    expect(asr1Verified.receipt.fileSha256).toBe(asr1.file_sha256_hex);
  });
});
