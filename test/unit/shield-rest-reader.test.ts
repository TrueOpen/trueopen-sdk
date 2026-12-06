import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { sha256 } from '../../src/codec/hash';
import { ShieldMerkleTree, ShieldRestReader, frToBytes32, syncShieldMerkleTree } from '../../src/shield/index';
import { toHex } from '../../src/util/bytes';

const V = JSON.parse(readFileSync('test/fixtures/vectors/shield_poseidon_v1.json', 'utf8')) as {
  merkle: { leaves: string[]; roots: string[]; path_4_at_9: string[] };
};
const hex = (dec: string): string => `0x${toHex(frToBytes32(BigInt(dec)))}`;
const R = '30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001';
const code = (c: string) => expect.objectContaining({ code: c });

type Route = (url: URL) => unknown;

/** A reader over canned JSON bodies; a route returning a number answers with that HTTP status. */
function reader(route: Route, calls: string[] = []): ShieldRestReader {
  return new ShieldRestReader({
    baseUrl: 'https://rest.invalid/',
    retry: { attempts: 1 },
    fetch: async (url: string) => {
      calls.push(url);
      const body = route(new URL(url));
      if (typeof body === 'number') return { ok: false, status: body, json: async () => ({}) };
      return { ok: true, status: 200, json: async () => body };
    },
  });
}

function note(i: number, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { leaf_index: String(i), note_commitment: hex(V.merkle.leaves[i]!), inserted_height: '10', encrypted_memo: '', ...extra };
}

const POOL = {
  tree_depth: 32,
  next_leaf_index: '9',
  current_root: hex(V.merkle.roots[8]!),
  pool_balance_total: { atomic_units: '90000000' },
  pending_refund_count: '0',
  shield_paused: false,
};

describe('ShieldRestReader strict parsing', () => {
  it('parses pool_status, and refuses a missing field, a wrong type, a non-canonical root or another tree depth', async () => {
    expect(await reader(() => POOL).getPoolStatus()).toEqual({
      treeDepth: 32, nextLeafIndex: 9n, currentRoot: hex(V.merkle.roots[8]!), poolBalanceTotal: '90000000', pendingRefundCount: 0n, shieldPaused: false,
    });
    const { shield_paused: _drop, ...noPaused } = POOL;
    for (const body of [noPaused, { ...POOL, shield_paused: 'false' }, { ...POOL, current_root: `0x${R}` }, { ...POOL, tree_depth: 20 }, { ...POOL, pool_balance_total: {} }, { ...POOL, current_root: { x: 1 } }]) {
      await expect(reader(() => body).getPoolStatus(), JSON.stringify(body)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    }
  });

  it('classifies transport failures like RestChainReader: unavailable (retriable), not found, 5xx', async () => {
    const down = new ShieldRestReader({ baseUrl: 'https://rest.invalid', retry: { attempts: 1 }, fetch: async () => { throw new Error('ECONNRESET'); } });
    await expect(down.getPoolStatus()).rejects.toThrow(expect.objectContaining({ code: 'CHAIN_QUERY_UNAVAILABLE', retriable: true }));
    await expect(reader(() => 404).getNote(3n)).rejects.toThrow(expect.objectContaining({ code: 'CHAIN_QUERY_NOT_FOUND', retriable: false }));
    await expect(reader(() => 503).getPoolStatus()).rejects.toThrow(expect.objectContaining({ code: 'CHAIN_QUERY_HTTP_503', retriable: true }));
    let n = 0;
    const flaky = new ShieldRestReader({
      baseUrl: 'https://rest.invalid',
      retry: { attempts: 2, baseDelayMs: 0 },
      fetch: async () => {
        if (n++ === 0) throw new Error('reset');
        return { ok: true, status: 200, json: async () => POOL };
      },
    });
    expect((await flaky.getPoolStatus()).nextLeafIndex).toBe(9n);
  });

  it('getNotes: ascending contiguous canonical leaves; refuses gaps, reordering, zero or non-canonical commitments', async () => {
    const calls: string[] = [];
    const page = await reader(() => ({ notes: [note(2), note(3, { refund_provenance: { session_id: `0x${'aa'.repeat(32)}`, payout_seq: '1' } })], page: { next_page_token: 'AQI=' } }), calls)
      .getNotes(2n, { limit: 2, pageTokenBase64: 'AA==' });
    expect(calls[0]).toBe('https://rest.invalid/TrueOpen/shield/v1/notes?from_leaf_index=2&page.limit=2&page.page_token=AA%3D%3D');
    expect(page.notes.map((x) => x.leafIndex)).toEqual([2n, 3n]);
    expect(page.notes[1]!.refundProvenance).toEqual({ sessionId: `0x${'aa'.repeat(32)}`, payoutSeq: 1n });
    expect(page.nextPageTokenBase64).toBe('AQI=');
    for (const notes of [
      [note(2), note(4)],
      [note(3), note(2)],
      [note(1)],
      [note(2, { note_commitment: `0x${'00'.repeat(32)}` })],
      [note(2, { note_commitment: `0x${R}` })],
      [note(2, { inserted_height: undefined })],
      [note(2, { encrypted_memo: '!!' })],
      [note(2, { refund_provenance: { session_id: `0x${'aa'.repeat(32)}`, payout_seq: '0' } })],
    ]) {
      await expect(reader(() => ({ notes, page: { next_page_token: '' } })).getNotes(2n), JSON.stringify(notes)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    }
    await expect(reader(() => ({ notes: [note(2)] })).getNotes(2n)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
  });

  it('getMerkleProof: exactly 32 canonical siblings for the requested leaf and leaf count', async () => {
    const body = {
      leaf_index: '4', note_commitment: hex(V.merkle.leaves[4]!), root: hex(V.merkle.roots[8]!), root_height: '77',
      path_elements: V.merkle.path_4_at_9.map(hex), leaf_count: '9',
    };
    const calls: string[] = [];
    const proof = await reader(() => body, calls).getMerkleProof(4n, { atLeafCount: 9n });
    expect(calls[0]).toBe('https://rest.invalid/TrueOpen/shield/v1/merkle_proof/4?at_leaf_count=9');
    expect(proof.pathElements).toHaveLength(32);
    expect(proof.leafCount).toBe(9n);
    for (const bad of [
      { path_elements: body.path_elements.slice(1) },
      { path_elements: [...body.path_elements.slice(1), `0x${R}`] },
      { leaf_index: '5' },
      { leaf_count: '8' },
      { root: '' },
    ]) {
      await expect(reader(() => ({ ...body, ...bad })).getMerkleProof(4n, { atLeafCount: 9n }), JSON.stringify(Object.keys(bad))).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    }
    await expect(reader(() => body).getMerkleProof(4n, { atLeafCount: 4n })).rejects.toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    await expect(reader(() => body).getMerkleProof(1n << 32n)).rejects.toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
  });

  it('checks arguments before asking: a canonical nullifier/root, a canonical depositor address', async () => {
    const calls: string[] = [];
    const r = reader(() => ({ spent: true, spent_height: '12' }), calls);
    expect(await r.getNullifier(hex(V.merkle.leaves[0]!))).toEqual({ spent: true, spentHeight: 12n });
    await expect(r.getNullifier(`0x${R}`)).rejects.toThrow(code('SDK_LOCAL_SHIELD_INVALID'));
    await expect(r.getRootHistory('0xabcd')).rejects.toThrow(code('SDK_LOCAL_NOT_HASH32'));
    await expect(r.getDepositorTotal('not-an-address')).rejects.toThrow();
    expect(calls).toHaveLength(1);
    await expect(reader(() => ({ spent: 1, spent_height: '12' })).getNullifier(hex(V.merkle.leaves[0]!))).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
  });

  it('getParams returns meta, and refuses a silent default', async () => {
    const params = {
      schema_version: 1, shield_paused: false, shield_denominations: [{ atomic_units: '1000000' }, { atomic_units: '10000000' }],
      shield_root_history_blocks: '1000', shield_min_note_age_blocks: '10', shield_pool_cap: { atomic_units: '0' },
      shield_deposit_cap_per_address: { atomic_units: '0' }, shield_relay_fee_max: { atomic_units: '50000' }, max_encrypted_memo_bytes: 512,
      max_shield_refund_inserts_per_block: 64, proof_verify_gas_cost: '300000', tree_insert_gas_cost: '20000',
    };
    const meta = { params_version: '3', params_hash: `0x${'5e'.repeat(32)}`, updated_height: '99' };
    const got = await reader(() => ({ params, meta })).getParams();
    expect(got.shieldDenominations).toEqual(['1000000', '10000000']);
    expect(got.meta).toEqual({ paramsVersion: 3n, paramsHash: `0x${'5e'.repeat(32)}`, updatedHeight: 99n });
    expect((await reader(() => ({ params })).getParams()).meta).toBeUndefined();
    const { proof_verify_gas_cost: _drop, ...missing } = params;
    await expect(reader(() => ({ params: missing, meta })).getParams()).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    await expect(reader(() => ({ params: { ...params, shield_denominations: [{ atomic_units: 1000000 }] } })).getParams()).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
  });

  it('getCircuit / getCircuits read ShieldCircuitRecordV1 and verify verifying_key_hash', async () => {
    const vkBytes = new Uint8Array([1, 2, 3, 4]);
    const vkHash = `0x${toHex(sha256(vkBytes))}`;
    const rec = {
      circuit_version: 4, kind: 'SHIELD_CIRCUIT_KIND_V1_WITHDRAW', proof_system: 'SHIELD_PROOF_SYSTEM_V1_GROTH16_BN254', input_count: 2,
      output_count: 1, public_input_count: 8, status: 'SHIELD_CIRCUIT_STATUS_V1_WITHDRAW_ONLY', verifying_key: 'AQIDBA==',
      verifying_key_hash: vkHash, activated_height: '1200',
    };
    const calls: string[] = [];
    const c = await reader(() => ({ circuit: rec }), calls).getCircuit(4);
    expect(calls[0]).toBe('https://rest.invalid/TrueOpen/shield/v1/circuit/4');
    expect(c).toEqual({
      circuitVersion: 4, kind: 'WITHDRAW', proofSystem: 'GROTH16_BN254', inputCount: 2, outputCount: 1, publicInputCount: 8,
      status: 'WITHDRAW_ONLY', verifyingKey: vkBytes, verifyingKeyHash: vkHash, activatedHeight: 1200n,
    });
    await expect(reader(() => ({ circuit: { ...rec, verifying_key_hash: `0x${'9f'.repeat(32)}` } })).getCircuit(4)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    await expect(reader(() => ({ circuit: rec })).getCircuit(5)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    await expect(reader(() => ({ circuit: { ...rec, kind: 'SHIELD_CIRCUIT_KIND_V1_UNSPECIFIED' } })).getCircuit(4)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    await expect(reader(() => ({ circuit: rec })).getCircuit(0)).rejects.toThrow(code('SDK_LOCAL_SHIELD_INVALID'));

    const page = await reader(() => ({ circuits: [rec, { ...rec, circuit_version: 5, status: 'SHIELD_CIRCUIT_STATUS_V1_ACTIVE' }], page: { next_page_token: '' } }), calls).getCircuits();
    expect(calls[1]).toBe('https://rest.invalid/TrueOpen/shield/v1/circuits');
    expect(page.circuits.map((x) => [x.circuitVersion, x.status])).toEqual([[4, 'WITHDRAW_ONLY'], [5, 'ACTIVE']]);
    expect(page.nextPageTokenBase64).toBe('');
  });
});

describe('syncShieldMerkleTree', () => {
  it('pages Query.Notes by advancing from_leaf_index without page_token, matching the reference root', async () => {
    const calls: string[] = [];
    const seenFrom: string[] = [];
    const r = reader((url) => {
      expect(url.searchParams.get('page.page_token')).toBeNull();
      const from = url.searchParams.get('from_leaf_index')!;
      seenFrom.push(from);
      if (from === '0') return { notes: [0, 1, 2, 3].map((i) => note(i)), page: { next_page_token: 'Ag==' } };
      expect(from).toBe('4');
      return { notes: [4, 5, 6, 7, 8].map((i) => note(i)), page: { next_page_token: '' } };
    }, calls);
    const tree = new ShieldMerkleTree();
    const res = await syncShieldMerkleTree(r, tree, { limit: 4 });
    expect(calls).toHaveLength(2);
    expect(seenFrom).toEqual(['0', '4']);
    expect(res.inserted).toBe(9);
    expect(res.leafCount).toBe(9n);
    expect(`0x${toHex(res.root)}`).toBe(hex(V.merkle.roots[8]!));
    expect(tree.proof(4n).pathElements.map((p) => `0x${toHex(p)}`)).toEqual(V.merkle.path_4_at_9.map(hex));
  });

  it('continues an existing tree and refuses leaves that do not continue it', async () => {
    const tree = new ShieldMerkleTree([0, 1, 2].map((i) => frToBytes32(BigInt(V.merkle.leaves[i]!))));
    const res = await syncShieldMerkleTree(reader(() => ({ notes: [3, 4].map((i) => note(i)), page: { next_page_token: '' } })), tree);
    expect(res.inserted).toBe(2);
    expect(`0x${toHex(res.root)}`).toBe(hex(V.merkle.roots[4]!));

    const fresh = new ShieldMerkleTree();
    await expect(syncShieldMerkleTree(reader(() => ({ notes: [note(1)], page: { next_page_token: '' } })), fresh)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
    expect(fresh.leafCount).toBe(0n);
    await expect(syncShieldMerkleTree(reader(() => ({ notes: [], page: { next_page_token: 'AA==' } })), fresh)).rejects.toThrow(code('CHAIN_QUERY_MALFORMED'));
  });
});
