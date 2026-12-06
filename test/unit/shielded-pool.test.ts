import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { create } from '@bufbuild/protobuf';
import { createRouterTransport } from '@connectrpc/connect';
import { describe, expect, it } from 'vitest';
import { fromHex, toHex } from '../../src/util/bytes';
import { sha256 } from '../../src/codec/hash';
import { cosmosWeb3TypedData } from '../../src/codec/cosmos-web3';
import { eip712Digest } from '../../src/codec/eip712';
import { ProtoWriter } from '../../src/codec/protobuf';
import { canonicalAminoSignDoc } from '../../src/transport/amino-json';
import { encodeTaskMsg } from '../../src/transport/web3-tx';
import {
  BN254_FP_MODULUS,
  BN254_FR_MODULUS,
  SHIELD_TYPE_URL,
  ShieldMerkleTree,
  ShieldRelayClient,
  ShieldRelayStatusV1,
  ShieldRestReader,
  aminoMsgDepositShield,
  aminoMsgWithdrawShield,
  buildCreateSessionWitness,
  buildDepositSessionWitness,
  buildMergeSplitWitness,
  buildWithdrawWitness,
  bytesToCanonicalFr,
  decodeMsgDepositShieldResponse,
  decodeMsgWithdrawShieldResponse,
  deriveNoteCommitment,
  deriveNoteSecret,
  deriveNullifier,
  deriveOwnerBinding,
  deriveShieldKeys,
  encodeMsgDepositShield,
  encodeMsgWithdrawShield,
  encodeSnarkjsProofToGnark128,
  encodeSnarkjsVkToGnarkBytes,
  generateNoteRandomness,
  generateShieldSpendSecret,
  proveShieldWithSnarkjs,
  shieldCreateSessionBindingV1,
  shieldDepositSessionBindingV1,
  shieldMergeSplitBindingV1,
  shieldRefundSaltV1,
  shieldWithdrawBindingV1,
  shieldZeroHashes,
  validateCanonicalFrBytes,
  verifyShieldMerkleProof,
} from '../../src/shield/index';
import {
  GetShieldRelayPolicyResponseSchema,
  RelayCreateShieldedSessionResponseSchema,
  ShieldRelayService,
} from '../../src/gen/nexus/v1/shield_relay_pb';
import { AmountSchema } from '../../src/gen/shared/v1/amount_pb';
import { bech32 } from '@scure/base';
import { isolatedSessionOwnerProofDigest } from '../../src/session/isolated-session';

interface ShieldField {
  name: string;
  type: string;
  utf8?: string;
  hex?: string;
  value?: number;
  bool?: boolean;
  fields?: ShieldField[];
}

interface ShieldVector {
  name: string;
  domain: string;
  producer: string;
  fields: ShieldField[];
  preimage_hex: string;
  digest_hex: string;
  fr_253_hex?: string;
  fr_253_decimal?: string;
  replay: { name: string; field: number; value: string | number; digest_hex: string }[];
  tamper: { name: string; field: number; byte: number; bit: number; digest_hex: string }[];
}

interface ShieldFixture {
  bn254_fr_modulus_decimal: string;
  fr_boundary_cases: { name: string; hex: string; expect: 'accept' | 'reject' }[];
  poseidon_vectors: {
    keys: {
      deposit_addr_hex: string;
      sk_hex: string;
      pk_hex: string;
      nk_hex: string;
      rho_hex: string;
      note_secret_hex: string;
      owner_binding_hex: string;
    };
    merkle_depth_32: {
      zero_level_1_hex: string;
      empty_tree_root_hex: string;
      root_after_leaf0_hex: string;
      root_after_leaf1_hex: string;
      leaf_0: {
        amount: string;
        leaf_index: number;
        salt_hex: string;
        note_commitment_hex: string;
        nullifier_hex: string;
      };
      leaf_1_refund_same_rho: {
        amount: string;
        leaf_index: number;
        salt_hex: string;
        note_commitment_hex: string;
        nullifier_hex: string;
      };
    };
  };
  vectors: ShieldVector[];
}

const FIXTURE_PATH = resolve(
  __dirname,
  '../../third_party/wire/testdata/v1/shield/shield_pool_v1.json',
);
const FIXTURE = JSON.parse(readFileSync(FIXTURE_PATH, 'utf8')) as ShieldFixture;

function field(fields: readonly ShieldField[], name: string): ShieldField {
  const hit = fields.find((f) => f.name === name);
  if (!hit) throw new Error(`missing field ${name}`);
  return hit;
}

function bech32Addr(hex20: string): string {
  return bech32.encode('trueopen', bech32.toWords(fromHex(hex20)));
}

interface VectorResult {
  preimageHex: string;
  digestHex: string;
  fr253Hex?: string;
  fr253Dec?: string;
}

/** Recomputes one fixture vector through the SDK producer, optionally with a replayed chain_id / circuit_version. */
function computeVector(vec: ShieldVector, o: { chainId?: string; circuitVersion?: number } = {}): VectorResult {
  let digestHex = '';
  let preimageHex = '';
  let fr253Hex: string | undefined;
  let fr253Dec: string | undefined;

  switch (vec.producer) {
    case 'ShieldCreateSessionBindingV1': {
      const hasSk = field(vec.fields, 'has_session_key').bool!;
      const res = shieldCreateSessionBindingV1({
        chainId: (o.chainId ?? field(vec.fields, 'chain_id').utf8!),
        circuitVersion: o.circuitVersion ?? field(vec.fields, 'circuit_version').value!,
        relayerAddress: fromHex(field(vec.fields, 'relayer_address').hex!),
        ownerPubkey: fromHex(field(vec.fields, 'owner_pubkey').hex!),
        initialBuilder: fromHex(field(vec.fields, 'initial_builder').hex!),
        ...(hasSk
          ? {
              sessionKey: {
                sessionKey: fromHex(field(vec.fields, 'session_key_address').hex!),
                expiryHeight: BigInt(field(vec.fields, 'session_key_expiry_height').value!),
                spendCap: String(field(vec.fields, 'session_key_spend_cap').value!),
              },
            }
          : {}),
        refundOwnerBinding: fromHex(field(vec.fields, 'refund_owner_binding').hex!),
        initialDeposit: BigInt(field(vec.fields, 'initial_deposit').value!),
        adminReserve: BigInt(field(vec.fields, 'admin_reserve').value!),
        relayFee: BigInt(field(vec.fields, 'relay_fee').value!),
        changeCommitment: fromHex(field(vec.fields, 'change_commitment').hex!),
        changeEncryptedMemo: fromHex(field(vec.fields, 'change_encrypted_memo').hex!),
        refundEncryptedMemo: fromHex(field(vec.fields, 'refund_encrypted_memo').hex!),
      });
      preimageHex = toHex(res.preimage);
      digestHex = toHex(res.digest);
      fr253Hex = toHex(res.fr253);
      fr253Dec = bytesToCanonicalFr(res.fr253).toString(10);
      break;
    }
    case 'ShieldDepositSessionBindingV1': {
      const res = shieldDepositSessionBindingV1({
        chainId: (o.chainId ?? field(vec.fields, 'chain_id').utf8!),
        circuitVersion: o.circuitVersion ?? field(vec.fields, 'circuit_version').value!,
        relayerAddress: fromHex(field(vec.fields, 'relayer_address').hex!),
        sessionId: fromHex(field(vec.fields, 'session_id').hex!),
        refundOwnerBinding: fromHex(field(vec.fields, 'refund_owner_binding').hex!),
        depositAmount: BigInt(field(vec.fields, 'deposit_amount').value!),
        relayFee: BigInt(field(vec.fields, 'relay_fee').value!),
        changeCommitment: fromHex(field(vec.fields, 'change_commitment').hex!),
        changeEncryptedMemo: fromHex(field(vec.fields, 'change_encrypted_memo').hex!),
      });
      preimageHex = toHex(res.preimage);
      digestHex = toHex(res.digest);
      fr253Hex = toHex(res.fr253);
      fr253Dec = bytesToCanonicalFr(res.fr253).toString(10);
      break;
    }
    case 'ShieldMergeSplitBindingV1': {
      const cmFrame = field(vec.fields, 'output_commitments').fields!.slice(1);
      const memoFrame = field(vec.fields, 'encrypted_memos').fields!.slice(1);
      const res = shieldMergeSplitBindingV1({
        chainId: (o.chainId ?? field(vec.fields, 'chain_id').utf8!),
        circuitVersion: o.circuitVersion ?? field(vec.fields, 'circuit_version').value!,
        relayerAddress: fromHex(field(vec.fields, 'relayer_address').hex!),
        outputCommitments: cmFrame.map((f) => fromHex(f.hex!)),
        relayFee: BigInt(field(vec.fields, 'relay_fee').value!),
        encryptedMemos: memoFrame.map((f) => fromHex(f.hex!)),
      });
      preimageHex = toHex(res.preimage);
      digestHex = toHex(res.digest);
      fr253Hex = toHex(res.fr253);
      fr253Dec = bytesToCanonicalFr(res.fr253).toString(10);
      break;
    }
    case 'ShieldWithdrawBindingV1': {
      const res = shieldWithdrawBindingV1({
        chainId: (o.chainId ?? field(vec.fields, 'chain_id').utf8!),
        circuitVersion: o.circuitVersion ?? field(vec.fields, 'circuit_version').value!,
        signerAddress: fromHex(field(vec.fields, 'signer_address').hex!),
        recipientAddress: fromHex(field(vec.fields, 'recipient_address').hex!),
        withdrawAmount: BigInt(field(vec.fields, 'withdraw_amount').value!),
        relayFee: BigInt(field(vec.fields, 'relay_fee').value!),
        changeCommitment: fromHex(field(vec.fields, 'change_commitment').hex!),
        changeEncryptedMemo: fromHex(field(vec.fields, 'change_encrypted_memo').hex!),
      });
      preimageHex = toHex(res.preimage);
      digestHex = toHex(res.digest);
      fr253Hex = toHex(res.fr253);
      fr253Dec = bytesToCanonicalFr(res.fr253).toString(10);
      break;
    }
    case 'ShieldRefundSaltV1': {
      const res = shieldRefundSaltV1(
        (o.chainId ?? field(vec.fields, 'chain_id').utf8!),
        fromHex(field(vec.fields, 'session_id').hex!),
        BigInt(field(vec.fields, 'payout_seq').value!),
      );
      preimageHex = toHex(res.preimage);
      digestHex = toHex(res.digest);
      fr253Hex = toHex(res.fr253);
      fr253Dec = bytesToCanonicalFr(res.fr253).toString(10);
      break;
    }
    case 'IsolatedSessionOwnerProofV1': {
      const hasSk = field(vec.fields, 'has_session_key').bool!;
      const digest = isolatedSessionOwnerProofDigest({
        chainId: (o.chainId ?? field(vec.fields, 'chain_id').utf8!),
        ownerPubkey: fromHex(field(vec.fields, 'owner_pubkey').hex!),
        funder: { kind: 'SHIELD_POOL' },
        refundTarget: {
          kind: 'SHIELD_NOTE',
          noteCommitment: `0x${field(vec.fields, 'refund_target').hex!}`,
        },
        initialBuilder: bech32Addr(field(vec.fields, 'initial_builder').hex!),
        initialDeposit: String(field(vec.fields, 'initial_deposit').value!),
        adminReserve: String(field(vec.fields, 'admin_reserve').value!),
        ...(hasSk
          ? {
              sessionKey: {
                sessionKey: fromHex(field(vec.fields, 'session_key_address').hex!),
                expiryHeight: BigInt(field(vec.fields, 'session_key_expiry_height').value!),
                spendCap: String(field(vec.fields, 'session_key_spend_cap').value!),
              },
            }
          : {}),
      });
      digestHex = toHex(digest);
      break;
    }
    default:
      throw new Error(`unhandled producer ${vec.producer}`);
  }

  return { preimageHex, digestHex, ...(fr253Hex !== undefined ? { fr253Hex } : {}), ...(fr253Dec !== undefined ? { fr253Dec } : {}) };
}

/** [offset, length] of frame `index` (0 = the domain) in an H_FIELDS_V1 preimage. */
function frameField(preimage: Uint8Array, index: number): [number, number] {
  const view = new DataView(preimage.buffer, preimage.byteOffset, preimage.byteLength);
  let off = 0;
  for (let i = 0; ; i++) {
    const len = Number(view.getBigUint64(off));
    if (i === index) return [off + 8, len];
    off += 8 + len;
  }
}

describe('shielded pool wire conformance vectors', () => {
  it('enforces BN254 Fr canonical modulus boundaries', () => {
    expect(BN254_FR_MODULUS.toString(10)).toBe(FIXTURE.bn254_fr_modulus_decimal);
    for (const tc of FIXTURE.fr_boundary_cases) {
      const raw = fromHex(tc.hex);
      if (tc.expect === 'accept') {
        expect(() => validateCanonicalFrBytes(raw)).not.toThrow();
      } else {
        expect(() => validateCanonicalFrBytes(raw)).toThrow();
      }
    }
  });

  it('reproduces all Circomlib Poseidon two-stage commitment, nullifier, and depth-32 Merkle vectors', () => {
    const { keys, merkle_depth_32: mk } = FIXTURE.poseidon_vectors;
    const derived = deriveShieldKeys(fromHex(keys.sk_hex));
    expect(toHex(derived.pk)).toBe(keys.pk_hex);
    expect(toHex(derived.nk)).toBe(keys.nk_hex);

    const rho = fromHex(keys.rho_hex);
    const noteSecret = deriveNoteSecret(derived.pk, rho);
    expect(toHex(noteSecret)).toBe(keys.note_secret_hex);

    const ownerBinding = deriveOwnerBinding(fromHex(keys.deposit_addr_hex), noteSecret);
    expect(toHex(ownerBinding)).toBe(keys.owner_binding_hex);

    const zeros = shieldZeroHashes();
    expect(toHex(zeros[1]!)).toBe(mk.zero_level_1_hex);
    expect(toHex(zeros[32]!)).toBe(mk.empty_tree_root_hex);

    const cm0 = deriveNoteCommitment(mk.leaf_0.amount, ownerBinding, fromHex(mk.leaf_0.salt_hex));
    expect(toHex(cm0)).toBe(mk.leaf_0.note_commitment_hex);
    const nf0 = deriveNullifier(derived.nk, rho, BigInt(mk.leaf_0.leaf_index));
    expect(toHex(nf0)).toBe(mk.leaf_0.nullifier_hex);

    const cm1 = deriveNoteCommitment(
      mk.leaf_1_refund_same_rho.amount,
      ownerBinding,
      fromHex(mk.leaf_1_refund_same_rho.salt_hex),
    );
    expect(toHex(cm1)).toBe(mk.leaf_1_refund_same_rho.note_commitment_hex);
    const nf1 = deriveNullifier(derived.nk, rho, BigInt(mk.leaf_1_refund_same_rho.leaf_index));
    expect(toHex(nf1)).toBe(mk.leaf_1_refund_same_rho.nullifier_hex);
    expect(toHex(nf1)).not.toBe(toHex(nf0));

    // Depth-32 incremental Merkle tree + prefix proof verification.
    const tree = new ShieldMerkleTree();
    expect(toHex(tree.root)).toBe(mk.empty_tree_root_hex);

    const ins0 = tree.insert(cm0);
    expect(ins0.leafIndex).toBe(0n);
    expect(toHex(ins0.root)).toBe(mk.root_after_leaf0_hex);

    const ins1 = tree.insert(cm1);
    expect(ins1.leafIndex).toBe(1n);
    expect(toHex(ins1.root)).toBe(mk.root_after_leaf1_hex);

    // Proof at historical leaf_count = 1 must reconstruct root_after_leaf0.
    const histProof = tree.proof(0n, 1n);
    expect(toHex(histProof.root)).toBe(mk.root_after_leaf0_hex);
    expect(verifyShieldMerkleProof(histProof)).toBe(true);

    // Proof at current leaf_count = 2 for leaf 1 must reconstruct root_after_leaf1.
    const curProof = tree.proof(1n);
    expect(toHex(curProof.root)).toBe(mk.root_after_leaf1_hex);
    expect(verifyShieldMerkleProof(curProof)).toBe(true);
  });

  it('reproduces every H_FIELDS_V1 binding, refund salt, and joint owner proof vector byte-for-byte', () => {
    for (const vec of FIXTURE.vectors) {
      const { preimageHex, digestHex, fr253Hex, fr253Dec } = computeVector(vec);
      if (preimageHex !== '') expect(preimageHex, vec.name).toBe(vec.preimage_hex);
      expect(digestHex, vec.name).toBe(vec.digest_hex);
      if (vec.fr_253_hex) {
        expect(fr253Hex, vec.name).toBe(vec.fr_253_hex);
        expect(fr253Dec, vec.name).toBe(vec.fr_253_decimal);
      }
    }
  });
});

describe('shielded pool fixture replay and tamper rows', () => {
  for (const vec of FIXTURE.vectors) {
    it(`${vec.name}: every replay row re-derives its digest, every tamper row changes it`, () => {
      const base = computeVector(vec);
      expect(vec.replay.length + vec.tamper.length).toBeGreaterThan(0);
      for (const r of vec.replay) {
        const name = vec.fields[r.field]!.name;
        const o = name === 'chain_id' ? { chainId: String(r.value) } : name === 'circuit_version' ? { circuitVersion: Number(r.value) } : undefined;
        if (o === undefined) throw new Error(`unhandled replay field ${name}`);
        const replayed = computeVector(vec, o);
        expect(replayed.digestHex, r.name).toBe(r.digest_hex);
        expect(replayed.digestHex, r.name).not.toBe(base.digestHex);
      }
      // Tamper rows: flip `bit` of `byte` (negative counts from the end) of field `field` (0 = the
      // first field after the domain) in the H_FIELDS_V1 preimage; the SHA-256 is the row's digest.
      const preimage = fromHex(vec.preimage_hex);
      for (const t of vec.tamper) {
        const tampered = Uint8Array.from(preimage);
        const [start, len] = frameField(tampered, t.field + 1);
        const at = start + (t.byte < 0 ? len + t.byte : t.byte);
        tampered[at] = tampered[at]! ^ (1 << t.bit);
        expect(toHex(sha256(tampered)), t.name).toBe(t.digest_hex);
        expect(t.digest_hex, t.name).not.toBe(vec.digest_hex);
      }
    });
  }
});

describe('shielded pool keys, msgs, REST reader, and unauthenticated relay client', () => {
  it('generates fresh nonzero canonical secrets and encodes MsgDepositShield / MsgWithdrawShield for DIRECT and Web3 EIP-712', () => {
    const sk = generateShieldSpendSecret();
    const rho = generateNoteRandomness();
    expect(() => validateCanonicalFrBytes(sk)).not.toThrow();
    expect(() => validateCanonicalFrBytes(rho)).not.toThrow();

    const addr = bech32Addr('3333333333333333333333333333333333333333');
    const keys = deriveShieldKeys(sk);
    const noteSecret = deriveNoteSecret(keys.pk, rho);

    const depInput = {
      depositorAddress: addr,
      amount: '10000000',
      noteSecretCommitment: noteSecret,
      encryptedMemo: new Uint8Array([1, 2, 3, 4]),
    };
    const depBytes = encodeMsgDepositShield(depInput);
    expect(depBytes.length).toBeGreaterThan(40);
    expect(encodeTaskMsg({ typeUrl: SHIELD_TYPE_URL.depositShield, value: depInput })).toEqual(depBytes);

    const depAmino = aminoMsgDepositShield(depInput);
    const depSignDoc = canonicalAminoSignDoc({
      chainId: 'trueopen-testnet-1',
      accountNumber: 1n,
      sequence: 0n,
      fee: { amount: [{ denom: 'utop', amount: '5000' }], gas: '200000' },
      memo: '',
      msgs: [depAmino],
    });
    expect(() => cosmosWeb3TypedData(1n, depSignDoc)).not.toThrow();

    const depRespRaw = new ProtoWriter()
      .uint64(1, 7n)
      .bytes(2, fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.leaf_0.note_commitment_hex))
      .bytes(3, fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.root_after_leaf0_hex))
      .uint64(4, 1n)
      .finish();
    const depDecoded = decodeMsgDepositShieldResponse(depRespRaw);
    expect(depDecoded.leafIndex).toBe(7n);
    expect(depDecoded.noteCommitment).toBe(`0x${FIXTURE.poseidon_vectors.merkle_depth_32.leaf_0.note_commitment_hex}`);
    expect(depDecoded.status).toBe('MUTATION_STATUS_V1_APPLIED');

    const wInput = {
      signerAddress: addr,
      recipientAddress: addr,
      circuitVersion: 4,
      proof: new Uint8Array(128).fill(0x80),
      merkleRoot: fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.root_after_leaf0_hex),
      nullifiers: [fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.leaf_0.nullifier_hex)],
      changeCommitment: new Uint8Array(32),
      withdrawAmount: '10000000',
      relayFee: '0',
    };
    const wBytes = encodeMsgWithdrawShield(wInput);
    expect(encodeTaskMsg({ typeUrl: SHIELD_TYPE_URL.withdrawShield, value: wInput })).toEqual(wBytes);
    const wAmino = aminoMsgWithdrawShield(wInput);
    const wSignDoc = canonicalAminoSignDoc({
      chainId: 'trueopen-testnet-1',
      accountNumber: 1n,
      sequence: 1n,
      fee: { amount: [{ denom: 'utop', amount: '5000' }], gas: '300000' },
      memo: '',
      msgs: [wAmino],
    });
    expect(() => cosmosWeb3TypedData(1n, wSignDoc)).not.toThrow();

    const wRespRaw = new ProtoWriter()
      .uint64(1, 9n)
      .bytes(2, fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.root_after_leaf1_hex))
      .uint64(3, 1n)
      .finish();
    const wDecoded = decodeMsgWithdrawShieldResponse(wRespRaw);
    expect(wDecoded.changeLeafIndex).toBe(9n);
    expect(wDecoded.status).toBe('MUTATION_STATUS_V1_APPLIED');
  });

  it('calls ShieldRelayService through an in-memory router transport (headers on the wire: see shield-relay-transport.test.ts)', async () => {
    const relayer = bech32Addr('1111111111111111111111111111111111111111');
    const seenHeaders: Record<string, string | null> = {};

    const transport = createRouterTransport(({ service }) => {
      service(ShieldRelayService, {
        getShieldRelayPolicy(_req, ctx) {
          seenHeaders.authorization = ctx.requestHeader.get('authorization');
          return create(GetShieldRelayPolicyResponseSchema, {
            relayEnabled: true,
            relayerAddress: relayer,
            minRelayFee: create(AmountSchema, { atomicUnits: '1000' }),
            maxRelayFee: create(AmountSchema, { atomicUnits: '100000' }),
            supportedCircuitVersions: [1, 2, 3, 4],
          });
        },
        relayCreateShieldedSession(req) {
          expect(req.msg?.circuitVersion).toBe(1);
          return create(RelayCreateShieldedSessionResponseSchema, {
            relayStatus: ShieldRelayStatusV1.COMMITTED,
            txHash: new Uint8Array(32).fill(0xab),
            sessionId: new Uint8Array(32).fill(0xcd),
            ownerAddress: bech32Addr('4444444444444444444444444444444444444444'),
            changeLeafIndex: 5n,
            newRoot: fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.root_after_leaf1_hex),
          });
        },
      });
    });

    const client = new ShieldRelayClient(transport);
    const policy = await client.getPolicy();
    expect(policy.relayEnabled).toBe(true);
    expect(policy.relayerAddress).toBe(relayer);
    expect(policy.supportedCircuitVersions).toEqual([1, 2, 3, 4]);
    expect(seenHeaders.authorization).toBeNull();

    const resp = await client.relayCreateShieldedSession({
      relayerAddress: relayer,
      circuitVersion: 1,
      proof: new Uint8Array(128).fill(0x80),
      merkleRoot: fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.root_after_leaf0_hex),
      nullifiers: [fromHex(FIXTURE.poseidon_vectors.merkle_depth_32.leaf_0.nullifier_hex)],
      changeCommitment: new Uint8Array(32),
      refundOwnerBinding: fromHex(FIXTURE.poseidon_vectors.keys.owner_binding_hex),
      ownerPubkey: new Uint8Array(33).fill(0x02),
      ownerProofSignature: new Uint8Array(64).fill(0x01),
      initialDeposit: '1000000',
      adminReserve: '50000',
      relayFee: '10000',
      initialBuilder: relayer,
    });
    expect(resp.relayStatus).toBe(ShieldRelayStatusV1.COMMITTED);
    expect(resp.changeLeafIndex).toBe(5n);
  });

  it('parses ShieldRestReader pool_status and notes responses', async () => {
    const reader = new ShieldRestReader({
      baseUrl: 'https://node.invalid',
      fetch: (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.endsWith('/TrueOpen/shield/v1/pool_status')) {
          return new Response(
            JSON.stringify({
              tree_depth: 32,
              next_leaf_index: '2',
              current_root: `0x${FIXTURE.poseidon_vectors.merkle_depth_32.root_after_leaf1_hex}`,
              pool_balance_total: { atomic_units: '20000000' },
              pending_refund_count: '0',
              shield_paused: false,
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            notes: [
              {
                leaf_index: '1',
                note_commitment: `0x${FIXTURE.poseidon_vectors.merkle_depth_32.leaf_1_refund_same_rho.note_commitment_hex}`,
                inserted_height: '42',
                encrypted_memo: 'AQID',
                refund_provenance: {
                  session_id: '0x' + 'aa'.repeat(32),
                  payout_seq: '1',
                },
              },
            ],
            page: { next_page_token: '' },
          }),
          { status: 200 },
        );
      }) as typeof globalThis.fetch,
    });

    const status = await reader.getPoolStatus();
    expect(status.treeDepth).toBe(32);
    expect(status.nextLeafIndex).toBe(2n);
    expect(status.poolBalanceTotal).toBe('20000000');

    const notes = await reader.getNotes(1n, { limit: 10 });
    expect(notes.notes).toHaveLength(1);
    expect(notes.notes[0]!.refundProvenance?.payoutSeq).toBe(1n);
  });

  it('encodes snarkjs Groth16 proofs/VKs to gnark-crypto format, builds circuit witnesses, and matches real Circom vectors', async () => {
    const half = (BN254_FP_MODULUS - 1n) >> 1n;
    const validProof = {
      protocol: 'groth16',
      curve: 'bn128',
      pi_a: ['1', '2', '1'], // y=2 <= half => smallest (0x80)
      pi_b: [
        ['10', '20'], // x.c0=10, x.c1=20 -> encoded A1(20) || A0(10)
        ['1', (half + 1n).toString(10)], // y.c1 > half => largest (0xc0)
        ['1', '0'],
      ],
      pi_c: ['3', (half + 2n).toString(10), '1'], // y > half => largest (0xc0)
    };
    const encoded128 = encodeSnarkjsProofToGnark128(validProof);
    expect(encoded128.length).toBe(128);
    expect(encoded128[0]! & 0xc0).toBe(0x80);
    expect(encoded128[31]).toBe(1);
    expect(encoded128[32]! & 0xc0).toBe(0xc0);
    expect(encoded128[63]).toBe(20); // X.A1 first
    expect(encoded128[95]).toBe(10); // X.A0 second
    expect(encoded128[96]! & 0xc0).toBe(0xc0);
    expect(encoded128[127]).toBe(3);

    const vkEncoded = encodeSnarkjsVkToGnarkBytes({
      protocol: 'groth16',
      curve: 'bn128',
      nPublic: 2,
      vk_alpha_1: ['1', '2', '1'],
      vk_beta_2: [
        ['11', '12'],
        ['13', '14'],
        ['1', '0'],
      ],
      vk_gamma_2: [
        ['21', '22'],
        ['23', '24'],
        ['1', '0'],
      ],
      vk_delta_2: [
        ['31', '32'],
        ['33', '34'],
        ['1', '0'],
      ],
      IC: [
        ['41', '42', '1'],
        ['51', '52', '1'],
        ['61', '62', '1'],
      ],
    });
    expect(vkEncoded.publicInputCount).toBe(2);
    expect(vkEncoded.verifyingKey.length).toBe(64 + 128 * 3 + 4 + 3 * 64);
    expect(vkEncoded.verifyingKeyHash.length).toBe(32);

    // Reject infinity, non-affine Z, and out-of-range Fp coordinates.
    expect(() => encodeSnarkjsProofToGnark128({ ...validProof, pi_a: ['0', '0', '1'] })).toThrow();
    expect(() => encodeSnarkjsProofToGnark128({ ...validProof, pi_a: ['1', '2', '2'] })).toThrow();
    expect(() => encodeSnarkjsProofToGnark128({ ...validProof, pi_a: [BN254_FP_MODULUS.toString(10), '2', '1'] })).toThrow();
    expect(() => encodeSnarkjsProofToGnark128({ ...validProof, curve: 'bls12381' })).toThrow();

    // Verify all 4 witness builders and proveShieldWithSnarkjs wrapper.
    const realFixture = JSON.parse(
      readFileSync(resolve(__dirname, '../../circuits/shield/testdata/real_groth16_vectors.json'), 'utf8'),
    );
    expect(realFixture.schema).toBe('trueopen.shield.real_groth16_vectors.v1');
    expect(realFixture.circuits).toHaveLength(4);
    expect(fromHex(realFixture.merge_split.proof_hex).length).toBe(128);
    expect(fromHex(realFixture.create_session.proof_hex).length).toBe(128);
    expect(fromHex(realFixture.deposit_session.proof_hex).length).toBe(128);
    expect(fromHex(realFixture.dummy_split.proof_hex).length).toBe(128);
    expect(fromHex(realFixture.withdraw_refund.proof_hex).length).toBe(128);

    const sk = fromHex(realFixture.sk_hex);
    const depAddr = fromHex(realFixture.depositor_address_hex);
    const root = fromHex(realFixture.root_after_deposits_hex);
    const nf0 = fromHex(realFixture.merge_split.nullifiers_hex[0]);
    const path32 = Array.from({ length: 32 }, () => new Uint8Array(32));
    const rho = new Uint8Array(32).fill(0x11);
    const cm = fromHex(realFixture.merge_split.output_commitments_hex[0]);
    const bind = fromHex(realFixture.merge_split.binding_hash_fr_hex);

    const wCreate = buildCreateSessionWitness({
      sk,
      depositAddress: depAddr,
      merkleRoot: root,
      inputs: [{ amount: 1_200_000n, rho, leafIndex: 0n, pathElements: path32, nullifier: nf0 }],
      initialDeposit: 1_000_000n,
      adminReserve: 50_000n,
      relayFee: 1_000n,
      changeAmount: 149_000n,
      changeRho: rho,
      changeCommitment: cm,
      refundRho: rho,
      refundOwnerBinding: cm,
      bindingHashFr: bind,
    });
    expect(wCreate.initial_deposit).toBe('1000000');

    const wDep = buildDepositSessionWitness({
      sk,
      depositAddress: depAddr,
      merkleRoot: root,
      inputs: [{ amount: 799_000n, rho, leafIndex: 1n, pathElements: path32, nullifier: nf0 }],
      depositAmount: 500_000n,
      relayFee: 1_000n,
      changeAmount: 298_000n,
      changeRho: rho,
      changeCommitment: cm,
      refundRho: rho,
      refundOwnerBinding: cm,
      bindingHashFr: bind,
    });
    expect(wDep.deposit_amount).toBe('500000');

    const wMs = buildMergeSplitWitness({
      sk,
      depositAddress: depAddr,
      merkleRoot: root,
      inputs: [{ amount: 1_000_000n, rho, leafIndex: 0n, pathElements: path32, nullifier: nf0 }],
      outputs: [{ amount: 999_000n, rho, commitment: cm }],
      relayFee: 1_000n,
      bindingHashFr: bind,
    });
    expect(wMs.relay_fee).toBe('1000');

    const wWd = buildWithdrawWitness({
      sk,
      depositAddress: depAddr,
      merkleRoot: root,
      inputs: [{ amount: 1_500_000n, rho, leafIndex: 8n, pathElements: path32, nullifier: nf0 }],
      withdrawAmount: 1_000_000n,
      relayFee: 1_000n,
      changeAmount: 499_000n,
      changeRho: rho,
      changeCommitment: cm,
      bindingHashFr: bind,
    });
    expect(wWd.recipient_addr_fr).toBe(wWd.deposit_addr);

    const proven = await proveShieldWithSnarkjs(
      {
        async fullProve() {
          return { proof: validProof, publicSignals: ['1', '2'] };
        },
      },
      wWd,
      'dummy.wasm',
      'dummy.zkey',
    );
    expect(proven.proof).toEqual(encoded128);
    expect(proven.publicSignals).toEqual(['1', '2']);
  });

  it('matches node LegacyAmino sign docs and Web3 EIP-712 digests for MsgDepositShield and MsgWithdrawShield', () => {
    const addrA = bech32Addr('33'.repeat(20));
    const addrB = bech32Addr('71'.repeat(20));
    const noteSecret = new Uint8Array(32).fill(0x11);
    noteSecret[0] = noteSecret[0]! & 0x1f;
    const root = new Uint8Array(32).fill(0x12);
    root[0] = root[0]! & 0x1f;
    const nf = new Uint8Array(32).fill(0x13);
    nf[0] = nf[0]! & 0x1f;
    const changeCm = new Uint8Array(32).fill(0x14);
    changeCm[0] = changeCm[0]! & 0x1f;
    const zeroCm = new Uint8Array(32);
    const proof = new Uint8Array(128).fill(0x80);
    const memo = new Uint8Array([0x01, 0x02, 0x03, 0x04]);

    const cases = [
      {
        msg: aminoMsgDepositShield({
          depositorAddress: addrA,
          amount: '1000000',
          noteSecretCommitment: noteSecret,
          encryptedMemo: memo,
        }),
        wantDigest: '82378c0b007cf2e85f03875a965cbd13dd01a5ef9521bb34ad5c7b24a9706e37',
      },
      {
        msg: aminoMsgDepositShield({
          depositorAddress: addrA,
          amount: '1000000',
          noteSecretCommitment: noteSecret,
        }),
        wantDigest: '24f010abb4c57b63494601c605506e8db8c0be8c0685c7916fbbefbbf39ed153',
      },
      {
        msg: aminoMsgWithdrawShield({
          signerAddress: addrA,
          recipientAddress: addrA,
          circuitVersion: 4,
          proof,
          merkleRoot: root,
          nullifiers: [nf],
          changeCommitment: zeroCm,
          withdrawAmount: '1000000',
          relayFee: '0',
        }),
        wantDigest: '08da8b511330da2199fbb6bfe5b1e31d6c1f458cf24cf5bbfed8d62cea20e270',
      },
      {
        msg: aminoMsgWithdrawShield({
          signerAddress: addrB,
          recipientAddress: addrA,
          circuitVersion: 4,
          proof,
          merkleRoot: root,
          nullifiers: [nf],
          changeCommitment: changeCm,
          withdrawAmount: '1000000',
          relayFee: '1000',
          changeEncryptedMemo: memo,
        }),
        wantDigest: '875ff8815be7c01a94d88d2c4d43e07a36a3aad40cb23eebbf87cd13ba8796ab',
      },
    ];

    for (const c of cases) {
      const signDoc = canonicalAminoSignDoc({
        chainId: 'node-simapp',
        accountNumber: 7n,
        sequence: 3n,
        fee: { amount: [{ denom: 'utop', amount: '5000' }], gas: '300000' },
        memo: '',
        msgs: [c.msg],
      });
      const td = cosmosWeb3TypedData(424242n, signDoc);
      const digest = eip712Digest(td.types, td.domain, td.primaryType, td.message);
      expect(toHex(digest)).toBe(c.wantDigest);
    }
  });

  it('rejects non-compressed ownerPubkey in bindings and invalid sk/leafIndex in Groth16 witnesses', () => {
    const badPubkey = new Uint8Array(33).fill(0x04);
    const frOne = fromHex(`${'00'.repeat(31)}01`);
    const addr = bech32Addr('11'.repeat(20));
    expect(() =>
      shieldCreateSessionBindingV1({
        chainId: 'trueopen-test-1',
        circuitVersion: 1,
        relayerAddress: addr,
        ownerPubkey: badPubkey,
        initialBuilder: bech32Addr('22'.repeat(20)),
        refundOwnerBinding: frOne,
        initialDeposit: '1000000',
        adminReserve: '10000',
        relayFee: '1000',
        changeCommitment: new Uint8Array(32),
      }),
    ).toThrow(/compressed secp256k1/);

    const zeroPath = Array.from({ length: 32 }, () => new Uint8Array(32));
    expect(() =>
      buildWithdrawWitness({
        sk: new Uint8Array(32),
        depositAddress: addr,
        merkleRoot: frOne,
        inputs: [{ amount: 1000n, rho: frOne, leafIndex: 0n, pathElements: zeroPath, nullifier: frOne }],
        withdrawAmount: 1000n,
        relayFee: 0n,
        changeAmount: 0n,
        changeRho: frOne,
        changeCommitment: new Uint8Array(32),
        bindingHashFr: frOne,
      }),
    ).toThrow(/nonzero/);

    expect(() =>
      buildWithdrawWitness({
        sk: frOne,
        depositAddress: addr,
        merkleRoot: frOne,
        inputs: [{ amount: 1000n, rho: frOne, leafIndex: 1n << 32n, pathElements: zeroPath, nullifier: frOne }],
        withdrawAmount: 1000n,
        relayFee: 0n,
        changeAmount: 0n,
        changeRho: frOne,
        changeCommitment: new Uint8Array(32),
        bindingHashFr: frOne,
      }),
    ).toThrow(/4294967296/);
  });
});
