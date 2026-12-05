import { readFileSync } from 'node:fs';
import { sha256 } from '../../src/codec/hash';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { create, fromBinary, toBinary } from '@bufbuild/protobuf';
import { bech32 } from '@scure/base';
import {
  ACCOUNT_ADDRESS_PREFIX,
  AMINO_NAME,
  CosmjsChainWriter,
  HubReader,
  ISOLATED_SESSION_OWNER_PROOF_DOMAIN,
  RestChainReader,
  TYPE_URL,
  TrueOpenClient,
  aminoMsgCreateIsolatedSession,
  canonicalAminoSignDoc,
  composeChainClient,
  cosmosWeb3TypedData,
  decodeMsgCreateIsolatedSessionResponse,
  encodeMsgCreateIsolatedSession,
  generateIsolatedOwnerKey,
  isolatedOwnerKeyFromPrivateKey,
  isolatedSessionOwnerProofDigest,
  isolatedSessionOwnerProofPreimage,
  parseSessionFunderJson,
  parseSessionRefundTargetJson,
  signIsolatedSessionOwnerProof,
  taskRegistry,
  typedDataDigest,
  verifyIsolatedSessionOwnerProof,
} from '../../src/index';
import type {
  IsolatedSessionOwnerProofInput,
  SessionFunder,
  SessionRefundTarget,
  TxBroadcaster,
} from '../../src/index';
import {
  MsgCreateIsolatedSessionResponseSchema,
  MsgCreateIsolatedSessionSchema,
} from '../../src/gen/task/v1/msg_session_pb.js';
import { SessionRefundKindV1 } from '../../src/gen/task/v1/session_pb.js';
import { MutationStatusV1 } from '../../src/gen/shared/v1/common_pb.js';
import { fromHex, toHex } from '../../src/util/bytes';
import { privateKeyTypedDataSigner } from '../../src/signer/typed-data-signer';

const VECTOR_PATH = resolve(__dirname, '../../third_party/wire/testdata/v1/task/isolated_session_owner_proof_v1.json');

interface WireField {
  name: string;
  type: string;
  utf8?: string;
  hex?: string;
  value?: number;
  bool?: boolean;
}

interface WireVector {
  name: string;
  domain: string;
  fields: WireField[];
  owner_private_key_hex: string;
  owner_proof_signature_hex: string;
  preimage_hex: string;
  preimage_size_bytes: number;
  digest_hex: string;
  replay: { name: string; chain_id: string; digest_hex: string }[];
  tamper: { name: string; field: number; byte: number; bit: number; digest_hex: string }[];
}

interface WireFixture {
  vectors: WireVector[];
  negative_cases: { name: string; amount?: string; reason: string }[];
  rest_refund_target_cases: { name: string; expect: 'accept' | 'reject'; json: Record<string, unknown> }[];
}

const fixture = JSON.parse(readFileSync(VECTOR_PATH, 'utf8')) as WireFixture;

function fieldMap(fields: WireField[]): Map<string, WireField> {
  return new Map(fields.map((f) => [f.name, f]));
}

function bech32FromHex(hex: string, prefix = ACCOUNT_ADDRESS_PREFIX): string {
  return bech32.encode(prefix, bech32.toWords(fromHex(hex)));
}

function inputFromVector(v: WireVector): IsolatedSessionOwnerProofInput {
  const m = fieldMap(v.fields);
  const funderKind = m.get('funder_kind')!.value!;
  const funder: SessionFunder =
    funderKind === 1
      ? { kind: 'ACCOUNT', accountAddress: bech32FromHex(m.get('funder_account')!.hex!) }
      : { kind: 'SHIELD_POOL' };
  const refundKind = m.get('refund_kind')!.value!;
  const refundTarget: SessionRefundTarget =
    refundKind === 1
      ? { kind: 'ACCOUNT', accountAddress: bech32FromHex(m.get('refund_target')!.hex!) }
      : { kind: 'SHIELD_NOTE', noteCommitment: `0x${m.get('refund_target')!.hex!}` };
  const hasKey = m.get('has_session_key')!.bool!;
  return {
    schemaVersion: m.get('schema_version')!.value!,
    chainId: m.get('chain_id')!.utf8!,
    ownerPubkey: fromHex(m.get('owner_pubkey')!.hex!),
    funder,
    refundTarget,
    initialBuilder: bech32FromHex(m.get('initial_builder')!.hex!),
    initialDeposit: String(m.get('initial_deposit')!.value!),
    adminReserve: String(m.get('admin_reserve')!.value!),
    ...(hasKey
      ? {
          sessionKey: {
            sessionKey: fromHex(m.get('session_key_address')!.hex!),
            expiryHeight: BigInt(m.get('session_key_expiry_height')!.value!),
            spendCap: String(m.get('session_key_spend_cap')!.value!),
          },
        }
      : {}),
  };
}

/** [offset, length] of frame `index` (0 = the domain) in an H_FIELDS_V1 preimage of u64be-length-prefixed frames. */
function frameField(preimage: Uint8Array, index: number): [number, number] {
  const view = new DataView(preimage.buffer, preimage.byteOffset, preimage.byteLength);
  let off = 0;
  for (let i = 0; ; i++) {
    const len = Number(view.getBigUint64(off));
    if (i === index) return [off + 8, len];
    off += 8 + len;
  }
}

describe('isolated session owner possession proof wire vectors', () => {
  for (const v of fixture.vectors) {
    it(`matches published vector ${v.name}`, () => {
      expect(v.domain).toBe(ISOLATED_SESSION_OWNER_PROOF_DOMAIN);
      const input = inputFromVector(v);
      const priv = fromHex(v.owner_private_key_hex);
      const material = isolatedOwnerKeyFromPrivateKey(priv);
      expect(toHex(material.compressedPublicKey)).toBe(fieldMap(v.fields).get('owner_pubkey')!.hex);
      expect(toHex(material.addressBytes)).toBe(fieldMap(v.fields).get('owner_address')!.hex);

      const preimage = isolatedSessionOwnerProofPreimage(input);
      expect(preimage.length).toBe(v.preimage_size_bytes);
      expect(toHex(preimage)).toBe(v.preimage_hex);

      const digest = isolatedSessionOwnerProofDigest(input);
      expect(toHex(digest)).toBe(v.digest_hex);

      const publishedSig = fromHex(v.owner_proof_signature_hex);
      expect(verifyIsolatedSessionOwnerProof(input, publishedSig)).toBe(true);

      const signed = signIsolatedSessionOwnerProof(priv, input);
      expect(toHex(signed.digest)).toBe(v.digest_hex);
      // RFC 6979: the same key and digest give the published signature.
      expect(toHex(signed.signature)).toBe(v.owner_proof_signature_hex);
      expect(verifyIsolatedSessionOwnerProof(input, signed.signature)).toBe(true);

      // Cross-chain replay rows
      for (const r of v.replay) {
        const replayDigest = isolatedSessionOwnerProofDigest({ ...input, chainId: r.chain_id });
        expect(toHex(replayDigest)).toBe(r.digest_hex);
        expect(verifyIsolatedSessionOwnerProof({ ...input, chainId: r.chain_id }, publishedSig)).toBe(false);
      }

      // Tamper rows: flip `bit` of `byte` (negative counts from the end) of field `field` (0 = the
      // first field after the domain) in the H_FIELDS_V1 preimage; the SHA-256 is the row's digest.
      expect(v.tamper.length).toBeGreaterThan(0);
      for (const t of v.tamper) {
        const tampered = Uint8Array.from(preimage);
        const [start, len] = frameField(tampered, t.field + 1);
        const at = start + (t.byte < 0 ? len + t.byte : t.byte);
        tampered[at] = tampered[at]! ^ (1 << t.bit);
        expect(toHex(sha256(tampered)), t.name).toBe(t.digest_hex);
      }
      const badSig = Uint8Array.from(publishedSig);
      badSig[0] = badSig[0]! ^ 1;
      expect(verifyIsolatedSessionOwnerProof(input, badSig)).toBe(false);
    });
  }

  it('rejects uint64 overflow amounts per negative_cases', () => {
    const overflowCase = fixture.negative_cases.find((c) => c.name === 'amount_exceeds_uint64');
    expect(overflowCase?.amount).toBe('18446744073709551616');
    const base = inputFromVector(fixture.vectors[0]!);
    expect(() => isolatedSessionOwnerProofDigest({ ...base, initialDeposit: overflowCase!.amount! })).toThrow(/uint64/);
    expect(() => isolatedSessionOwnerProofDigest({ ...base, adminReserve: overflowCase!.amount! })).toThrow(/uint64/);
    expect(() =>
      isolatedSessionOwnerProofDigest({
        ...base,
        sessionKey: { ...base.sessionKey!, spendCap: overflowCase!.amount! },
      }),
    ).toThrow(/u64/);
  });

  it('matches all rest_refund_target_cases', () => {
    for (const tc of fixture.rest_refund_target_cases) {
      if (tc.expect === 'accept') {
        const parsed = parseSessionRefundTargetJson(tc.json);
        if (tc.json.kind === 'SESSION_REFUND_KIND_V1_ACCOUNT') {
          expect(parsed).toEqual({ kind: 'ACCOUNT', accountAddress: tc.json.account_address });
        } else {
          expect(parsed).toEqual({ kind: 'SHIELD_NOTE', noteCommitment: tc.json.note_commitment });
        }
      } else {
        expect(() => parseSessionRefundTargetJson(tc.json)).toThrow();
      }
    }
  });
});

describe('MsgCreateIsolatedSession protobuf, Amino, and Web3 EIP-712 parity', () => {
  const addr = 'trueopen142424242424242424242424242424242ln2dvw';
  const pubkey = new Uint8Array(33).fill(0x02);
  const sig = new Uint8Array(64).fill(0x11);

  it('roundtrips MsgCreateIsolatedSession with generated protobuf schema', () => {
    const encoded = encodeMsgCreateIsolatedSession({
      funderAddress: addr,
      ownerPubkey: pubkey,
      ownerProofSignature: sig,
      refundTarget: { kind: 'ACCOUNT', accountAddress: addr },
      initialDeposit: '1000000',
      adminReserve: '50000',
      initialBuilder: addr,
    });
    const decoded = fromBinary(MsgCreateIsolatedSessionSchema, encoded);
    expect(decoded.funderAddress).toBe(addr);
    expect(toHex(decoded.ownerPubkey)).toBe(toHex(pubkey));
    expect(toHex(decoded.ownerProofSignature)).toBe(toHex(sig));
    expect(decoded.refundTarget?.kind).toBe(SessionRefundKindV1.ACCOUNT);
    expect(decoded.refundTarget?.destination).toEqual({ case: 'accountAddress', value: addr });
    expect(decoded.initialDeposit?.atomicUnits).toBe('1000000');
    expect(decoded.adminReserve?.atomicUnits).toBe('50000');
    expect(decoded.initialBuilder).toBe(addr);

    // Registry encodes the exact same bytes
    const regBytes = taskRegistry().encode({
      typeUrl: TYPE_URL.createIsolatedSession,
      value: {
        funderAddress: addr,
        ownerPubkey: pubkey,
        ownerProofSignature: sig,
        refundTarget: { kind: 'ACCOUNT', accountAddress: addr },
        initialDeposit: '1000000',
        adminReserve: '50000',
        initialBuilder: addr,
      },
    });
    expect(toHex(regBytes)).toBe(toHex(encoded));
  });

  it('refuses a SHIELD_NOTE note_commitment that is zero or >= BN254 r on every write path', () => {
    const r = '30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001';
    const rMinus1 = '30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000';
    const msg = (noteCommitment: string) => ({
      funderAddress: addr, ownerPubkey: pubkey, ownerProofSignature: sig,
      refundTarget: { kind: 'SHIELD_NOTE' as const, noteCommitment }, initialDeposit: '1000000', adminReserve: '50000', initialBuilder: addr,
    });
    const proofInput = { ...inputFromVector(fixture.vectors[0]!) };
    for (const bad of [`0x${'00'.repeat(32)}`, `0x${r}`, `0x${'cc'.repeat(32)}`]) {
      const fr = expect.objectContaining({ code: 'SDK_LOCAL_SHIELD_INVALID_FR' });
      expect(() => encodeMsgCreateIsolatedSession(msg(bad)), bad).toThrow(fr);
      expect(() => aminoMsgCreateIsolatedSession(msg(bad)), bad).toThrow(fr);
      expect(() => isolatedSessionOwnerProofDigest({ ...proofInput, refundTarget: { kind: 'SHIELD_NOTE', noteCommitment: bad } }), bad).toThrow(fr);
    }
    for (const good of [`0x${rMinus1}`, `0x${'1c'.repeat(32)}`]) {
      expect(() => encodeMsgCreateIsolatedSession(msg(good))).not.toThrow();
      expect(() => aminoMsgCreateIsolatedSession(msg(good))).not.toThrow();
      expect(() => isolatedSessionOwnerProofDigest({ ...proofInput, refundTarget: { kind: 'SHIELD_NOTE', noteCommitment: good } })).not.toThrow();
    }
  });

  it('decodes MsgCreateIsolatedSessionResponse produced by generated protobuf schema', () => {
    const sid = new Uint8Array(32).fill(0xab);
    const wireBytes = toBinary(
      MsgCreateIsolatedSessionResponseSchema,
      create(MsgCreateIsolatedSessionResponseSchema, {
        sessionId: sid,
        ownerAddress: addr,
        sessionNonce: 4n,
        status: MutationStatusV1.APPLIED,
      }),
    );
    const decoded = decodeMsgCreateIsolatedSessionResponse(wireBytes);
    expect(decoded).toEqual({
      sessionId: `0x${'ab'.repeat(32)}`,
      owner: addr,
      sessionNonce: 4n,
      status: 'MUTATION_STATUS_V1_APPLIED',
    });
  });

  it('matches Go LegacyAmino canonical sign doc byte-for-byte and produces valid Web3 EIP-712 typed data', () => {
    const amino = aminoMsgCreateIsolatedSession({
      funderAddress: addr,
      ownerPubkey: pubkey,
      ownerProofSignature: sig,
      refundTarget: { kind: 'ACCOUNT', accountAddress: addr },
      initialDeposit: '1000000',
      adminReserve: '50000',
      initialBuilder: addr,
    });
    expect(amino.type).toBe(AMINO_NAME.createIsolatedSession);

    const signDoc = canonicalAminoSignDoc({
      chainId: 'trueopen-localnet-1',
      accountNumber: 7n,
      sequence: 3n,
      fee: { amount: [{ amount: '1000', denom: 'uusdc' }], gas: '200000' },
      memo: '',
      msgs: [amino],
    });
    // Exact byte-for-byte match with Go sdkcodec.NewLegacyAmino().MarshalJSON + sdk.MustSortJSON
    expect(signDoc).toBe(
      '{"account_number":"7","chain_id":"trueopen-localnet-1","fee":{"amount":[{"amount":"1000","denom":"uusdc"}],"gas":"200000"},"memo":"","msgs":[{"type":"trueopen/x/task/MsgCreateIsolatedSession","value":{"admin_reserve":{"atomic_units":"50000"},"funder_address":"trueopen142424242424242424242424242424242ln2dvw","initial_builder":"trueopen142424242424242424242424242424242ln2dvw","initial_deposit":{"atomic_units":"1000000"},"owner_proof_signature":"EREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREQ==","owner_pubkey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC","refund_target":{"account_address":"trueopen142424242424242424242424242424242ln2dvw","kind":1}}}],"sequence":"3"}',
    );

    const typed = cosmosWeb3TypedData(1n, signDoc);
    expect(typed.types.TypeValueRefundTarget).toEqual([
      { name: 'kind', type: 'int64' },
      { name: 'account_address', type: 'string' },
    ]);
    const digest = typedDataDigest(typed);
    expect(digest.length).toBe(32);
  });

  it('matches the node\'s Web3 EIP-712 digests (cosmos/evm buildWeb3TypedData + web3TypedDataHash)', () => {
    // Digests computed by the node's own Go code (feat/isolated-session-base, cosmos/evm v0.6.3,
    // typed-data chain id 262144) for the same two messages.
    const base = { funderAddress: addr, ownerPubkey: new Uint8Array(33).fill(2), ownerProofSignature: new Uint8Array(64).fill(0x11), initialBuilder: addr };
    // The Go vector's note commitment 0xcc..cc is >= BN254 r, which the SDK now refuses to sign
    // (the chain rejects it at admission). The digest only pins the Amino/typed-data encoding, so
    // the shield case is built from a canonical commitment and the Go vector's bytes are put back
    // into the Amino value, bypassing the write-path check.
    const goNoteCommitment = `0x${'cc'.repeat(32)}`;
    const shieldNote: Parameters<typeof aminoMsgCreateIsolatedSession>[0] = {
      ...base, refundTarget: { kind: 'SHIELD_NOTE', noteCommitment: `0x${'1c'.repeat(32)}` }, initialDeposit: '0', adminReserve: '50000',
    };
    expect(() => aminoMsgCreateIsolatedSession({ ...shieldNote, refundTarget: { kind: 'SHIELD_NOTE', noteCommitment: goNoteCommitment } }))
      .toThrow(expect.objectContaining({ code: 'SDK_LOCAL_SHIELD_INVALID_FR' }));
    const shieldAmino = aminoMsgCreateIsolatedSession(shieldNote);
    const shieldValue = shieldAmino.value as Record<string, unknown>;
    const goShieldAmino = {
      ...shieldAmino,
      value: { ...shieldValue, refund_target: { kind: 2, note_commitment: Buffer.from(fromHex(goNoteCommitment.slice(2))).toString('base64') } },
    } as typeof shieldAmino;
    const cases: [string, ReturnType<typeof aminoMsgCreateIsolatedSession>, string][] = [
      ['account refund with a session key and a zero reserve', aminoMsgCreateIsolatedSession({
        ...base, refundTarget: { kind: 'ACCOUNT', accountAddress: addr },
        sessionKey: { sessionKey: new Uint8Array(20).fill(0xdd), expiryHeight: 50000n, spendCap: '250000' }, initialDeposit: '1000000', adminReserve: '0',
      }), 'f15614db34bb50b536eb68e067b37f7889baa1e14ab190d4d659a44076df2a51'],
      ['shield note refund with a zero deposit', goShieldAmino, '32280edb4c802f1306d17ba9da6810ccd2ebed04ea0e69f54835ec611b3a6338'],
    ];
    for (const [name, msg, want] of cases) {
      const doc = canonicalAminoSignDoc({
        chainId: 'trueopen-localnet-1', accountNumber: 7n, sequence: 3n,
        fee: { amount: [{ amount: '1000', denom: 'uusdc' }], gas: '200000' }, memo: '', msgs: [msg],
      });
      expect(toHex(typedDataDigest(cosmosWeb3TypedData(262144n, doc))), name).toBe(want);
    }
  });
});

describe('REST readers and TrueOpenClient.createIsolatedSession', () => {
  const funder = 'trueopen142424242424242424242424242424242ln2dvw';
  const builder = 'trueopen142424242424242424242424242424242ln2dvw';

  it('reads isolated session funder and refund_target in RestChainReader.querySession', async () => {
    const sid = `0x${'11'.repeat(32)}`;
    const note = `0x${'1c'.repeat(32)}`;
    const reader = new RestChainReader({
      baseUrl: 'http://chain.test',
      fetch: async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          session: {
            session_id: sid,
            owner_user_address: funder,
            next_expected_sequence: '0',
            last_active_height: '10',
            open_pending_count: 0,
            status: 'SESSION_STATUS_IDLE',
            funder: { kind: 'SESSION_FUNDER_KIND_V1_SHIELD_POOL' },
            refund_target: { kind: 'SESSION_REFUND_KIND_V1_SHIELD_NOTE', note_commitment: note },
          },
        }),
      }),
    });
    const view = await reader.querySession(sid);
    expect(view.funder).toEqual({ kind: 'SHIELD_POOL' });
    expect(view.refundTarget).toEqual({ kind: 'SHIELD_NOTE', noteCommitment: note });
    expect(parseSessionFunderJson({ kind: 'SESSION_FUNDER_KIND_V1_ACCOUNT', account_address: funder })).toEqual({
      kind: 'ACCOUNT',
      accountAddress: funder,
    });
  });

  it('refuses funder and refund_target values outside their oneof branch', () => {
    expect(() => parseSessionFunderJson({ kind: 'SESSION_FUNDER_KIND_V1_UNSPECIFIED' })).toThrow();
    expect(() => parseSessionFunderJson({ kind: 'SESSION_FUNDER_KIND_V1_SHIELD_POOL', account_address: funder })).toThrow();
    expect(() => parseSessionRefundTargetJson({ kind: 'SESSION_REFUND_KIND_V1_ACCOUNT', account_address: funder, note_commitment: `0x${'cc'.repeat(32)}` })).toThrow();
    expect(() => parseSessionRefundTargetJson({ kind: 'SESSION_REFUND_KIND_V1_SHIELD_NOTE', note_commitment: '0xabcd' })).toThrow();
  });

  it('reads isolated_session params in HubReader.getIsolatedSessionParams', async () => {
    const hub = new HubReader({
      baseUrl: 'http://chain.test',
      fetch: async () => ({
        ok: true,
        status: 200,
        json: async () => ({
          params: {
            schema_version: 2,
            isolated_session: {
              isolated_session_enabled: true,
              isolated_session_funder_types: ['SESSION_FUNDER_KIND_V1_ACCOUNT', 'SESSION_FUNDER_KIND_V1_SHIELD_POOL'],
              isolated_session_admin_reserve: { atomic_units: '50000' },
            },
          },
        }),
      }),
    });
    const params = await hub.getIsolatedSessionParams();
    expect(params).toEqual({
      enabled: true,
      funderTypes: ['ACCOUNT', 'SHIELD_POOL'],
      adminReserve: '50000',
      sessionMinPrefund: '0',
    });
  });

  it('reads session_min_prefund, refuses duplicate funder kinds, and reads absent params as disabled', async () => {
    const hubWith = (params: unknown) => new HubReader({ baseUrl: 'http://chain.test', fetch: async () => ({ ok: true, status: 200, json: async () => ({ params }) }) });
    const iso = { isolated_session_enabled: true, isolated_session_funder_types: ['SESSION_FUNDER_KIND_V1_ACCOUNT'], isolated_session_admin_reserve: { atomic_units: '50000' } };
    await expect(hubWith({ session: { session_min_prefund: { atomic_units: '1000' } }, isolated_session: iso }).getIsolatedSessionParams())
      .resolves.toMatchObject({ sessionMinPrefund: '1000', adminReserve: '50000' });
    await expect(hubWith({ isolated_session: { ...iso, isolated_session_funder_types: ['SESSION_FUNDER_KIND_V1_ACCOUNT', 'ACCOUNT'] } }).getIsolatedSessionParams())
      .rejects.toMatchObject({ code: 'CHAIN_QUERY_MALFORMED' });
    await expect(hubWith({ session: { session_min_prefund: { atomic_units: '7' } } }).getIsolatedSessionParams())
      .resolves.toEqual({ enabled: false, funderTypes: [], adminReserve: '0', sessionMinPrefund: '7' });
  });

  const PARAMS = { enabled: true, funderTypes: ['ACCOUNT'], adminReserve: '50000', sessionMinPrefund: '1000' };

  /** A client whose chain writer broadcasts into `captured` and answers with `owner` (default: the owner key's address). */
  function creationClient(o: { ownerAddress?: string; params?: Record<string, unknown> | null; userAddress?: string } = {}) {
    const ownerKey = generateIsolatedOwnerKey();
    const responseBytes = toBinary(
      MsgCreateIsolatedSessionResponseSchema,
      create(MsgCreateIsolatedSessionResponseSchema, {
        sessionId: new Uint8Array(32).fill(0x55),
        ownerAddress: o.ownerAddress ?? ownerKey.address,
        sessionNonce: 1n,
        status: MutationStatusV1.APPLIED,
      }),
    );
    const captured: unknown[] = [];
    const broadcaster: TxBroadcaster = {
      signAndBroadcastSync: vi.fn(async (_signer, messages) => {
        captured.push(...messages);
        return 'TXHASH1';
      }),
      getTx: vi.fn(async () => ({
        height: 100, txIndex: 0, hash: 'TXHASH1', code: 0, events: [], rawLog: '', tx: new Uint8Array(),
        msgResponses: [{ typeUrl: TYPE_URL.createIsolatedSession, value: responseBytes }], gasUsed: 100000n, gasWanted: 200000n,
      })),
    };
    const reader = new RestChainReader({ baseUrl: 'http://chain.test', fetch: async () => ({ ok: false, status: 404, json: async () => ({}) }) });
    const writer = new CosmjsChainWriter({
      broadcaster, signerAddress: funder, fee: { amount: [{ denom: 'uusdc', amount: '1000' }], gas: '200000' }, inclusion: { attempts: 1, intervalMs: 1 },
    });
    const params = o.params === undefined ? PARAMS : o.params;
    const client = new TrueOpenClient({
      chainId: 'trueopen-localnet-1',
      userAddress: o.userAddress ?? funder,
      wallet: privateKeyTypedDataSigner(new Uint8Array(32).fill(0x01)),
      ingressTransport: {} as never,
      chain: composeChainClient(reader, writer),
      hub: (params === null
        ? { getLatestHeight: async () => 100n, getMaxSessionKeyBlocks: async () => 10000n }
        : { getLatestHeight: async () => 100n, getMaxSessionKeyBlocks: async () => 10000n, getIsolatedSessionParams: async () => params }) as never,
    });
    return { client, captured, ownerKey };
  }

  it('creates an isolated session via TrueOpenClient.createIsolatedSession with verified owner proof', async () => {
    const { client, captured, ownerKey } = creationClient();
    const handle = await client.createIsolatedSession({ label: 'private-run', ownerKey, initialBuilder: builder, initialDeposit: '1000000' });

    expect(handle.sessionId).toBe(`0x${'55'.repeat(32)}`);
    expect(handle.owner).toBe(ownerKey.address);
    expect(handle.adminReserve).toBe('50000');
    expect(handle.funder).toEqual({ kind: 'ACCOUNT', accountAddress: funder });
    expect(handle.refundTarget).toEqual({ kind: 'ACCOUNT', accountAddress: funder });
    expect(captured).toHaveLength(1);
    const msg = (captured[0] as { typeUrl: string; value: Record<string, unknown> }).value;
    expect(msg.funderAddress).toBe(funder);
    expect(msg.refundTarget).toEqual({ kind: 'ACCOUNT', accountAddress: funder });
    expect(
      verifyIsolatedSessionOwnerProof(
        {
          chainId: 'trueopen-localnet-1',
          ownerPubkey: msg.ownerPubkey as Uint8Array,
          funder: { kind: 'ACCOUNT', accountAddress: funder },
          refundTarget: { kind: 'ACCOUNT', accountAddress: funder },
          initialBuilder: builder,
          initialDeposit: '1000000',
          adminReserve: '50000',
        },
        msg.ownerProofSignature as Uint8Array,
      ),
    ).toBe(true);
  });

  it('returns a requested session key without loading it into the funder client', async () => {
    const { client, ownerKey } = creationClient();
    const handle = await client.createIsolatedSession({ ownerKey, initialBuilder: builder, initialDeposit: '1000000', sessionKey: { expiryBlocks: 1000 } });
    expect(handle.sessionKey?.privateKey).toHaveLength(32);
    // Orders of the session carry the one-time owner as user_address, so the funder client must
    // not sign them with the key.
    const loaded = (client as unknown as { registeredKeys: { get(sid: string): unknown } }).registeredKeys.get(handle.sessionId);
    expect(loaded).toBeUndefined();
  });

  it('checks the parameters, the deposit, the funder and the chain\'s owner before or after signing', async () => {
    const code = (k: string) => expect.objectContaining({ code: k });
    const base = { initialBuilder: builder, initialDeposit: '1000000' };
    {
      const { client } = creationClient();
      await expect(client.createIsolatedSession({ ...base } as never)).rejects.toMatchObject({ code: 'SDK_LOCAL_ISOLATED_SESSION_INVALID' });
    }
    for (const [params, want] of [
      [{ ...PARAMS, enabled: false }, 'SDK_LOCAL_ISOLATED_SESSION_UNSUPPORTED'],
      [{ ...PARAMS, funderTypes: ['SHIELD_POOL'] }, 'SDK_LOCAL_ISOLATED_SESSION_UNSUPPORTED'],
    ] as const) {
      const { client, captured, ownerKey } = creationClient({ params });
      await expect(client.createIsolatedSession({ ...base, ownerKey })).rejects.toThrow(code(want));
      expect(captured).toHaveLength(0);
    }
    {
      const { client, captured, ownerKey } = creationClient();
      await expect(client.createIsolatedSession({ ...base, ownerKey, initialDeposit: '999' })).rejects.toThrow(code('SDK_LOCAL_ISOLATED_SESSION_INVALID'));
      await expect(client.createIsolatedSession({ ...base, ownerKey, adminReserve: '1' })).rejects.toThrow(code('SDK_LOCAL_ISOLATED_SESSION_INVALID'));
      expect(captured).toHaveLength(0);
    }
    {
      // Without the params reader the reserve must be given; with it the reserve is the parameter.
      const { client, ownerKey } = creationClient({ params: null });
      await expect(client.createIsolatedSession({ ...base, ownerKey })).rejects.toThrow(code('SDK_LOCAL_ISOLATED_SESSION_INVALID'));
      await expect(client.createIsolatedSession({ ...base, ownerKey, adminReserve: '50000' })).resolves.toMatchObject({ adminReserve: '50000' });
    }
    {
      // The proof binds config.userAddress; a writer signing as another account is refused.
      const other = bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(0x77)));
      const { client, captured, ownerKey } = creationClient({ userAddress: other });
      await expect(client.createIsolatedSession({ ...base, ownerKey })).rejects.toThrow(code('SDK_LOCAL_ISOLATED_SESSION_INVALID'));
      expect(captured).toHaveLength(0);
    }
    {
      const { client, ownerKey } = creationClient({ ownerAddress: bech32.encode('trueopen', bech32.toWords(new Uint8Array(20).fill(0x66))) });
      await expect(client.createIsolatedSession({ ...base, ownerKey })).rejects.toThrow(code('CHAIN_ISOLATED_SESSION_OWNER_MISMATCH'));
    }
  });

  it('refuses an initial_builder that is not a 20-byte address in the owner proof', () => {
    const v = fixture.vectors[0]!;
    const long = bech32.encode('trueopen', bech32.toWords(new Uint8Array(32).fill(0x42)));
    expect(() => isolatedSessionOwnerProofPreimage({ ...inputFromVector(v), initialBuilder: long })).toThrow(/20-byte/);
  });
});
