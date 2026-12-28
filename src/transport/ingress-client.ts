import { ResumeOutputRequestSchema, GetDispatchRosterRequestSchema } from '../gen/nexus/v1/dispatch_pb.js';
import { SDKRequestEnvelopeV2Schema } from '../gen/nexus/v1/sdk_auth_pb.js';
import { createClient } from '@connectrpc/connect';
import { classifyNexusError } from '../errors/classify';
import type { Client, Transport } from '@connectrpc/connect';
import { create } from '@bufbuild/protobuf';
import {
  IngressAPI,
  OpenTaskHeaderSchema,
  OpenTaskRequestSchema,
  GetTaskStatusRequestSchema,
  PrepareChallengeRequestSchema,
  GetTaskEventsRequestSchema,
  SubscribeOutputRequestSchema,
  AckOutputRequestSchema,
  GetTaskDataMetadataRequestSchema,
  FetchTaskDataRequestSchema,
  TaskDataRequestAuthV1Schema,
  TaskDataObjectRefV1Schema,
  ByteRangeV1Schema,
} from '../gen/nexus/v1/ingress_pb.js';
import type {
  OpenTaskRequest,
  TaskDataRequestAuthV1,
  TaskDataObjectMetadataV1,
  PrepareChallengeResponse,
  GetTaskEventsResponse,
  SubscribeOutputResponse,
  AckOutputResponse,
} from '../gen/nexus/v1/ingress_pb.js';
import { TrueOpenError } from '../errors/errors';
import { isHash32Text } from '../codec/hash32';
import type { TypedDataSigner } from '../signer/typed-data-signer';
import { signTypedDataAs } from '../signer/typed-data-signer';
import { canonicalAccountAddressBytes } from '../codec/address';
import { signSdkRequestEnvelope, HEIGHT_EXPIRY_THRESHOLD, SESSION_SDK_METHODS } from './sdk-request-envelope';
import { sessionGrantMessage, SESSION_TASK_DATA_METHODS } from '../session/session-grant';
import type { SessionAuthority, SignedSessionGrant } from '../session/session-grant';
import type { RegisteredSessionKey, RegisteredSessionKeys } from '../session/registered-session-key';
import {
  getTaskEventsBodyDigest,
  resumeOutputBodyDigest,
  getDispatchRosterBodyDigest,
  prepareChallengeBodyDigest,
  subscribeOutputBodyDigest,
  ackOutputBodyDigest,
} from './sdk-request-body';
import type { SignedSdkRequestEnvelope } from './sdk-request-envelope';
import {
  taskDataRequestTypedData,
  taskDataMetadataBodyDigest,
  taskDataFetchBodyDigest,
  bodyDigestHex,
  TASK_DATA_RPC_METHOD,
  TASK_DATA_REQUESTER_KIND,
  EVIDENCE_PRODUCER_KIND,
  TASK_DATA_OBJECT_KIND,
} from './task-data-signbytes';
import type { TaskDataObjectRef, ByteRange } from './task-data-signbytes';

/**
 * Default chunk size for OpenTask. nexus only enforces an upper bound (256 KiB by default,
 * see nexus internal/config chunk_size_bytes, overridable via NEXUS_TASK_DATA_CHUNK_SIZE_BYTES),
 * so the SDK just needs a conservative value here; callers can raise it if needed.
 */
export const DEFAULT_OPEN_TASK_CHUNK_BYTES = 64 * 1024;

/**
 * OpenTask HTTP header that says: whoever reads this order's output takes the ticket's issue_height / answer_by_ms and the
 * accept's input_held (output/dispatch-proof.ts). Without it, or with any value but `1`, the gateway issues a ticket without
 * them. It is not signed and is not part of the order.
 */
export const INPUT_ATTESTATION_HEADER = 'Trueopen-Input-Attestation';

/** OpenTask request (header fields plus the input body to be chunked). */
export interface OpenTaskInput {
  /** Protobuf bytes of the frozen SignedOrderV2. */
  readonly orderEnvelope: Uint8Array;
  /** "nexus://sha256/" || lowercase_hex(input_hash). Not signed, but checked by the Builder. */
  readonly payloadRef: string;
  /** Signed by the order user's wallet, or by a session key under a grant for that user. */
  readonly requestEnvelope: SignedSdkRequestEnvelope;
  readonly sessionId: string;
  readonly orderSequence: bigint;
  readonly userAddress: string;
  /** sha256(payload) as Hash32 text, `0x` + 64 lowercase hex. */
  readonly inputHash: string;
  readonly inputMediaType: string;
  /** Required: must stay the same across retries. */
  readonly idempotencyKey: string;
  /** Plaintext input body; this method sends it chunked according to chunkSizeBytes. */
  readonly payload: Uint8Array;
  readonly chunkSizeBytes?: number;
  /**
   * The user's signed input token count for this order (OpenTaskHeader.input_tokens_attestation).
   * Not part of the order or of the request envelope; omitted means no statement.
   */
  readonly inputTokensAttestation?: import('../gen/task/v1/msg_assignment_pb.js').OrderInputTokensAttestationV1;
}

/** OpenTask accept response. */
export interface OpenTaskAck {
  readonly status?: number;
  readonly dispatchResult?: import('../gen/nexus/v1/dispatch_pb.js').DispatchResultHeaderV1;
  readonly boundBuilder?: string;
  readonly takeoverActivationHeight?: bigint;
  readonly dispatchAvailableHeight?: bigint;
  /** With NEXUS_INGRESS_BUILDER_KEY_ROTATING: the height the Builder's pending service key activates. */
  readonly serviceKeyRotationEffectiveHeight?: bigint;
  readonly taskId: string;
  readonly accepted: boolean;
  readonly reason: string;
  readonly sessionId: string;
  readonly inputMetadata?: TaskDataObjectMetadataV1;
}

/** Snapshot of nexus's local FSM (GetTaskStatus). The on-chain state is still authoritative via chain query. */
export interface TaskStatusView {
  readonly state: string;
  readonly stage: string;
  readonly setId: string;
  readonly taskPhase: string;
  readonly updatedAt: bigint;
}

/**
 * Signing context for the requests the user signs: every method except GetTaskStatus and
 * OpenTask (whose envelope is signed while the order is built, see buildOpenTaskRequest).
 */
export interface IngressAuth {
  readonly chainId: string;
  /** The user's canonical Bech32 address: signer_address, requester_address. */
  readonly userAddress: string;
  /** The user's wallet: signs EIP-712 typed data (65 bytes R||S||V) as userAddress. */
  readonly wallet: TypedDataSigner;
  /**
   * The signer-chosen EIP-712 domain chainId (1..MaxInt64): the chainId of every EIP-712
   * domain. A browser wallet signs under its active network; a session key or server uses a
   * fixed value (see DEFAULT_SIGNATURE_CHAIN_ID).
   */
  readonly signatureChainId: bigint;
  /** Exactly 32 bytes from a CSPRNG per call. */
  readonly nonce: () => Uint8Array;
  /** Request expiry as Unix milliseconds (at or above 10^12). */
  readonly expiry: () => bigint;
  /**
   * Opt-in session grants. When present, the session-allowed requests (SubscribeOutput,
   * AckOutput, GetTaskEvents, PrepareChallenge, and GetTaskDataMetadata / FetchTaskData of an
   * OUTPUT object) are signed by the session key and carry the grant; everything else is still
   * signed by the wallet. A grant the Builder reports as expired is renewed and the request is
   * sent once more.
   */
  readonly session?: SessionAuthority;
  /**
   * Registered session keys (ADR-0037), by session. When the request's session has one, that key
   * signs the same session-allowed requests instead of the wallet or a granted key: zero grant
   * hash, no grant. It takes precedence over `session`, but only while the latest height plus a
   * margin (default 3 blocks) is at or before the key's expiry height
   * (RegisteredSessionKeys.forRequest): after that, the session's
   * requests fall back to `session` (the grant) when configured, else to the wallet, so the output
   * of orders admitted just before expiry can still be streamed, acked and fetched. Orders never
   * fall back (openTask refuses with SDK_LOCAL_SESSION_KEY_EXPIRED). Nothing is renewed for a
   * registered key: a Builder reporting it expired is final for that request (renew the key with
   * updateSessionKey), and is marked not retriable.
   *
   * Builders may lag a key change by up to MAX_SESSION_KEY_CACHE_TTL_BLOCKS (10) blocks: they cache
   * a session's key state. Inside that window after the last known change (createSession with a
   * key, a rotate or renew, useSessionKey), a key-signed request refused with
   * SDK_AUTH_INVALID_SIGNATURE / DATA_ACCESS_INVALID_SIGNATURE / *_SESSION_GRANT_EXPIRED is
   * re-signed with a fresh nonce and sent again after about a block, a bounded number of times
   * (RegisteredSessionKeys.retryAfterKeyChange); outside it the answer is final.
   *
   * A Builder that does not hold the Task locally answers a key-signed Task Data request with
   * DATA_ACCESS_INVALID_SIGNATURE (it cannot check the key without the Task), where a wallet-signed
   * request would get NOT_FOUND or NOT_SELECTED_BUILDER. For a key-signed Task Data request that
   * answer is therefore marked `switchSource: true`: another Builder (the one holding the Task)
   * may accept it.
   */
  readonly registeredKeys?: RegisteredSessionKeys;
}

/**
 * The Builder refused the attached session grant as outside its height window. Only a request
 * that carried a grant is renewed and resent on this; a registered-key request never is.
 */
export function isSessionGrantExpired(e: unknown): boolean {
  return e instanceof TrueOpenError && (e.code === 'SDK_AUTH_SESSION_GRANT_EXPIRED' || e.code === 'DATA_ACCESS_SESSION_GRANT_EXPIRED');
}

function nonce32(auth: IngressAuth): Uint8Array {
  const n = auth.nonce();
  if (n.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_REQUEST_MALFORMED', `request nonce must be exactly 32 bytes, got ${n.length}`);
  }
  return n;
}

/**
 * nexus IngressAPI client (Connect RPC, generated from ingress.proto).
 * The transport is injected by the caller; auth is optional, and methods that need a
 * signature throw if it's absent.
 */
export class IngressClient {
  private readonly client: Client<typeof IngressAPI>;
  private readonly auth?: IngressAuth;

  constructor(transport: Transport, auth?: IngressAuth) {
    this.client = classifyingClient(createClient(IngressAPI, transport));
    if (auth) this.auth = auth;
  }

  /** The generated Connect client. Its errors are classified the same way as this class's. */
  get raw(): Client<typeof IngressAPI> {
    return this.client;
  }

  /**
   * OpenTask (the order-placement entry point):
   * client-streaming, sends 1 header frame followed by N chunk frames (N >= 1, each chunk
   * non-empty and within the server's chunk size cap, 256 KiB by default -- see nexus
   * internal/config chunk_size_bytes).
   *
   * Key points:
   *  - order_envelope must be the frozen SignedOrderV2 protobuf bytes (no longer canonical JSON);
   *  - the input body goes over chunk frames and is not part of body_digest;
   *  - request_envelope's expiry **must be a block height** (0 < expiry < 1e12; anything above
   *    that is Unix milliseconds, which OpenTask does not accept);
   *  - the envelope is wallet-signed and never carries a session grant;
   *  - every call carries INPUT_ATTESTATION_HEADER unless `declareInputAttestation` is false.
   */
  async openTask(
    req: OpenTaskInput,
    options?: { signal?: AbortSignal; timeoutMs?: number; declareInputAttestation?: boolean },
  ): Promise<OpenTaskAck> {
    // A session-signed OpenTask is allowed only under a grant for the order's own user (wire PR
    // #43); the Builder would refuse any other with SDK_AUTH_SESSION_GRANT_INVALID.
    const grant = req.requestEnvelope.sessionGrant;
    if (grant !== undefined && grant.user !== req.userAddress) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_REQUEST_MALFORMED',
        `the session grant is for ${grant.user}, not the order user ${req.userAddress}`,
      );
    }
    const chunkSize = req.chunkSizeBytes ?? DEFAULT_OPEN_TASK_CHUNK_BYTES;
    if (chunkSize <= 0) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_CHUNK_SIZE_INVALID', 'chunkSizeBytes must be positive');
    }
    if (req.payload.length === 0) {
      throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_PAYLOAD_EMPTY', 'OpenTask requires at least one non-empty chunk');
    }
    const header = create(OpenTaskHeaderSchema, {
      orderEnvelope: req.orderEnvelope,
      payloadRef: req.payloadRef,
      // signature and signature_scheme (deprecated) stay empty: there is no outer order signature.
      requestEnvelope: envelopeMessage(req.requestEnvelope),
      sessionId: req.sessionId,
      orderSequence: req.orderSequence,
      userAddress: req.userAddress,
      inputSizeBytes: BigInt(req.payload.length),
      inputHash: req.inputHash,
      inputMediaType: req.inputMediaType,
      idempotencyKey: req.idempotencyKey,
      ...(req.inputTokensAttestation !== undefined ? { inputTokensAttestation: req.inputTokensAttestation } : {}),
    });

    const payload = req.payload;
    async function* frames(): AsyncGenerator<OpenTaskRequest> {
      yield create(OpenTaskRequestSchema, { frame: { case: 'header', value: header } });
      for (let off = 0; off < payload.length; off += chunkSize) {
        yield create(OpenTaskRequestSchema, {
          frame: { case: 'chunk', value: payload.subarray(off, Math.min(off + chunkSize, payload.length)) },
        });
      }
    }

    const { declareInputAttestation, ...call } = options ?? {};
    const res = await this.client.openTask(
      frames(),
      declareInputAttestation === false ? call : { ...call, headers: { [INPUT_ATTESTATION_HEADER]: '1' } },
    );
    return {
      taskId: responseHash32('OpenTaskResponse.task_id', res.taskId),
      accepted: res.accepted,
      status: res.status,
      ...(res.dispatchResult !== undefined ? { dispatchResult: res.dispatchResult } : {}),
      ...(res.boundBuilder !== undefined ? { boundBuilder: res.boundBuilder } : {}),
      ...(res.takeoverActivationHeight !== undefined ? { takeoverActivationHeight: res.takeoverActivationHeight } : {}),
      ...(res.dispatchAvailableHeight !== undefined ? { dispatchAvailableHeight: res.dispatchAvailableHeight } : {}),
      ...(res.serviceKeyRotationEffectiveHeight !== undefined ? { serviceKeyRotationEffectiveHeight: res.serviceKeyRotationEffectiveHeight } : {}),
      reason: res.reason,
      sessionId: responseHash32('OpenTaskResponse.session_id', res.sessionId),
      ...(res.inputMetadata !== undefined ? { inputMetadata: res.inputMetadata } : {}),
    };
  }

  /** Snapshot of nexus's local FSM (no application-level signature required). */
  async getTaskStatus(sessionId: string, taskId: string): Promise<TaskStatusView> {
    const res = await this.client.getTaskStatus(create(GetTaskStatusRequestSchema, { sessionId, taskId }));
    return { state: res.state, stage: res.stage, setId: res.setId, taskPhase: res.taskPhase, updatedAt: res.updatedAt };
  }

  /** Prepares challenge material (does not submit a verdict). */
  async prepareChallenge(p: {
    sessionId: string;
    taskId: string;
    challengeKind: string;
    localEvidenceDigest?: Uint8Array;
  }): Promise<PrepareChallengeResponse> {
    const led = p.localEvidenceDigest ?? new Uint8Array();
    const bd = prepareChallengeBodyDigest(p.sessionId, p.taskId, p.challengeKind, led);
    return this.signedCall('PrepareChallenge', p.sessionId, p.taskId, bd, (env) =>
      this.client.prepareChallenge(
        create(PrepareChallengeRequestSchema, {
          sessionId: p.sessionId,
          taskId: p.taskId,
          challengeKind: p.challengeKind,
          localEvidenceDigest: led,
          requestEnvelope: envelopeMessage(env),
        }),
      ),
    );
  }

  /** Subscribes to the task event stream (server streaming). Events are informational only; the chain query remains authoritative. */
  async *getTaskEvents(p: {
    sessionId: string;
    taskId: string;
    fromCursor?: string;
    /** Abort signal; as with subscribeOutput, abort to tear down the request when giving up on it. */
    signal?: AbortSignal;
  }): AsyncIterable<GetTaskEventsResponse> {
    const cursor = p.fromCursor ?? '';
    const bd = getTaskEventsBodyDigest(p.sessionId, p.taskId, cursor);
    yield* this.signedStream('GetTaskEvents', p.sessionId, p.taskId, bd, (env) =>
      this.client.getTaskEvents(
        create(GetTaskEventsRequestSchema, {
          sessionId: p.sessionId,
          taskId: p.taskId,
          fromCursor: cursor,
          requestEnvelope: envelopeMessage(env),
        }),
        p.signal === undefined ? undefined : { signal: p.signal },
      ),
    );
  }

  /**
   * Subscribes to chunked output (server streaming). Forwards
   * each Worker-signed OutputChunkV1 as-is, then forwards the final OutputFinV1; signature
   * verification, MMR checks, deduplication, and resubscription are handled by TrueOpenClient.
   */
  async *subscribeOutput(p: {
    sessionId: string;
    taskId: string;
    /** Resume point: only replays frames with seq greater than this value. Leave unset on the first subscription, starting from seq = 0. */
    resumeAfterSeq?: bigint;
    dispatchTicketHash?: Uint8Array;
    /**
     * Abort signal. **You must abort when giving up on a stream**: merely stopping reads
     * (`iterator.return()`) does not tear down the underlying HTTP request -- if the queried
     * Builder isn't the one the task was routed to, it has no frames to push, and the
     * connection stays open waiting for a response, keeping the event loop alive and
     * preventing the process from exiting.
     */
    signal?: AbortSignal;
  }): AsyncIterable<SubscribeOutputResponse> {
    requireResumeTicket(p.resumeAfterSeq, p.dispatchTicketHash);
    const bd = subscribeOutputBodyDigest(p.sessionId, p.taskId, p.resumeAfterSeq, p.dispatchTicketHash);
    yield* this.signedStream('SubscribeOutput', p.sessionId, p.taskId, bd, (env) =>
      this.client.subscribeOutput(
        create(SubscribeOutputRequestSchema, {
          sessionId: p.sessionId,
          taskId: p.taskId,
          requestEnvelope: envelopeMessage(env),
          ...(p.resumeAfterSeq !== undefined ? { resumeAfterSeq: p.resumeAfterSeq } : {}),
          ...(p.dispatchTicketHash !== undefined ? { dispatchTicketHash: p.dispatchTicketHash } : {}),
        }),
        p.signal !== undefined ? { signal: p.signal } : undefined,
      ),
    );
  }

  async *resumeOutput(p: { sessionId: string; taskId: string; resumeAfterSeq?: bigint; dispatchTicketHash?: Uint8Array; signal?: AbortSignal }) {
    requireResumeTicket(p.resumeAfterSeq, p.dispatchTicketHash);
    const digest = resumeOutputBodyDigest(p.sessionId, p.taskId, p.resumeAfterSeq, p.dispatchTicketHash);
    yield* this.signedStream('ResumeOutput', p.sessionId, p.taskId, digest, (env) =>
      this.client.resumeOutput(create(ResumeOutputRequestSchema, {
        sessionId: p.sessionId, taskId: p.taskId, requestEnvelope: envelopeMessage(env),
        ...(p.resumeAfterSeq !== undefined ? { resumeAfterSeq: p.resumeAfterSeq } : {}),
        ...(p.dispatchTicketHash !== undefined ? { dispatchTicketHash: p.dispatchTicketHash } : {}),
      }), p.signal === undefined ? undefined : { signal: p.signal }));
  }

  getDispatchRoster(sessionId: string, taskId: string) {
    return this.signedCall('GetDispatchRoster', sessionId, taskId, getDispatchRosterBodyDigest(sessionId, taskId), env =>
      this.client.getDispatchRoster(create(GetDispatchRosterRequestSchema, {
        sessionId, taskId, authentication: { case: 'requestEnvelope', value: envelopeMessage(env) },
      })));
  }

  /**
   * Fetches task data metadata. Unlike the other methods, this one
   * doesn't take an SDKRequestEnvelope -- it takes a TaskDataRequestAuthV1 instead: the USER
   * branch, EIP-712 typed data under the "TrueOpen Task Data Request" domain
   * (task-data-signbytes.ts), signed by the wallet.
   *
   * builderAddress must be the operator address of **the specific Builder being queried**:
   * nexus compares it byte-for-byte against its own configuration, and a mismatch is an
   * immediate unauthorized (authorizer.go verifyRequest). The order placer is only
   * authorized for OUTPUT on their own task (canInspect: user && kind == OUTPUT).
   */
  async getTaskDataMetadata(p: {
    objectRef: TaskDataObjectRef;
    builderAddress: string;
    expiresAtHeight: bigint;
  }): Promise<TaskDataObjectMetadataV1 | undefined> {
    const auth = this.requireAuth('GetTaskDataMetadata');
    const sign = (): Promise<SignedTaskDataAuth> =>
      this.signTaskDataRequest(auth, {
        builderAddress: p.builderAddress,
        expiresAtHeight: p.expiresAtHeight,
        rpcMethod: TASK_DATA_RPC_METHOD.GetTaskDataMetadata,
        bodyDigest: taskDataMetadataBodyDigest(p.objectRef),
        objectKind: p.objectRef.objectKind,
        sessionId: p.objectRef.sessionId,
      });
    const send = (signed: SignedTaskDataAuth) =>
      this.client.getTaskDataMetadata(
        create(GetTaskDataMetadataRequestSchema, { objectRef: toProtoObjectRef(p.objectRef), requestAuth: signed.requestAuth }),
      );
    const res = await sendSigned(auth, sign, send, true);
    return res.metadata;
  }

  /**
   * Streams the task data body. The response is a frame oneof: one
   * FetchTaskDataHeaderV1 first (echoing the actual returned range and media type), then
   * some number of FetchTaskDataChunkV1 frames, until eof.
   *
   * An unset range means read the whole object. nexus refuses a whole-object read of an
   * object larger than its max range, so callers fetching output should use
   * `TrueOpenClient.fetchTaskOutput`, which splits the object into ranges.
   *
   * Callers are responsible for validating the content after fetching (this
   * means re-chunking by chunk_lengths and computing the MMR root, no longer a whole-object
   * sha256) -- this method only fetches the bytes.
   */
  async fetchTaskData(p: {
    objectRef: TaskDataObjectRef;
    builderAddress: string;
    expiresAtHeight: bigint;
    range?: ByteRange;
  }): Promise<Uint8Array> {
    return (await this.fetchTaskDataRange(p)).bytes;
  }

  /**
   * Same as fetchTaskData, but also returns the header, and checks that the bytes are the
   * ones asked for:
   *  - the header's `served_range` equals the requested range (or the whole object when no
   *    range was requested) and lies inside `total_size_bytes`;
   *  - every chunk's absolute `offset` continues exactly where the previous one ended;
   *  - the bytes received add up to exactly `served_range.length`, never more.
   * A peer that answers with a different slice would otherwise be spliced into the wrong
   * place and only caught much later by the MMR root, with a far less useful error.
   */
  async fetchTaskDataRange(p: {
    objectRef: TaskDataObjectRef;
    builderAddress: string;
    expiresAtHeight: bigint;
    range?: ByteRange;
  }): Promise<{ bytes: Uint8Array; totalSizeBytes: bigint; servedRange: ByteRange; mediaType: string }> {
    const auth = this.requireAuth('FetchTaskData');
    const sign = (): Promise<SignedTaskDataAuth> =>
      this.signTaskDataRequest(auth, {
        builderAddress: p.builderAddress,
        expiresAtHeight: p.expiresAtHeight,
        rpcMethod: TASK_DATA_RPC_METHOD.FetchTaskData,
        bodyDigest: taskDataFetchBodyDigest(p.objectRef, p.range),
        objectKind: p.objectRef.objectKind,
        sessionId: p.objectRef.sessionId,
      });
    const open = (signed: SignedTaskDataAuth) =>
      this.client.fetchTaskData(
        create(FetchTaskDataRequestSchema, {
          objectRef: toProtoObjectRef(p.objectRef),
          ...(p.range !== undefined
            ? { range: create(ByteRangeV1Schema, { offset: p.range.offset, length: p.range.length }) }
            : {}),
          requestAuth: signed.requestAuth,
        }),
      );
    // A range retry (TrueOpenClient.fetchTaskOutput) must not repeat a registered-key request the
    // Builder reported expired: that answer is final for it (marked not retriable).
    const stream = openSignedStream(auth, sign, open, true);

    // The peer answered with bytes other than the ones asked for: do not trust it again.
    const bad = (message: string): TrueOpenError =>
      new TrueOpenError('NEXUS_INGRESS', 'NEXUS_FETCH_TASK_DATA_RANGE_INVALID', message, { switchSource: true, category: 'data-corrupt' });
    const chunks: Uint8Array[] = [];
    let header: { totalSizeBytes: bigint; servedRange: ByteRange; mediaType: string } | undefined;
    let next = 0n; // absolute offset the next chunk must start at
    let received = 0n;
    let sawEof = false;
    for await (const msg of stream) {
      const frame = msg.frame;
      if (frame.case === 'header') {
        if (header !== undefined) throw bad('FetchTaskData sent a second header');
        const h = frame.value;
        const served = h.servedRange;
        if (served === undefined) throw bad('FetchTaskData header carries no served_range');
        const want = p.range ?? { offset: 0n, length: h.totalSizeBytes };
        if (served.offset !== want.offset || served.length !== want.length) {
          throw bad(
            `FetchTaskData served [${served.offset}, +${served.length}) but [${want.offset}, +${want.length}) was requested`,
          );
        }
        if (served.offset + served.length > h.totalSizeBytes) {
          throw bad(`served range [${served.offset}, +${served.length}) exceeds total_size_bytes ${h.totalSizeBytes}`);
        }
        header = {
          totalSizeBytes: h.totalSizeBytes,
          servedRange: { offset: served.offset, length: served.length },
          mediaType: h.mediaType,
        };
        next = served.offset;
        continue;
      }
      if (frame.case !== 'chunk') continue;
      // The contract requires the header to arrive before any chunk; if the order is
      // reversed, the peer is violating the contract, so don't silently accept it.
      if (header === undefined) {
        throw new TrueOpenError(
          'NEXUS_INGRESS',
          'NEXUS_FETCH_TASK_DATA_NO_HEADER',
          'FetchTaskData sent a chunk before its header',
        );
      }
      if (sawEof) throw bad('FetchTaskData sent a chunk after eof');
      const c = frame.value;
      if (c.offset !== next) throw bad(`chunk offset ${c.offset}, expected ${next}`);
      const len = BigInt(c.data.length);
      if (received + len > header.servedRange.length) {
        throw bad(`FetchTaskData sent more than the served length ${header.servedRange.length}`);
      }
      if (c.data.length > 0) chunks.push(c.data);
      received += len;
      next += len;
      if (c.eof) sawEof = true;
    }
    if (header === undefined) {
      throw new TrueOpenError(
        'NEXUS_INGRESS',
        'NEXUS_FETCH_TASK_DATA_EMPTY',
        'FetchTaskData stream ended without a header frame',
      );
    }
    if (received !== header.servedRange.length) {
      throw new TrueOpenError(
        'NEXUS_INGRESS',
        'NEXUS_FETCH_TASK_DATA_SHORT',
        `FetchTaskData ended after ${received} of ${header.servedRange.length} bytes`,
        { retriable: true },
      );
    }

    const out = new Uint8Array(Number(received));
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.length;
    }
    return { bytes: out, ...header };
  }

  /**
   * Assembles and signs the USER branch of TaskDataRequestAuthV1.
   *
   * The contract is explicit that "signature length is not sniffed, and the caller's public
   * key is not trusted": requester_kind alone determines the verification path, and USER
   * always means EIP-712 plus a 65-byte signature, with service_authorization_nonce fixed
   * at 0. The signature is checked to recover to requester_address before it is sent.
   *
   * For an OUTPUT object, the object's session's registered key signs when one is loaded and not
   * past its expiry height (zero grant hash, no grant, recovering to the key's address); else a
   * granted session key; else the wallet. `keySession` is set when the registered key signed.
   */
  private async signTaskDataRequest(
    auth: IngressAuth,
    p: {
      builderAddress: string;
      expiresAtHeight: bigint;
      rpcMethod: string;
      bodyDigest: Uint8Array;
      objectKind: number;
      /** The object ref's session: picks its registered key. */
      sessionId: string;
    },
  ): Promise<SignedTaskDataAuth> {
    const fields = {
      schemaVersion: TASK_DATA_AUTH_SCHEMA_VERSION,
      chainId: auth.chainId,
      builderOperatorAddress: p.builderAddress,
      rpcMethod: p.rpcMethod,
      bodyDigest: p.bodyDigest,
      requesterKind: TASK_DATA_REQUESTER_KIND.USER,
      requesterAddress: auth.userAddress,
      serviceAuthorizationNonce: 0n,
      requestNonce: nonce32(auth),
      expiryHeight: p.expiresAtHeight,
    };
    // A session key may read only an OUTPUT object; everything else is wallet-signed.
    const sessionAllowed = SESSION_TASK_DATA_METHODS.includes(p.rpcMethod) && p.objectKind === TASK_DATA_OBJECT_KIND.OUTPUT;
    const registered = sessionAllowed ? await auth.registeredKeys?.forRequest(p.sessionId) : undefined;
    const session =
      registered === undefined && auth.session !== undefined && sessionAllowed ? await auth.session.current() : undefined;
    if (session !== undefined && session.grant.user !== auth.userAddress) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_REQUEST_MALFORMED',
        `the session grant is for ${session.grant.user}, not ${auth.userAddress}`,
      );
    }
    const signatureChainId = auth.signatureChainId;
    const data = taskDataRequestTypedData(fields, signatureChainId, session?.grantHash);
    const signature =
      registered !== undefined
        ? await signTypedDataAs(registered.signer, data, registered.address)
        : session === undefined
          ? await signTypedDataAs(auth.wallet, data, canonicalAccountAddressBytes('requester_address', auth.userAddress))
          : await signTypedDataAs(session.key, data, session.grant.sessionKey);
    const requestAuth = create(TaskDataRequestAuthV1Schema, {
      schemaVersion: fields.schemaVersion,
      chainId: fields.chainId,
      builderOperatorAddress: fields.builderOperatorAddress,
      rpcMethod: fields.rpcMethod,
      bodyDigest: bodyDigestHex(fields.bodyDigest),
      requesterKind: TASK_DATA_REQUESTER_KIND.USER,
      requesterAddress: fields.requesterAddress,
      serviceAuthorizationNonce: fields.serviceAuthorizationNonce,
      requestNonce: fields.requestNonce,
      expiryHeight: fields.expiryHeight,
      signatureChainId,
      signature,
      ...(session !== undefined ? { sessionGrant: sessionGrantMessage(session.grant) } : {}),
    });
    return session !== undefined
      ? { requestAuth, grant: session.grant }
      : registered !== undefined
        ? { requestAuth, keySession: registered.sessionId }
        : { requestAuth };
  }

  private requireAuth(method: string): IngressAuth {
    if (!this.auth) {
      throw new TrueOpenError('SDK_AUTH', 'SDK_AUTH_NO_SIGNER', `${method} requires IngressClient auth context`);
    }
    return this.auth;
  }

  /** Confirms plaintext output has been durably saved (idempotent; only the original order placer). */
  async ackOutput(p: { sessionId: string; taskId: string; lastSeq: bigint }): Promise<AckOutputResponse> {
    const bd = ackOutputBodyDigest(p.sessionId, p.taskId, p.lastSeq);
    return this.signedCall('AckOutput', p.sessionId, p.taskId, bd, (env) =>
      this.client.ackOutput(
        create(AckOutputRequestSchema, {
          sessionId: p.sessionId,
          taskId: p.taskId,
          lastSeq: p.lastSeq,
          requestEnvelope: envelopeMessage(env),
        }),
      ),
    );
  }


  /**
   * Signs and sends a unary request (see sendSigned): a granted request the Builder reports
   * expired is renewed and sent once more; a key-signed one refused inside the key-change window
   * is re-signed and re-sent; a grant-expired answer to a request without a grant is final.
   */
  private async signedCall<T>(
    method: string,
    sessionId: string,
    taskId: string,
    bodyDigest: Uint8Array,
    send: (env: SignedSdkRequestEnvelope) => Promise<T>,
  ): Promise<T> {
    return sendSigned(this.requireAuth(method), () => this.signEnvelope(method, sessionId, taskId, bodyDigest), send, false);
  }

  /** Same as signedCall for a server stream: retried only when the stream failed before its first message. */
  private signedStream<T>(
    method: string,
    sessionId: string,
    taskId: string,
    bodyDigest: Uint8Array,
    open: (env: SignedSdkRequestEnvelope) => AsyncIterable<T>,
  ): AsyncGenerator<T> {
    return openSignedStream(this.requireAuth(method), () => this.signEnvelope(method, sessionId, taskId, bodyDigest), open, false);
  }

  /**
   * Signs an SDK request envelope. `grant` is set when a granted session key signed it,
   * `keySession` when the session's registered key did.
   */
  private async signEnvelope(
    method: string,
    sessionId: string,
    taskId: string,
    bodyDigest: Uint8Array,
  ): Promise<SignedSdkRequestEnvelope & SignedWith> {
    const a = this.requireAuth(method);
    const expiry = a.expiry();
    // Only OpenTask may use a chain-height expiry; everything else is Unix milliseconds.
    if (expiry < HEIGHT_EXPIRY_THRESHOLD) {
      throw new TrueOpenError(
        'SDK_LOCAL',
        'SDK_LOCAL_EXPIRY_NOT_TIME',
        `${method} expiry must be Unix milliseconds (>= ${HEIGHT_EXPIRY_THRESHOLD}), got ${expiry}`,
      );
    }
    // The session's registered key, when loaded, takes precedence over a grant.
    const allowed = SESSION_SDK_METHODS.includes(method);
    const registered: RegisteredSessionKey | undefined = allowed ? await a.registeredKeys?.forRequest(sessionId) : undefined;
    const session = registered === undefined && a.session !== undefined && allowed ? await a.session.current() : undefined;
    const env = await signSdkRequestEnvelope(
      { chainId: a.chainId, method, sessionId, taskId, requestNonce: nonce32(a), expiryHeightOrTime: expiry, bodyDigest },
      {
        signerAddress: a.userAddress,
        signer: a.wallet,
        signatureChainId: a.signatureChainId,
        chainId: a.chainId,
        ...(registered !== undefined ? { registeredKey: registered } : {}),
        ...(session !== undefined ? { session } : {}),
      },
    );
    return env.sessionGrant !== undefined
      ? { ...env, grant: env.sessionGrant }
      : registered !== undefined
        ? { ...env, keySession: registered.sessionId }
        : env;
  }
}

/**
 * A Hash32 string read back from a nexus response: empty when the peer left it unset,
 * otherwise it must be the same `0x` + 64 lowercase hex spelling the SDK sends.
 */
function responseHash32(field: string, value: string): string {
  if (value !== '' && !isHash32Text(value)) {
    throw new TrueOpenError(
      'NEXUS_INGRESS',
      'NEXUS_RESPONSE_MALFORMED',
      `${field} must be 0x followed by 64 lowercase hex characters, got ${JSON.stringify(value)}`,
    );
  }
  return value;
}

/** SDKRequestEnvelopeV2 on the wire. signer_pubkey (deprecated, ignored) is never sent. */
export function envelopeMessage(e: SignedSdkRequestEnvelope) {
  return create(SDKRequestEnvelopeV2Schema, {
    requestDomain: e.requestDomain,
    chainId: e.chainId,
    method: e.method,
    endpoint: e.endpoint,
    sessionId: e.sessionId,
    taskId: e.taskId,
    requestNonce: e.requestNonce,
    expiryHeightOrTime: e.expiryHeightOrTime,
    bodyDigest: e.bodyDigest,
    signatureChainId: e.signatureChainId,
    signerAddress: e.signerAddress,
    signature: e.signature,
    ...(e.sessionGrant !== undefined ? { sessionGrant: sessionGrantMessage(e.sessionGrant) } : {}),
  });
}

/** Who signed a request: a granted session key (`grant`), or the session's registered key (`keySession`). */
export interface SignedWith {
  readonly grant?: SignedSessionGrant;
  /** The session whose registered key signed the request. */
  readonly keySession?: string;
}

/** A signed TaskDataRequestAuthV1, and who signed it. */
interface SignedTaskDataAuth extends SignedWith {
  readonly requestAuth: TaskDataRequestAuthV1;
}

/**
 * What to do after a signed request failed with `e`: renew the grant and re-send (a granted
 * request reported expired, once), re-sign and re-send after about a block (a key-signed request
 * refused inside the key-change window, see RegisteredSessionKeys.retryAfterKeyChange), or stop.
 */
async function retryDecision(
  auth: IngressAuth,
  signed: SignedWith,
  e: unknown,
  renewed: boolean,
  keyRetries: number,
): Promise<'renew' | 'key' | 'final'> {
  if (signed.grant !== undefined && !renewed && isSessionGrantExpired(e)) return 'renew';
  if (signed.keySession !== undefined && (await auth.registeredKeys?.retryAfterKeyChange(signed.keySession, e, keyRetries)) === true) {
    return 'key';
  }
  return 'final';
}

/**
 * Signs and sends a unary request, re-signing and re-sending it as retryDecision says; the final
 * error goes through finalSignedError.
 */
export async function sendSigned<A extends SignedWith, T>(
  auth: IngressAuth,
  sign: () => Promise<A>,
  send: (signed: A) => Promise<T>,
  taskData: boolean,
): Promise<T> {
  let signed = await sign();
  let renewed = false;
  let keyRetries = 0;
  for (;;) {
    try {
      return await send(signed);
    } catch (e) {
      const next = await retryDecision(auth, signed, e, renewed, keyRetries);
      if (next === 'final') throw finalSignedError(e, signed, taskData);
      if (next === 'renew') {
        renewed = true;
        auth.session?.expired(signed.grant!);
      } else {
        keyRetries += 1;
      }
      signed = await sign();
    }
  }
}

/**
 * Opens a server stream, re-signing and re-opening it as retryDecision says, but only when it
 * failed before its first message; the final error goes through finalSignedError.
 */
async function* openSignedStream<A extends SignedWith, T>(
  auth: IngressAuth,
  sign: () => Promise<A>,
  open: (signed: A) => AsyncIterable<T>,
  taskData: boolean,
): AsyncGenerator<T> {
  let signed = await sign();
  let renewed = false;
  let keyRetries = 0;
  for (;;) {
    let received = false;
    try {
      for await (const msg of open(signed)) {
        received = true;
        yield msg;
      }
      return;
    } catch (e) {
      const next = received ? 'final' : await retryDecision(auth, signed, e, renewed, keyRetries);
      if (next === 'final') throw finalSignedError(e, signed, taskData);
      if (next === 'renew') {
        renewed = true;
        auth.session?.expired(signed.grant!);
      } else {
        keyRetries += 1;
      }
      signed = await sign();
    }
  }
}

/**
 * The error a signed request finally fails with:
 *  - a grant-expired answer to a request that carried no grant (a registered key signed it) is
 *    marked not retriable: no grant can be renewed, and re-signing with the same key gets the same
 *    answer;
 *  - DATA_ACCESS_INVALID_SIGNATURE for a key-signed Task Data request is marked `switchSource`: a
 *    Builder without the local Task gives that answer, and the Builder that holds it may accept.
 * Anything else is returned as is.
 */
export function finalSignedError(e: unknown, signed: SignedWith, taskData: boolean): unknown {
  if (!(e instanceof TrueOpenError)) return e;
  if (signed.grant === undefined && isSessionGrantExpired(e) && e.retriable) return withFlags(e, { retriable: false });
  if (taskData && signed.keySession !== undefined && e.code === 'DATA_ACCESS_INVALID_SIGNATURE' && !e.switchSource) {
    return withFlags(e, { switchSource: true });
  }
  return e;
}

function withFlags(t: TrueOpenError, flags: { readonly retriable?: boolean; readonly switchSource?: boolean }): TrueOpenError {
  return new TrueOpenError(t.family, t.code, t.message, {
    retriable: flags.retriable ?? t.retriable,
    switchSource: flags.switchSource ?? t.switchSource,
    ...(t.category !== undefined ? { category: t.category } : {}),
    ...(t.details !== undefined ? { details: t.details } : {}),
    ...(t.userAction !== undefined ? { userAction: t.userAction } : {}),
    cause: t,
  });
}

/** The only value currently accepted for TaskDataRequestAuthV1.schema_version. */
const TASK_DATA_AUTH_SCHEMA_VERSION = 1;

/** TaskDataObjectRefV1: the SDK view uses Hash32 text (`0x` + 64 lowercase hex), and the proto also uses string. */
function toProtoObjectRef(ref: TaskDataObjectRef): ReturnType<typeof create<typeof TaskDataObjectRefV1Schema>> {
  return create(TaskDataObjectRefV1Schema, {
    taskHash: ref.taskHash,
    sessionId: ref.sessionId,
    taskId: ref.taskId,
    objectKind: ref.objectKind,
    contentHash: ref.contentHash,
    evidenceProducerKind: ref.evidenceProducerKind ?? EVIDENCE_PRODUCER_KIND.UNSPECIFIED,
    verifyRound: ref.verifyRound ?? 0,
    ...(ref.producerOperator !== undefined ? { producerOperator: ref.producerOperator } : {}),
    // Sent and signed as the same value: the body digest binds evidence_kind.
    evidenceKind: ref.evidenceKind ?? 0,
  });
}

/**
 * Wraps every method of the generated client so a Connect error surfaces as a typed
 * TrueOpenError (see classifyNexusError): unary and client-streaming calls reject with it, and
 * server streams throw it from `next()`.
 */
function classifyingClient<T extends object>(client: T): T {
  return new Proxy(client, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver) as unknown;
      if (typeof value !== 'function') return value;
      return (...args: unknown[]): unknown => {
        let out: unknown;
        try {
          out = (value as (...a: unknown[]) => unknown).apply(target, args);
        } catch (e) {
          throw classifyNexusError(e);
        }
        if (out instanceof Promise) return out.catch((e: unknown) => { throw classifyNexusError(e); });
        if (out !== null && typeof out === 'object' && Symbol.asyncIterator in out) {
          return classifyingIterable(out as AsyncIterable<unknown>);
        }
        return out;
      };
    },
  });
}

async function* classifyingIterable<T>(source: AsyncIterable<T>): AsyncGenerator<T> {
  try {
    yield* source;
  } catch (e) {
    throw classifyNexusError(e);
  }
}

function requireResumeTicket(cursor: bigint | undefined, ticket: Uint8Array | undefined): void {
  if (cursor !== undefined && ticket?.length !== 32) {
    throw new TrueOpenError('SDK_LOCAL', 'OUTPUT_STREAM_RESUME_TICKET_REQUIRED', 'resume_after_seq requires the same attempt\'s raw32 dispatch_ticket_hash');
  }
}
