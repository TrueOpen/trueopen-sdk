# trueopen-sdk API Reference

The symbol-by-symbol reference for the SDK's public surface. The
[README](../README.md) explains the *why* (concepts, capability boundaries, quick start);
this page documents the *what* (signatures, semantics, error codes). It tracks `main`.

## Package entry points

| Entry | Runtime | Contents |
|---|---|---|
| `trueopen-sdk` | browser / Node / Deno | Everything except the Node-only downloader |
| `trueopen-sdk/node` | Node only | `createNodeManifestSource`, `createNodeManifestFetcher`, `shieldRelayTransport`, `shieldRelayTransportOptions` |

The `./node` entry exists so browser bundles never pull in `node:https`, `node:dns`,
`node:zlib` or `node:http2`.

---

## 1. `TrueOpenClient` — the facade

`TrueOpenClient` is the single object a caller needs for the end-to-end flow. Everything
else on this page is a building block it composes, or a reader/writer you inject into it.

### 1.1 Construction

```ts
new TrueOpenClient(cfg: TrueOpenClientConfig)
```

| Field | Type | Notes |
|---|---|---|
| `chainId` | `string` | Cosmos chain id (e.g. `"trueopen-testnet-1"`). Signed into every order. |
| `userAddress` | `string` | The user's account (order user + signer of every request). Canonical bech32, or a `0x` EVM address which is converted. |
| `wallet` | `TypedDataSigner` | Signs the order, the OpenTask request envelope, and every other Builder request, all as EIP-712 typed data (65-byte R‖S‖V, each recovered and checked against `userAddress` before sending). Use `privateKeyTypedDataSigner` (CLI/servers), `eip1193TypedDataSigner` (browser wallets) or `keplrTypedDataSigner` (Keplr). |
| `chain` | `ChainClient` | Chain read+write (use `connectTrueOpenChainClient`, or `connectTrueOpenWeb3ChainClient` for a browser wallet). |
| `ingressTransport` | `Transport` | Connect transport for nexus `IngressAPI`. |
| `signatureChainId` | `bigint \| number \| string` | The signer-chosen EIP-712 domain chainId (the wallet's active network). Defaults to `1` (Ethereum mainnet) for session keys and servers. |
| `feeDenom` | `string` | Optional override; checked against the chain `business_denom` (§3). |
| `hub` | `FacadeHubReader` | Needed by `openTask` (builder set, order context, pricing). |
| `taskReader` | `OutputTaskReader` | Needed to derive output trust anchors (§10). |
| `sessionKeyRequestExpiryMarginBlocks` | `number` | Blocks of margin before a registered key's expiry for requests (default 3): the key signs a session's requests only while `latest + margin <= expiry`, then they fall back to the grant or the wallet. Orders are unaffected. A non-negative integer, else `SDK_LOCAL_SESSION_KEY_CONFIG_INVALID`. |
| `sessionKeyChangeRetryMs` | `number` | Delay before a key-signed request or OpenTask refused inside the key-change window is re-signed and re-sent (default `DEFAULT_KEY_CHANGE_RETRY_DELAY_MS`, 1000, about a block; §6.1). Finite and `>= 0`, else `SDK_LOCAL_SESSION_KEY_CONFIG_INVALID`. |
| `orderReplacementRetryMs` | `number` | Delay before a retry (`waitForAdmission`'s `retry`) is re-sent to a Builder answering `NEXUS_INGRESS_ORDER_REPLACEMENT_UNSUPPORTED` (default `DEFAULT_ORDER_REPLACEMENT_RETRY_MS`, 1000), at most `ORDER_REPLACEMENT_RETRY_ATTEMPTS` (3) times. Finite and `>= 0`, else `SDK_LOCAL_CONFIG_INVALID`. |
| `sessionKeyAnchorWaitMs` / `sessionKeyAnchorPollMs` | `number` | How long `openTask` waits for an anchor at or after a registered key's `set_height` (default `DEFAULT_SESSION_KEY_ANCHOR_WAIT_MS`, 15000; 0 disables; finite and `>= 0`) and the poll interval (default 1000; finite and `> 0`). Anything else throws `SDK_LOCAL_SESSION_KEY_CONFIG_INVALID` from the constructor. |
| `session` | `{ maxGrantBlocks, grantBlocks?, renewBeforeBlocks? }` | Opt-in session grants: the wallet signs one `SessionGrant` for an in-memory session key, which then signs SubscribeOutput / AckOutput / GetTaskEvents / PrepareChallenge / OUTPUT task-data requests. For OpenTask the grant key signs the request envelope; the order itself is signed by the wallet, or by a registered key (§6.1). The key is never persisted. |
| `nonce` | `() => Uint8Array` | Request nonce (exactly 32 bytes). Defaults to the platform secure RNG. |
| `expiry` | `() => bigint` | Request expiry (Unix ms). Defaults to now + `requestTtlMs`. |
| `requestTtlMs` | `number` | Non-OpenTask request expiry (default 5 min). |
| `requestTtlBlocks` | `number` | OpenTask expiry window in blocks (default 10). |
| `taskDataExpiryBlocks` | `number` | Task-data request (metadata/fetch) expiry window in blocks (default 10). |
| `fetchDescriptor` | `DescriptorDocFetch` | For builder descriptor hash verification. |
| `ingressTransportFactory` | `(endpoint, tlsPubkeyHash?) => Transport` | Per-builder transport factory used by `openTask` routing. |
| `openTaskStore` | `OpenTaskStore` | Where `openTask` records each order it sends, by idempotency key, before the first byte goes out (§1.3, *Retries and idempotency*). Default `memoryOpenTaskStore()`, one per client (process lifetime). A failed write aborts the send (`SDK_LOCAL_OPEN_TASK_STORE_FAILED`, nothing sent). |
| `features` | `ClientFeature[]` | The features the client will be used for (`CLIENT_FEATURES`: `order`, `admission`, `output`, `builder-routing`, `pre-record-stream`, `session-key`, `settlement`, `manifest`, `imgvid`, `tx-resume`). The constructor refuses a configuration that cannot serve one (`SDK_LOCAL_CONFIG_INCOMPLETE`), naming every missing reader method or option (`config.hub.getCurrentServiceKey`, `config.manifestSource`, ...), instead of the feature failing with an `*_UNCONFIGURED` error when it runs. `client.missingConfigFor(feature)` and the pure `missingClientConfig(cfg, feature)` report the same list. |
| `chainReadCache` | `boolean \| { ttlMs? }` | Opt-in, off by default. Reuses the order's slow-changing chain reads (business denom, profile pricing, timeout bucket, generation limits, BuilderSet, Builder descriptors) for at most `ttlMs` (default and maximum `MAX_CHAIN_READ_CACHE_TTL_MS`, 60000). A `ttlMs` outside `(0, 60000]` throws `SDK_LOCAL_CONFIG_INVALID`. See §1.3a. |

### 1.2 Sessions

```ts
createSession(opts?: string | CreateSessionOptions): Promise<SessionHandle>
// CreateSessionOptions: { label?, initialBuilder, initialDeposit?, sessionKey?: RegisterSessionKeyOptions }
resumeCreateSession(txHash: string, label?: string): Promise<SessionHandle | undefined>
getSession(sessionId: string): Promise<SessionHandle>
depositSession({ sessionId, amount }): Promise<DepositSessionResult>
withdrawSession({ sessionId, amount } | { sessionId, close: true }): Promise<WithdrawSessionResult>
closeSession(sessionId: string): Promise<WithdrawSessionResult>
nextOrderSequence(sessionId: string): Promise<bigint>
cancelOrder(sessionId: string, orderSequence: bigint): Promise<CancelOrderResult>
```

- `createSession` writes `MsgCreateSession` on chain. A string is the label. `initialBuilder` (the
  Builder address, `trueopen1...`) is required by the chain
  (`SDK_LOCAL_SESSION_INITIAL_BUILDER_REQUIRED` when encoded without it): the Session is bound to
  it and every order goes to it. `initialDeposit` (atomic units, default `"0"`) prefunds the
  Session. `sessionKey` registers a key in the same Msg (§6.1). `SessionHandle` wraps `sessionId`
  plus the signer so later orders in the same session reuse it.
- A broadcast whose inclusion was not observed in time fails with `CHAIN_TX_INCLUSION_UNKNOWN`
  (`details.txHash`); the transaction may still land. `resumeCreateSession(txHash)` settles it
  with one lookup of that hash, never by signing again: the handle once the chain included it,
  `undefined` while it has not (ask again later), `CHAIN_TX_FAILED` when it landed and was
  rejected. Calling `createSession` again instead would fund a second session if the first
  lands. A session key requested in that call is not restored; register one with
  `updateSessionKey`. `resumeCreateIsolatedSession(txHash, ownerKey)` is the same for §6.2.
- `depositSession` adds funds (wallet-signed `MsgDepositSession`); `withdrawSession` /
  `closeSession` register a delayed withdrawal or CLOSE (`MsgWithdrawSession`): read
  `effectiveHeight` on the result. A chain adapter without them throws
  `SDK_LOCAL_SESSION_FUNDING_UNSUPPORTED`.
- `nextOrderSequence` reads `StreamState.next_expected_sequence` — the sole source of
  truth. A locally incremented counter never self-heals after a rejected order.
- `cancelOrder` is authorized by the account signature alone.
- Registered session keys (ADR-0037) have their own methods: §6.1.

### 1.3 Orders

```ts
async openTask(params: OpenTaskParams): Promise<OpenTaskResult>
```

`OpenTaskParams`:

| Field | Notes |
|---|---|
| `sessionId` | Required. |
| `order` | `TaskOrderIntent` (user intent including `payload`). `userAddress`/`sessionId`/`orderSequence` are filled in by the client. |
| `idempotencyKey` | Required; names one order. The first send records the order under it (`config.openTaskStore`); a retry under the same key resends that exact order or returns it once the chain recorded it, and never places another one (see *Retries and idempotency* below). Another payload, session or `orderSequence` under a used key → `SDK_LOCAL_IDEMPOTENCY_KEY_REUSED`. A deliberately new order, including `retryParams`, needs a new key. |
| `orderSequence?` | Defaults to `nextOrderSequence` (on a retry under a recorded key, the recorded sequence). Pass explicitly only for RBF. |
| `context?` | Defaults to a fresh context anchored at the latest height (§3.2). Passed contexts are used as is. |
| `expiryHeight?` | Block height (default `latestHeight + requestTtlBlocks`). With a passed `context` and no `expiryHeight`, the head is a latest height read at most about a block (1 s) ago, else a fresh read. |
| `inputMediaType?` / `chunkSizeBytes?` | OpenTask transport tuning. |
| `pricing?` | Defaults to `hub.getProfile(...).pricing`; pass to skip the read. |
| `orderSigner?` | `'auto'` (default): a loaded registered key signs the order, after its prechecks, else the wallet. `'wallet'`: the wallet signs even with a key loaded; no key prechecks run and the envelope is signed as without a key (grant when `session` is configured, else the wallet). Anything else is `SDK_LOCAL_ORDER_SIGNER_INVALID`. |
| `orderWindow?` | `OrderWindowOffsets` `{ earliestSubmitBlocks, orderExpireBlocks }` (bigint, may be negative): when set, `order.earliestSubmitHeight` / `orderExpireHeight` are ignored and become `context.latestHeight + offset` (at least 1). `retryParams` sets it. Not two bigints: `SDK_LOCAL_ORDER_WINDOW_INVALID`. |

An order whose `orderExpireHeight` is below the context's latest height is refused before
signing (`SDK_LOCAL_ORDER_EXPIRED`, `details.{orderExpireHeight, latestHeight}`): the Builder
would answer `NEXUS_INGRESS_ORDER_EXPIRED`.

Re-sends to one Builder, each with the request envelope re-signed under a fresh nonce (the
Builder consumed the previous one; the signed order is unchanged), happen inside the submission:
a key-signed OpenTask refused inside the key-change window (§6.1), and a retry (params from
`retryParams`) refused with `NEXUS_INGRESS_ORDER_REPLACEMENT_UNSUPPORTED` by a Builder still
tracking the rejected version (it abandons it on its next reconcile), after
`orderReplacementRetryMs`, at most `ORDER_REPLACEMENT_RETRY_ATTEMPTS` times. A wallet-signed
envelope prompts the wallet on each re-send. `openTask` returns once the Builder settled. A
`SDK_AUTH_SESSION_GRANT_EXPIRED` answer to an envelope without a grant is `retriable: false`.

`openTask` resolves the fee denom, pricing, order sequence and context concurrently (fails
closed with `SDK_LOCAL_PRICING_UNAVAILABLE` / `SDK_LOCAL_FEE_DENOM_MISMATCH` if unavailable),
builds the frozen `TaskOrderV3`, derives `task_id`, then signs the order while it resolves the
endpoint of the Session's bound Builder (`StreamStateView.boundBuilder`) from the BuilderSet
snapshot and prewarms a connection to it through `config.ingressPrewarm`. It sends the order to
that Builder only (`openTaskWithRecovery` may send to its recovery destination instead) and
returns the result. A CLOSED Session or one with a pending CLOSE is refused
(`SDK_LOCAL_SESSION_CLOSING`), as is one without a bound Builder
(`SDK_LOCAL_SESSION_BINDING_MISSING`).

A Builder that cannot dispatch the order's sequence before a known height says so in the typed
OpenTask error detail, `details.dispatchAvailableHeight` (OpenTaskResponse
`dispatch_available_height`): `NEXUS_INGRESS_DISPATCH_NOT_READY` (the order's VRF epoch is not
dispatchable yet), and `NEXUS_INGRESS_NO_CAPACITY` refusing a retry of a failed sequence whose
earlier attempts used up the draw of its VRF epoch (within one epoch a retry continues their
cursor and skip count, so it would fail at once; the height is the next epoch's first height).
`openTask` reports the refusal in `TASK_BUILDER_ALL_ENDPOINTS_FAILED.results[0].error`.

```ts
function dispatchRetryHeight(error: unknown): bigint | undefined
```

Returns that height for either code (reading through a one-Builder
`TASK_BUILDER_ALL_ENDPOINTS_FAILED`), else `undefined` (a `NO_CAPACITY` without it: move to
another Builder). Wait until the latest height reaches it and call `openTask` again with the
same `orderSequence`: the order is re-signed with `earliest_submit_height` at the latest height
and keeps its lifetime, so it falls in the new epoch and its `order_expire_height` covers the
retry height. `openTaskWithRecovery` routes `NO_CAPACITY` to the next Builder as before, but does
not try a Builder again before the height it named; when no other Builder is left it waits for
the earliest named height (within `maxPolls`, stopping when the sequence is recorded, the Session
closes or the signal aborts) and re-signs for that Builder.

The client remembers that height per session, sequence and Builder. Before it, `openTask` for the
same sequence to the same Builder -- a re-signed order under a new key, or the exact resend under
the recorded key -- is refused locally with `SDK_LOCAL_DISPATCH_RETRY_TOO_EARLY` (retriable;
`details` `{ dispatchAvailableHeight, latestHeight, orderSequence, builderAddress }`) and nothing
is sent: within the epoch the Builder would refuse it again. From the height, or after a success,
the entry is dropped. Another Builder is not affected, so recovery still moves on at once.

#### Retries and idempotency

Before the first byte of an order is sent, `openTask` records it under `idempotencyKey` in
`config.openTaskStore` as a `SentOrderRecord`; a write failure aborts the send. A later
`openTask` with the same key never places a new order:

1. Another session, another `orderSequence` (when given), other payload bytes (sha256 or size)
   or another `userAddress` → `SDK_LOCAL_IDEMPOTENCY_KEY_REUSED` (category `conflict`), nothing
   sent.
2. The session is read. If `next_expected_sequence` is past the recorded sequence, the task is
   read through `config.taskReader`: with the recorded `task_hash`, the recorded order's result is
   returned **without sending anything** -- `accepted: true`, `status:
   OpenTaskStatusV1.RECORDED` (4, what `openTaskWithRecovery` returns for a recorded sequence),
   `boundBuilder` = the Session's bound Builder, `builders` / `unresolvedBuilders` empty,
   `endpointsTried: 0`, and the order fields (`taskId`, `taskHash`, `context`, `orderSequence`,
   heights, `maxFee`, `feeDenom`, `orderSignedBy`, `retryParams`) from the record. Another
   `task_hash`, or no task (a `MsgCancelOrder`) → `SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED`
   (`conflict`, `details.{orderSequence, taskHash}` with `taskHash` the chain's). Without a
   `taskReader` → `SDK_LOCAL_TRUST_ANCHORS_UNCONFIGURED`.
3. Latest height past the recorded `order_expire_height` → `SDK_LOCAL_ORDER_EXPIRED`
   (`details.{orderExpireHeight, latestHeight, orderSequence, taskHash}`, `userAction`: send the
   first result's `retryParams`; a re-signed order has a new `task_hash`, so it needs a new key).
4. Otherwise the recorded SignedOrderV2 bytes are **resent unchanged** (same `task_hash`) with a
   freshly signed request envelope (new nonce, expiry = current head + `requestTtlBlocks`, signed
   by the client's current signer as for a first send) to the Session's current bound Builder,
   through the same routing, re-send and error handling as a first send. The result has the
   first attempt's `taskId`, `taskHash`, `orderSequence` and `retryParams`. `context`,
   `expiryHeight`, `orderWindow` and the order fields other than the payload are not used again.

`openTaskWithRecovery` re-signs on purpose (DISPATCH_NOT_READY, a stale BuilderSet, a takeover)
under the same key; each version it sends replaces the record, so a later exact retry resends the
latest. With a recorded key it applies rule 1, then rule 2's chain check (recorded → that result),
and otherwise recovers the recorded sequence. The re-send `openTask` makes itself after a
`NEXUS_INGRESS_BUILDER_SET_STALE` refusal with `chainReadCache` also re-signs and replaces the
record.

```ts
interface OpenTaskStore {
  get(key: string): SentOrderRecord | undefined | Promise<SentOrderRecord | undefined>;
  set(key: string, record: SentOrderRecord): void | Promise<void>;
}
function memoryOpenTaskStore(): OpenTaskStore
function checkSentOrderRecord(key: string, value: unknown): SentOrderRecord
const SENT_ORDER_RECORD_VERSION = 1
```

`SentOrderRecord` is plain JSON (bigints as decimal strings, bytes as hex): `version` (1),
`idempotencyKey`, `sessionId`, `userAddress`, `orderSequence`, `taskId`, `taskHash`,
`signedOrderHex` (the SignedOrderV2 bytes exactly as sent), `inputHash`, `inputSizeBytes`,
`inputMediaType`, `earliestSubmitHeight`, `orderExpireHeight`, `maxFee`, `feeDenom`,
`orderSignedBy`, `orderSignerAddress?` (session-key orders), and `context` (the
`TaskOrderChainContext`, `SentOrderContextRecord`). A record read back is checked
(`checkSentOrderRecord`): a malformed one, another version or one stored under another key is
`SDK_LOCAL_OPEN_TASK_RECORD_INVALID`; a failing `get` or `set` is `SDK_LOCAL_OPEN_TASK_STORE_FAILED`
(retriable). The CLI's `order submit` uses a file-backed store, one JSON file per key under
`<--state-dir | TRUEOPEN_STATE_DIR | ~/.trueopen>/opentask`, with the default key
`<session>:<seq>` with `--seq`, else `<session>:<sha256(payload)>` (see docs/cli.md).

```ts
async resolveTaskBuilders({ sessionId, orderSequence?, context? }): Promise<{ taskId, orderSequence, context, endpoints, unresolvedBuilders }>
async prewarmTaskBuilders(endpoints): Promise<void>
```

`resolveTaskBuilders` gives the Builder an order will go to (the Session's bound Builder) before
anything is signed; pass the
returned `context` to `openTask` so it signs against the same anchor and BuilderSet.
`prewarmTaskBuilders` opens connections to them through `config.ingressPrewarm`, concurrently,
and never rejects (no-op without `ingressPrewarm`). Under Node, set
`ingressPrewarm: (uri, hash) => prewarmNexusConnections(uri, hash)` with
`ingressTransportFactory: nexusIngressTransport` (see §10).

`OpenTaskResult` (extends `OpenTaskAck`):

| Field | Notes |
|---|---|
| `taskId` / `taskHash` | Derived identity and content hash. |
| `context` | The on-chain context actually used. |
| `endpointsTried` | Number of builders contacted (1: the bound Builder). |
| `feeDenom` | The denom signed into the order. |
| `builders` | `OpenTaskBuilderResult[]` — `{ address, rank, serviceEndpoint, tlsPubkeyHash, ack?, error? }`. |
| `unresolvedBuilders` | `{ address, error }[]` — builders whose nexus endpoint could not be resolved. |
| `orderSequence` | The sequence signed into the order. |
| `orderSignedBy` | `'wallet' \| 'session-key'`. |
| `orderSignerAddress?` | 20-byte address of the registered key that signed (session-key orders only; never the private key). |
| `maxFee` | The order's `max_fee` (bigint, atomic units). The anchor height is `context.sessionAnchorHeight`. |
| `earliestSubmitHeight` | The order's `earliest_submit_height`: the Keeper cannot admit it earlier. |
| `orderExpireHeight` | The order's `order_expire_height`: the Keeper cannot admit it at a later height (`waitForAdmission`'s deadline rule). |
| `sessionKeyExpiryHeight?` | The signing key's expiry as the session read showed it (session-key orders only). |
| `keyExpiresInOrderWindow?` | `true` when a registered key signed and `orderExpireHeight > sessionKeyExpiryHeight`: admitted after the expiry, the chain rejects the order. |
| `retryParams` | `OpenTaskParams` for a re-signed order under the same sequence: these params with `orderSequence` set, `context` / `expiryHeight` removed, `orderWindow` = this order's window minus its context's `latestHeight` (so a retry is rebased, not born expired), and `idempotencyKey` = `<key>#retry1` (`<key>#retryK` becomes `#retry(K+1)`, see `nextRetryIdempotencyKey`). `order` and the payload are the same objects. It also carries this order's `task_hash` (an internal symbol key, kept by an object spread): a retry whose order comes out identical resolves one fresh context, then throws `SDK_LOCAL_RETRY_ORDER_UNCHANGED` (retriable) if still identical, because the Builders keep a tombstone of the rejected order's input. Never sent by the SDK itself. |

```ts
async waitForAdmission(res: OpenTaskResult, opts?: WaitForAdmissionOptions): Promise<AdmissionOutcome>

type AdmissionOutcome =
  | { kind: 'accepted'; taskId }                          // chain task has this task_hash
  | { kind: 'superseded'; taskId; chainTaskHash }         // chain task for task_id has another task_hash
  | { kind: 'rejected'; taskId; diagnosis: RejectionDiagnosis; retry: OpenTaskParams }
  | { kind: 'timeout'; taskId };
interface RejectionDiagnosis {
  sequenceFree: boolean;   // chain next_expected_sequence == res.orderSequence
  reason: RejectionReason; // 'session-closed' | 'cleared' | 'rotated' | 'expired' | 'anchor-before-set-height' | 'spend-cap' | 'unrelated'
  events: readonly { builderAddress: string; eventCode: string }[];
  session: StreamStateView;
}
```

Waits for the chain to decide an order (acks are only local acceptance). Needs `taskReader`,
`ingressTransportFactory` and `hub` (`SDK_LOCAL_ADMISSION_UNCONFIGURED`).

| Option | Notes |
|---|---|
| `timeoutMs?` | Bound on the wait (default `DEFAULT_ADMISSION_WAIT_MS`, 60000); finite `> 0` else `SDK_LOCAL_TIMEOUT_INVALID`. Running out resolves `{ kind: 'timeout' }`. Checked between reads: a chain read that hangs can overrun it (bounded only by the reader's own limits, as in `waitForOutputTrustAnchors`). |
| `pollIntervalMs?` | Chain read interval (default `DEFAULT_TRUST_ANCHOR_POLL_MS`, 1000); finite `> 0` else `SDK_LOCAL_POLL_INTERVAL_INVALID`. |
| `signal?` | Aborts at once: throws `ORDER_ADMISSION_WAIT_ABORTED` (family `SDK_LOCAL`). |

- The chain is the truth: `taskReader.queryTask(taskId)` at once and every `pollIntervalMs`; a 404
  is "not on chain yet", any other read error is thrown. A task whose `acceptedTaskHash` is empty
  or not Hash32 text decides nothing yet (polling continues).
- The task event stream of every Builder whose ack was `accepted` is opened (signed with this
  client's `ingressAuth()`) and closed when the wait ends. `DISPATCH_RECORDED` (the dispatch
  landed on chain) triggers an immediate read (Nexus never emits the chain codes `WORKER_*` on
  this stream). `RECORD_REJECTED` / `NO_CAPACITY` / `ASSIGN_TIMEOUT` / `ORDER_EXPIRED` are
  recorded as the Builder's report, but an `ORDER_RECEIVED` clears it: Nexus keeps an abandoned
  task's journal and appends a retry's events to it, and the stream replays from the start, so
  only a report after the last `ORDER_RECEIVED` is about this order (a woken read waits one
  macrotask turn so a replay burst is processed first). A stream that fails with NotFound counts
  as the report `ABANDONED_REPORT` (`'ABANDONED'`): the Builder no longer tracks a task it acked.
  Any other stream failure is ignored, and that Builder never reports. With a registered key loaded the streams are signed by
  that key, so a Builder refuses them (`SDK_AUTH_INVALID_SIGNATURE`) once the key was rotated or
  cleared or the session closed: exactly the cases being diagnosed. The deadline rule below then
  decides.
- `rejected` when the chain has no task for `task_id` and either (fast path) every acked Builder
  reported and a chain read started after the last report shows no task, or (deadline rule,
  whatever the Builders reported) the hub's latest height is past the order's
  `orderExpireHeight` (on `OpenTaskResult`; the Keeper cannot admit it after that) and a chain
  read made after that shows no task. Then `chain.querySession` is read: `sequenceFree` compares
  `nextExpectedSequence`; if it moved on, the task is read once more (this order may have just
  been admitted). The reason, in order: CLOSED → `session-closed`; for a key-signed order, no key
  → `cleared`, another key → `rotated`, max(latest height, `earliestSubmitHeight`) > expiry → `expired`, anchor <
  `set_height` → `anchor-before-set-height`, `spent + maxFee` over a nonzero cap (or past u64)
  → `spend-cap`; else (and always for a wallet order) `unrelated`. `expired` is judged against
  the latest height at diagnosis time, not at the rejection: a key that expired since then
  reads as `expired` even if the order failed for another reason.
- `retry` is `res.retryParams`, without `orderSequence` when `sequenceFree` is false.
- The SDK never re-signs, renews, raises a cap or switches to the wallet by itself; the caller
  decides and calls `openTask(retry)` (optionally with `orderSigner: 'wallet'`). The retry uses a
  new idempotency key because the re-signed order's `task_hash` differs. Builders that abandoned
  the rejected order accept the new version; see `openTask` for the one still tracking it. A task
  that reached the chain and finished refuses a new version (`NEXUS_INGRESS_TASK_TERMINAL`).

### 1.3a Chain reads per order, the read cache and `prefetch`

```ts
async prefetch(p?: PrefetchParams): Promise<PrefetchResult>
// PrefetchParams: { sessionId?, model?: { modelId, profileVersion } }
// PrefetchResult: { errors: readonly unknown[] }
invalidateChainReadCache(): void
const MAX_CHAIN_READ_CACHE_TTL_MS = 60_000
```

Before it sends an order, `openTask` reads the chain. Each read below is one REST round trip;
reads on one line run concurrently.

| Step | Reads | Kind |
|---|---|---|
| 1 | latest height; session (sequence, binding, status, key state); business denom; profile pricing (unless `pricing` is passed) | height and session: always fresh |
| 2 | BuilderSet at the anchor (= latest) height; timeout bucket; generation limits | static between governance changes |
| 3 | the bound Builder's service descriptor | static between descriptor updates |

Without the cache an order makes 8 reads in 3 rounds. With a passed `context`, the BuilderSet at
its anchor is read in step 1, so it is 2 rounds, and no latest height is read when
`expiryHeight` is given. `openTaskWithRecovery` reads the session and the context concurrently,
reuses that session read and the context's BuilderSet for its first submit, and makes the same
8 reads in 4 rounds. Only the dispatching Builder's descriptor is read (`unresolvedBuilders`
lists only it).

With `chainReadCache`, everything in steps 2 and 3 and the denom and pricing are served from the
cache while younger than the TTL, so a warm order (`openTask` or `openTaskWithRecovery`) reads
only the latest height and the session, concurrently: one round trip. The latest height and the
session are never cached: the order is anchored at the latest height (a Builder refuses an
`earliest_submit_height` more than one block above its head, or too far below it), and the
session carries the sequence and the binding the chain enforces. Nothing runs in the background.

The cached BuilderSet is the one read at the highest height so far; it answers any height at or
after its effective height. The whole cache is dropped when a fresh BuilderSet or timeout bucket
read differs from the cached value, when `openTask` / `openTaskWithRecovery` fails, when
`waitForAdmission` returns `rejected`, when a Builder's certificate re-read finds a new
endpoint, and on `invalidateChainReadCache()`.

Before anything is signed, `openTask` checks what routing will check: the BuilderSet is the one
the context signs and the dispatching Builder is a member (with or without the cache, a failure
on fresh reads throws `SDK_LOCAL_BUILDER_SET_MISMATCH` or `SDK_LOCAL_BUILDER_NOT_IN_SNAPSHOT`
without a wallet prompt). With the cache, a failure there may be a replacement the cache has not
seen (a session rebound to a Builder only in the new set): the cache is dropped and the set read
again once (a fresh context, or the set at the caller's anchor), then the order is signed.
`openTaskWithRecovery` does the same for the bound Builder and a pending takeover candidate
before it starts. A refusal only the Builder can see, `NEXUS_INGRESS_BUILDER_SET_STALE`, is
retried once by `openTask` on fresh reads (a wallet-signed order prompts again), unless the
caller passed `context`: the retry would sign the same set and be refused again, so pass a fresh
context instead. Sequence and height refusals are not retried: neither value is cached.

Trade-off: the business denom, the pricing and the timeout bucket version are checked only by
the chain, after a Builder accepted the order. A governance change inside the TTL can make one
order fail on chain; `waitForAdmission` reports it `rejected` and drops the cache, so its
`retry` is built on fresh reads. Leave the cache off where that is not acceptable.

`prefetch` warms the cache for a long-lived client (a chat server) so its first order skips the
cold reads: the denom, the order context (latest height, BuilderSet, timeout bucket, generation
limits), the `model` profile, and the `sessionId`'s bound Builder descriptor, whose connection
it prewarms through `config.ingressPrewarm`. It never rejects for a failed read (each is in
`errors`); it needs `config.hub` (`SDK_LOCAL_ROUTING_UNCONFIGURED`). Without the cache only the
connection prewarm lasts. Call it again within the TTL to stay warm.

### 1.3b The quote: price and timeout before signing

```ts
quoteOrder({ modelId?, profileVersion?, pricing?, maxOutputTokens, priceBid?, txFeeReserve? }): Promise<OrderQuote>
orderQuote({ pricing, maxOutputTokens, priceBid?, txFeeReserve?, feeRates?, timeoutEntries? }): OrderQuote   // pure
inferTimeoutBlocks(entries: TimeoutBucketEntry[], maxOutputTokens): bigint | undefined
// OrderQuote: { maxOutputTokens, priceBid, referencePrice, inferenceFee, verifyFee, orderValue, minOrderValue,
//               routingFeeMax, modelRevenueMax, txFeeReserve, requiredMaxFee, feeRates?, inferTimeoutBlocks? }
```

What the user signs for, before anything is signed. Prices are per million output units:
tokens for a text profile, work units W for an image/video one, so `maxOutputTokens` is the unit
count in both cases and `priceBid` defaults to the profile's reference price
(`initial_output_price`). `inferenceFee` = floor(maxOutputTokens × price_bid / 1e6) is the
Worker's maximum; `verifyFee` the Verifier share; their sum `orderValue` must reach the profile's
`minOrderValue`; `routingFeeMax` and `modelRevenueMax` are the fee rule 3 maxima at the rates in
force (`config.hub.getTaskFeeRates`); `requiredMaxFee` is the smallest `max_fee` admission
accepts (what `buildTaskOrder` checks, §2). `quoteOrder` reads the profile's pricing (or takes
`pricing`), the rates and the TIMEOUT bucket (`getParameterBucket`); `inferTimeoutBlocks` is the
inference timeout the chain gives the order: the `timeout_blocks` of the first step of the bucket
(ascending `upper_work_units_inclusive`) that covers the count, absent when none does (the chain
refuses such an order) or when the bucket was not read. `prepareImgvidOrder`'s `quote` is the
same, with `workUnits`. `inputBucket` and `outputBudgetBucket` are opaque to the SDK: the chain
only requires `outputBudgetBucket > 0` and looks the timeout up by the unit count.

### 1.4 Task status and events

```ts
taskStatus(sessionId: string, taskId: string): Promise<TaskStatusView>
watchTask(sessionId: string, taskId: string, fromCursor?: string, opts?: { signal?: AbortSignal }): AsyncIterable<GetTaskEventsResponse>
```

- `taskStatus` is a **local, informational** nexus snapshot. Never a correctness criterion.
- `watchTask` subscribes to nexus's task event stream. `GetTaskEventsResponse` carries
  `cursor`, `state`, `taskPhase`, `eventCode`, `chainHeight`, `taskId`. Use for UX feedback
  and reconnect recovery (pass `fromCursor` to resume); feeding a state-machine reducer is
  left to the caller. It carries **no** content-level commitment, unlike `streamOutput`.
  Abort `opts.signal` to close the request when giving up on it: stopping reads alone does
  not. It cancels only this stream, not the transport.

### 1.5 Settlement: where the prepayment went

```ts
getSettlement(taskId: string, opts?: { sessionOwner?: string }): Promise<{ settlement: TaskSettlementView; check: SettlementCheck }>

interface TaskSettlementView { taskId; plan: SettlementPlanAmounts; items: SettlementItem[]; workerOperatorAddress; workerNetHeldForBatch }
interface SettlementItem { kind: SettlementItemKind; beneficiary?: string; amount: string; heldForBatch: boolean }
interface SettlementCheck { itemsTotal: string; balanced: boolean; itemsMatchPlan?: boolean }
```

Reads `QuerySettlement` (`GET /TrueOpen/task/v1/task/{task_id}/settlement`) through
`config.taskReader.querySettlement` (`RestChainReader`; without it
`SDK_LOCAL_SETTLEMENT_UNCONFIGURED`). `items` is the chain's `SettlementItemV1` list (wire #66,
ADR-0043), in kind order: `WORKER_INFERENCE`, `WORKER_VERIFY_SHARE` (the verify share an
anchor-only task pays its Worker), `VERIFIER_FEE` (one per payout), `ROUTING_FEE` (to the Builder
that recorded the task), `MODEL_REVENUE` (to the model's registrant), `GAS_REIMBURSEMENT`,
`NETWORK_FEE`, `UNPAID_SEAT`, `REFUND`; zero amounts are omitted. The list is not hashed, so the
SDK derives it again from the plan (`deriveSettlementItems`) and reports whether the node's list
matches (`itemsMatchPlan`) and whether it sums to the prepayment, `original_reserved_amount`
(`balanced`). The refund's beneficiary is the session owner, `opts.sessionOwner` or
`config.userAddress`. It only reports.

A task is served until it is compacted; after that, and before settlement,
`CHAIN_QUERY_NOT_FOUND`. After compaction the record is `EventTaskSettled.items`, and a kept plan
can be checked against the terminal summary's `settlement_plan_hash`. A plan the SDK cannot read
as amounts is `SDK_LOCAL_SETTLEMENT_INVALID`.

---

## 2. Errors

```ts
class TrueOpenError extends Error
new TrueOpenError(family, code, message?, { retriable?, switchSource?, category?, details?, cause? })
function dataError(code, message?): TrueOpenError        // DATA family, switchSource, category data-corrupt
function classifyNexusError(err): unknown                // Connect error → typed TrueOpenError
function classifyBroadcastError(err): unknown            // CheckTx BroadcastTxError → CHAIN_TX_REJECTED
function nexusErrorCode(message): string | undefined     // leading NEXUS_*/SDK_* code
```

| Field | Meaning |
|---|---|
| `family` | `DATA` / `NEXUS_INGRESS` / `SDK_AUTH` / `SDK_LOCAL` / `CHAIN_REJECT`. |
| `code` | Stable machine-readable code (e.g. `NEXUS_DATA_NOT_FOUND`). |
| `retriable` | Retry the same peer (e.g. an expired request window). |
| `switchSource` | Move to another builder (e.g. a hash mismatch). |
| `category` | `auth` / `expired` / `not-found` / `data-unavailable` / `capacity` / `invalid` / `conflict` / `data-corrupt` / `internal` / `transport` / `chain-rejected`. |
| `details` / `cause` | Structured extras / the original error. |

`classifyNexusError` maps a Connect error to a typed `TrueOpenError`. The nexus code in the
message wins over the Connect code; a local transport failure (socket/TLS) becomes
`NEXUS_TRANSPORT_FAILED` and its message is never read as a nexus code. `retriable` and
`switchSource` drive the failover in `streamOutput` and `fetchTaskOutput`.

`classifyBroadcastError` turns a CosmJS `BroadcastTxError` (CheckTx rejection) into
`CHAIN_TX_REJECTED`, keeping codespace/code/log in `details`. An account-sequence mismatch
(sdk code 32) is retriable, and so is sdk code 20 (the node takes no transactions at the moment);
matched by shape, not class name.

A node that has just started refuses transactions until its next block (sdk code 20 with a text
that says so, `isNodeStartingError`). The chain writer sends the transaction again after 1.5, 3
and 6 s (`startupRetry`); a Web3 wallet is not asked to sign again. No other failed broadcast is
repeated.

---

## 3. Orders & model ID

### 3.1 Model ID

```ts
function deriveModelId(input: ModelIdInput): string        // "TRUEOPEN_MODEL_ID_V1"
function isValidModelId(modelId: string): boolean
function validateModelId(modelId: string): void
```

`deriveModelId({ chainId, provider, repoId, proposerAddress })` reproduces the on-chain
identity hash. `provider` is a canonical token (`HUGGINGFACE`); `repoId` is
`<namespace>/<name>` (NFC, ≤255 bytes); `proposerAddress` is canonical bech32. Non-canonical
input is rejected, never normalized — the Hub Keeper recomputes the same digest from the
registration signer. `deriveModelId` returns, and `isValidModelId` accepts, a non-zero Hash32 in
its text form: `0x` + 64 lowercase hex (`MODEL_ID_GRAMMAR = '^0x[0-9a-f]{64}$'`).

### 3.2 Building an order

```ts
async function resolveTaskOrderContext(hub, chainId): Promise<TaskOrderChainContext>
function buildTaskOrder(ctx, req: TaskOrderRequest, pricing?): TaskOrderV3
function orderAdmissionCosts(p: { maxOutputTokens, priceBid, verifyRatioBps, txFeeReserve, routingFeeBps?, modelRevenueBps? }): OrderAdmissionCosts
  // { workerMax, verifyMax, orderValue, routingFeeMax, modelRevenueMax, requiredMaxFee }
function deriveTaskId(sessionId: string, orderSequence: bigint): string   // 0x + 64 lowercase hex in and out
function defaultGenerationParams(maxOutputTokens: bigint, maxOutputDurationMs: bigint): GenerationParamsV1
function payloadRefFor(payload: Uint8Array): string          // "nexus://sha256/<bare 64-hex>"
```

`TaskOrderRequest` (the full set of facts signed into `task_hash`):

| Field | Notes |
|---|---|
| `payload` | Raw `Uint8Array`. Its sha256 becomes `input_hash`; must be non-empty. |
| `modelId` | Hash32, `0x` + 64 lowercase hex. |
| `profileVersion` | `number`. |
| `taskType` | `TASK_TYPE` numeric value. |
| `inputBucket` / `outputBudgetBucket` | `number`; `outputBudgetBucket` must be non-zero. |
| `generationParams` | `GenerationParamsV1` — use `defaultGenerationParams`. |
| `amounts` | `priceBid` / `maxFee` / `assignmentPriorityFee` / `txFeeReserve`, each `{ atomicUnits: string }`. |
| `earliestSubmitHeight` / `orderExpireHeight` | `bigint`; `earliest < expire`. `openTask` re-anchors the order at the latest height and keeps the lifetime `orderExpireHeight - earliestSubmitHeight`, which must be at most the Session's frozen `max_order_lifetime_blocks` (V1: 1..7200; `SDK_LOCAL_ORDER_LIFETIME_INVALID`). |
| `latencyClass` | `DEADLINE_LATENCY_CLASS` numeric value. |

`TaskOrderV3` is the frozen order (28 fields). Its `task_hash` is
`H_FIELDS_V1("TRUEOPEN_TASK_ORDER_V3", ...)`. Key invariants enforced locally: positive
`max_fee`, zero `assignment_priority_fee`, `payload_mode = PLAINTEXT`,
`input_key_commitment = zero32`, empty `user_recipient_pubkey`.

With `pricing`, `buildTaskOrder` also refuses an `order_value` below the profile's
`min_order_value` (`SDK_LOCAL_ORDER_VALUE_BELOW_PROFILE_MIN`) and a `max_fee` below
`orderAdmissionCosts(...).requiredMaxFee` (`SDK_LOCAL_MAX_FEE_TOO_LOW`): under fee rule 3 (wire
#66, ADR-0043) `max_fee` must cover `order_value + routing_fee_max + model_revenue_max +
tx_fee_reserve`, where `routing_fee_max = floor(worker_max × routing_fee_bps / 10000)` and
`model_revenue_max = floor(worker_max × model_revenue_bps / 10000)` are not part of
`order_value`. The rates are `ctx.feeRates` (absent: both 0). A step that leaves u64 is
`SDK_LOCAL_ORDER_AMOUNT_OVERFLOW`. Admission applies the rates in force at admission, so an order
signed before an announced increase needs `max_fee` for the higher rate.

`resolveTaskOrderContext` anchors the order at the latest height (Phase 1 has no anchor lag,
selection beacon or anchor block hash) and reads the builder set **at the anchor
height**, the timeout bucket, the generation limits, and, when the reader has
`getTaskFeeRates` (`HubReader` does: `params.fee` of `/TrueOpen/task/v1/params`), the fee rule 3
rates into `ctx.feeRates`. `resolveTaskOrderContextWithBuilderSet`
also returns the BuilderSet it read, so routing does not read it again.

`resolveFeeDenom(chainDenom, override)` picks the order's EIP-712 `feeDenom`: the chain
`business_denom` is authoritative, an override that disagrees is refused
(`SDK_LOCAL_FEE_DENOM_MISMATCH`), and a missing chain denom with no override is
`SDK_LOCAL_FEE_DENOM_UNAVAILABLE`.

### 3.3 Order EIP-712 signing

```ts
taskOrderEip712Digest(order, ctx: OrderEip712Context): Uint8Array
taskOrderTypedData(order, ctx): TypedData
signAndEncodeOrder(order, ctx, signer): Promise<EncodedSignedOrder>
encodeSignedOrder(order, userSignature): Uint8Array
decodeSignedOrder(bytes): SignedOrderV2
buildOpenTaskRequest(input): Promise<BuildOpenTaskResult>
openTaskInputForSignedOrder(input: SignedOrderOpenTaskInput): Promise<BuildOpenTaskResult>
```

`openTaskInputForSignedOrder` signs only the request envelope for SignedOrderV2 bytes that are
already signed (`signedOrder`, with the order's `taskHash`), and sends them unchanged: the same
`task_hash`. It takes `BuildOpenTaskInput` without `order` / `orderEip712`, reads the bound
order fields from the bytes, and makes the same local checks (undecodable bytes:
`SDK_LOCAL_SIGNED_ORDER_INVALID`). `buildOpenTaskRequest` signs the order and then calls it; the
client uses it for an exact resend (§1.3).

The order is authorized by the **inner** EIP-712 signature (`SignedOrderV2.user_signature`,
65-byte R‖S‖V recovering to the order user). There is no outer order signature;
`OpenTaskHeader.signature` stays empty. Domain: name `"TrueOpen Task Order"`, version `3`,
`chainId = signature_chain_id`. Checked byte-for-byte against wire's golden vectors.

`OrderEip712Context` = `{ signatureChainId, feeDenom }`.

---

### 3.4 Chat input

```ts
function chatInferInputBytes(input: ChatInferInput): Uint8Array
interface ChatInferInput {
  messages: ChatMessage[];          // oldest first, at least one
  tools?: ChatTool[];               // { type: 'function', function: { name, description?, parameters?, strict? } }
  tool_choice?: string | { type: 'function'; function: { name: string } };
  parallel_tool_calls?: boolean;
  response_format?: ChatJsonObject;
}
interface ChatMessage { role: string; content?: string | ChatJsonObject[]; name?: string; tool_calls?: ChatToolCall[]; tool_call_id?: string }
interface ChatToolCall { id: string; type: 'function'; function: { name: string; arguments: string } }
```

The payload of a `TASK_TYPE.CHAT` order: the OpenAI Chat Completions request body as Cortex
forwards it to the engine, content and intent fields only, encoded with canonical_json_v1
(snake_case keys). `input_hash` commits the bytes, not the request, so call it once per request
and resend the same bytes on every retry; `openTask` refuses a different input under an
idempotency key it already used. This encoder is the rule: no other component re-encodes the
payload. Refused (`SDK_LOCAL_CHAT_INPUT_INVALID`): floats and `null` anywhere (canonical_json_v1
has neither, tool parameter schemas included), unknown top-level fields, the sampling fields
(`temperature`, `top_p`, `max_tokens`, `max_completion_tokens`, `seed`, `presence_penalty`,
`frequency_penalty`, `stop`: they belong to the order's `generationParams`, which the order signs)
and the fields the model profile fixes (`logprobs`, `top_logprobs`, `logit_bias`, `n`). For the next turn
of a conversation, replay the assistant message with its `tool_calls` (ids from `newToolCallId`,
8.8) and one `role: "tool"` message per call with its `tool_call_id`. Replay `content` as the
confirmed message gives it: the tool-call parsers drop the whitespace-only layout between and
after calls (TOOL_CALL_PARSER_V1), which the chat template renders again.

## 4. SDK request envelope & body

### 4.1 Envelope (every nexus request is signed)

```ts
const SDK_REQUEST_DOMAIN = 'TRUEOPEN_SDK_REQUEST_V2'
const SDK_REQUEST_EIP712_DOMAIN_NAME = 'TrueOpen SDK Request'
const SDK_REQUEST_EIP712_DOMAIN_VERSION = '1'
const INGRESS_SERVICE_PATH = '/nexus.v1.IngressAPI'
const SESSION_SDK_METHODS = ['SubscribeOutput', 'AckOutput', 'GetTaskEvents', 'PrepareChallenge']
const HEIGHT_EXPIRY_THRESHOLD = 1_000_000_000_000n

function sdkRequestEip712Domain(signatureChainId): { name, version, chainId }
function sdkRequestTypedData(f: SdkRequestFields, signatureChainId, sessionGrantHash?): TypedData
function sdkRequestEip712Digest(f: SdkRequestFields, signatureChainId, sessionGrantHash?): Uint8Array
async function signSdkRequestEnvelope(fields: SdkRequestFields, opts: { signerAddress, signer, signatureChainId, session?, chainId? }): Promise<SignedSdkRequestEnvelope>
function ingressEndpoint(method: string): string
function strictHash32(field: string, text: string): Uint8Array
```

`SdkRequestFields` = `{ chainId, method, sessionId, taskId, requestNonce, expiryHeightOrTime,
bodyDigest }` (`endpoint` is derived, not a field). `sessionId` / `taskId` are Hash32 text,
`0x` + 64 lowercase hex, sent as is; `strictHash32` refuses any other spelling with
`SDK_LOCAL_NOT_HASH32` and decodes the 64 hex after `0x` to the raw 32 bytes the digest frames. `SignedSdkRequestEnvelope` adds
`requestDomain`, `endpoint`, `signatureChainId`, `signerAddress`, `signature`, and
`sessionGrant?`. Every Builder request carries one; the SDK recovers the signature and checks
it against the sender before sending.

### 4.2 Body digests

```ts
const SDK_BODY_DOMAIN = { OPEN_TASK, SUBSCRIBE_OUTPUT, ACK_OUTPUT, GET_TASK_EVENTS, PREPARE_CHALLENGE }
function openTaskBodyDigest(b: OpenTaskBody): Uint8Array
function openTaskPayloadRef(inputHash: string): string
function subscribeOutputBodyDigest(sessionId, taskId, resumeAfterSeq?): Uint8Array
function ackOutputBodyDigest(sessionId, taskId, lastSeq): Uint8Array
function getTaskEventsBodyDigest(sessionId, taskId, fromCursor): Uint8Array
function parseFromCursor(fromCursor: string): bigint | undefined
function prepareChallengeBodyDigest(...): Uint8Array
```

`OpenTaskBody` = `{ taskHash, sessionId, orderSequence, userAddress, inputSizeBytes,
inputHash, inputMediaType, idempotencyKey }`.

---

## 5. Task data signing

```ts
const TASK_DATA_BODY_DOMAIN = { UPLOAD, FINALIZE_RESULT, FINALIZE_VERIFIER, METADATA, FETCH }   // all "..._BODY_V2"
const TASK_DATA_EIP712_DOMAIN_NAME = 'TrueOpen Task Data Request'
const TASK_DATA_EIP712_DOMAIN_VERSION = '2'
const TASK_DATA_RPC_METHOD = { GetTaskDataMetadata, FetchTaskData, ... }
const TASK_DATA_OBJECT_KIND = { UNSPECIFIED, INPUT, OUTPUT, EVIDENCE_MANIFEST, EVIDENCE_ARTIFACT, ... }
const TASK_DATA_REQUESTER_KIND = { UNSPECIFIED, USER, CORTEX_SERVICE }
const EVIDENCE_PRODUCER_KIND = { UNSPECIFIED, WORKER, VERIFIER }
const EVIDENCE_KIND = { UNSPECIFIED, WORKER_VALUE_OPENING, VERIFIER_VALUE_OPENING, SETTLEMENT_ROOT_OPENING, WORKER_TOKEN_OPENING, WORKER_ANCHOR_OPENING }

function canonicalObjectRefFrame(ref: TaskDataObjectRef): Uint8Array
function taskDataMetadataBodyDigest(ref: TaskDataObjectRef): Uint8Array
function taskDataFetchBodyDigest(ref: TaskDataObjectRef, range?: ByteRange): Uint8Array
function taskDataRequestTypedData(f, signatureChainId, sessionGrantHash?): TypedData
function taskDataRequestEip712Digest(f, signatureChainId, sessionGrantHash?): Uint8Array
function taskDataRequestSignBytes(f: TaskDataRequestAuthFields): Uint8Array
```

`TaskDataObjectRef` = `{ taskHash, sessionId, taskId, objectKind, contentHash,
evidenceProducerKind?, verifyRound?, producerOperator?, evidenceKind? }`. The nine-field
canonical frame gained `evidence_kind` (V2); `producer_operator` enters the preimage as
address bytes. `canonicalObjectRefFrame` **throws** on an illegal object_kind /
evidence_kind combination before computing any digest (fail-closed).

`EVIDENCE_KIND.WORKER_ANCHOR_OPENING` (5) is valid only for Worker evidence objects
(`evidenceProducerKind` WORKER); a Verifier or non-evidence reference carrying it throws. Only
Profiles that list kind 5 in `required_infer_evidence` make a Worker produce such an object, so
tasks of other Profiles have none to fetch.

`TaskDataRequestAuthFields` = `{ schemaVersion, chainId, builderOperatorAddress, rpcMethod,
bodyDigest, requesterKind, requesterAddress, serviceAuthorizationNonce, requestNonce,
expiryHeight }`.

---

## 6. Sessions & session grants

```ts
class SessionManager            // session handle bookkeeping
interface SessionHandle         // { sessionId, ... }

const SESSION_GRANT_EIP712_TYPES
const SESSION_SDK_METHODS
const SESSION_TASK_DATA_METHODS
function sessionGrantTypedData(f: SessionGrantFields, signatureChainId): TypedData
function sessionGrantHash(f: SessionGrantFields): Uint8Array
function sessionGrantMessage(g: SignedSessionGrant): SessionGrantV1
class SessionKeyManager implements SessionAuthority
```

`SessionGrantFields` = `{ chainId, user, sessionKey, expiryHeight, grantNonce, signatureChainId }`;
`SignedSessionGrant` adds `userSignature` (65-byte R‖S‖V by the user's wallet).

### The session key

A **session key** is a short-lived secp256k1 private key the SDK generates so a browser wallet
does not prompt on every request. The flow:

1. `SessionKeyManager` draws the key from the platform CSPRNG. It lives **only in memory** —
   never persisted and never derived from a signature.
2. The user's wallet signs one `SessionGrant` (EIP-712 `SessionGrant(string chainId, string user,
   address sessionKey, uint64 expiryHeight, bytes32 grantNonce)`), authorizing that key.
3. The session key then signs the session-allowed requests; each such request carries
   `sessionGrantHash = hashStruct(SessionGrant)` and its signature recovers to
   `grant.sessionKey`, while `signer_address` stays the granting user.
4. Before the grant expires — or when a Builder reports it expired — the manager **renews with a
   fresh key and a fresh grant**; the old key simply lapses. There is no revocation.

A session key may sign only `SubscribeOutput`, `AckOutput`, `GetTaskEvents`, `PrepareChallenge`,
and `GetTaskDataMetadata` / `FetchTaskData` of an OUTPUT object. `OpenTask` and every other
request stay wallet-signed. `maxGrantBlocks` must equal the Builders' `max_session_grant_blocks`;
`grantBlocks` (default `maxGrantBlocks - 2`) and `renewBeforeBlocks` (default a quarter of the
lifetime) tune the grant window.

Three distinct things: `session_id` is the on-chain stream namespace
(`TRUEOPEN_SESSION_V1(user_address, session_nonce)`), `SessionGrant` is the signed authorization,
and the **session key** is the in-memory key that grant authorizes.

### 6.1 Registered session keys (ADR-0037)

A different thing from a `SessionGrant`: the chain stores one 20-byte key per session, and that key
signs the session's orders and session-allowed requests. A `SessionGrant` key cannot sign orders. A
registered-key request carries `signer_address` = the owner, no `session_grant` and an all-zero
`sessionGrantHash`; its signature recovers to the key address. The order domain and digest are
unchanged. The key never signs a transaction.

```ts
interface SessionKeyOptions { expiryBlocks?: number; spendCap?: bigint | string }
interface RegisterSessionKeyOptions extends SessionKeyOptions { key?: SessionKeyMaterial }   // from generateSessionKey()
type SessionKeyUpdate = { renew: SessionKeyOptions } | { rotate: RegisterSessionKeyOptions } | { clear: true }
interface SessionKeyHandle { address: string; privateKey: Uint8Array; expiryHeight: bigint; spendCap: string }
interface SessionHandle { sessionId; /* ... */ sessionKey?: SessionKeyHandle }   // set only by createSession({ sessionKey })
interface UpdateSessionKeyResult { response: MsgUpdateSessionKeyResponse; newKey?: SessionKeyHandle; effectiveHeight?: bigint }
interface SessionKeyState {
  registered: boolean; matchesLoadedKey: boolean; expiryHeight: bigint;
  spendCap: string; spent: string; setHeight: bigint; status: 'ACTIVE' | 'IDLE' | 'CLOSED'
}

createSession({ label?, initialBuilder, initialDeposit?, sessionKey?: RegisterSessionKeyOptions }): Promise<SessionHandle>
updateSessionKey(sessionId: string, update: SessionKeyUpdate): Promise<UpdateSessionKeyResult>
useSessionKey(sessionId: string, privateKey: Uint8Array): Promise<void>
forgetSessionKey(sessionId: string): void
sessionKeyState(sessionId: string): Promise<SessionKeyState>
```

| Method | Behavior |
|---|---|
| `createSession({ sessionKey })` | Generates a key from a CSPRNG (or takes `sessionKey.key` from `generateSessionKey()`), registers it in `MsgCreateSession`, loads it and returns it once in `handle.sessionKey`. **Persist `privateKey` now**; to persist it before the broadcast (a broadcast that times out may still land), generate it yourself and pass it as `key`. |
| `updateSessionKey(.., { renew })` | `MsgUpdateSessionKey` (wallet-signed) with the loaded key and a new expiry and cap. The key must be loaded and still the chain's key (`SDK_LOCAL_SESSION_KEY_NOT_REGISTERED`); the session must not be CLOSED. The check and the tx are not atomic: if another device rotates in between, the renew re-registers the old key (there is no compare-and-set on chain), so do not renew on one device while rotating on another. |
| `updateSessionKey(.., { rotate })` | Generates a fresh key (never the old one; or takes `rotate.key`), registers it, and after the chain applied it loads it; `newKey` is its material, which you persist. A restrictive change is delayed (wire #49): when the chain answers with a pending change, the result carries `effectiveHeight`, the old key stays loaded, and you load `newKey` with `useSessionKey` once the chain applied it. Orders the old key signed that were not yet admitted are rejected. When the chain has no key (never set, or cleared) `spendCap` is required (`SDK_LOCAL_SESSION_KEY_INVALID`): there is no cap to keep, and the cleared cap 0 would be unlimited. |
| `updateSessionKey(.., { clear: true })` | Removes the registration and, on success, the loaded key; the wallet signs the session's orders again. A pending (delayed) clear returns `effectiveHeight`. |
| every `updateSessionKey` action | Reads the session first and sends nothing when it is another user's (`SDK_LOCAL_SESSION_NOT_OWNER`) or CLOSED (`SDK_LOCAL_SESSION_CLOSED`). A refused transaction is classified (see the chain codes below). |
| `useSessionKey` | Loads a persisted key after a restart. The session must belong to this user, not be CLOSED, and have exactly this key registered; else nothing is loaded. |
| `forgetSessionKey` | Unloads the key; the chain registration is unchanged. |
| `sessionKeyState` | `QuerySession` view plus `matchesLoadedKey`. Use it to diagnose a rejection. |

Terms. `expiryBlocks` is an integer in `[2, max_session_key_blocks]` (one block never lands: the
tx executes at the latest height + 1 or later and the chain needs `height < expiry`); the default
is `max_session_key_blocks - 2`, at least 2. The key expires at the latest height plus
`expiryBlocks`. `max_session_key_blocks` (`params.session.max_session_key_blocks`, read through
`HubReader.getMaxSessionKeyBlocks`) absent, 0 or below 2 is
`SDK_LOCAL_SESSION_KEY_UNSUPPORTED`. `spendCap` is a canonical unsigned decimal; `"0"` (the create
default) is unlimited, so a leaked key can then authorize orders up to the whole balance; at
most u64 max (the chain parses a u64), and the expiry at most 2^63 - 1, else
`SDK_LOCAL_SESSION_KEY_INVALID` before any transaction.
`renew` and `rotate` default to the chain's current cap. `spent` is never reset; requests never
consume the cap, only admitted orders do. The key is exactly 20 bytes, not all zero and not the
owner's address. Supplied material (`key`) is checked with `sessionKeyFromPrivateKey`: a valid
32-byte private key whose address is `key.address`, neither the owner's nor the key being rotated
out; no error ever carries key material.

Custody: the SDK never derives the key from a signature, keeps it in memory only and never logs
it. The caller persists `privateKey`.

`openTask` with a loaded key reads the session first and checks, before signing: not CLOSED; the
registered key is the loaded one; `latest_height <= session_key_expiry_height`; the session anchor
is at or after `session_key_set_height`; `spent + max_fee` fits a u64 even with cap 0 (the chain's
`AMOUNT_OVERFLOW`, reported as `SDK_LOCAL_SESSION_KEY_SPEND_CAP_EXCEEDED` with `details.overflow`);
and, with a nonzero cap, `spent + max_fee <= cap`; and `earliestSubmitHeight <=
session_key_expiry_height` (the Keeper checks the expiry at the admitting height, at or after
`earliest_submit_height`; else `SDK_LOCAL_SESSION_KEY_EXPIRED`). A window that only ends after the
expiry is sent, with `keyExpiresInOrderWindow` set. A failed check never falls back to the wallet. Right after a registration the fresh anchor is still
below `set_height`, so `openTask` polls (up to `sessionKeyAnchorWaitMs`) until one reaches it; a
caller-supplied `context` is used as is and refused when its anchor is older. Recovery after a
rejection (`RECORD_REJECTED`, ...): `waitForAdmission` (§1.3) diagnoses the rejection from chain state and returns
`retry`, the same-sequence params; fix the cause and call `openTask(retry)`. The SDK never
resubmits on its own. `orderSigner: 'wallet'` signs one order with the wallet without unloading the key.

Expiry and requests. The client tracks the loaded key's expiry height: set by `createSession`,
`rotate`, `renew` and `useSessionKey`, and refreshed by every `openTask` session read and
`sessionKeyState`. The key signs the session-allowed requests only while `latest_height + margin
<= expiry`, where the margin is `sessionKeyRequestExpiryMarginBlocks` (default
`DEFAULT_REGISTERED_KEY_EXPIRY_MARGIN_BLOCKS`, 3). After that those requests fall back to the
configured grant (`session`), else the wallet, so the output of the last orders admitted before
expiry can still be streamed, acked and fetched. The margin keeps a request judged against a
slightly old height, or reaching the Builder a block later, from being refused as expired (testnet
makes a block about every 0.5 s); raise it on chains with shorter blocks. The height is the hub's,
reused from one of the client's own reads made within about one block
(`DEFAULT_REGISTERED_KEY_HEIGHT_MAX_AGE_MS`), read again otherwise.
Orders never fall back: `openTask` refuses with `SDK_LOCAL_SESSION_KEY_EXPIRED`. A registered-key
request the Builder reports expired is not renewed or resent, and a `fetchTaskOutput` range retry
does not repeat it: a `*_SESSION_GRANT_EXPIRED` answer to any request without a grant (SDK
envelopes, streams, Task Data, OpenTask results) is marked not retriable.

Key-change window. **Builders may lag a key change by up to `MAX_SESSION_KEY_CACHE_TTL_BLOCKS`
(10) blocks**: Nexus caches a session's key state (TTL 5 blocks by default, capped at 10), and
invalidates it on a key event only for sessions it tracks a live task for. The client records the
height of the last key change per session: `createSession` with a key and `renew` take the
latest height read after the transaction (at least the pre-tx latest + 1), `rotate` the new
`set_height`, `useSessionKey` the registration's `set_height`, and a session read showing a later
`set_height` moves it forward. While `latest < change + 10`, a key-signed request or OpenTask
refused with `SDK_AUTH_INVALID_SIGNATURE` / `DATA_ACCESS_INVALID_SIGNATURE` /
`SDK_AUTH_SESSION_GRANT_EXPIRED` / `DATA_ACCESS_SESSION_GRANT_EXPIRED` is re-signed with a fresh
nonce and re-sent after `sessionKeyChangeRetryMs` (about a block), at most
`DEFAULT_KEY_CHANGE_RETRY_ATTEMPTS` (10) times (`RegisteredSessionKeys.retryAfterKeyChange`;
streams only before their first message). Outside the window these answers stay final. Renew at
least 10 blocks before the expiry.

Wrong Builder. A Builder without the local Task answers a key-signed Task Data request with
`DATA_ACCESS_INVALID_SIGNATURE` (it cannot check the key without the Task), where a wallet-signed
request would get `NEXUS_DATA_NOT_FOUND` / `NEXUS_INGRESS_NOT_SELECTED_BUILDER`. For a key-signed
Task Data request that answer is marked `switchSource: true`.

`StreamStateView` gains `sessionKey?: Uint8Array` (absent = wallet-only), `sessionKeyExpiryHeight:
bigint` (0 without a key), `sessionKeySpendCap: string`, `sessionKeySpent: string` and
`sessionKeySetHeight: bigint`.

Exports: `generateSessionKey`, `sessionKeyFromPrivateKey`, `registeredSessionKey`,
`RegisteredSessionKeys`, `sessionKeyAddressHex`, `DEFAULT_SESSION_KEY_ANCHOR_WAIT_MS`,
`DEFAULT_REGISTERED_KEY_HEIGHT_MAX_AGE_MS`, `MAX_SESSION_KEY_CACHE_TTL_BLOCKS`,
`DEFAULT_KEY_CHANGE_RETRY_DELAY_MS`, `DEFAULT_KEY_CHANGE_RETRY_ATTEMPTS`, `ABANDONED_REPORT`,
`DEFAULT_ORDER_REPLACEMENT_RETRY_MS`, `ORDER_REPLACEMENT_RETRY_ATTEMPTS`, `sessionTxFailureCode`,
`encodeMsgUpdateSessionKey`, `decodeMsgUpdateSessionKeyResponse` and the types above.

Error codes:

| Code | Meaning |
|---|---|
| `SDK_LOCAL_SESSION_KEY_INVALID` | Malformed key, grant or `expiryBlocks` / `spendCap` input. |
| `SDK_LOCAL_ORDER_SIGNER_INVALID` | `openTask` `orderSigner` is not `'auto'` or `'wallet'`. |
| `SDK_LOCAL_ADMISSION_UNCONFIGURED` | `waitForAdmission` without `taskReader`, `ingressTransportFactory` or `hub`. |
| `ORDER_ADMISSION_WAIT_ABORTED` | `waitForAdmission`'s `signal` was aborted (family `SDK_LOCAL`). |
| `SDK_LOCAL_SESSION_KEY_UNSUPPORTED` | No `getMaxSessionKeyBlocks` reader, or the chain's limit is absent, 0 or below 2. |
| `SDK_LOCAL_SESSION_KEY_NOT_REGISTERED` | No key, or a different key, is registered or loaded for the session; also `useSessionKey` on a session owned by another user. |
| `SDK_LOCAL_SESSION_KEY_EXPIRED` | `latest_height` is past the key's expiry, or the order's `earliestSubmitHeight` is (`details.{earliestSubmitHeight, expiryHeight}`); renew. |
| `SDK_LOCAL_ORDER_EXPIRED` | The order's `orderExpireHeight` is below the latest height. |
| `SDK_LOCAL_ORDER_WINDOW_INVALID` | Also: `orderWindow` does not hold two bigints. |
| `SDK_LOCAL_RETRY_ORDER_UNCHANGED` | A retry's order is identical to the rejected one, even on a fresh context (retriable). |
| `SDK_LOCAL_SESSION_NOT_OWNER` | `updateSessionKey` on a session of another user. |
| `SDK_LOCAL_CONFIG_INVALID` | `orderReplacementRetryMs` is not finite and `>= 0`. |
| `SDK_LOCAL_SESSION_KEY_SPEND_CAP_EXCEEDED` | `spent + max_fee` would exceed the cap (raise it), or overflow a u64 even with cap 0 (`details.overflow`; `spent` is never reset, so sign with the wallet). |
| `SDK_LOCAL_SESSION_KEY_CONFIG_INVALID` | `sessionKeyAnchorWaitMs` or `sessionKeyChangeRetryMs` is not finite and `>= 0`, `sessionKeyAnchorPollMs` not finite and `> 0`, or `sessionKeyRequestExpiryMarginBlocks` not a non-negative integer. |
| `SDK_LOCAL_SESSION_KEY_ANCHOR_BEFORE_SET_HEIGHT` | The order's anchor is below the key's `set_height`; retriable when the SDK resolved the context. |
| `SDK_LOCAL_SESSION_CLOSED` | The session is CLOSED. |
| `SDK_AUTH_SESSION_KEY_SPEND_CAP_EXCEEDED` | Nexus refused an order over the cap (family `SDK_AUTH`, category `auth`, not retriable). |
| `CHAIN_SESSION_KEY_INVALID` | A registration tx failed with task 1144 "invalid session key" (bad key, expiry outside the window, cap above u64). Family `CHAIN_REJECT`; `details.txFailure` is `CHAIN_TX_FAILED` (DeliverTx) or `CHAIN_TX_REJECTED` (CheckTx). |
| `CHAIN_SESSION_KEY_EXPIRED` / `CHAIN_SESSION_KEY_SPEND_CAP_EXCEEDED` | task 1145 "session key expired" / 1146 "session key spend cap exceeded". |
| `CHAIN_SESSION_CLOSED` | task 1105 with "session cannot update authorization" (the session is neither ACTIVE nor IDLE). |
| `CHAIN_SESSION_NOT_OWNER` | sdk 4 with "signer must be session owner". |
| `ERR_SESSION_KEY_INVALID` / `_EXPIRED` / `_SPEND_CAP_EXCEEDED` | The chain's names for 1144-1146; they never appear on the wire. Order admission failures land in a Builder's tx, which the SDK does not see (`waitForAdmission` diagnoses them). |

---

### 6.2 Isolated sessions (wire #68)

```ts
client.createIsolatedSession({ ownerKey, initialBuilder, initialDeposit, adminReserve?, sessionKey?, label? })
  : Promise<IsolatedSessionHandle>   // { sessionId, owner, ownerKey, nonce, status, funder, refundTarget, adminReserve, sessionKey? }
generateIsolatedOwnerKey(): IsolatedOwnerKeyMaterial            // persist before createIsolatedSession
isolatedOwnerKeyFromPrivateKey(privateKey), deriveIsolatedOwnerAddress(compressedPubkey)
isolatedSessionOwnerProofPreimage(input), isolatedSessionOwnerProofDigest(input)
signIsolatedSessionOwnerProof(ownerPrivateKey, input), verifyIsolatedSessionOwnerProof(input, signature)
hub.getIsolatedSessionParams(): { enabled, funderTypes, adminReserve, sessionMinPrefund }
StreamStateView.funder?, StreamStateView.refundTarget?    // absent on a public session
```

An isolated session (`MsgCreateIsolatedSession`) separates the session from the wallet that
funds it. The funder signs and pays `initial_deposit` into escrow plus `admin_reserve` into a
fresh one-time owner account, and gets no session rights. The one-time owner is the session's
stream owner: it signs the orders (as `user_address`) and the management transactions
(withdraw, close, key updates, order cancellation), and the refund target is fixed at creation.

- **Owner key.** `ownerKey` is required: generate it with `generateIsolatedOwnerKey()` and persist
  it before calling. A broadcast can fail after the transaction landed, and only this key can
  withdraw the deposit.
- **Owner proof.** `TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1` (H_FIELDS_V1, SHA-256, a 64-byte
  low-S compact secp256k1 signature by the owner key) binds the chain id, the owner public key
  and address, the funder, the refund target, the 20-byte initial builder, the deposit, the
  reserve and the optional session key grant. For account funding the refund target is always
  ACCOUNT = the funder (`msg_session.proto`), so the method takes no refund option.
- **Checks before signing.** With `config.hub`, `createIsolatedSession` checks that isolated
  sessions and ACCOUNT funding are enabled, uses the `isolated_session_admin_reserve` parameter
  (a given `adminReserve` must equal it) and requires `initial_deposit >= session_min_prefund`
  (`SDK_LOCAL_ISOLATED_SESSION_UNSUPPORTED` / `SDK_LOCAL_ISOLATED_SESSION_INVALID`). Without it,
  `adminReserve` is required. The chain adapter refuses to sign as another account than the
  proof's funder, and the owner the chain reports must be the key's
  (`CHAIN_ISOLATED_SESSION_OWNER_MISMATCH`).
- **Session key.** A requested `sessionKey` is registered in the same transaction and returned in
  the handle, but not loaded into the funder's client. To order, build a client whose
  `userAddress` is `handle.owner` and whose wallet is
  `privateKeyTypedDataSigner(handle.ownerKey.privateKey)`, and load the key there with
  `useSessionKey`.
- **Signing.** Amino JSON and the Web3 EIP-712 form carry the refund target's `kind` as a JSON
  integer (`int64` in typed data); `canonicalJson` accepts safe integers for this.

### 6.3 Shielded pool (wire #72)

```ts
// keys, notes, nullifiers
generateShieldSpendSecret(), generateNoteRandomness(): Uint8Array        // CSPRNG, [1, 2^253 - 1]
deriveShieldKeys(sk): { sk, pk, nk }
deriveNoteSecret(pk, rho), deriveOwnerBinding(depositAddress, noteSecret)
deriveNoteCommitment(amount, ownerBinding, salt?), deriveNullifier(nk, rho, leafIndex)   // 0 <= leafIndex < 2^32
poseidonHashBigInts(inputs), poseidonHashBytes(...inputs)               // circomlib Poseidon, 1..4 inputs
// Merkle tree
class ShieldMerkleTree { insert(cm), proof(leafIndex, atLeafCount?), root, leafCount }
verifyShieldMerkleProof(proof): boolean, shieldZeroHashes()
syncShieldMerkleTree(reader, tree, { limit?, signal? }): Promise<{ inserted, leafCount, root }>
// proof bindings -> { preimage, digest, fr253 }
shieldCreateSessionBindingV1, shieldDepositSessionBindingV1, shieldMergeSplitBindingV1,
shieldWithdrawBindingV1, shieldRefundSaltV1(chainId, sessionId, payoutSeq)
// direct messages
encodeMsgDepositShield, aminoMsgDepositShield, encodeMsgWithdrawShield, aminoMsgWithdrawShield
// reads
new ShieldRestReader({ baseUrl, fetch?, retry? })
  .getParams() .getPoolStatus() .getNotes(fromLeafIndex, page?) .getCircuit(version) .getCircuits(page?)
  .getRootHistory(root)
  .getNote(leafIndex) .getMerkleProof(leafIndex, { atLeafCount? }) .getNullifier(nf) .getDepositorTotal(addr)  // linkable
// relay
new ShieldRelayClient(transport)
  .getPolicy() .relayCreateShieldedSession() .relayDepositShieldedSession() .relayMergeSplitShield() .relayWithdrawShield()
shieldRelayTransport(uri, tlsPubkeyHash?, policy?): Transport          // trueopen-sdk/node
```

The client side of `shield.v1` and `nexus.v1.ShieldRelayService`. The SDK derives keys, notes,
nullifiers, Merkle witnesses and the binding hashes a prover needs; it does not generate
Groth16 proofs (a 128-byte proof is passed in).

- **Field elements.** Every 32-byte wire value (commitments, roots, nullifiers, refund owner
  bindings) must be a canonical BN254 Fr scalar (< r); the SDK refuses others before signing or
  sending (`SDK_LOCAL_SHIELD_INVALID_FR`). This includes a `SHIELD_NOTE` refund target's
  `noteCommitment` in `MsgCreateIsolatedSession` and the owner proof, which must also be nonzero.
- **Bounds.** `circuit_version` is an integer in [1, 2^32 - 1] and `chain_id` non-empty in every
  binding and encoder; `leaf_index` is in [0, 2^32). Merge-split needs at least one nonzero output
  (memos: none, or one per output, empty for an all-zero output). A withdrawal the recipient signs
  itself (`signer == recipient`) has `relay_fee` 0. Deposit and withdraw amounts must be positive
  (they must match a denomination, and denominations are positive). Errors are
  `SDK_LOCAL_SHIELD_INVALID`.
- **Privacy of reads.** The REST operator sees every query. `getNote` and `getMerkleProof` name
  the leaf you own, `getNullifier` names your nullifier and `getDepositorTotal` your address;
  together they can link a deposit to its spend, often for the same Builder that relays it. Use
  `syncShieldMerkleTree`, which pages the append-only `Query.Notes` (the same pages for every
  client) into a local `ShieldMerkleTree`, and take witnesses from `tree.proof(leafIndex,
  atLeafCount?)`; `atLeafCount` gives a proof against a mature historical root. Compare the
  synced root with `getPoolStatus().currentRoot` or `getRootHistory`.
- **Tree.** Completed subtrees are kept per level, so a proof (current or historical) costs
  O(depth) Poseidon hashes; memory is about two 32-byte nodes per leaf.
- **REST parsing.** `ShieldRestReader` parses like `RestChainReader`: required fields must be
  present, field elements canonical, a Merkle path exactly 32 elements, a notes page ascending and
  contiguous. Errors are `CHAIN_QUERY_UNAVAILABLE` / `CHAIN_QUERY_HTTP_5xx` (retriable, retried by
  the default policy), `CHAIN_QUERY_NOT_FOUND` and `CHAIN_QUERY_MALFORMED`. `getParams` includes
  `meta` (`paramsVersion`, `paramsHash`, `updatedHeight`) when the node sends it; `getCircuit`
  gives a prover `inputCount`, `outputCount`, `publicInputCount` and `status`.
- **Relay.** `ShieldRelayService` is native gRPC only. On Node, build the transport with
  `shieldRelayTransport` (see §10): HTTP/2 gRPC with the same TLS pin and plaintext policy as the
  IngressAPI transport. The client adds no headers or credentials of its own and requests carry no
  wallet signature; a transport with credential interceptors would undo that, and the client's IP
  address is outside the contract. It checks inputs like the direct encoders, returns SUBMITTED /
  COMMITTED answers and throws `SHIELD_RELAY_REJECTED_PRECHECK` (another Builder may accept),
  `SHIELD_RELAY_REJECTED_CHAIN` or `SHIELD_RELAY_STATUS_INVALID` with the relay's `code`,
  `reason` and `txHash` in `details`.
- **Web3 / Amino cross-check.** `MsgDepositShield` and `MsgWithdrawShield` canonical Amino JSON
  sign docs and EIP-712 typed-data digests (with and without memos, direct and relayed) are
  cross-checked byte-for-byte against `node`'s `LegacyAmino` and `buildWeb3TypedData` ante path.
  The protobuf bytes are checked against the generated `shield.v1` schemas.

## 7. Task lifecycle enums (re-exported from wire)

```ts
// task.v1
enum TaskPhase        // TASK_PHASE_UNSPECIFIED, ...ASSIGNMENT_PENDING, ...WORKER_ASSIGNED, ...RECEIPT_COMMITTED, ...
enum AssignmentStatus // ASSIGNMENT_STATUS_*, incl. RANDOMNESS_PENDING / WORKER_ASSIGNED
enum ReceiptStatus    // RECEIPT_STATUS_*
enum VerificationStatus
enum SettlementStatus
enum TaskVerdict
enum TaskFailureClass
// shared.v1
enum TaskFinalityStatusV1
// task.v1.evidence
enum FinishReasonV1   // EOS_TOKEN=1, STOP_SEQUENCE=2, MAX_OUTPUT_TOKENS=3, MAX_OUTPUT_DURATION=4, USER_STOP=5, STOP_TOKEN=6
```

---

## 8. Output — commitment, verification, delivery

### 8.1 MMR and chunk/Fin signing

```ts
const OUTPUT_MMR_DOMAIN = 'TRUEOPEN_OUTPUT_MMR_V1'
const OUTPUT_CHUNK_DOMAIN = 'TRUEOPEN_OUTPUT_CHUNK_V1'
const OUTPUT_FIN_DOMAIN = 'TRUEOPEN_OUTPUT_FIN_V1'
const ACCEPTED_FINISH_REASONS = [1, 2, 3, 4, 5, 6]

function outputHash(chunks: readonly Uint8Array[]): Uint8Array        // MMR root over chunks
function isAcceptedFinishReason(value: number): boolean

function outputChunkSigningDigest(f: OutputChunkSigningFields): Uint8Array
function verifyOutputChunkSignature(f, signature, workerServicePubKey): boolean
function outputFinSigningDigest(f: OutputFinSigningFields): Uint8Array
function verifyOutputFinSignature(f, signature, workerServicePubKey): boolean

class OutputStreamVerifier
```

`OutputChunkSigningFields` = `{ chainId, taskHash, dispatchTicketHash, seq, mmrRoot, text }`.
`OutputFinSigningFields` = `{ chainId, taskHash, dispatchTicketHash, finalSeq, outputMmrRoot, finishReason }`.
In Phase 1 every chunk, Fin and checkpoint is bound to the 32-byte dispatch ticket of the
attempt; `OutputStreamVerifier` requires `dispatchTicketHash` in its config.
Both signatures verify against the selected Worker's **current service key**; a bad
signature is never trusted. `verifyOutputFinSignature` also rejects an unaccepted
`finish_reason`.

`OutputStreamVerifier` accumulates chunks into an MMR, re-verifies every frame against the
committed root, dedupes replays, and emits `OutputStreamVerifierCheckpoint` (leaf count,
MMR peaks, last seq) for resumable streaming. `OutputFrameAcceptance` is
`'accepted' | 'duplicate'`.

### 8.2 Trust anchors

```ts
async resolveOutputTrustAnchors(taskId, { withReceipt? }): Promise<OutputTrustAnchors>
```

Derives, from chain queries, everything output is verified against: accepted `task_hash`,
`winner_worker` and the dispatch ticket (`dispatchTicketHash`); the winner's current service key (must be `ACTIVE`); and (with
`withReceipt`) the accepted `InferReceipt` → `output_hash` / size / leaf count. Requires
`config.taskReader` and `hub.getCurrentServiceKey`. A missing winner or receipt is a
retriable `OUTPUT_TRUST_ANCHOR_PENDING`; a task that failed or settled without a winner (task
phase `FAILED` / `SETTLED`, or the terminal arm once the task is compacted) is a final
`OUTPUT_TRUST_ANCHOR_NO_WINNER`. The anchors are only as trustworthy as the
endpoints the readers point at.

```ts
async waitForOutputTrustAnchors(taskId, opts?: WaitForOutputTrustAnchorsOptions): Promise<OutputTrustAnchors>
```

Waits until the chain names the winner, then returns the streaming anchors
(`resolveOutputTrustAnchors(taskId, { withReceipt: false })`) to pass to `streamOutput` as
`taskHash` / `workerServicePubKey` / `dispatchTicketHash`. `streamOutput({ waitForAnchors })` runs this wait itself,
in parallel with an already open subscription (§8.3).

| Option | Notes |
|---|---|
| `sessionId?` | Also watch this client's Builder event stream: the first `DISPATCH_RECORDED` triggers one immediate chain read, started at once even if a read is already in flight (the first read to find the winner wins; an older read's "not yet" never overrides a newer read). A report that the order was not dispatched -- `RECORD_REJECTED`, `NO_CAPACITY`, `ASSIGN_TIMEOUT` or `ORDER_EXPIRED` after the last `ORDER_RECEIVED` (a retry clears it), or the stream answering NotFound (`ABANDONED`) -- starts a chain read too, and when that read still finds no winner the wait ends with `OUTPUT_TRUST_ANCHOR_NOT_DISPATCHED` (`details.eventCode`) instead of polling to the timeout. The chain stays the authority: a read that finds the winner wins. Without the stream, or if it fails otherwise, the wait just polls. |
| `pollIntervalMs?` | Chain read interval, default `DEFAULT_TRUST_ANCHOR_POLL_MS` (1000, about one block). |
| `timeoutMs?` | Bound on the whole wait, default `DEFAULT_TRUST_ANCHOR_WAIT_MS` (60000); then `OUTPUT_TRUST_ANCHOR_TIMEOUT`. |
| `signal?` | Abort the wait at once: `OUTPUT_TRUST_ANCHOR_WAIT_ABORTED`. |

Each read is the task, then the winner's key, in order. Only `OUTPUT_TRUST_ANCHOR_PENDING` is
waited out; any other error from the newest read (for example
`OUTPUT_TRUST_ANCHOR_WORKER_KEY_INACTIVE` or `OUTPUT_TRUST_ANCHOR_NO_WINNER`) is thrown at once.
The event stream is closed when the wait ends. `timeoutMs` takes effect between reads; a single
chain read is bounded only by the reader's own limits.

### 8.2a Dispatch header, ticket and accept verification

```ts
function dispatchSigningPreimage(name: DispatchSignedMessageName, raw: Uint8Array): Uint8Array
function dispatchSigningDigest(name: DispatchSignedMessageName, raw: Uint8Array): Uint8Array
function dispatchTicketDigest(ticket: DispatchTicketV1): Uint8Array        // = dispatch_ticket_hash
function dispatchAcceptDigest(accept: DispatchAcceptV1): Uint8Array
function dispatchResultHeaderDigest(header: DispatchResultHeaderV1): Uint8Array
function verifyServiceDigestSignature(pubKey, digest, signature): boolean
function selectServiceProofKey(binding: ServiceKeyBinding, signedNonce: bigint, proofHeight: bigint | undefined): Uint8Array
async function verifyDispatchResultHeader(header: DispatchResultHeaderV1, p: VerifyDispatchResultHeaderParams): Promise<VerifiedDispatchResult>
```

`DispatchSignedMessageName` is `'nexus.v1.DispatchResultHeaderV1' | 'task.v1.DispatchTicketV1' |
'task.v1.DispatchAcceptV1'` (domains `DOMAIN_DISPATCH_RESULT_HEADER_V1`,
`DOMAIN_DISPATCH_TICKET_V1`, `DOMAIN_DISPATCH_ACCEPT_V1`). The projection is wire's canonical
dispatch signing projection: the strictly decoded fields in schema order, framed after the
domain, signature fields left out (nested messages keep theirs), SHA-256, signed directly with a
64-byte low-S signature. Unknown or duplicate fields, non-minimal varints, non-32-byte hashes and
noncanonical addresses are refused (`DATA_OUTPUT_DISPATCH_PROOF_MALFORMED`). The digests are
pinned by wire's `dispatch_v1.json` vectors.

`selectServiceProofKey` picks the key by the message's own signed nonce from the signer's chain
binding: the current key while `ACTIVE` or `REVOKED` (an explicit `revokedHeight` admits only
proofs below it), or the one previous key for proofs below `previousRetiredHeight`. The proof
height is `max(order earliest_submit_height, ticket bound_change_height)`; when it is unknown, a
key with a cutoff is refused (`DATA_OUTPUT_DISPATCH_KEY_UNAVAILABLE`).

`VerifyDispatchResultHeaderParams` = `{ chainId, sessionId, taskId, taskHash, builders,
earliestSubmitHeight?, orderSequence?, modelId?, profileVersion?, keys, draw, drawCache? }`
(`keys`: anything with `getCurrentServiceKey`; `draw`: a `DispatchDrawReader`; `HubReader` is
both). It checks that the winner ticket binds the order (chain, session, task, the signed `task_hash`)
and that its Builder is in `builders`; that the accept names the same task, `task_hash` and the
ticket's digest, by the ticket's target; that the header is signed by the ticket's Builder with a
nonce not older than the ticket's; that the ticket is signed by its Builder and the accept by the
Worker (the header's signature does not vouch for them); and that the Worker's current key is
`ACTIVE`. Each key binding read must name the signer it was read for (Builder for the header and
ticket, Cortex for the accept), else `DATA_OUTPUT_DISPATCH_KEY_UNAVAILABLE`. It also verifies the
ticket's VRF draw against the order (below). `VerifiedDispatchResult` = `{ taskId, taskHash, dispatchTicketHash,
dispatchAcceptDigest, builder, winnerWorker, workerServicePubKey, recordStatus }`, with
`recordStatus` `'PENDING' | 'RECORDED' | 'REJECTED'`. Errors: `DATA_OUTPUT_DISPATCH_HEADER_INVALID`,
`DATA_OUTPUT_DISPATCH_BUILDER_UNEXPECTED`, `DATA_OUTPUT_DISPATCH_SIGNATURE_INVALID`,
`DATA_OUTPUT_DISPATCH_KEY_UNAVAILABLE`, `OUTPUT_TRUST_ANCHOR_WORKER_KEY_INACTIVE`, and the draw
errors below.

**The VRF draw.** A Builder picks the Worker with a VRF whose input the user's own order fixes:

```ts
function dispatchVrfAlpha(input: DispatchVrfInput): Uint8Array               // 32-byte VRF input
function reduceDispatchRandomness(beta: Uint8Array): Uint8Array              // 64-byte output -> ticket vrf_output
function verifyDispatchVrf(publicKey, alpha, proof, randomness): boolean
function ecvrfVerify(publicKey, alpha, proof): Uint8Array | undefined        // RFC 9381 ECVRF-EDWARDS25519-SHA512-ELL2
function dispatchEpochOf(orderHeight: bigint, epochLengthBlocks: bigint): { epoch: bigint; referenceHeight: bigint }
function resolveDispatchEpochSeed(orderHeight: bigint, epochLengthBlocks: bigint, beacon: BeaconView): DispatchEpochSeed
function verifyDispatchDraw(ticket: DispatchTicketV1, p: VerifyDispatchDrawParams): Promise<void>
class DispatchDrawCache { reader(reader: DispatchDrawReader): DispatchDrawReader; invalidate(): void }
```

`verifyDispatchDraw` (run by `verifyDispatchResultHeader`, its reads alongside the service key
reads) checks, with the epoch, session and sequence taken from the order and never from the
ticket:

- `epoch = earliest_submit_height / epoch_length_blocks` (integer division); the ticket's
  `vrf_epoch` is that epoch, its `reference_height` is `epoch * epoch_length_blocks`, its scheme is
  the Builder VRF and its `order_sequence` is the order's (`DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH`,
  `DATA_OUTPUT_DISPATCH_VRF_INVALID`);
- the epoch seed is the randomness of the beacon at exactly that height, which must be a verified
  `proposer_vrf_v1` beacon. A placeholder beacon is not a seed, and epoch zero has none
  (`DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE`);
- the Builder's VRF key: the active key, only when `active_from_epoch <= epoch`. A pending key is
  never used; an answer whose pending key should already be active is read once more
  (`DATA_OUTPUT_DISPATCH_VRF_KEY_UNAVAILABLE`). The chain also keeps retired keys for earlier
  epochs; the REST query does not return them, so a ticket of an epoch before the active key's
  is refused;
- `vrf_proof` (80 bytes) verifies under that key over
  `alpha = SHA-256(FRAME_V1("TRUEOPEN_DISPATCH_VRF_INPUT_V1", chain_id, epoch, epoch_seed, session_id, order_sequence))`,
  and `vrf_output` is `SHA-256("TRUEOPEN_DISPATCH_RANDOMNESS_V1" || 0x00 || beta)` of its 64-byte
  output. Non-canonical or small-order public keys, a non-canonical Gamma and `s` at or above the
  group order are refused (`DATA_OUTPUT_DISPATCH_VRF_INVALID`);
- the ticket's target is in the ticket's candidate pool snapshot with the same `slot` and
  `slot_version`, its frozen `weight_inputs` (an in-pool member without them is an invalid
  snapshot) and a non-zero `candidate_weight` for the order's `model_id` and `profile_version`,
  and the snapshot is of the order's epoch (`DATA_OUTPUT_DISPATCH_TARGET_NOT_IN_POOL`). Under both
  weight rules (wire #67) the view's `candidate_weight` is 0 exactly when the member is not
  eligible for the profile and at least 1 otherwise, so the non-zero check is the eligibility check.

Without `earliestSubmitHeight`, `orderSequence`, `modelId` and `profileVersion` the draw cannot be
checked and the ticket is refused (`DATA_OUTPUT_DISPATCH_DRAW_UNVERIFIABLE`). Not verified: the
draw **order** and the **roster**. The randomness is checked, but not that the target is the first
available member of the weighted order it yields, so a Builder can still name any member of the
pool; the chain decides that when it records the dispatch.

`DispatchDrawReader` = `{ getEpochLengthBlocks, getBeacon, getBuilderVrfKey,
getCandidatePoolSnapshot, getCandidatePoolSnapshotMember }`. `DispatchDrawCache` reuses those
reads across calls: a committed beacon, a snapshot header and a membership until evicted, the
epoch length and VRF keys for `DISPATCH_DRAW_MUTABLE_READ_TTL_MS` (60 s); and it remembers each
verified ticket, so a header re-sent for it costs no read and no VRF computation. The alpha,
seed derivation and VRF are pinned by wire's `dispatch_v1.json` vectors and the RFC 9381 examples.

### 8.3 Streaming

```ts
async *streamOutput(p: StreamOutputParams): AsyncIterable<OutputStreamEvent>
```

`StreamOutputParams`:

| Field | Notes |
|---|---|
| `sessionId` / `taskId` | Required. |
| `taskHash?` / `workerServicePubKey?` / `dispatchTicketHash?` | Default to `resolveOutputTrustAnchors(taskId, { withReceipt: false })` (the ticket also from `checkpoint`). Subscriptions carry the ticket when it is known. Anchors read from the chain carry the profile's `runtimeClass`; an image/video task is refused (`SDK_LOCAL_OUTPUT_IS_A_FILE`): nothing is ever streamed for it, see `fetchGeneratedFile`. |
| `checkpoint?` / `resumeAfterSeq?` | Resume from a persisted verifier checkpoint. Resuming after a cursor uses the `ResumeOutput` RPC, so a source needs `ingress.resumeOutput` to resume. |
| `onCheckpoint?` | Persist a defensive checkpoint after each frame. |
| `ack?` | Report delivery progress after fin (default true). Only a Worker-signed fin is ever acked. |
| `finSignaturePolicy?` | `'require'` (default) or `'accept-unsigned'`. |
| `idleTimeoutMs?` | Idle cap for a single subscription. |
| `sources?` / `maxAttempts?` | Builder failover pool and attempt budget. A ResourceExhausted end (nexus dropping a subscriber that fell 256 frames behind) after new verified frames resubscribes on the same source after the last verified frame without using an attempt (at most `MAX_OVERFLOW_RESUBSCRIBES`, 64, times; then each counts as a failed attempt). |
| `waitForAnchors?` | Early subscribe: open the subscription at once and wait for the anchors in parallel (`true` = `waitForOutputTrustAnchors` with `{ sessionId }`; an options object is passed as is). The event hint is read from the first source when its ingress is an `IngressClient`, else from this client's ingress. Ignored when `taskHash`, `workerServicePubKey` and `dispatchTicketHash` are all given. |
| `admissionWait?` | `waitForAnchors` with `{ sessionId, ...admissionWait }` (options without `sessionId`); `waitForAnchors` takes precedence. |
| `pendingAnchors?` | Early subscribe with a promise of `{ taskHash, workerServicePubKey }` the caller already has; takes precedence over `waitForAnchors`. |
| `maxPendingFrames?` | Read-ahead bound before the anchors arrive (default `DEFAULT_MAX_PENDING_FRAMES`, 256). At the bound the SDK stops reading the subscription; nothing is dropped. |
| `beforeRecord?` | Stream before the chain records the dispatch (see below). `StreamBeforeRecordOptions` = `{ taskHash, builders, earliestSubmitHeight?, orderSequence?, modelId?, profileVersion? }`; pass the `openTask` result (the model is then taken from its `retryParams.order`). Needs `hub.getCurrentServiceKey` and the draw reads (`getEpochLengthBlocks`, `getBeacon`, `getBuilderVrfKey`, `getCandidatePoolSnapshot`, `getCandidatePoolSnapshotMember`), and `config.taskReader` for the confirmation. Explicit `taskHash` + `workerServicePubKey` + `dispatchTicketHash` take precedence; `waitForAnchors` / `pendingAnchors` are not used with it. |
| `signal?` | Abort: closes the subscription and any anchor wait, throws `OUTPUT_STREAM_ABORTED`. |

`OutputStreamEvent`:

```ts
{ kind: 'reset', previousDispatchTicketHash: string, dispatchTicketHash: string }
{ kind: 'chunk', seq: bigint, text: string, mmrRoot: Uint8Array, recorded?: boolean }  // recorded: only with beforeRecord
{ kind: 'fin', attested: true,  finishReason: FinishReasonV1 }
{ kind: 'fin', attested: false, finishReason: undefined }   // only under 'accept-unsigned'
```

- `reset` follows `NEXUS_INGRESS_ATTEMPT_STALE` and a replacement `DispatchResultHeaderV1`: the
  attempt was voided, so discard the text shown so far; the replacement starts again at seq 0.
- `text` is the frame's committed bytes decoded; the SDK strips nothing (Cortex strips the
  trailing EOS before committing). `mmrRoot` covers the committed bytes.
- The stream completes only on a fin whose `final_seq` and `output_mmr_root` match the
  locally verified prefix **and** whose Worker signature verifies. An unsigned fin is a bad
  frame under the default policy; under the explicit opt-in it ends the stream as
  `attested: false` and is never acked.
- Early subscribe: frames (and a fin) that arrive before the anchors are held unverified and
  never delivered, checkpointed or acked before they verify; once the anchors arrive they go
  through the same checks, in arrival order. The checks are the same as without early
  subscribe; the Worker's service key is read once, so a key rotated mid-stream is not covered
  (as before). If the anchor wait fails (no winner, timeout, inactive key, failed read), the SDK
  closes the subscription itself (nexus never ends it on a terminal task state) and throws that
  error. A subscription error before the anchors is handled after them, as a normal failed
  attempt. The idle timeout starts when the anchors are known.

**Streaming before the record (`beforeRecord`).** The Builder's first message on a
subscription is its signed `DispatchResultHeaderV1` for the task's current attempt, sent as
soon as a Worker accepted; it is sent again when the chain admits the record (RECORDED) or
refuses it (REJECTED). While the record is pending the Builder forwards only the first
`max_prerecord_output_tokens` of output. With `beforeRecord` the SDK does not read the chain
first:

- The header is checked with `verifyDispatchResultHeader` (§8.2a): the winner ticket binds
  this order and comes from one of `builders`, the accept is of that ticket by its target, the
  header and ticket are signed by the ticket's Builder and the accept by the Worker, the ticket's
  VRF draw is the one this order fixes and its target is in the epoch's candidate pool, and the
  Worker's current key is `ACTIVE`. Anything else is a bad source and nothing is delivered from
  it: the next source is tried, and with a single source the SDK subscribes to the same Builder
  again and gives up at the retry limit (`DATA_OUTPUT_STREAM_RETRIES_EXHAUSTED`).
- The draw needs the order's own `earliestSubmitHeight`, `orderSequence`, `modelId` and
  `profileVersion` (an `OpenTaskResult` has them all); without them every header is refused
  (`DATA_OUTPUT_DISPATCH_DRAW_UNVERIFIABLE`). An `orderSequence` that does not derive the
  stream's `taskId` is `SDK_LOCAL_TASK_ID_MISMATCH`.
- Frames are then verified exactly as usual against the header's ticket and the Worker's
  current key, and delivered at once with `recorded: false`.
- Signer keys are read once per stream (the Builder keys as soon as the stream starts), so the
  header the Builder re-sends on every record status change and resubscription is verified
  without a chain read; a header that does not verify with the cached keys is verified once
  more with fresh reads. The chain confirmation always reads afresh.
- The draw's reads (epoch length, epoch beacon, Builder VRF key, candidate pool snapshot and
  membership) are kept per client, across streams, and each verified ticket is remembered, so a
  re-sent header costs no read and no VRF computation. The epoch length, the beacon and the
  Builders' VRF keys are read while the subscription opens. A header refused for the Builder's
  VRF key or proof is verified once more with fresh reads. `invalidateChainReadCache()` drops
  them.
- A RECORDED header (or a verified fin, whichever comes first) starts a chain read
  (`waitForOutputTrustAnchors`, paced by `admissionWait`'s `pollIntervalMs` / `timeoutMs`). When
  the anchors name the same `task_hash`, ticket and Worker with the same key, later chunks carry
  `recorded: true` (which also confirms the earlier ones). When the chain recorded another
  attempt of the task, a `reset` switches to it and its output streams from seq 0. A chain
  `task_hash` that is not the signed one, or the same ticket with another Worker or key, ends
  the stream with `DATA_OUTPUT_DISPATCH_ANCHOR_MISMATCH`; a failed or timed-out read ends it
  with that error.
- A REJECTED header ends the stream with `OUTPUT_RECORD_REJECTED` (re-sign the order with
  `OpenTaskResult.retryParams` to try again).
- `fin` and the ack only ever follow a confirmed record: a fin that arrives first is verified
  and held until the chain confirms the attempt.
- After `NEXUS_INGRESS_ATTEMPT_STALE` the replacement header is verified the same way (not
  through `resolveDispatchResult`) and is provisional until the chain records it.
- Without `beforeRecord` nothing changes, and chunks have no `recorded` field.
- Trust: the SDK verifies the signatures, the ticket and the accept, and the ticket's VRF draw
  against this order (epoch, seed, the Builder's VRF key, proof and output, and that the target is
  in the epoch's candidate pool with a weight for the order's model profile). It does not verify
  the draw order or the roster, so output delivered with `recorded: false` still trusts the
  dispatching Builder's statement of which pool member won: a Builder can name any member of the
  pool. The exposure is bounded by the chain's `max_prerecord_output_tokens`, and if the chain
  records another attempt the stream resets.
- `config.taskReader`, `hub.getCurrentServiceKey`, the hub's draw reads and `admissionWait`'s `pollIntervalMs` /
  `timeoutMs` are checked when the stream starts (`SDK_LOCAL_TRUST_ANCHORS_UNCONFIGURED`,
  `SDK_LOCAL_POLL_INTERVAL_INVALID`, `SDK_LOCAL_TIMEOUT_INVALID`), before anything is subscribed.

### 8.4 Fetch (whole object)

```ts
async fetchTaskOutput(p): Promise<{ bytes, text, outputHash, taskHash, chunks, sizeBytes, mediaType, receipt? }>
```

`p` = `{ sessionId, taskId, taskHash?, outputHash?, anchors?, builderAddress,
expiresAtHeight?, maxRangeBytes?, rangeAttempts? }`. An image/video task (its profile's runtime
class is `DIFFUSION_STEP_SAMPLE_V1`, read through `config.hub.getProfile` into
`anchors.runtimeClass`) is refused with `SDK_LOCAL_OUTPUT_IS_A_FILE`: its output is one delivered
file, `fetchGeneratedFile` (§8.10); that method refuses a text task with
`SDK_LOCAL_OUTPUT_NOT_A_FILE`. Anchors without a runtime class (no `getProfile`, or caller-made)
are not checked. Fetches in ranges (≤
`DEFAULT_MAX_RANGE_BYTES` = 8 MiB), checks each range's `served_range` and chunk offsets,
retries a range that failed on transport (with backoff), checks the metadata against the
accepted receipt, and computes the MMR root against `output_hash`. A size-0 object is
returned verified as one zero-length leaf without a fetch. `bytes` is the committed object;
`text` is its decoding, with nothing stripped.

### 8.5 Confirmation

```ts
confirmOutput(p: ConfirmOutputParams): ConfirmedOutputEvent
confirmOutputWithReceipt(input: ConfirmOutputWithReceiptInput): ConfirmedOutputEvent
```

Upgrade locally verified output to **confirmed** using the on-chain
`InferReceipt.output_hash`, leaf count, and byte size.

### 8.6 OpenAI chat SSE

```ts
type OutputDeliveryMode = 'provisional' | 'confirmed-only'
type OpenAIFinishReason = 'stop' | 'length'
const DEFAULT_CONFIRMED_ONLY_MAX_BUFFERED_BYTES = 16 * 1024 * 1024
const OPENAI_SSE_OBFUSCATION_MIN_LENGTH = 8
const OPENAI_SSE_OBFUSCATION_MAX_LENGTH = 48

function openAIFinishReason(reason: FinishReasonV1): OpenAIFinishReason
async function* toOpenAIChatSSEIterable(events, context, options?): AsyncIterable<Uint8Array>
function toOpenAIChatSSE(events, context, options?): ReadableStream<Uint8Array>
```

Adapters that turn `VerifiedOutputEvent` (the `streamOutput` stream) into OpenAI
`chat.completion.chunk` SSE, for Node (`Iterable`) and browser (`ReadableStream`).
`OpenAIChatSseContext` = `{ id, taskId, taskHash, model, created, choiceIndex?, systemFingerprint? }`:
`taskId` / `taskHash` are `0x` Hash32 text (they tie a `confirmed` event to this task), `created`
is Unix seconds, `choiceIndex` defaults to 0, and `systemFingerprint` is written on every chunk
(`null` when omitted). `OpenAIChatSseOptions` = `{ delivery?, maxBufferedBytes?, signal?,
includeObfuscation? }`: the delivery mode (`provisional` = stream as frames arrive;
`confirmed-only` = buffer and emit only after confirmation), the buffer cap, an abort signal,
and whether every chunk carries a random `obfuscation` padding (default false; OpenAI's default
is true). Build a `VerifiedOutputFinEvent` only from an `attested: true` fin.

Chunk shape, as OpenAI sends it: a first chunk `delta: {"role":"assistant","content":""}`, the
content chunks, a terminal chunk with `delta: {}` and the finish_reason, then `data: [DONE]`.
Every choice carries `logprobs: null` (the chain keeps no logprobs). This adapter passes the
committed text through as `content`; for tool calls and reasoning separation use the assistant
adapter in 8.8. Not produced by either: `usage` (`include_usage`) and `service_tier`.

### 8.9 Image and video generation (imgvid-check)

```ts
imgvidRegistryFromJson(json): ImgvidRegistry          // registry.json (ivc-registry-1) or the same fields on chain
checkImgvidRequest(reg, req: ImgvidRequest): string[] // [] when registered
assertImgvidRequest(reg, req): void                    // SDK_LOCAL_IMGVID_REQUEST_INVALID, details.errors
imgvidWorkUnits(reg, req): number                      // the spec's W; SDK_LOCAL_IMGVID_SPEC_NOT_OPEN without one
// order input and request assembly (ADR-0046 decision 4, wire#69 §4.2–4.3):
imgvidOrderInputJson(input: ImgvidOrderInput): string  // { prompt, negativePrompt, seed, guidanceMilli } -> input bytes
parseImgvidOrderInput(bytes): { ok: true, input } | { ok: false, reason }
randomImgvidSeed(): bigint                             // uniform in [0, 2^63)
assembleImgvidRequest({ registryJson, registrationHash, taskType, workUnits, taskId, input }): { request, model }
imgvidRequestJson(req): string                         // the request for ivc, seed an integer
imgvidModelId(envClassId, entry): string               // SHA256(canon([env_class_id, entry]))
imgvidModelForRegistration(registryJson, registrationHash): ImgvidRegisteredModel
imgvidSpecForWorkUnits(model, workUnits, taskType): ImgvidSpec
imgvidRequestId(taskId): string                        // 64 lowercase hex, no 0x
imgvidFileProofFromJson(json): ImgvidFileProof         // the Worker's `ivc proof` output
checkImgvidDeliveredFile({ registry, request, root, file, proof }): { ok, receipt? }
verifyImgvidDeliveredFile({ registry, request, root, file, proof, receipt? }): ImgvidFileReceipt
imgvidSampleSteps(beacon, requestId, steps): [number, number]
// the commitment itself:
imgvidLeafHash, imgvidNodeHash, imgvidRoot, imgvidAuditPath, imgvidRootFromPath, imgvidLeafCount, imgvidLeafPosition, IMGVID_LEAF
```

The client side of the image/video check plan (TrueOpen/imgvid-check,
`docs/图片视频模型检测方案_交付版_2026-12-04.md` §2.2, §2.4, §2.6), ported from its Python
reference and checked against vectors generated from it (`test/fixtures/vectors/imgvid_v1.json`,
`scripts/gen-imgvid-vectors.py`):

- **Request check** (`registry.check_request`). The model must be registered, and (width, height,
  frames, steps) must be one of its specs; guidance in (1, 20]; seed an integer in [0, 2^63)
  (a `bigint`); prompt non-empty; negative_prompt a string or null; request_id 1..128 characters.
  Width, height, steps and frames must be integers (a fraction or a boolean does not match a spec).
  The errors are the reference's, in its order. request_id length counts Unicode code points, as
  Python's `len()` does; the commitment hashes its UTF-8 bytes. A request_id that is not
  well-formed UTF-16 (a lone surrogate) is refused as well (`request_id must be well-formed
  Unicode`), since `TextEncoder` would substitute U+FFFD where the reference cannot encode it at
  all; the leaf hash and the sampling refuse it too. `imgvidRegistryFromJson` refuses a registry
  whose `format` is not `ivc-registry-1`.
- **Work units W.** Each open spec carries `work_units` (batch-1 time on the registered GPU from
  generation to the encoded file, 1 W = 10 ms). Under ADR-0046 (proposed) the order's
  `max_output_tokens` is W and the receipt's output count must equal it. `imgvidWorkUnits` returns it
  for a registered request; a spec without W (registered but not open) is
  `SDK_LOCAL_IMGVID_SPEC_NOT_OPEN`.
- **Order input** (TrueOpen/wire#69, `docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md` §4.2). One UTF-8
  JSON object with exactly `prompt` (not empty), `negative_prompt` (a string, never omitted or
  null), `seed` (a decimal string in [0, 2^63), no leading zero) and `guidance_milli` (an integer,
  guidance × 1000, in (1000, 20000]); `input_hash` is the SHA-256 of the exact bytes.
  `imgvidOrderInputJson` writes them compactly with sorted members; draw the seed once with
  `randomImgvidSeed` (8 bytes from the platform's cryptographic source, top bit cleared) before
  signing and keep the bytes. An input a reader would refuse is `SDK_LOCAL_IMGVID_INPUT_INVALID`
  (`details.reason`). `parseImgvidOrderInput` reads input bytes as the Builders and panel members
  do: it parses, never re-encodes (whitespace, member order and escapes are free), and returns the
  first rule broken in the contract's order: `invalid_utf8`, `not_json` (a byte order mark
  included), `not_object`, `duplicate_key`, `unknown_key`, `missing_key`, `wrong_type` (a fraction
  or an exponent for `guidance_milli` included), `invalid_utf8` (an escaped unpaired surrogate),
  `prompt_empty`, `seed_format`, `seed_range`, `guidance_range`.
- **Request assembly** (ADR-0046 decision 4, wire#69 §3, §4.3, imgvid-check delivery doc §2.2 as
  of `bdba836`). `assembleImgvidRequest` completes the order input from the chain. The model is the
  entry of `registry.json` whose model id `SHA256(canon([env_class_id, entry]))` equals the
  profile's `registration_hash` (`canon` is the reference's `json.dumps(sort_keys=True,
  separators=(",", ":"), ensure_ascii=False)`); the id is recomputed from the entry, not read from
  `model_ids`, and an entry holding a non-integer number, an integer beyond 2^53 or a key outside
  the Basic Multilingual Plane is refused (`SDK_LOCAL_IMGVID_REGISTRY_INVALID`), since JavaScript
  would not write the same bytes. No match is `SDK_LOCAL_IMGVID_MODEL_NOT_REGISTERED`. Width,
  height, frames and steps come from the spec whose `work_units` equals the order's W
  (`max_output_tokens`) and which matches the task type (`TASK_TYPE.IMAGE_GENERATION` / `VIDEO_GENERATION`: frames null for
  IMAGE_GENERATION, not null for VIDEO_GENERATION); none is `SDK_LOCAL_IMGVID_SPEC_NOT_OPEN`, the
  task has no request. request_id is the task id as 64 lowercase hex without `0x`; guidance is
  `guidance_milli / 1000`. The result must pass the request check. `imgvidRequestJson` writes the
  request for `ivc` with the seed as an exact JSON integer; the request is never hashed, so its
  form is free, and the SDK writes checker canonical JSON (sorted keys, guidance as a float), as
  wire's vectors do.
- **Delivered file** (`gateway.check_file`). The file's SHA-256 is the FILE leaf, the last of
  `steps × calls_per_step + steps + 2` leaves. The proof must name the request, that leaf count and
  that position, and its RFC 6962 audit path must lead to the request's root on chain (bytes, or
  hex with or without `0x`). `checkImgvidDeliveredFile` returns `{ ok, receipt }` as the reference
  does. `verifyImgvidDeliveredFile` throws `DATA_IMGVID_FILE_MISMATCH` when the file is not the
  committed one, and with the gateway's `receipt` also requires it to name this request, root, file
  hash and size (`DATA_IMGVID_RECEIPT_MISMATCH`). An unregistered model is
  `SDK_LOCAL_IMGVID_REQUEST_INVALID`, since the leaf count follows from the registration.
- **Sampled steps** (`derive_sample`). `h = SHA256("IVC-SAMPLE-1" || beacon || request_id)`; first
  `= u64be(h[0:8]) mod ⌊S/2⌋`, second `= ⌊S/2⌋ + u64be(h[8:16]) mod (S − ⌊S/2⌋)`. Fewer than 2 steps is
  `SDK_LOCAL_IMGVID_STEPS_INVALID`.

These are building blocks. The chain and platform contract (how an image/video order is placed,
where its root and receipt are read, how the gateway serves the file) is not in wire yet; once
it is, `openTask` and the fetch path will use them.

### 8.7 Checkpoint codec

```ts
const OUTPUT_STREAM_CHECKPOINT_JSON_FORMAT_V1 = 'trueopen-output-stream-checkpoint-v1'
function serializeOutputStreamCheckpoint(checkpoint: OutputStreamVerifierCheckpoint): string
function deserializeOutputStreamCheckpoint(json: string): OutputStreamVerifierCheckpoint
```

JSON round-trip for a verifier checkpoint (MMR peaks + leaf count + last seq, and since schema 2
the verified Fin), so a caller can persist resumable-stream state across restarts.

### 8.8 Assistant messages and the OpenAI format

```ts
// Neutral assistant view (tool calls and reasoning parsed from the committed text)
client.assistantTurn(p: AssistantTurnParams): AsyncIterable<AssistantTurnEvent>
client.streamAssistantMessage(p: StreamOutputParams & ToolCallParams): AsyncIterable<AssistantStreamEvent>
client.confirmAssistantMessage(p: ConfirmOutputParams & ToolCallParams): ConfirmedAssistantMessage
client.fetchAssistantMessage(p: FetchAssistantMessageParams & ...): Promise<ConfirmedAssistantMessage>
client.profileParsers(taskId: string): Promise<ProfileParsers>
client.toolCallIdFormat(modelId: string, profileVersion: bigint): Promise<ToolCallIdFormat | undefined>

// OpenAI rules (sdk_详细设计 §5.5)
function openAIFinishReasonOf(m: ConfirmedAssistantMessage): 'stop' | 'length' | 'tool_calls' | undefined
function newToolCallId(format: ToolCallIdFormat): string   // 'OPENAI_CALL_PREFIX' | 'MISTRAL_ALNUM_9'

// OpenAI chat.completion.chunk SSE of one assistant turn
async function* toOpenAIAssistantSSEIterable(events, context, options): AsyncIterable<Uint8Array>
function toOpenAIAssistantSSE(events, context, options): ReadableStream<Uint8Array>
// events: client.assistantTurn(...); context: OpenAIChatSseContext (8.6);
// options: { toolCallIdFormat: ToolCallIdFormat, includeObfuscation?: boolean }
```

The SDK parses the committed output with the parsers the task's profile pins on chain
(`tool_call_parser`, `reasoning_parser`) and confirms it against the receipt. A
`ConfirmedAssistantMessage` is `{ role, content, toolCalls: [{ name, arguments }],
reasoningContent?, confirmation, finishReason? }`: only its calls may be executed, and
`finishReason` is the protocol reason from the Worker-signed Fin (undefined when unavailable). The
built-in parsers (`hermes@1`, `qwen3_coder@1`, `qwen3@1`) follow wire's `docs/TOOL_CALL_PARSER_V1.md`
and `docs/REASONING_PARSER_V1.md` (wire #51) and pass its shared vectors (`testdata/v1/parser/`), so
they are `vector-verified` and used with no opt-in; `allowUnverified` is only for a custom parser
registered `unverified`.

A parser's result depends only on the committed output, the parser `(name, version)` and the
verified finish reason; the request's `tools` are not an input. Common to both tool-call parsers:
a block runs from `<tool_call>` to the first `</tool_call>`, matched on bytes (even inside a JSON
string or a parameter value); a block whose payload breaks the parser's rules is malformed and
its raw bytes stay in `content`, without affecting the other blocks; whitespace-only text between
blocks or after the last one is layout and is dropped, while text before the first block and any
other outside text is kept verbatim.

- `hermes@1`: the payload, trimmed, must be exactly one strict JSON object with a string `name`
  and, optionally, an object `arguments` (passed through as its exact bytes; `"{}"` when absent).
  `arguments` that is not an object, `name` or `arguments` twice, nesting deeper than 64, an
  unpaired `\u` surrogate escape or trailing bytes make the block malformed. `parameters` is not
  an alias.
- `qwen3_coder@1`: the payload must match `<function=NAME>` ... `</function>` with
  `<parameter=KEY>VALUE</parameter>` elements and only whitespace between them; a missing
  `</function>`, an open parameter with no `</parameter>` left, a repeated KEY or a space inside a
  tag is malformed. VALUE runs to the first `</parameter>`, loses one wrapping LF each side and
  is kept as a JSON string, verbatim; no tool schema is read, so convert values against your own
  schema if you need numbers or objects.

`qwen3@1` (reasoning) has an implicit start marker: the output opens in reasoning whether or not it
starts with `<think>`, and reasoning runs to the first `</think>`. With no `</think>` the whole
output is `reasoningContent`, `content` is empty and no tool call is parsed. Every LF at the edges
of the reasoning, and at the start of what follows `</think>`, is layout and is dropped (CR, SP and
HT are kept). An empty span (`<think>\n\n</think>`) gives `reasoningContent: ""`, present but
empty; in the stream it is one `reasoning` event with empty text. A profile whose chat template
does not think pins no reasoning parser.

A final call whose closing marker never came is a call only if the Fin says the model stopped by
itself (`EOS_TOKEN` / `STOP_SEQUENCE` / `STOP_TOKEN`) and the parser defines recovery: `hermes@1`
recovers a body that is a complete JSON object with a string `name`, `qwen3_coder@1` recovers
nothing. Otherwise -- a truncation, a user stop, no signed Fin, or no recovery defined -- it stays in
`content` as text. The body is judged on the raw committed bytes; no stop string is stripped.

Division of work (sdk_详细设计 §5.5): the SDK supplies the finish_reason mapping and ids in the
manifest's `call_id_format` (read with `toolCallIdFormat`; needs `config.manifestSource`); the
Provider decides when to assign each id and builds `type`, `index` and the envelope. A turn cut
off by `MAX_OUTPUT_TOKENS` keeps the calls it closed and reports `"length"`.

`toOpenAIAssistantSSE` turns one `assistantTurn` into OpenAI `chat.completion.chunk` SSE, in the
same chunk shape as 8.6 (role chunk first, `logprobs: null`, `system_fingerprint`, optional
`obfuscation`):

- content is streamed as it verifies; **reasoning is dropped**, as OpenAI's Chat Completions
  returns none;
- tool calls and the finish_reason are sent only after the confirmed message, one chunk per call
  (`index`, an id in `toolCallIdFormat`, `type: "function"`, the name and arguments as written);
- the finish_reason is `stop`, `length`, or `tool_calls` when the confirmed parse has calls;
- it fails closed, with no terminal chunk and no `[DONE]`, when the turn ends without a confirmed
  message, the confirmed message is for another task, its content differs from what was streamed,
  or the protocol finish reason is unavailable.

```ts
const callIdFormat = await client.toolCallIdFormat(modelId, profileVersion); // once per profile
const sse = toOpenAIAssistantSSE(
  client.assistantTurn({ sessionId, taskId }),
  { id: `chatcmpl-${taskId}`, taskId, taskHash, model, created: Math.floor(Date.now() / 1000) },
  { toolCallIdFormat: callIdFormat ?? 'OPENAI_CALL_PREFIX' },
);
```

To keep the reasoning (for example in `delta.reasoning_content`), build the chunks yourself:

```ts
const callIdFormat = await client.toolCallIdFormat(modelId, profileVersion); // once per profile
for await (const e of client.assistantTurn({ sessionId, taskId })) {
  if (e.kind === 'reasoning') send({ delta: { reasoning_content: e.text } });
  if (e.kind === 'content') send({ delta: { content: e.text } });
  if (e.kind === 'reset') { /* voided attempt: discard what was sent; the replacement is parsed from scratch */ }
  if (e.kind === 'confirmed') {
    const m = e.message;
    const toolCalls = m.toolCalls.map((c, index) => ({
      index, id: newToolCallId(callIdFormat!), type: 'function',
      function: { name: c.name, arguments: c.arguments },
    }));
    if (toolCalls.length > 0) send({ delta: { tool_calls: toolCalls } });
    const finish = openAIFinishReasonOf(m);
    if (finish === undefined) throw new Error('finish_reason unavailable'); // never guess
    send({ delta: {}, finish_reason: finish });
  }
}
```

For a non-streamed reply, `fetchAssistantMessage({ sessionId, taskId, ... })` returns the same
`ConfirmedAssistantMessage`; without `builderAddress` it asks the task's Task Builders
concurrently and takes the first one that stored the signed Fin. In the message, `content` is `null` on a turn that only made calls.

**Starting a turn right after openTask.** `assistantTurn` does not need the task on chain yet.
The anchors (task_hash, winner key, dispatch ticket) are waited for by `streamOutput`, with the
`waitForAnchors` / `pendingAnchors` / `admissionWait` / `beforeRecord` you pass, or by default
`waitForAnchors: { sessionId }`. The parsers come from the model profile: pass `model:
{ modelId, profileVersion }` (an OpenTaskResult passed as `beforeRecord` provides it) to read them
at once; otherwise they are read from the task once the chain has it, polled with the same
`pollIntervalMs` / `timeoutMs` (`OUTPUT_TRUST_ANCHOR_TIMEOUT` when it never arrives). The
confirmation reads the task_hash and ticket from chain after the receipt.

**Two stages.** `assistantTurn` is `streamAssistantMessage` followed by `confirmAssistantMessage`
with the receipt read for you. Call them yourself to control the receipt read or to keep the
checkpoint across processes:

```ts
const parsers = await client.profileParsers(taskId);
let checkpoint;
for await (const e of client.streamAssistantMessage({
  sessionId, taskId, ...parsers, onCheckpoint: (c) => { checkpoint = c; },
})) {
  // e.kind: 'reasoning' | 'content' | 'tool-call-provisional' | 'reset' -- a provisional call is for
  // display only and must not be executed; 'reset' discards what was shown (voided attempt)
}
const { taskHash, dispatchTicketHash, receipt } = await client.resolveOutputTrustAnchors(taskId, { withReceipt: true }); // receipt undefined until on chain: poll
const m = client.confirmAssistantMessage({ taskId, taskHash, dispatchTicketHash: dispatchTicketHash!, checkpoint, receipt, ...parsers });
// m.toolCalls is the executable list
```

Give `confirmAssistantMessage` the same parser refs (or the same resolved `parser` /
`reasoning`) as the stream: the confirming step must not parse more permissively than the stream
did, or a call the model only drafted while reasoning would become executable. Both methods also
take an already-resolved `{ parser, reasoning? }` instead of the refs.

**Resolution.** `toolCallParser` / `reasoningParser` are looked up in `registry`
(default `BUILTIN_TOOL_CALL_PARSERS`: `hermes@1`, `qwen3_coder@1`) and `reasoningRegistry`
(default `BUILTIN_REASONING_PARSERS`: `qwen3@1`). A parser that is not pinned, unknown to the
registry, or registered `unverified` without `allowUnverified` (the built-ins are
`vector-verified`) is not used, and the output is still delivered
without that view. A pinned reasoning parser that does not resolve disables the tool-call parser
too (the whole output is content), so a call written while reasoning is never parsed.

**Custom parsers and the views without a client:**

```ts
function deriveAssistantStream(source: AsyncIterable<{ kind: 'chunk'; text } | { kind: 'fin'; finishReason? }>, opts: DerivedViewOptions): AsyncIterable<AssistantStreamEvent>
function deriveAssistantMessage(text: string, opts: DerivedViewOptions): DerivedAssistantMessage
function confirmAssistantMessageWithReceipt(input, opts: DerivedViewOptions): ConfirmedAssistantMessage
// DerivedViewOptions = { parser: ToolCallParser; reasoning?: ReasoningParser; finishReason? }
// finishReason: the verified Fin's reason, needed only by deriveAssistantMessage (it decides
// whether an unclosed final call is recovered); the stream and confirmation take it from the Fin

function createToolCallRegistry(entries: { parser: ToolCallParser; conformance: 'unverified' | 'vector-verified' }[]): ToolCallRegistry
function createReasoningRegistry(entries: { parser: ReasoningParser; conformance }[]): ReasoningRegistry
function createMarkerReasoningParser(ref: ParserRef, markers: { startMarker, endMarker, startMarkerClass: 'explicit' | 'implicit', trimNewlines? }): ReasoningParser
function createMarkerStreamState(opts: MarkerStreamOptions): ToolCallStreamState   // the marker state machine the built-in tool parsers use
```

A `ToolCallParser` is `{ name, version, parseComplete(text, opts?), createStreamState() }`; its
streaming and whole-text results must agree under every frame split. Register it with
`createToolCallRegistry` and pass the registry as `registry`. The built-in parser objects are
exported as `hermesParser`, `qwen3CoderParser` and `qwen3ReasoningParser`.

---

### 8.10 Image and video orders (wire#69)

```ts
client.imgvidRegistration(modelId, profileVersion): Promise<ImgvidRegistration>   // manifest, registry entry, open specs
client.prepareImgvidOrder({ modelId, profileVersion, workUnits, prompt, negativePrompt?, seed?, guidanceMilli, priceBid? })
  : Promise<ImgvidOrderParts & { registration, quote }>                            // { taskType, payload, generationParams, inputMediaType, spec, input }
client.fetchGeneratedFile({ sessionId, taskId, builderAddress?, taskType?, ... })
  : Promise<{ bytes, mediaType, outputHash, sizeBytes, builderAddress, receipt?, workUnits? }>   // workUnits: the receipt's count
imgvidOrderParts({ registered, taskType, workUnits, input }): ImgvidOrderParts    // the same without the client
diffusionGenerationParams(workUnits: bigint): GenerationParamsV1
ManifestSource.fetchIvcRegistry(manifest: DiffusionModelManifestV1): Promise<IvcRegistryFetchResult>
parseDiffusionModelManifestV1(bytes), diffusionModelManifestHash(bytes), isDiffusionManifest(m)
TASK_TYPE.IMAGE_GENERATION (5), TASK_TYPE.VIDEO_GENERATION (7), RUNTIME_CLASS_DIFFUSION
```

An image/video profile has runtime class `DIFFUSION_STEP_SAMPLE_V1`
(`third_party/wire/docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md`).

- **Manifest and registry** (§3, §8). `verifyManifestBytes` picks the manifest_hash domain from the
  profile's runtime class on chain: `TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1` for a diffusion profile,
  `TRUEOPEN_MODEL_MANIFEST_V4` otherwise. A diffusion manifest has the V4 sections without
  `output_decoding`, `tool_calling` and `reasoning_parsing`, plus `ivc_registry`, whose `model_id`
  must equal the registration_hash of the one version-3 WORKER_ANCHOR_OPENING requirement (and the
  profile's, which `HubReader` reads as `registrationHash`). `ManifestSource.fetchIvcRegistry`
  fetches the registry it names under the manifest's downloader obligations and 4 MiB bound
  (`registry_uri` through the SSRF-safe fetcher or the IPFS gateway, then the mirrors with
  `{manifest_hash}` replaced by `registry_sha256`), and accepts it only when its SHA-256 is
  `registry_sha256` and the named entry's recomputed model id is `ivc_registry.model_id`
  (`IVC_REGISTRY_HASH_MISMATCH`, `IVC_REGISTRY_INVALID`, `IVC_REGISTRY_UNAVAILABLE`).
  `client.imgvidRegistration` does both (config.manifestSource) and lists the entry's open specs;
  a text profile is `SDK_LOCAL_IMGVID_PROFILE_NOT_DIFFUSION`.
- **Order** (§4.1–4.3). `prepareImgvidOrder` picks the spec whose W is `workUnits`; its task type
  is IMAGE_GENERATION for an image spec and VIDEO_GENERATION for a video one, which the profile must
  declare. It returns the order input bytes (§4.2; the seed drawn with `randomImgvidSeed` when none
  is given, and returned in `input` for re-signing the same order), `diffusionGenerationParams(W)`
  (max_output_tokens W, max_output_duration W × 10 ms, sampling off, temperature 0, top_p 1.0,
  top_k 0, seed 0, no penalties, repetition 1.0, no stops) and `inputMediaType: 'application/json'`.
  The full request that follows must pass the request check, as the dispatch Builder requires.
  Spread the parts into `openTask`'s `order` and `inputMediaType` with your own amounts, buckets
  and window: `price_bid`, the profile reference price and `min_order_value` are per million work
  units, so the inference charge is `floor(W × price_bid / 1e6)` and fee rule 3 applies unchanged.
  No input token count is signed for an image/video order (config.inputTokenCounter is skipped).
  `quote` is the price at `priceBid` (default: the profile's reference price), in work units:
  `inferenceFee` = floor(W × price_bid / 1e6), `verifyFee`, `orderValue` and the profile's
  `minOrderValue`; the routing and model revenue maxima and the tx fee reserve come on top.
- **Delivered file** (§4.4). The Worker uploads the PNG / MP4 whole; the receipt's output_hash is
  its SHA-256, output_size_bytes its length, output_leaf_count 1, and generated_token_count W. The
  Builder releases it only after the chain accepted the receipt. `fetchGeneratedFile` fetches it in
  ranges and checks the SHA-256 (`DATA_OUTPUT_HASH_MISMATCH`) and, with the receipt read, the size
  and leaf count (`DATA_OUTPUT_SIZE_MISMATCH`). The media type must be image/png or video/mp4
  (matching `taskType` when given) and agree with the file's signature (the PNG signature, an MP4's
  leading `ftyp` box), else `DATA_OUTPUT_MEDIA_TYPE_MISMATCH`. Without `builderAddress` it asks the
  task's Task Builders one at a time in rank order; a Builder that fails part way is left and the
  next resumes at the first missing byte, a file assembled from several Builders that does not
  match is fetched again whole from one, and when none returns the file the error is
  `DATA_OUTPUT_ALL_BUILDERS_FAILED` (retriable). There are no chunk_lengths, no Fin and no output
  frames, so `fetchTaskOutput` and `streamOutput` do not apply to such a task.


### 8.11 Speech orders (wire `docs/ANCHOR_SPEECH_GENERATION_V1.md`)

```ts
client.speechRegistration(modelId, profileVersion): Promise<SpeechRegistration>   // manifest, speech entry, open tiers
client.prepareSpeechOrder({ modelId, profileVersion, phonemes, voice, seed?, workUnits?, priceBid? })
  : Promise<SpeechOrderParts & { registration, quote }>                            // { taskType: 8, payload, generationParams, inputMediaType, spec, units, input }
client.fetchGeneratedFile({ sessionId, taskId, taskType: TASK_TYPE.SPEECH_GENERATION, ... })   // mediaType 'audio/wav'
speechOrderParts({ registered, input, workUnits? }): SpeechOrderParts             // the same without the client
parseSpeechOrderInput(bytes), speechOrderInputJson(input)                         // §3
speechRequestFor({ registryJson, registrationHash, taskType, workUnits, taskId, input }), assembleSpeechRequest(...), speechRequestJson(req)   // §4
speechModelForRegistration(registryJson, registrationHash), speechSpecForPhonemes(model, phonemes), speechUnits(phonemes)
speechWavSampleFrames(file, channels, sampleRate), speechWavHeader(...), speechFileLeafHash(requestId, fileSha256),
speechLeafCount(sampleFrames, chunkSamples), checkSpeechDeliveredFile({ model, requestId, root, file, path }), verifySpeechDeliveredFile(...)   // §5
ManifestSource.fetchSpeechRegistry(manifest): Promise<SpeechRegistryFetchResult>
TASK_TYPE.SPEECH_GENERATION (8), SPEECH_TASK_TYPE; TASK_TYPE.AUDIO_GENERATION (9) is reserved
```

A text-to-speech profile is a diffusion-class profile (`DIFFUSION_STEP_SAMPLE_V1`, the same
manifest kind, order shape, receipt and whole-file delivery as §8.10) whose registry entry has
`kind: "speech"`. What differs:

- **Registry entry** (§2). `speech`: `input` (`phonemes`), `sample_rate`, `channels`,
  `chunk_samples`, `voices`, `alphabet`; `specs[]` are input length tiers (`max_units`, `batch_cap`,
  `work_units` when open). `imgvidRegistryFromJson` leaves a speech entry out of its models, so a
  registry that holds both kinds serves both; `imgvidModelForRegistration` refuses a speech entry
  and `speechModelForRegistration` an image/video one.
- **Input** (§3). One JSON object with exactly `phonemes`, `voice` and `seed` (a decimal string in
  [0, 2^63)). The signed input is the phonemes: text is converted before signing, by the
  application. `parseSpeechOrderInput` returns the first rule broken, in the contract's order
  (`invalid_utf8`, `not_json`, `not_object`, `duplicate_key`, `unknown_key`, `missing_key`,
  `wrong_type`, `phonemes_empty`, `voice_empty`, `seed_format`, `seed_range`).
- **Tier and request** (§4). The length of an input is its number of Unicode code points
  (`speechUnits`; a code point outside the Basic Multilingual Plane counts one, not two). An order
  names the smallest open tier that fits (`speechSpecForPhonemes`); `prepareSpeechOrder` picks it
  and sets max_output_tokens to its W. `speechRequestFor` returns the checker request or the first
  refusal: `work_units_not_registered`, `spec_does_not_match_task_type`, `voice_not_registered`,
  `phoneme_not_in_alphabet`, `length_not_in_spec`. The throwing forms raise
  `SDK_LOCAL_SPEECH_REQUEST_INVALID` with `details.reason` (`SDK_LOCAL_SPEECH_INPUT_INVALID` for an
  input rule).
- **Delivered file** (§5). A canonical 16-bit PCM WAV, media type `audio/wav`.
  `fetchGeneratedFile` checks its SHA-256 against the accepted receipt as for a PNG or MP4, and that
  it starts with a RIFF/WAVE header. `checkSpeechDeliveredFile` is the Task Builder's check: the
  exact 44-byte header for the entry's channels and sample rate, and the `AUD1` file leaf's audit
  path in a tree of `ceil(frames / chunk_samples) + 2` leaves.

#### Qwen3-TTS text forms

```ts
client.prepareSpeechOrder({ modelId, profileVersion, text, language, voice?, instruct?, voicePrompt?, seed?, workUnits?, priceBid? })
speechTextOrderParts({ registered, input, workUnits? }): SpeechTextOrderParts        // { ..., input, form }
parseSpeechTextOrderInput(bytes, form), speechTextOrderInputJson(input, form)       // §3
speechTextRequestFor({ registryJson, registrationHash, taskType, workUnits, taskId, inputBytes }), speechTextRequestJson(req)   // §4
speechTextUnits(text), speechSpecForText(model, text), speechVoicePromptRefusal(model, prompt)
encodeVoicePrompt({ mode, spkEmb | spkEmbBf16Bits, refCodes?, refText? }), decodeVoicePrompt(prompt), bf16Bits(x)
```

An entry may register a text form instead of phonemes: `qwen-custom` (CustomVoice: `text`,
`language`, a registered `voice`, optional `instruct`), `qwen-design` (VoiceDesign: `text`,
`language`, required `instruct`, the voice description) or `qwen-clone` (Base: `text`, `language`,
`voice_prompt`). The entry's `speech` block then carries `units: "weighted-v1"`, `languages`, `instruct_max_units`, and for
cloning the voice profile limits (`spk_emb_dim`, `spk_emb_abs_max`,
`codebook_size`, `ref_frames`, `ref_text_max_units`; a frame is 16 codes); `SpeechModel.input` names the form. A text input
is tiered by its weighted length (`speechTextUnits`: Han ideographs and digits 3, kana and Hangul
2, other code points 1). The voice profile is signed as is: `spk_emb` is standard padded base64 of
little-endian bf16 values and, in `icl` mode, `ref_codes` of little-endian u16 codes, frame-major,
with `ref_text` the reference transcript. The SDK carries no encoder: the profile comes from the
platform's voice upload or the caller's own tooling. Additional refusals: input
`text_empty`, `voice_empty`, `instruct_empty`, `control_character`, `reserved_sequence`, `voice_prompt_malformed`, `ref_text_empty`, `spk_emb_encoding`, `spk_emb_not_finite`, `ref_codes_encoding`;
request `language_not_registered`, `voice_not_registered`, `instruct_too_long`, `spk_emb_dim`, `spk_emb_out_of_range`,
`ref_text_too_long`, `ref_frames_out_of_range`, `ref_codes_out_of_range`.

## 9. Chain access

### 9.1 Types

```ts
interface StreamStateView    // { sessionId, owner, nextExpectedSequence, lastActiveHeight, openPendingCount, status }
interface ChainTaskSnapshot  // { view: 'active'|'terminal', terminalPhase?, taskId, acceptedTaskHash, acceptedInputHash?, winnerWorker, receiptStatus?, assignmentStatus?, modelId, profileVersion, orderSequence }
interface InferReceiptView   // { taskId, winnerWorker, inferReceiptHash, outputHash, outputSizeBytes, outputLeafCount, generatedTokenCount }
```

`ChainTaskSnapshot` has a `view` discriminator. **Branch on `view`** before reading
`acceptedInputHash` / `receiptStatus` / `assignmentStatus` — they are `undefined` on the
compacted `terminal` arm, not `""`.

### 9.2 Readers

```ts
class HubReader        // hub.v1.Query over the gRPC-gateway REST API
class RestChainReader  // task.v1.Query (session / task / infer receipt)
```

`ProfileInfo.taskTypes` and `ProfileManifestState.taskTypes` both carry the enum names without
their prefix (`TEXT_GENERATION`, `CHAT`, `IMAGE_GENERATION`, `VIDEO_GENERATION`).

`HubReader` (`baseUrl`, `fetch?`, `retry?`; `fetch` defaults to the platform `fetch`, bound by
`platformFetch()`, and `SDK_LOCAL_FETCH_UNAVAILABLE` names the gap where there is none) reads: models (`listModels`), profiles
(`getProfile`), pricing, builder set by height (`getBuilderSetAtHeight`), service
descriptors (`getServiceDescriptor`), current service keys (`getCurrentServiceKey`, with the
previous proof key and an explicit `revokedHeight` when the chain reports them), the dispatch
draw's facts (`getEpochLengthBlocks`, `getBuilderVrfKey`, `getCandidatePoolSnapshot`,
`getCandidatePoolSnapshotMember`, with `getBeacon`),
`business_denom` (`getBusinessDenom`), and manifest state
(`getProfileManifestState`). Hash32 fields decode to `0x` + 64 lowercase hex through
`restHash32`: the `0x` form passes through, a protojson base64 value is converted, and a bare
64-hex string is refused. `RestChainReader` decodes its Hash32 fields (`session_id`, `task_id`,
`task_hash`, `model_id`, `output_hash`, ...) the same way; REST paths carry the `0x` string as is.

`RestChainReader` reads session state, session nonce, the task snapshot (`queryTask`), and
the infer receipt (`queryInferReceipt`). `withQueryRetry(policy, run)` retries only
retriable failures; `DEFAULT_QUERY_RETRY = { attempts: 3, baseDelayMs: 200 }`.

### 9.3 Writers & chain clients

```ts
connectTrueOpenChainClient(opts): Promise<{ client, ... }>
createTrueOpenChainClient(cfg)
class CosmjsChainWriter
composeChainClient(...)
const DEFAULT_TX_INCLUSION
```

`connectTrueOpenChainClient` wires the CosmJS read/write client over the RPC/REST
endpoints with the given signer. `CosmjsChainWriter` encodes and broadcasts
`MsgCreateSession` / `MsgCancelOrder` (`task-msgs.ts` holds `encodeMsgCreateSession`,
`decodeMsgCreateSessionResponse`, etc.), classifies a CheckTx rejection as
`CHAIN_TX_REJECTED`, and enforces the tx-inclusion policy. `taskRegistry` is the CosmJS
type registry.

### 9.4 Web3 transactions (EIP-712 wallets)

```ts
connectTrueOpenWeb3ChainClient({ rpcUrl, restUrl, wallet, signerAddress, typedDataChainId, fee, memo?, fetch?, inclusion? })
  : Promise<{ client: ChainClient; queryClient: StargateClient }>
createTrueOpenWeb3ChainClient({ rpc: Web3ChainRpc, restUrl, wallet, signerAddress, typedDataChainId, fee, ... }): ChainClient
class Web3TxBroadcaster implements TxBroadcaster   // new Web3TxBroadcaster({ rpc, wallet, typedDataChainId })
interface Web3ChainRpc { getChainId(); getAccount(address); broadcastTxSync(txBytes); getTx(hash) }
signWeb3Tx(input: SignWeb3TxInput): Promise<SignedWeb3Tx>   // { txBytes, signDoc, typedData, signature, pubKey }
assembleWeb3TxRaw(input: Web3TxRawInput): Uint8Array
encodeExtensionOptionsWeb3Tx(typedDataChainId): Uint8Array
const WEB3_EXTENSION_TYPE_URL = '/cosmos.evm.eip712.v1.ExtensionOptionsWeb3Tx'

aminoMsgCreateSession(m) / aminoMsgUpdateSessionKey(m) / aminoMsgCancelOrder(m): AminoMsg
const AMINO_NAME   // trueopen/x/task/MsgCreateSession | MsgUpdateSessionKey | MsgCancelOrder | MsgDepositSession | MsgWithdrawSession
canonicalAminoSignDoc({ chainId, accountNumber, sequence, fee, memo, msgs }): string
canonicalJson(value): string   // Go encoding/json + sdk.SortJSON output
cosmosWeb3TypedData(typedDataChainId, signDoc): TypedData
cosmosWeb3Domain(typedDataChainId): Eip712Struct
```

The node's second signature envelope (`app/account_ante.go`), for wallets that can only sign
typed data (`eip1193TypedDataSigner`, `keplrTypedDataSigner`, `privateKeyTypedDataSigner`):

- **TxBody**: exactly one Msg, the memo, one *critical* `extension_options` entry
  `ExtensionOptionsWeb3Tx { typed_data_chain_id }` (fee_payer / fee_payer_sig empty; non-critical
  options are refused by node). **AuthInfo**: one SignerInfo, `eth_secp256k1` compressed key, mode
  `SIGN_MODE_LEGACY_AMINO_JSON`, the account sequence; the fee with no payer / granter.
  **signatures**: one 65-byte R||S||V (V 27/28, low S).
- **Signed bytes**: the canonical Amino StdSignDoc (`account_number`, `chain_id`,
  `fee{amount,gas}`, `memo`, `msgs[{type,value}]`, `sequence`; integers as strings, keys sorted,
  Go's HTML-safe escaping). Amino values: `MsgCreateSession {signer_address, session_key?, initial_deposit:
  {atomic_units} (always, "0" when not prefunded), initial_builder}`,
  `MsgUpdateSessionKey {signer_address, session_id, set | clear: true}`, `MsgCancelOrder
  {session_id, order_sequence (absent when 0), signer_address}`, `MsgDepositSession
  {signer_address, session_id, amount: {atomic_units}}`, `MsgWithdrawSession {signer_address,
  session_id, amount: {amount: {atomic_units}} | close: true}` (wire
  `task/session_funding_amino_v1.json`); bytes in standard Base64, a grant
  as `{session_key, expiry_height, spend_cap: {atomic_units}}`. An update action that is not
  exactly one of `set` (a grant) / `clear: true` is `SDK_LOCAL_SESSION_KEY_INVALID`.
- **Typed data**: cosmos-evm v0.6.3 `WrapTxToTypedData` (primary type `Tx`, `msg0`, types
  inferred from the Msg JSON with descending field order) with TrueOpen's `Type...0` -> `Type...`
  rename; domain `{name: "Cosmos Web3", version: "1.0.0", chainId: typed_data_chain_id,
  verifyingContract: "cosmos", salt: "0"}`.
- **Account**: read from the chain (`account_number`, `sequence`). No stored key: the key is
  recovered from the signature. A stored key that does not derive the signer is
  `SDK_LOCAL_TX_PUBKEY_MISMATCH`; a missing account `CHAIN_ACCOUNT_NOT_FOUND`.
- **Refused locally**: `fee: 'auto'` (`SDK_LOCAL_TX_FEE_AUTO`; node simulates DIRECT only), a fee
  payer / granter or non-canonical amount (`SDK_LOCAL_TX_FEE_INVALID`), more than one Msg or a
  non-task Msg (`SDK_LOCAL_TX_MSG_UNSUPPORTED`), a Msg signer other than the wallet
  (`SDK_LOCAL_TX_SIGNER_MISMATCH`), a `typedDataChainId` outside 1..MaxInt64
  (`SDK_LOCAL_SIGNATURE_CHAIN_ID_INVALID`), a signature recovering to another address
  (`SDK_LOCAL_SIGNER_ADDRESS_MISMATCH`).

Broadcast, inclusion polling and failure classification are `CosmjsChainWriter`'s: the Web3
broadcaster only replaces signing.

---

## 10. Nexus transport, TLS & IngressClient

```ts
nexusIngressTransport(uri, tlsPubkeyHash?, policy?): Transport
nexusTransportOptions(uri, tlsPubkeyHash?, policy?): NexusTransportOptions
prewarmNexusConnections(uri, tlsPubkeyHash?, opts?: PrewarmNexusOptions): Promise<number>
sharedPinnedHttpsAgent(tlsPubkeyHash): PinnedHttpsAgent
class PinnedHttpsAgent
tlsPubkeyHashOfCertificate(cert): string   // sha256(SubjectPublicKeyInfo DER), 0x + 64 lowercase hex
isTLSPubkeyMismatch(err): boolean
```

Rules:

- `grpcs://` / `grpc://` normalize to `https://` / `http://`.
- https with an on-chain hash → `PinnedHttpsAgent` (no fallback).
- https without a hash → standard CA verification (default), or `reject` under
  `unpinnedHttps: 'reject'` / `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1`.
- plaintext `http://` is **refused** (`NEXUS_INSECURE_HTTP_REFUSED`) unless opted in with
  `allowInsecureHttp` / `TRUEOPEN_ALLOW_INSECURE_HTTP=1` (localnet only). The default
  console sink warns once per endpoint; an injected `warn` sink sees every occurrence.
- https is **never** downgraded to http.
- Transports for the same pinned key share one keep-alive `PinnedHttpsAgent`
  (`sharedPinnedHttpsAgent`), so a connection left idle by OpenTask, a prewarm or an earlier
  stream is reused instead of a new TCP + TLS handshake. Each connection carries one request at
  a time (HTTP/1.1); aborting a stream closes only its own connection. `shareConnections: false`
  restores a private agent per transport.
- `prewarmNexusConnections` sends `connections` (default 2, at most 8) concurrent
  `GET /healthz` through that same agent and leaves the keep-alive connections idle in its
  pool, under the same TLS rules. Best effort: resolves with the number that completed, rejects
  only when the endpoint is refused by policy. An unpinned endpoint uses Node's global agent,
  which keeps connections alive only on Node 19+.

`shieldRelayTransport(uri, tlsPubkeyHash?, policy?)` and `shieldRelayTransportOptions` (from
`trueopen-sdk/node`) build the native gRPC transport for `ShieldRelayService` (§6.3):
`createGrpcTransport` over HTTP/2 with the same rules as above (pin, CA or `reject` when unpinned,
plaintext h2c refused unless opted in). The pin is checked before the HTTP/2 preface is written;
a mismatch fails the call with `NEXUS_TLS_PUBKEY_MISMATCH` in its cause chain.

`IngressClient` wraps the `IngressAPI` (openTask, task status/events, task-data
metadata/fetch, output stream) and signs each request with the SDK request envelope.
`isSessionGrantExpired`, `envelopeMessage`, `DEFAULT_OPEN_TASK_CHUNK_BYTES` are exported.

---

## 11. Builder routing & selection

```ts
resolveTaskBuilderEndpoints(reader, input): Promise<ResolveTaskBuilderResult>
selectTaskBuilders(input): SelectedBuilder[]
fanOutToEndpoints(endpoints, fn): Promise<FanOutResult>
class TaskBuilderAllEndpointsFailedError
```

`resolveTaskBuilderEndpoints` reads the builder set **at `sessionAnchorHeight`** (the same
set the chain checks the order against) and fails with `SDK_LOCAL_BUILDER_SET_MISMATCH` if
the set hash doesn't match the signed value. `selectTaskBuilders` returns the complete
immutable snapshot in cyclic order starting at `dispatchingBuilder` (no seed or rank draw;
live status never filters it). `openTask` sends only to the Session's bound Builder, and
resolves only its descriptor (`dispatchingOnly: true`: the first of that list, after the
membership check). `fanOutToEndpoints` sends to every endpoint it is given and aggregates the
first accepted ack plus per-builder errors.

When no Builder accepts, `TaskBuilderAllEndpointsFailedError` (`TASK_BUILDER_ALL_ENDPOINTS_FAILED`)
names each Builder and its reason in the message, for example
`... (1 tried): trueopen1s7x...: NEXUS_INGRESS_NO_CAPACITY: no admitted handraise for model ...`
(each reason cut at 300 characters there). `details.rejections` lists the same as
`BuilderRejection { endpoint, code?, reason }` with the reasons whole: `endpoint` is the Builder's
address when the endpoint carries one, else its `serviceEndpoint`; `code` is set when the Builder
or the transport threw a `TrueOpenError`; a rejection ack reads `not accepted: <reason>`.
`results` keeps every ack and error verbatim, and `cause` is the first error in endpoint order.

---

## 12. Model manifest & URI

```ts
class ManifestSource
class MemoryManifestCache
function boundedWebFetch(url, limits): Promise<Uint8Array>

function verifyManifestBytes(bytes, state, registration?): VerifiedManifest
function parseModelManifestV4(bytes): ModelManifestV4
function modelManifestHash(bytes): Uint8Array
function projectionFromManifest(m, chain): JsonObject
function chainProjectionHash(projection): Uint8Array
function registrationDigest(r): Uint8Array

function parseManifestUri(uri, maxBytes?): ManifestUri
function isValidManifestUri(uri, maxBytes?): boolean
function isPublicAddress(ip): boolean

// Node entry (trueopen-sdk/node)
function createNodeManifestSource(opts): ManifestSource
function createNodeManifestFetcher(opts): ManifestFetcher
```

`ManifestSource.fetchManifest(modelId, profileVersion)` fetches from local cache →
`ProfileState.manifest_uri` → mirrors, verifying each body in order: hash
(`TRUEOPEN_MODEL_MANIFEST_V4`) → strict parse → canonical re-encode → projection fields.
`verifyManifestBytes` returns `VerifiedManifest` with `projectionFullyBound` (true only when
a `RegistrationCheck` bound the whole projection via `registration_digest`). The Node entry
adds the SSRF-safe downloader: public-address policy, pinned connection (no DNS rebinding),
TLS host-name check, redirect/size/timeout limits, and compressed-side bounds.
`parseManifestUri` accepts `https://` and `ipfs://` (CIDv0/CIDv1, no dot segments).

---

## 13. Codec & crypto

### 13.1 EIP-712

```ts
eip712EncodeType(primaryType, types): string
eip712TypeHash(primaryType, types): Uint8Array
eip712HashStruct(primaryType, types, value): Uint8Array
eip712DomainSeparator(types, domain): Uint8Array
eip712SigningDigest(domainSeparator, hashStruct): Uint8Array
eip712Digest(types, primaryType, domain, value): Uint8Array
type Eip712Field = { name, type }
type Eip712Types = Readonly<Record<string, readonly Eip712Field[]>>
type Eip712Struct = { [key: string]: Eip712Value }
```

The raw EIP-712 encoder (encodeType / typeHash / hashStruct / domainSeparator / digest).
Higher-level domain/typed-data helpers build on this.

### 13.2 Domain hash & framing

```ts
function domainHash(domain, ...fields): Uint8Array        // H_FIELDS_V1 over strings
function domainHashHex(domain, ...fields): string          // 0x + 64 lowercase hex
function canonicalFrameBytes(...parts): Uint8Array        // u32 length-prefixed each part
function canonicalHashBytes(...parts): Uint8Array         // sha256(canonicalFrameBytes)
function framedV1Preimage(domain, payload): Uint8Array    // TRUEOPEN_FRAME_V1 || u32(domain) || domain || u64(len) || payload
function framedHashV1(domain, payload): Uint8Array        // H_V1 (opaque payload)
function optionalV1(value): Uint8Array                    // 0x00 absent | 0x01 + frame
function uint32BE / int32BE / uint64BE / boolByte / enumBE
```

### 13.3 Address codec

```ts
function canonicalOperatorAddressBytes(field, value): Uint8Array   // bech32 → codec bytes, throws on bad
function canonicalAccountAddressBytes(field, value): Uint8Array
function toAccountAddress(value): string                           // 0x EVM → bech32
const ACCOUNT_ADDRESS_PREFIX = 'trueopen'
```

### 13.3a Hash32 text

```ts
const HASH32_TEXT_RE = /^0x[0-9a-f]{64}$/
function hash32Text(bytes: Uint8Array): string             // 32 bytes -> 0x + 64 lowercase hex
function isHash32Text(value: unknown): value is string
function strictHash32(field: string, text: string): Uint8Array   // SDK_LOCAL_NOT_HASH32 on any other spelling
function restHash32(value: string): string                 // REST: 0x form as is, base64 converted, bare hex refused
```

ADR-0034: the only client-facing spelling of a Hash32 is `0x` followed by exactly 64 lowercase
hex characters. Raw protobuf bytes, EIP-712 `bytes32` values and hash preimages stay raw 32
bytes; the conversion happens at the boundary only. `payload_ref` keeps the bare lowercase hex.

### 13.4 Canonical JSON

```ts
function canonicalJsonBytes(value: CanonicalJsonValue): Uint8Array
function parseStrictJson(bytes): CanonicalJsonValue
type CanonicalJsonValue = string | bigint | boolean | readonly CanonicalJsonValue[] | { [k: string]: CanonicalJsonValue }
```

`canonicalJsonBytes` sorts keys by UTF-8 bytes, escapes no HTML, rejects non-canonical
numbers — the exact encoding the H_V1 digests commit to. `parseStrictJson` rejects
duplicate keys, floats, exponents, BOM, lone surrogates, and returns integers as `bigint`.

### 13.5 MMR & protobuf

```ts
mmrLeaf / mmrNode / mmrEmpty / mmrRoot / mmrPrefixRoot / MmrAccumulator
class ProtoWriter / ProtoReader
```

---

## 14. Signers & EVM identity

```ts
// sha256 digest signers (64-byte R‖S) — low-level request envelopes
privKeySecp256k1DigestSigner(privKey): Secp256k1DigestSigner
secp256k1PublicKey(privKey): Uint8Array
verifySecp256k1Digest(digest, sig, pubKey): boolean

// EIP-712 typed-data signers (65-byte R‖S‖V)
privateKeyTypedDataSigner(privKey): TypedDataSigner   // raw private key
eip1193TypedDataSigner(provider)                       // browser wallet (EIP-1193)
keplrTypedDataSigner(provider)                         // Keplr's signEthereum
typedDataDigest(typedData): Uint8Array
typedDataJson(typedData): string
normalizeWalletSignature(sig): Uint8Array
signTypedDataAs(typedData, signer): Promise<{ signature, signerAddress }>

// EVM identity / recovery
uncompressedXY(pubKey): Uint8Array
ethAddressBytes(pubKey): Uint8Array
ethAddress0x(pubKey): string
ethSecp256k1Address(pubKey, prefix): string
ethSecp256k1AddressMatches(pubKey, address): boolean
recoverEip712PubKey(digest, sig): Uint8Array
recoverEip712Address(digest, sig, prefix): string
verifyEip712(...): boolean
const TRUEOPEN_HD_PATH

// DIRECT tx signing (ethsecp256k1, path A)
EthSecp256k1DirectSigner
ethSecp256k1SignerFromMnemonic(mnemonic, prefix)
ethAccountParser
const ETH_SECP256K1_PUBKEY_TYPE_URL, ETH_ACCOUNT_TYPE_URL
```

Two signer families are **not interchangeable**: `Secp256k1DigestSigner` signs a sha256
digest (64-byte R‖S); the typed-data signers sign EIP-712 typed data (65-byte R‖S‖V
recovering to an address). `TrueOpenClient` takes a single `wallet: TypedDataSigner` — the
order and the SDK request envelope are both EIP-712 now, so one wallet signs both.

---

## 15. End-to-end flow examples

Two complete flows: **streaming** (frames arrive as the Worker generates, verified one by
one) and **non-streaming** (fetch the whole object after the receipt lands). Both share the
same setup; they diverge only at the output step.

The values marked `// TODO` are chain/model-specific: read them from the chain (model id,
profile version, pricing) or your deployment (endpoints).

### 15.1 Shared setup

```ts
import {
  TrueOpenClient, HubReader, RestChainReader, connectTrueOpenChainClient,
  resolveTaskOrderContext, defaultGenerationParams,
  privateKeyTypedDataSigner, EthSecp256k1DirectSigner,
  TASK_TYPE, DEADLINE_LATENCY_CLASS, nexusIngressTransport, prewarmNexusConnections, IngressClient,
} from 'trueopen-sdk';
import { Bip39, Slip10, Slip10Curve, EnglishMnemonic, stringToPath } from '@cosmjs/crypto';

const CHAIN_ID = 'trueopen-testnet-1';
const REST = 'http://127.0.0.1:1317';
const RPC = 'http://127.0.0.1:26657';
const MNEMONIC = process.env.TRUEOPEN_MNEMONIC!;      // 24 words, never hard-code

// 1. One mnemonic → two signers.
//    - EthSecp256k1DirectSigner signs on-chain txs (keccak256 SignDoc, path A).
//    - privateKeyTypedDataSigner is the EIP-712 wallet (order + request envelope).
const seed = await Bip39.mnemonicToSeed(new EnglishMnemonic(MNEMONIC));
const { privkey } = Slip10.derivePath(Slip10Curve.Secp256k1, seed, stringToPath("m/44'/60'/0'/0/0"));
const signer = new EthSecp256k1DirectSigner(privkey, 'trueopen');
const address = (await signer.getAccounts())[0].address;   // trueopen1...
const wallet = privateKeyTypedDataSigner(privkey);          // EIP-712 wallet

// 2. Chain client + readers.
const { client: chainClient, signingClient } = await connectTrueOpenChainClient({
  rpcUrl: RPC, restUrl: REST, signer, signerAddress: address,
  fee: { amount: [{ denom: 'uusdc', amount: '7500' }], gas: '300000' },
});
const hub = new HubReader({ baseUrl: REST, fetch });              // hub.v1 reads
const taskReader = new RestChainReader({ baseUrl: REST, fetch }); // task.v1 reads

// 3. The facade. hub + taskReader let openTask / streamOutput / fetchTaskOutput
//    resolve the fee denom, evm chain id, pricing and output trust anchors themselves.
const client = new TrueOpenClient({
  chainId: CHAIN_ID, userAddress: address, wallet,
  chain: chainClient,
  ingressTransport: nexusIngressTransport('https://nexus:8080'), // see §10 for TLS pinning
  ingressTransportFactory: (endpoint, tlsPubkeyHash) => nexusIngressTransport(endpoint, tlsPubkeyHash),
  // Opens a connection to the Session's bound Builder while openTask signs (same shared agent).
  ingressPrewarm: (endpoint, tlsPubkeyHash) => prewarmNexusConnections(endpoint, tlsPubkeyHash),
  hub, taskReader,
});

// Per-Builder client for streamOutput / fetchTaskOutput: those call this.ingress directly,
// so point it at a specific Builder's endpoint (openTask routes via ingressTransportFactory).
const makeClient = (endpoint: string, tlsPubkeyHash = '') =>
  new TrueOpenClient({
    chainId: CHAIN_ID, userAddress: address, wallet, chain: chainClient,
    ingressTransport: nexusIngressTransport(endpoint, tlsPubkeyHash),
    hub, taskReader,
  });

// 4. Session + on-chain order context.
const session = await client.createSession({ label: 'demo', initialBuilder: BUILDER, initialDeposit: '1000000' }); // BUILDER: the Builder address, trueopen1...
const ctx = await resolveTaskOrderContext(hub, CHAIN_ID);

// 5. The order intent. payload is the raw input (see README for chat vs raw-text shape).
const order = {
  modelId: '0x<64-hex-hash32>',               // TODO: from hub.listModels()
  profileVersion: 1,
  taskType: TASK_TYPE.TEXT_GENERATION,
  payload: new TextEncoder().encode('hello'),
  inputBucket: 1, outputBudgetBucket: 1,
  generationParams: defaultGenerationParams(128n, 60_000n),
  amounts: {
    priceBid: { atomicUnits: '4265625' },     // TODO: meet profile min_order_value
    maxFee: { atomicUnits: '12010' },
    assignmentPriorityFee: { atomicUnits: '0' },
    txFeeReserve: { atomicUnits: '0' },
  },
  earliestSubmitHeight: ctx.latestHeight,
  orderExpireHeight: ctx.latestHeight + 1_000n, // lifetime <= max_order_lifetime_blocks
  latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
};

// 6. Open the task.
const result = await client.openTask({
  sessionId: session.sessionId,
  order,
  context: ctx,                               // reuse the context we already resolved
  idempotencyKey: `${session.sessionId}:0`,
});
const taskId = result.taskId;                 // e.g. 111fa1f3... (derived task_id)
```

### 15.2 Streaming

```ts
// One output source per Builder that accepted the order. Early subscribe: SubscribeOutput
// opens now, while the SDK waits for the anchors (taskHash + workerServicePubKey + dispatch ticket, needs
// taskReader + hub). Frames that arrive first are held unverified and released only once the
// anchors are known and each verifies; the stream ends with a Worker-signed fin. If the wait
// fails (no winner, timeout), the subscription is closed and that error is thrown.
const sources = result.builders
  .filter((x) => x.ack?.accepted)
  .map((b) => ({ id: b.address, ingress: new IngressClient(nexusIngressTransport(b.serviceEndpoint, b.tlsPubkeyHash), client.ingressAuth()) }));
if (sources.length === 0) throw new Error('no Builder accepted the order');
let text = '';
for await (const event of client.streamOutput({
  sessionId: session.sessionId, taskId, sources, idleTimeoutMs: 20_000,
  // Poll the chain for the winner, plus the first source's DISPATCH_RECORDED event as a hint.
  waitForAnchors: true,
})) {
  if (event.kind === 'chunk') {
    text += event.text;
    process.stdout.write(event.text);
  } else if (event.kind === 'reset') {
    text = '';                                // voided attempt: the replacement starts at seq 0
  } else {
    // kind === 'fin'
    console.error(`\nfin: attested=${event.attested} finish_reason=${event.finishReason}`);
  }
}
console.log(text);                            // the committed text
```

To show output before the chain records the dispatch, pass the `openTask` result as
`beforeRecord` and mark provisional text (see `examples/stream-output.mjs`):

```ts
for await (const event of makeClient(b.serviceEndpoint, b.tlsPubkeyHash).streamOutput({
  sessionId: session.sessionId, taskId, beforeRecord: result,
})) {
  if (event.kind === 'chunk') render(event.text, { provisional: event.recorded === false });
  else if (event.kind === 'reset') clearRendered();   // the chain recorded another attempt
}
```

To resume after a disconnect, persist `onCheckpoint` and pass it back on the next call:

```ts
let cp;
for await (const event of makeClient(b.serviceEndpoint, b.tlsPubkeyHash).streamOutput({
  sessionId: session.sessionId, taskId,
  onCheckpoint: (c) => { cp = c; },          // persist MMR peaks + leaf count + seq
})) { /* … */ }
// …later, on a fresh process:
for await (const event of makeClient(b.serviceEndpoint, b.tlsPubkeyHash).streamOutput({
  sessionId: session.sessionId, taskId, checkpoint: cp, resumeAfterSeq: cp.leafCount - 1n,
})) { /* … */ }
```

### 15.3 Non-streaming (fetch after the receipt)

```ts
// Wait for the receipt, then fetch the whole object in verified ranges. Resolve the trust
// anchors explicitly (accepted task_hash, winner key, accepted receipt), then try each
// accepted builder until one serves the verified object. (fetchTaskOutput also derives the
// anchors itself when taskReader + hub are configured — see §8.2 — but resolving once lets
// you pass them to every attempt.)
const anchors = await client.resolveOutputTrustAnchors(taskId);
let output;
for (const b of result.builders.filter((x) => x.ack?.accepted)) {
  try {
    output = await makeClient(b.serviceEndpoint, b.tlsPubkeyHash).fetchTaskOutput({
      sessionId: session.sessionId, taskId, anchors, builderAddress: b.address,
    });
    break;
  } catch (e) {
    // try the next builder
  }
}
if (!output) throw new Error('no accepted builder served the output');
console.log(output.text);                     // the committed text, decoded
// output.bytes is the committed object; output.outputHash is the MMR root the receipt commits to.

// Optionally upgrade to "confirmed" using the on-chain receipt.
const confirmed = client.confirmOutput({ sessionId: session.sessionId, taskId });
```

`fetchTaskOutput` will return a retriable `OUTPUT_TRUST_ANCHOR_PENDING` if the receipt
hasn't landed yet — poll and retry:

```ts
for (;;) {
  try {
    const anchors = await client.resolveOutputTrustAnchors(taskId);
    const b = result.builders.find((x) => x.ack?.accepted);
    const output = await makeClient(b.serviceEndpoint, b.tlsPubkeyHash).fetchTaskOutput({
      sessionId: session.sessionId, taskId, anchors, builderAddress: b.address,
    });
    console.log(output.text);
    break;
  } catch (e) {
    if (e instanceof TrueOpenError && e.code === 'OUTPUT_TRUST_ANCHOR_PENDING') { await sleep(2000); continue; }
    throw e;
  }
}
```
