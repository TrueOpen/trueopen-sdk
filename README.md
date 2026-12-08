# trueopen-sdk

> TypeScript client SDK for the TrueOpen decentralized AI inference network.
> Runtime-agnostic (Node >= 18 + modern browsers), dual ESM + CJS package.
> Version: `0.1.0` - wire version: `SDK_WIRE_V1`

---

## 1. Overview

`trueopen-sdk` is the runtime-agnostic TypeScript client SDK for the **TrueOpen decentralized AI inference network**. It wraps the full user flow -- place an order -> track it -> retrieve output -> open a challenge -- into a single facade class, `TrueOpenClient`, that supports dependency injection and unit testing.

On top of the verified output it derives the assistant view: the reasoning span and tool calls are
parsed from the committed text with the parsers the model's profile pins on chain, and tool calls
become executable only after the output is reconciled with the on-chain receipt (see "Chat and
tool calls" below).

### Signing: one wallet, EIP-712 everywhere

Every signature a user makes is **EIP-712 typed data** (65 bytes `R||S||V`, `V` 27/28, low S),
signed through one interface, `TypedDataSigner`, so a browser wallet can sign it:

1. **The order** -- `TaskOrder` under "TrueOpen Task Order" v3, with the canonical `task_hash`
   as a bytes32 field. This alone authorizes the order; OpenTask has no outer order signature.
2. **Requests to Builder Ingress** -- `SDKRequest` under "TrueOpen SDK Request" v1 (OpenTask,
   SubscribeOutput, AckOutput, GetTaskEvents, PrepareChallenge). Its `bodyDigest` is the
   method's registered `TRUEOPEN_SDK_BODY_*_V1` digest of the request body.
3. **Task data requests** -- `TaskDataRequest` under "TrueOpen Task Data Request" v2
   (GetTaskDataMetadata, FetchTaskData).

Every EIP-712 domain's `chainId` is a signer-chosen `signature_chain_id` (ADR-0033): a browser wallet
signs under its active network, so it needs no `eth_chainId` RPC. Optionally, the wallet signs
one **session grant** and an in-memory session key signs the read and delivery-progress
requests after that (see [Wallets and session grants](#wallets-and-session-grants)).

### The two backends the SDK talks to

| Backend | Protocol | Transport |
|---|---|---|
| **node chain** (Cosmos SDK) | read via REST gateway + write via CosmJS tx | `createTrueOpenChainClient(...)` |
| **nexus IngressAPI** | Connect RPC (gRPC / gRPC-web / Connect) | `@connectrpc/connect` `Transport` |

> **Hard rule**: the SDK never creates consensus facts. `ingress ack != on-chain accepted`; the on-chain query / event is always the final source of truth.

---

## 2. Installation / dependencies

```bash
npm install trueopen-sdk
```

- **Package name**: `trueopen-sdk`
- **Node**: `>= 18` (relies on built-in `fetch` / `globalThis.crypto` WebCrypto)
- **Package shape**: dual ESM + CJS + `.d.ts` (`exports` provides `import` / `require` / `types` at once)
- **`sideEffects: false`**, tree-shakeable

### Runtime dependencies (declared in `package.json`)

| Dependency | Purpose |
|---|---|
| `@noble/curves` | secp256k1 signing / verification (cross-platform, zero native deps) |
| `@noble/hashes` | SHA-256 (canonical JSON digest, chunk verification) |
| `@cosmjs/stargate` / `@cosmjs/proto-signing` | chain writes: `SigningStargateClient` broadcasts user txs, `OfflineSigner`, registry |
| `@connectrpc/connect` | Connect `Transport` abstraction for the nexus IngressAPI |
| `@bufbuild/protobuf` | protobuf-es runtime (output of `buf generate`) |

> The concrete nexus transport implementation is injected by the caller: `@connectrpc/connect-node` on Node, `@connectrpc/connect-web` in the browser. The SDK itself only depends on the abstract `Transport`.

---

## 3. Quick start

The same flow as `examples/create-session.mjs`, `examples/open-task.mjs` and
`examples/fetch-output.mjs`, which run against a real chain (see `examples/README.md`). Endpoints
and the mnemonic are yours to supply; everything chain-specific is read from the chain.

```ts
import {
  TrueOpenClient,
  IngressClient,
  HubReader,
  RestChainReader,
  connectTrueOpenChainClient,
  ethSecp256k1SignerFromMnemonic,
  nexusIngressTransport,
  prewarmNexusConnections,
  privateKeyTypedDataSigner,
  secp256k1PublicKey,
  ethSecp256k1Address,
  defaultGenerationParams,
  TASK_TYPE,
  DEADLINE_LATENCY_CLASS,
  TRUEOPEN_HD_PATH,
} from 'trueopen-sdk';
import { Bip39, Slip10, Slip10Curve, EnglishMnemonic, stringToPath } from '@cosmjs/crypto';

const restUrl = 'https://node.example:1317';
const rpcUrl = 'https://node.example:26657';
const chainId = 'trueopen-localnet-1';
const prefix = 'trueopen';

// --- 1. Identity: HD path m/44'/60'/0'/0/0, EVM-style address ---
const seed = await Bip39.mnemonicToSeed(new EnglishMnemonic(mnemonic));
const { privkey } = Slip10.derivePath(Slip10Curve.Secp256k1, seed, stringToPath(TRUEOPEN_HD_PATH));
const pubKey = secp256k1PublicKey(privkey);
const address = ethSecp256k1Address(pubKey, prefix);

// --- 2. Chain reads, and the values that go into signatures ---
const fetchLike = (url: string) => fetch(url);
const hub = new HubReader({ baseUrl: restUrl, fetch: fetchLike });
const taskReader = new RestChainReader({ baseUrl: restUrl, fetch: fetchLike });
const businessDenom = await hub.getBusinessDenom(); // order fee denom and the only tx fee denom

// --- 3. Chain writes: ethsecp256k1 direct signing, explicit fee in business_denom ---
// Not fee: 'auto': CosmJS simulates with a sign mode node refuses (see "On-chain writes").
const wallet = await ethSecp256k1SignerFromMnemonic(mnemonic, prefix);
const { client: chain, signingClient } = await connectTrueOpenChainClient({
  rpcUrl, restUrl, signer: wallet, signerAddress: address,
  fee: { amount: [{ denom: businessDenom, amount: '7500' }], gas: '300000' },
});

// --- 4. The facade ---
// nexus endpoints come from the Builders' on-chain descriptors. https is checked against the
// registered certificate fingerprint and never downgraded to http. A localnet with plain http
// endpoints needs TRUEOPEN_ALLOW_INSECURE_HTTP=1 (or { allowInsecureHttp: true }).
const nexus = (url: string, tlsPubkeyHash = '') => nexusIngressTransport(url, tlsPubkeyHash);
const makeClient = (ingressTransport: ReturnType<typeof nexus>) =>
  new TrueOpenClient({
    chainId, userAddress: address,
    // Signs the order and every request as EIP-712 typed data. In a browser, use
    // keplrTypedDataSigner or eip1193TypedDataSigner instead (see "Wallets and session grants").
    wallet: privateKeyTypedDataSigner(privkey),
    signatureChainId: 1n, // signer-chosen EIP-712 domain chainId; no feeDenom: openTask signs business_denom via the hub
    chain, hub, taskReader,
    ingressTransport, // default transport for calls not routed by the SDK
    ingressTransportFactory: nexus, // openTask routes to the Session-bound Builder
    // Optional: while the order is being signed, open TLS connections to the bound Builder,
    // so OpenTask and the output stream skip the handshake. nexusIngressTransport shares one
    // keep-alive agent per pinned certificate, which is what makes these connections reusable.
    ingressPrewarm: (url, tlsPubkeyHash) => prewarmNexusConnections(url, tlsPubkeyHash),
  });
const client = makeClient(nexus('http://nexus.unused.invalid'));

// --- 5. Session -> order ---
const { sessionId } = await client.createSession({ label: 'demo', initialBuilder: process.env.TRUEOPEN_INITIAL_BUILDER!, initialDeposit: '1000000' });
const orderSequence = await client.nextOrderSequence(sessionId); // 0 for a new session
const height = await hub.getLatestHeight();
const res = await client.openTask({
  sessionId,
  orderSequence,
  idempotencyKey: `${sessionId}:${orderSequence}`, // names this order: keep it across retries
  order: {
    modelId: '0x<64hex>', // Hash32 model ID: 0x + 64 lowercase hex
    profileVersion: 1,
    taskType: TASK_TYPE.TEXT_GENERATION,
    payload: new TextEncoder().encode('hello'), // input_hash / size are derived from this
    inputBucket: 1,
    outputBudgetBucket: 1,
    generationParams: defaultGenerationParams(256n, 60_000n), // enters task_hash: explicit
    amounts: {
      priceBid: { atomicUnits: '100000' }, // per million output tokens
      maxFee: { atomicUnits: '1000' }, // must cover order_value + txFeeReserve
      assignmentPriorityFee: { atomicUnits: '0' }, // must be 0
      txFeeReserve: { atomicUnits: '0' },
    },
    earliestSubmitHeight: height,
    orderExpireHeight: height + 1_000n, // lifetime <= the Session's max_order_lifetime_blocks (V1: 7200)
    latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
  },
});
// res.builders: the Session's bound Builder with its ack or error. An ack is local acceptance by
// nexus only; the chain decides whether the task exists.

// --- 6. Output, verified against the chain ---
// Anchors come from chain: accepted task_hash, winner Worker key, accepted InferReceipt.
// OUTPUT_TRUST_ANCHOR_PENDING (retriable) means the receipt is not there yet: poll.
const anchors = await client.resolveOutputTrustAnchors(res.taskId);
for (const b of res.builders.filter((x) => x.ack?.accepted)) {
  try {
    const out = await makeClient(nexus(b.serviceEndpoint, b.tlsPubkeyHash)).fetchTaskOutput({
      sessionId, taskId: res.taskId, anchors, builderAddress: b.address,
    });
    console.log(out.text); // MMR root, size and leaf count match the receipt
    break;
  } catch (e) {
    // try the next Builder
  }
}
signingClient.disconnect();
```

**Retrying `openTask`.** A retry with the same `idempotencyKey` never places a second order
(issue #7). Before the first byte is sent the client records the order under the key
(`config.openTaskStore`, by default in memory for the client's lifetime; pass a persistent store,
such as one file per key, to cover restarts). A retry after a lost response or a crash then:
returns the recorded order without sending anything once the chain has it (`status`
`OpenTaskStatusV1.RECORDED`, empty `builders`; needs `config.taskReader`); resends the exact same
signed order bytes (same `task_hash`) under a fresh request envelope while the chain has not
recorded it; and refuses with `SDK_LOCAL_ORDER_EXPIRED` once it can no longer be admitted (send
`res.retryParams`, which carries a new key), with `SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED` when
its sequence went to another order, and with `SDK_LOCAL_IDEMPOTENCY_KEY_REUSED` for another
payload, session or sequence under the key. This holds without `orderSequence` too: the retry
uses the recorded sequence instead of reading the next one. A deliberately new order needs a new
key.

### Streaming output

The same order, delivered as verified frames as the Worker generates them, instead of
fetching the whole object after the receipt lands:

```ts
// One output source per Builder that accepted the order, signing with this client's identity.
const sources = res.builders
  .filter((b) => b.ack?.accepted)
  .map((b) => ({ id: b.address, ingress: new IngressClient(nexus(b.serviceEndpoint, b.tlsPubkeyHash), client.ingressAuth()) }));
if (sources.length === 0) throw new Error('no Builder accepted the order');
// Early subscribe: SubscribeOutput opens right away, while the SDK waits for the anchors
// (waitForOutputTrustAnchors). Frames that arrive first are held, unverified and undelivered,
// and are released only once the anchors are known and each frame verifies. No winner, a
// timeout or a failed read closes the subscription and is thrown.
let text = '';
for await (const event of client.streamOutput({
  sessionId, taskId: res.taskId, sources,
  waitForAnchors: true,  // also watches the first source's task events as a hint; { pollIntervalMs } polls only
  idleTimeoutMs: 20_000,
})) {
  if (event.kind === 'chunk') {
    text += event.text;                       // per-frame Worker signature + MMR root verified
  } else if (event.kind === 'reset') {
    text = '';                                // ATTEMPT_STALE: discard the voided attempt before its replacement
  } else {
    console.error(`fin: attested=${event.attested} finish_reason=${event.finishReason}`);
  }
}
console.log(text);                            // the committed text (Cortex strips the trailing EOS)
```

Already waiting for the anchors yourself? Pass that promise as `pendingAnchors` instead of
`waitForAnchors`. With `taskHash`, `workerServicePubKey` and `dispatchTicketHash` all given,
`streamOutput` subscribes only then, as before:

```ts
const { taskHash, workerServicePubKey, dispatchTicketHash } = await client.waitForOutputTrustAnchors(res.taskId, { sessionId });
for await (const event of client.streamOutput({ sessionId, taskId: res.taskId, sources, taskHash, workerServicePubKey, dispatchTicketHash })) { /* ... */ }
```

To resume after a disconnect, persist the checkpoint and pass it back (same per-Builder
client pattern):

```ts
let cp;
for await (const e of makeClient(nexus(b.serviceEndpoint, b.tlsPubkeyHash)).streamOutput({
  sessionId, taskId: res.taskId, onCheckpoint: (c) => { cp = c; },
})) { /* ... */ }
// later, in a fresh process:
for await (const e of makeClient(nexus(b.serviceEndpoint, b.tlsPubkeyHash)).streamOutput({
  sessionId, taskId: res.taskId, checkpoint: cp, resumeAfterSeq: cp.mmr.leafCount > 0n ? cp.mmr.leafCount - 1n : undefined,
})) { /* ... */ }
```

### Chat and tool calls

A chat task's payload is a `ChatInferInput` (the OpenAI Chat Completions request body, content
fields only), encoded once with `chatInferInputBytes`. Keep the bytes: a retry must resend exactly
these, and the client refuses a different input under an idempotency key it already used.

```ts
import { chatInferInputBytes, TASK_TYPE } from 'trueopen-sdk';

const payload = chatInferInputBytes({
  messages: [{ role: 'user', content: 'List the files in the current directory' }],
  tools: [{ type: 'function', function: {
    name: 'list_files', description: 'List a directory',
    parameters: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
  } }],
});
// order: { ...as above, taskType: TASK_TYPE.CHAT, payload }
```

`assistantTurn` streams one assistant turn: reasoning and content as frames verify (provisional,
for display), then, once the accepted receipt matches, the confirmed message. Tool calls appear
only there, so nothing the agent executes comes from unconfirmed frames.

```ts
for await (const e of client.assistantTurn({ sessionId, taskId: res.taskId })) {
  if (e.kind === 'reasoning') showThinking(e.text);
  if (e.kind === 'content') showText(e.text);
  if (e.kind === 'confirmed') {
    const m = e.message; // { content, toolCalls: [{ name, arguments }], reasoningContent?, finishReason?, confirmation }
    for (const call of m.toolCalls) await runTool(call.name, JSON.parse(call.arguments));
  }
}
```

The parsers come from the task's profile on chain (`tool_call_parser`, `reasoning_parser`); the
built-in ones are `hermes@1`, `qwen3_coder@1` and `qwen3@1` (reasoning), vector-verified against
wire's shared parser vectors, so they take effect with no opt-in. A profile that pins no parser,
or one this SDK does not support, gives plain content with no calls. For an OpenAI-compatible stream, pass the turn
to `toOpenAIAssistantSSE`; for a finished task, `fetchAssistantMessage` returns the same confirmed
message without streaming. Details, the two-stage API and custom parsers: reference 8.8.
`examples/tool-call.mjs` runs a whole multi-turn exchange: it executes the confirmed calls and
replays them, with their results, as the next turn's input.

The full API — every exported symbol plus both complete flows (with the retry-on-pending
loop) — is in [docs/reference.md](docs/reference.md).

Without the order result at hand, `resolveBuilderEndpoints(hub)` lists every active Builder's
endpoint to try instead (that is what `examples/fetch-output.mjs` does).

`TrueOpenClient` methods (see `src/client.ts` for the authoritative signatures):

**Hash32 text form (ADR-0034).** Every 32-byte digest or ID the SDK takes or returns as a string
-- `sessionId`, `taskId`, `taskHash`, `modelId`, `inputHash`, `outputHash`, `manifestHash`,
`builderSetHash`, `dispatchTicketHash`, `tlsPubkeyHash`, and the rest -- is
`0x` followed by exactly 64 lowercase hex characters (66 in all). Input accepts only that form:
a bare 64-hex string, uppercase hex, `0X` or any other length is refused (`SDK_LOCAL_NOT_HASH32`
and friends). The SDK sends these strings to the Nexus ingress and node REST paths as is, and
decodes them to raw 32 bytes only for protobuf bytes fields, EIP-712 `bytes32` values and hash
preimages. `payload_ref` stays `"nexus://sha256/" + bare lowercase hex`. `hash32Text`,
`isHash32Text` and `strictHash32` are exported for callers that convert themselves.

| Method | Description |
|---|---|
| `createSession({ label?, initialBuilder, initialDeposit?, sessionKey? })` / `getSession(sessionId)` | create a prefunded Session bound to `initialBuilder` (a string is the label) / refresh its chain state |
| `depositSession({ sessionId, amount })` | owner-signed deposit in atomic units |
| `withdrawSession({ sessionId, amount })` / `closeSession(sessionId)` | register delayed withdrawal / close; inspect the returned effective height |
| `updateSessionKey(sessionId, { renew } \| { rotate } \| { clear: true })` / `useSessionKey(sessionId, privateKey)` | renew, rotate or clear the registered session key / load a persisted one (see section 4); restrictive changes are delayed and return `effectiveHeight` |
| `openTaskWithRecovery(params, { maxAttempts, maxPolls, pollIntervalMs, signal? })` | bounded sequential recovery; checks chain sequence/binding, waits for takeover, and refreshes stale orders; with no other Builder left it waits for a `NO_CAPACITY` retry height (`dispatchRetryHeight(error)`, also exported) and re-signs |
| `nextOrderSequence(sessionId)` | reads the on-chain `StreamState.next_expected_sequence` (the sole authority for the next order sequence) |
| `openTask({ sessionId, orderSequence, order, idempotencyKey, pricing? })` | reads on-chain context, the fee denom and the profile pricing -> builds the frozen `TaskOrderV3` and refuses an order the chain would reject -> signs the order and the request envelope with the wallet -> records the order under `idempotencyKey` (`config.openTaskStore`) -> uses the current immutable BuilderSet and submits to the bound Builder -> streams the OpenTask submission; returns `{ taskId, taskHash, context, feeDenom, builders, unresolvedBuilders, endpointsTried, ...firstAck }`, where `builders` records the contacted Builder's address, endpoint and ack or error. A retry under a recorded key resends that exact order (same `task_hash`, fresh envelope), or returns it with `status` `RECORDED` and nothing sent once the chain has it; it never places a second order |
| `resolveOutputTrustAnchors(taskId, { withReceipt? })` | reads the accepted `task_hash`, the winner Worker's current service key and the accepted `InferReceipt` from chain |
| `waitForOutputTrustAnchors(taskId, { sessionId?, pollIntervalMs?, timeoutMs?, signal? })` | waits until the chain names the winner and returns the streaming anchors: polls the chain (default every 1000 ms, at most 60 s) and, with `sessionId`, reads once more straight away on the Builder's `DISPATCH_RECORDED` event (without waiting for a read already in flight); a task that failed or settled without a winner ends the wait with `OUTPUT_TRUST_ANCHOR_NO_WINNER` |
| `resolveTaskBuilders({ sessionId, orderSequence?, context? })` | the Task Builder an order will go to (the Session's bound Builder), before anything is signed; pass the returned `context` to `openTask` |
| `prewarmTaskBuilders(endpoints)` | opens connections to that Builder through `config.ingressPrewarm` (openTask does this itself while signing) |
| `cancelOrder(sessionId, orderSequence)` | on-chain `MsgCancelOrder` (authorized by the account signature) |
| `taskStatus(sessionId, taskId)` | local nexus status snapshot (informational) |
| `watchTask(sessionId, taskId, fromCursor?, { signal? })` | subscribes to the task event stream (`AsyncIterable`); abort `signal` to close it |
| `fetchTaskOutput({ sessionId, taskId, builderAddress, taskHash?, outputHash?, expiresAtHeight? })` | fetches the full output in ranges and recomputes the MMR root from `chunk_lengths` to verify it against the on-chain receipt (see section 4) |
| `getSettlement(taskId, { sessionOwner? })` | reads `QuerySettlement`: where every amount of the prepayment went (Worker, verify share, Verifiers, routing fee, model revenue, gas, network fee, unpaid seats, refund), and checks the items against the plan and the prepayment; served until the task is compacted |
| `streamOutput({ sessionId, taskId, taskHash?, dispatchTicketHash?, workerServicePubKey?, checkpoint?, sources?, idleTimeoutMs?, finSignaturePolicy?, ack?, waitForAnchors?, pendingAnchors?, maxPendingFrames?, signal? })` | resumable streaming subscription to output, with per-frame signature and MMR-root verification bound to the dispatch ticket and a verified terminal frame; `waitForAnchors` / `pendingAnchors` subscribe before the anchors are known; a `reset` event discards a voided attempt (see section 4) |
| `confirmOutput({ taskId, taskHash, dispatchTicketHash, checkpoint, receipt })` | binds the checkpoint to the chain-recorded ticket and uses the on-chain Receipt's root / leaf count / size to upgrade provisional output to confirmed |
| `serializeOutputStreamCheckpoint()` / `deserializeOutputStreamCheckpoint()` | strictly encodes a verifier checkpoint into JSON V1, stable across Node/browser |
| `assistantTurn({ sessionId, taskId, allowUnverified?, toolCallParser?, reasoningParser?, receiptTimeoutMs?, signal?, ... })` | one assistant turn: reasoning and content as frames verify, then the confirmed message (tool calls, finish reason) after the receipt matches |
| `streamAssistantMessage(...)` / `confirmAssistantMessage(...)` | the same in two stages: provisional events over `streamOutput`, then the executable message from the checkpoint and the receipt |
| `fetchAssistantMessage({ sessionId, taskId, builderAddress?, ... })` | the confirmed message of a finished task, without streaming |
| `profileParsers(taskId)` / `toolCallIdFormat(modelId, profileVersion)` | the parsers the task's profile pins on chain / the manifest's tool call id format |
| `toOpenAIChatSSEIterable(events, context, opts?)` | Node / generic runtimes: verified events -> OpenAI-compatible SSE byte stream |
| `toOpenAIChatSSE(events, context, opts?)` | browser / Web API: returns a `ReadableStream<Uint8Array>` |
| `toOpenAIAssistantSSEIterable(turn, context, opts)` / `toOpenAIAssistantSSE` | one `assistantTurn` -> OpenAI SSE with confirmed `tool_calls` and finish_reason; reasoning dropped |
| `prepareChallenge(sessionId, taskId, kind, localEvidenceDigest?)` | prepares challenge material (does not submit a verdict) |

---

## 4. Capability boundaries (important)

This section states plainly **which capabilities are already aligned with the real backend today, and which are still waiting on backend work**. Check every item before integrating.

### ✅ Ready and aligned with the real backend

- **Order signing** -- the order is signed as EIP-712 "TrueOpen Task Order" v3 (65-byte recoverable signature) and encoded as `SignedOrderV2`. There is no outer order signature: `OpenTaskHeader.signature` and `signature_scheme` are sent empty.
- **`task_id` derivation** -- `H_FIELDS_V1("TRUEOPEN_TASK_ID_V1", raw32(session_id), u64be(order_sequence))`, anchored to `testdata/v1/task/task_data_plane_v1_golden.json`.
- **`SDKRequestEnvelopeV2` + per-method `body_digest`** -- the EIP-712 `SDKRequest` (domain separator, hash struct, digest and the exact signature) is anchored to the `sdk_request` / `sdk_request_session` sections of `testdata/v1/shared/account_signing_v1.json`, and the five `TRUEOPEN_SDK_BODY_*_V1` body digests to every base, tamper and replay row of `testdata/v1/task/sdk_request_body_v1.json`.
- **EVM-style identity and EIP-712** -- the address `bech32(keccak256(uncompressed_XY)[12:32])`, and the type hash, domain separator, hash struct, signing digest and 65-byte signature for the EIP-712 domains (`Cosmos Web3` / `TrueOpen Task Order` v3 / `TrueOpen SDK Request` v1 with `SDKRequest` and `SessionGrant` / `TrueOpen Task Data Request` v2), including every signed row of `request_auth_negative_cases`, all anchored to wire's
  `testdata/v1/shared/account_signing_v1.json`.
- **Task data plane authentication** -- the two body digests (METADATA / FETCH, V2 domains), together with their preimages, are anchored to `testdata/v1/task/task_data_auth_v1.json`, and illegal object_kind / evidence_kind combinations are refused before hashing; the USER branch's EIP-712 and the CORTEX_SERVICE branch's H_FIELDS_V1 are each cross-checked separately. **Verified against a live chain**: the EIP-712 signature for `GetTaskDataMetadata` was verified by a real nexus, the body digest matched nexus's recomputation, and authorization matched the contract (a User can query OUTPUT but not INPUT).

> ⚠️ The `signature_chain_id` you sign under must match the value you pass as
> `TrueOpenClientConfig.signatureChainId` (the wallet's active network). It goes into the
> EIP-712 domain separator; when the two differ, the only symptom is nexus reporting "USER
> signature recovers `<some random address>`, not `<your address>`" -- which looks like a signing
> bug but is actually just a mismatched domain separator.
- **MMR_ROOT_V1 and output commitments** -- anchored to `testdata/v1/shared/mmr_primitive_v1.json` and `testdata/v1/task/output_mmr_v1.json`, including 7-leaf discriminating vectors for fold direction and all negative cases.
- **BuilderSet membership** -- complete immutable snapshot in cyclic order from the dispatching Builder; retired ranking and seed projections are not used.

- **`TaskOrderV3`'s canonical `task_hash`** -- anchored to the three `TRUEOPEN_TASK_ORDER_V3`
  vectors in `testdata/v1/task/task_order_v3.json` (preimage and digest); the three
  `TRUEOPEN_ORDER_OPENING_V2` vectors in the same file are read as well. See
  `test/unit/task-order-contract-vectors.test.ts`.
- **REST chain reads** -- `/TrueOpen/task/v1/session/...`, `/session_nonce/...`, `/task/...` (both the active and the compacted terminal view).
- **CosmJS chain writes** -- `MsgCreateSession` / `MsgCancelOrder` (including the task registry).
- **Not supported yet** -- `MsgOpenChallengeRound`, the only challenge Msg in wire. `prepareChallenge` (nexus) still prepares material.
- **Tool calls and reasoning (derived from the committed output)** -- `hermes@1` and
  `qwen3_coder@1` (tool calls) and `qwen3@1` (reasoning, implicit start marker) follow
  `docs/TOOL_CALL_PARSER_V1.md` and `docs/REASONING_PARSER_V1.md` as settled in wire #51, and pass
  every shared vector in `testdata/v1/parser/` (`reasoning_qwen3_v1.json`,
  `tool_call_hermes_v1.json`, `tool_call_qwen3_coder_v1.json`), complete and streamed; see
  `test/unit/parser-vectors.test.ts`. All three are `vector-verified` and need no
  `allowUnverified`. A corpus from the vLLM and Dynamo parser tests is kept as a cross-check, not an
  authority. The result is a derived view: it never enters `output_hash`, the receipt or the chain.
- **IngressAPI methods** -- `openTask` (client-streaming) / `getTaskStatus` / `prepareChallenge` / `getTaskEvents` / `subscribeOutput` / `ackOutput` / `getTaskDataMetadata` / `fetchTaskData`. The deprecated `SubmitOrder` / `FetchOutputRef` / `RefreshCredential` RPCs are not wrapped.

### ✅ Output delivery: two paths

`output_hash` is **no longer a sha256 of the whole payload**; it is the MMR root (framing
`MMR_ROOT_V1`) of an ordered list of text chunks under `TRUEOPEN_OUTPUT_MMR_V1`. The
non-streaming case is not a special case -- it is the same object with a chunk list of length 1.
Chunk boundaries are part of the commitment: the same bytes cut a different way produce a
different `output_hash`.

**Streaming**: `client.streamOutput({ sessionId, taskId, taskHash?, dispatchTicketHash?, workerServicePubKey?, checkpoint?, sources?, idleTimeoutMs?, ack? })`
(`taskHash` and `workerServicePubKey` default to the chain: the accepted task_hash and the
winner Worker's current service key)

- Two checks per frame: the locally computed root over the first `seq+1` leaves must equal the
  frame's `mmr_root`; the Worker service key's signature over
  `TRUEOPEN_OUTPUT_CHUNK_V1(chain_id, task_hash, dispatch_ticket_hash, seq, mmr_root)` must verify. Either failure
  throws and stops the stream.
- The Builder forwards the Worker-signed frames as-is, without adding its own signature, so
  verification happens entirely locally.
- Resuming after a disconnect must restore `OutputStreamVerifier.checkpoint()` (MMR peaks, leaf
  count, and already-verified chunks); a bare `resumeAfterSeq` is not enough and the SDK rejects
  it. When multiple `sources` are given, the SDK rotates across Builders on idle, disconnect, a
  bad frame, or a sequence gap; frames replayed from an old wire position are fully re-verified
  and deduplicated, so they are never delivered twice.
- `OutputFinV1` carries `finish_reason` and `worker_signature`: the
  digest is `H_FIELDS_V1(TRUEOPEN_OUTPUT_FIN_V1, chain_id, task_hash, dispatch_ticket_hash, final_seq,
  output_mmr_root, finish_reason)`, with `finish_reason` encoded in the frame as a **uint32_be
  enum value**, accepting only 1..6 (UNSPECIFIED / unknown values are rejected before the digest
  is even computed). The authoritative settlement commitment is still the on-chain
  `InferReceipt.output_hash`; a signed Fin lets the receiver verify the terminal state before the
  Receipt arrives, and gives them a Worker-authenticated finish reason.
- **`finSignaturePolicy`** (a `streamOutput` parameter): `'require'` (default) -- the stream is
  complete, and acked, only once a Fin with a valid reason and a `worker_signature` that verifies
  against `workerServicePubKey` arrives. An unsigned Fin only proves the prefix received so far is
  self-consistent, so a Builder could otherwise end the stream early and truncate the output.
  nexus stores and replays the Worker-signed Fin as received.
  `'accept-unsigned'` is an explicit opt-in for peers that still send the old, unsigned Fin: the
  stream ends with a `fin` event carrying `attested: false` and `finishReason: undefined`, and
  the SDK **never acks it**. **A Fin with a bad signature is never accepted under any policy**.
- The terminal event is `{ kind: 'fin', attested: true, finishReason }` for a signed Fin, or
  `{ kind: 'fin', attested: false, finishReason: undefined }` under the opt-in.
- Phase 0 requires `attachment` / `attachment_signature` to be empty; a non-empty value fails closed.
- **Early subscribe** (`waitForAnchors` or `pendingAnchors`): the subscription opens as soon as
  the order is accepted, in parallel with the anchor wait. Until the anchors arrive, frames are
  held unverified; they are never delivered, checkpointed or acked before they verify. The
  read-ahead is bounded by `maxPendingFrames` (default 256): at the bound the SDK stops reading
  the subscription. If nexus then drops the slow subscriber (ResourceExhausted), the SDK verifies
  what it holds and resubscribes after the last verified frame (at most
  `MAX_OVERFLOW_RESUBSCRIBES`, 64, such free resubscribes; after that each counts as a failed
  attempt). With `waitForAnchors` and a session ID, the `DISPATCH_RECORDED` hint is read from
  the first source when it is an `IngressClient`, else from the client's own ingress. A Fin can arrive before the
  anchors; it is held too and checked, after the frames before it, once they arrive. The checks
  are the same as without early subscribe; as before, the Worker's service key is read once, so
  a key rotated mid-stream is not covered. nexus never ends a subscription because the task
  reached a terminal state, so when the anchor wait fails (`OUTPUT_TRUST_ANCHOR_NO_WINNER`,
  `OUTPUT_TRUST_ANCHOR_TIMEOUT`, an inactive key, a failed read) the SDK closes the subscription
  and throws that error. Aborting `signal` closes both and throws `OUTPUT_STREAM_ABORTED`.
- `workerServicePubKey` must be supplied by the caller; the SDK has no switch to skip this check
  -- accepting output without verifying it discards all of the streamed-output guarantees. To obtain it:
  on-chain `assignment.winner_worker` -> `hub.getCurrentServiceKey(PARTICIPANT_TYPE.CORTEX,
  winnerWorker)`.
- **No need to wait for `InferReceipt`**: `winner_worker` is available on-chain as soon as
  `winner_confirm` lands, a full generation cycle before the receipt. In devnet testing the
  first frame arrived 25s before the receipt landed on-chain, then stayed steady at ~4
  frames/sec; for the same task, a full-package fetch took 60s versus 34s streaming. If the
  subscription starts before the Worker begins producing output, nexus keeps the stream open
  without pushing data; use `idleTimeoutMs` to enable an idle timeout, and persist each verified
  prefix with `onCheckpoint`; `scripts/e2e-open-task.mjs --stream` demonstrates cross-Builder
  recovery.

> ✅ Verified: the streaming path **has been verified against a live chain**
> (trueopen-localnet-1): 89 frames and 61 frames across two runs, frame counts matching the
> on-chain `output_leaf_count`, per-frame signature and MMR-root verification passing throughout,
> and a `fin` received with a matching root. Unit tests cover: disconnect after the first frame,
> replay of an old-wire seq=0, cross-Builder resumption, dropping a bad source on a sequence gap,
> and resuming from a persisted checkpoint without duplicate delivery.

The checkpoint cannot be passed directly to `JSON.stringify` (it contains bigint / Uint8Array
values); use the dedicated codec instead:

```ts
const json = serializeOutputStreamCheckpoint(checkpoint);
// persist this in your own storage
const restored = deserializeOutputStreamCheckpoint(json);
```

JSON V1 encodes Hash32 values (`task_hash`, MMR peak hashes) as `0x` + 64 lowercase hex, the
33-byte Worker key as bare lowercase hex, chunks as canonical padded base64, and u64 as canonical
decimal text; decoding rejects unknown fields, non-canonical encodings, malformed peak shapes, and any
mismatch between the peaks and the chunks' root.

**Receipt confirmation**: chunks received over the stream are only provisional once the Worker
signature and prefix MMR check pass; once the on-chain `InferReceipt` is available, use the same
checkpoint to perform the final confirmation:

```ts
const receipt = await chainReader.queryInferReceipt(taskId);
if (receipt) {
  const confirmed = client.confirmOutput({ taskId, taskHash, dispatchTicketHash, checkpoint, receipt });
  // confirmed.type === 'confirmed'
}
```

Confirmation first checks the checkpoint's own chunks / MMR peaks / leaf count for internal
consistency, then checks `receipt.output_hash`, `output_leaf_count`, and `output_size_bytes`
against it one by one. Any mismatch fails closed with a non-retryable
`DATA_OUTPUT_CONFIRMATION_*` error. The Receipt today makes no promise about the finish reason;
a trusted terminal reason still depends on a signed Fin and cannot be guessed by
confirmation.

**OpenAI-compatible SSE**: a pure conversion layer that consumes `VerifiedOutputEvent` and never
marks an unverified Nexus frame as trusted on its own:

```ts
const sse = toOpenAIChatSSE(verifiedEvents, {
  id: `chatcmpl-${taskId}`,
  taskId,
  taskHash,
  model: modelId,
  created: Math.floor(Date.now() / 1000),
}, {
  delivery: 'confirmed-only',
  maxBufferedBytes: 4 * 1024 * 1024,
  signal: abortController.signal,
});
```

- `provisional` (default): outputs chunk by chunk; after a verified Fin it sends the terminal
  chunk and `[DONE]`.
- `confirmed-only`: **zero bytes of output** until Receipt confirmation arrives; only after the
  root/count/size are confirmed does it release all content chunks, the terminal chunk, and
  `[DONE]`.
- `confirmed-only` buffers up to 16 MiB by default, which can be lowered with
  `maxBufferedBytes`; going over the limit still delivers nothing and fails closed.
- `AbortSignal` aborts consumption of the upstream events; in the browser, `reader.cancel()`
  propagates to `iterator.return`. The `ReadableStream` uses `highWaterMark=0` and does not
  prefetch upstream events without consumer demand.
- EOS / STOP_SEQUENCE / STOP_TOKEN / USER_STOP -> OpenAI `stop`; MAX_OUTPUT_TOKENS / MAX_OUTPUT_DURATION -> `length`;
  UNSPECIFIED and unknown values fail closed.
- `id` / `model` / `created` must be supplied from the task context; the adapter never guesses
  them. MMR, signature, and confirmation metadata never leak into `delta.content`.
- The chunks follow OpenAI's shape: a first chunk `{"role":"assistant","content":""}`, then the
  content, then the terminal chunk; every choice has `logprobs: null` and every chunk has
  `system_fingerprint` (the context's `systemFingerprint`, else `null`). `includeObfuscation: true`
  adds a random `obfuscation` padding to every chunk (off by default).

The SDK implements the digest and signature verification for `TRUEOPEN_OUTPUT_FIN_V1`
(anchored to the official `fin_signing` vectors) and requires it in `streamOutput` by default.
nexus verifies the Worker's Fin signature on receipt, stores the signed Fin and replays it
unchanged to subscribers.

**Full package**: `client.fetchTaskOutput({ sessionId, taskId, builderAddress, taskHash?, outputHash?, expiresAtHeight? })`

- `GetTaskDataMetadata` fetches `size_bytes` / `chunk_lengths` / `output_leaf_count` ->
  `FetchTaskData` fetches the bytes in ranges of at most 8 MiB (nexus's default max range;
  `maxRangeBytes` changes it), checking each range's `served_range` and chunk offsets and
  retrying a range that failed on transport -> re-chunks them per `chunk_lengths` -> computes
  the MMR root and compares it to `outputHash` (throwing `DATA_OUTPUT_HASH_MISMATCH` on
  mismatch) -> returns `{ bytes, text, outputHash, taskHash, chunks, sizeBytes, mediaType, receipt? }`.
  A size-0 output is not fetched.
- `taskHash` and `outputHash` default to `resolveOutputTrustAnchors(taskId)`: the accepted
  task and `InferReceipt` on chain, whose size and leaf count the metadata must match.
  `outputHash` is both the verification target and `TaskDataObjectRefV1.content_hash` --
  retrieval is content-addressed. Explicit values override the chain.
- `builderAddress` must be the operator address of **the specific Builder being asked**: nexus
  compares it byte-for-byte against its own configuration. The object only exists on the Task
  Builder(s) that accepted that order, so you ask them one at a time.
- `expiresAtHeight` is a **block height**, not a timestamp; it defaults to the latest height +
  `taskDataExpiryBlocks` (10). The Builder's window here is `max_service_material_expiry_blocks`
  (not OpenTask's request TTL); keep `taskDataExpiryBlocks` at or below it. An expired request
  (`NEXUS_DATA_EXPIRED`) is re-signed and retried on the same Builder.
- These two methods **do not use `SDKRequestEnvelope`**; they use `TaskDataRequestAuthV1`: the
  body digest binds to one of five domains via `H_FIELDS_V1`, chosen by `requester_kind` --
  USER uses the EIP-712 `TrueOpen Task Data Request` domain version 2, always 65 bytes (with a
  session, an OUTPUT read is signed by the session key and carries the grant); CORTEX_SERVICE
  uses `TRUEOPEN_TASK_DATA_REQUEST_V1`, always 64 bytes; the length is not sniffed. See
  `src/transport/task-data-signbytes.ts`.

> `subscribeOutput` signs `resume_after_seq` by presence (unset is absent, a set 0 is present 0)
> and `ackOutput` signs `last_seq`; the deprecated `output_id` is not in the body.

### Input token count beside the order (optional)

`TaskOrderV3` is a closed signed field list, so the number of input tokens is not an order field.
A user who wants the chain to hold the Worker to a count signs a second, small statement and the
SDK sends it beside the order:

```ts
const client = new TrueOpenClient({
  // ...
  inputTokenCounter: async ({ payload, modelId, profileVersion }) => myTokenizer.count(payload),
});
```

- The counter must apply the Profile's tokenizer and chat template; the SDK ships no tokenizer.
  Returning `undefined` skips the statement for that order.
- The statement is `OrderInputTokensAttestationV1`: digest
  `H_FIELDS_V1("TRUEOPEN_ORDER_INPUT_TOKENS_V1", schema_version, chain_id, order_digest, input_token_count)`
  with `order_digest` = the order's task hash, signed as EIP-712 typed data (domain
  `TrueOpen Order Input Tokens` version `1`, the order's signature chain ID) by the order's signer.
  It costs one more signature: one more wallet prompt for a wallet-signed order, none with a
  registered session key.
- Off by default. Without a counter the request is exactly what it was, and a chain whose
  `input_token_tolerance` is zero ignores the statement.
- After the receipt is accepted, `checkInputTokenCount({ attested, tokenOpeningEncodedSizeBytes, generatedTokenCount })`
  compares the attested count with the one the receipt commits to and returns `match`,
  `mismatch` (with the difference) or `unavailable`. A receipt whose input count or generated count
  is above the V1 bound of 8,388,607 tokens per artifact is `unavailable`. It only reports; the SDK
  sends nothing to the chain about a mismatch.

Delivered output is already checked against the chain: `confirmOutput` / the assistant view
recompute the output commitment (MMR root, leaf count, byte size) from the delivered chunks and
fail closed when it differs from the accepted receipt (`src/output/output-confirmation.ts`).

### Wallets and session grants

`TrueOpenClientConfig.wallet` is a `TypedDataSigner`. Three ship with the SDK:

| Signer | Where | Notes |
|---|---|---|
| `privateKeyTypedDataSigner(privkey)` | CLI, servers, tests | computes the EIP-712 digest and signs it (RFC 6979, low S) |
| `keplrTypedDataSigner({ keplr, chainId, signer })` | Keplr | `signEthereum(chainId, signer, JSON, EthSignType.EIP712)`; works directly with the account key of the chain |
| `eip1193TypedDataSigner({ provider, address })` | MetaMask and other EIP-1193 wallets | `eth_signTypedData_v4` |

Every signature is recovered and checked against `userAddress` before it is sent
(`SDK_LOCAL_SIGNER_ADDRESS_MISMATCH` otherwise).

- **Keplr** works today: it signs with the chain's account key and needs no EVM network.
- **MetaMask (EIP-1193)** refuses typed data whose domain `chainId` differs from its active
  network, so pass the wallet's active network chain ID as `signatureChainId`. Each domain signs
  under that value (ADR-0033), so no network switch or `eth_chainId` RPC on the chain is needed.

**Session grants (opt-in).** With `session: { maxGrantBlocks }` in the config, the wallet signs
one `SessionGrant` for an in-memory session key, and that key signs `SubscribeOutput`,
`AckOutput`, `GetTaskEvents`, `PrepareChallenge`, and `GetTaskDataMetadata` / `FetchTaskData`
of an OUTPUT object: one wallet prompt per grant instead of one per request. For `OpenTask` the
grant key signs the request envelope, and the order is signed by the wallet, or by a registered key
(below); every other request is wallet-signed. `maxGrantBlocks` must be the Builders'
`max_session_grant_blocks`; the grant is renewed with a fresh key before it expires, and once
more when a Builder reports it expired (`SDK_AUTH_SESSION_GRANT_EXPIRED` /
`DATA_ACCESS_SESSION_GRANT_EXPIRED`). The session key is never persisted and never derived from
a signature. Without `session`, the default, every request is signed by the wallet directly,
which is what the CLI and raw-key clients do.

**Registered session keys (ADR-0037, opt-in).** A different mechanism from the grant above: the
chain itself stores one key per session, and that key signs the session's **orders** too, so a
browser wallet prompts once per registration, not once per order. A `SessionGrant` key cannot sign
orders; a registered key can, and its requests carry no grant.

```ts
const key = generateSessionKey();                         // or omit `key` and read s.sessionKey!.privateKey
saveSecurely('chat', key.privateKey);                     // persist before the broadcast; the SDK never will
const s = await client.createSession({ label: 'chat', initialBuilder, initialDeposit: '1000000', sessionKey: { expiryBlocks: 100, spendCap: 5_000_000n, key } });
await client.openTask({ sessionId: s.sessionId, /* ... */ });   // signed by the key, not the wallet
// after a restart:
await client.useSessionKey(sessionId, loadSecurely('chat'));
// renew / rotate / clear are wallet-signed MsgUpdateSessionKey transactions:
const { newKey, effectiveHeight } = await client.updateSessionKey(sessionId, { rotate: { expiryBlocks: 100 } });
// effectiveHeight set: the change is pending (restrictive changes are delayed); the old key stays
// loaded until then, so persist newKey and load it with useSessionKey once the chain applied it.
```

- **Custody.** The SDK generates the key from a CSPRNG, never derives it from a signature, keeps it
  in memory only and never logs it. Persist `privateKey` yourself; it cannot be recovered. To
  persist it before the transaction is broadcast (a timed-out broadcast may still land), pass
  material from `generateSessionKey()` as `sessionKey.key` / `rotate.key`. The key never signs a
  transaction: every registration change is signed by the wallet.
- **Expiry.** Orders stop at the key's expiry height (`SDK_LOCAL_SESSION_KEY_EXPIRED`, no wallet
  fallback). Requests do fall back: from a few blocks before the expiry
  (`sessionKeyRequestExpiryMarginBlocks`, default 3, so a request is not refused as expired on
  arrival), the session's `SubscribeOutput` /
  `AckOutput` / `GetTaskEvents` / `PrepareChallenge` / OUTPUT task-data requests are signed by the
  grant key when `session` is configured, else by the wallet, so the output of the last orders
  admitted before expiry stays readable. The client tracks the expiry from create / rotate / renew
  / `useSessionKey` and from every `openTask` and `sessionKeyState` read; renew before expiry to
  keep the key.
- **Rotate after clear.** A clear zeroes the cap, so a later `rotate` must pass `spendCap`
  explicitly (`SDK_LOCAL_SESSION_KEY_INVALID` otherwise). `renew` checks the chain's key, then
  sends the tx; that is not atomic, so do not renew on one device while rotating on another.
  `clear`, `rotate` and `renew` all read the session first and send nothing for a CLOSED session
  (`SDK_LOCAL_SESSION_CLOSED`) or another user's (`SDK_LOCAL_SESSION_NOT_OWNER`).
- **Registration failures are classified.** A refused `MsgCreateSession` / `MsgUpdateSessionKey`
  is `CHAIN_SESSION_KEY_INVALID` (task 1144: bad key, expiry outside the registration window, cap
  above u64), `CHAIN_SESSION_KEY_EXPIRED` (1145), `CHAIN_SESSION_KEY_SPEND_CAP_EXCEEDED` (1146),
  `CHAIN_SESSION_CLOSED` (1105 "session cannot update authorization") or `CHAIN_SESSION_NOT_OWNER`
  (sdk 4), instead of the generic `CHAIN_TX_FAILED` / `CHAIN_TX_REJECTED` (kept in
  `details.txFailure`). A cap above u64 max or an expiry above 2^63 - 1 is refused locally first
  (`SDK_LOCAL_SESSION_KEY_INVALID`).
- **Builders may lag a key change by up to 10 blocks.** A Builder caches a session's key state for
  up to `MAX_SESSION_KEY_CACHE_TTL_BLOCKS` (10) blocks, so right after a rotate or renew (or
  createSession with a key) it can still judge against the old key or expiry. Within 10 blocks of
  the change, a key-signed request or OpenTask refused with `SDK_AUTH_INVALID_SIGNATURE` /
  `DATA_ACCESS_INVALID_SIGNATURE` / `*_SESSION_GRANT_EXPIRED` is re-signed with a fresh nonce and
  sent again after about a block (`sessionKeyChangeRetryMs`, default 1000), at most
  `DEFAULT_KEY_CHANGE_RETRY_ATTEMPTS` (10) times; after the window those answers are final. Renew at
  least 10 blocks before the expiry.
- **Zero cap is unlimited.** `spendCap` defaults to `"0"`: a leaked key can then authorize orders
  up to the whole account balance. Set a cap where that matters. The cap counts the cumulative
  `max_fee` of admitted orders and is never reset.
- **No silent wallet fallback.** Before signing, `openTask` checks what the chain will check: not
  CLOSED, the registered key is the loaded one, not expired, the session anchor is at or after the
  key's registration height (it waits up to `sessionKeyAnchorWaitMs` for that), and
  `spent + max_fee <= cap` (and fits a u64 even with cap 0). The chain checks the expiry at the
  admitting height, which is at or after `earliestSubmitHeight`: an order whose window starts after
  the expiry is refused (`SDK_LOCAL_SESSION_KEY_EXPIRED`); one whose window only ends after it is
  sent with `res.keyExpiresInOrderWindow` set (it is rejected if admitted after the expiry). A
  failed check throws an `SDK_LOCAL_SESSION_*` error. Use
  `sessionKeyState(sessionId)` to see why; `forgetSessionKey` returns the session to wallet signing.
- **Expired answers to key-signed requests are final.** A registered-key request carries no grant,
  so `SDK_AUTH_SESSION_GRANT_EXPIRED` / `DATA_ACCESS_SESSION_GRANT_EXPIRED` for it is
  `retriable: false` (outside the key-change window above). A Builder that does not hold the Task
  answers a key-signed Task Data request with `DATA_ACCESS_INVALID_SIGNATURE`, not NOT_FOUND; that
  answer is `switchSource: true`, so try the Builder that holds the Task.
- **If the chain rejects an order.** See below; nothing is resubmitted automatically.
- **Rollout.** Enable it only after the chain (`max_session_key_blocks` of at least 2) and the Task
  Builders support it; otherwise registration is refused with `SDK_LOCAL_SESSION_KEY_UNSUPPORTED`.

A client built by hand for another Builder should share the signing context:
`new IngressClient(transport, client.ingressAuth())`.

**If the chain rejects an order.** `openTask`'s acks are only local acceptance; the chain's Keeper
can still refuse the order (key rotated or cleared elsewhere, expired, cap used up by concurrent
orders, session closed). A refused order does not consume its sequence. `waitForAdmission` reads
the chain until it decides, watching every acking Builder's task events as hints:

```ts
const res = await client.openTask(params);
const out = await client.waitForAdmission(res);           // { timeoutMs?, pollIntervalMs?, signal? }
if (out.kind === 'rejected') {
  // out.diagnosis: { reason, sequenceFree, events, session }
  if (out.diagnosis.reason === 'cleared') {
    await client.openTask({ ...out.retry, orderSigner: 'wallet' });   // the chain has no key now
  } else {
    if (out.diagnosis.reason === 'expired') await client.updateSessionKey(sid, { renew: {} });
    await client.openTask(out.retry);
  }
}
```

- `accepted` / `superseded` come from the chain task (same or another `task_hash`). `rejected`
  needs **every** acking Builder to report and a later chain read to still show no task: one
  Builder's rejection does not prove another did not get the order admitted. A report is
  `RECORD_REJECTED` / `NO_CAPACITY` / `ASSIGN_TIMEOUT` / `ORDER_EXPIRED` after the Builder's last `ORDER_RECEIVED` (a Builder keeps
  an abandoned task's journal, so a retry's stream replays the previous attempt first), or
  `ABANDONED` when the event stream answers NotFound (the Builder dropped the task it acked).
  `DISPATCH_RECORDED` triggers an immediate chain read. A Builder may refuse
  the key-signed event stream once the key changed, so `rejected` also follows, without any
  report, once the latest height is past the order's `orderExpireHeight` and the chain still has
  no task. Otherwise the wait ends as `timeout`.
- `reason` comes from the session read after the rejection: `session-closed`, `cleared`,
  `rotated`, `expired` (the expiry is compared with the later of the latest height and the
  order's `earliestSubmitHeight`), `anchor-before-set-height`, `spend-cap` or `unrelated` (always
  `unrelated` for a wallet-signed order).
- `retry` is `res.retryParams`: the same params and sequence, without `context` / `expiryHeight`,
  and a new idempotency key `<key>#retry<n>`, because the re-signed order has a new `task_hash`.
  Its `orderWindow` keeps the order window relative to the original context's latest height, and
  openTask rebases it on the retry's fresh context, so a retry after a past-deadline rejection is
  not born expired. When the sequence was used up meanwhile (another order, or `cancelOrder`),
  `sequenceFree` is false and `retry` has no `orderSequence`.
- A retry identical to the rejected order (same anchor, heights and fees) would hit the Builders'
  tombstone of the deleted input: openTask then resolves one fresh context, and if the order is
  still identical throws `SDK_LOCAL_RETRY_ORDER_UNCHANGED` (retriable: a block later, or change
  the order). A Builder still tracking the rejected version answers
  `NEXUS_INGRESS_ORDER_REPLACEMENT_UNSUPPORTED` until it reconciles; openTask re-sends the retry to
  it after about a block (`orderReplacementRetryMs`), at most `ORDER_REPLACEMENT_RETRY_ATTEMPTS` (3)
  times, re-signing the envelope with a fresh nonce (a wallet-signed envelope prompts each time).
- Any order whose `orderExpireHeight` is below the latest height is refused locally
  (`SDK_LOCAL_ORDER_EXPIRED`) instead of by the Builder.
- **The SDK never re-signs, renews, raises a cap or switches to the wallet by itself.** You decide,
  then call `openTask(retry)`. `orderSigner: 'wallet'` signs one order with the wallet while a key
  stays loaded (no key prechecks).
- A task that reached the chain and finished refuses a new version (`NEXUS_INGRESS_TASK_TERMINAL`).

### ✅ On-chain writes: direct ethsecp256k1 signing (`EthSecp256k1DirectSigner`)

The two write paths -- `createSession` / `cancelOrder` -- **cannot use** CosmJS's
built-in `DirectSecp256k1HdWallet`: it disagrees with node's `app/account_ante.go` in three
places, and missing any one of them gets rejected by the ante handler:

| | CosmJS default | node requires |
|---|---|---|
| Address derivation | `ripemd160(sha256(compressed))` | `keccak256(XY)[12:]` |
| DIRECT signing digest | `sha256(SignDoc)` | `keccak256(SignDoc)` |
| Public key type URL | `/cosmos.crypto.secp256k1.PubKey` | `/cosmos.evm.crypto.v1.ethsecp256k1.PubKey` |

The first two are fixed by swapping the signer; the third cannot be, because
`SigningStargateClient.signDirect` hardcodes the public key as
`encodePubkey(encodeSecp256k1Pubkey(...))`. But it assembles the final `TxRaw` from the
**signer's returned** `signed.authInfoBytes`, so `EthSecp256k1DirectSigner` rewrites the public
key type URL inside AuthInfo before signing, then takes the keccak signature over the rewritten
SignDoc -- what gets broadcast is the rewritten version. The proto shapes of the two PubKey types
are identical (`bytes key = 1`); only the type_url changes, the value is untouched.

```ts
import { ethSecp256k1SignerFromMnemonic, connectTrueOpenChainClient, HubReader } from 'trueopen-sdk';

// The HD path is frozen by the protocol at coin_type 60 (TRUEOPEN_HD_PATH), not the usual Cosmos 118.
const signer = await ethSecp256k1SignerFromMnemonic(mnemonic, 'trueopen');
// Fees are only accepted in the chain's business_denom.
const businessDenom = await new HubReader({ baseUrl: restUrl, fetch: (u) => fetch(u) }).getBusinessDenom();
const [account] = await signer.getAccounts();
const { client } = await connectTrueOpenChainClient({
  rpcUrl, restUrl, signer, signerAddress: account.address,
  // Cannot use fee: 'auto': CosmJS's gas simulation sets the sign mode to
  // SIGN_MODE_UNSPECIFIED, but node's ante handler only accepts SIGN_MODE_DIRECT, so the
  // simulation step gets rejected. An explicit fee must be given.
  fee: { amount: [{ denom: businessDenom, amount: '7500' }], gas: '300000' },
});
```

`connectTrueOpenChainClient` also installs `ethAccountParser`: node's accounts are cosmos/evm's
`EthAccount`, which CosmJS's built-in `accountFromAny` does not recognize, so it cannot even
retrieve `account_number` / `sequence`. **This is required starting with the second tx**: after
the account's first tx, the chain stores its public key as ethsecp256k1, and the next time
`sequence` is queried, CosmJS's `decodePubkey` throws "Pubkey type URL not recognized".

> ✅ Verified: this path **has been verified against a live chain** (trueopen-localnet-1).
> `MsgCreateSession` was broadcast for real through this signer and landed on-chain multiple
> times: the address derivation via keccak, the keccak256(SignDoc) digest, and the rewritten
> ethsecp256k1 public key type URL all passed node's ante handler.

### ✅ On-chain writes from a browser wallet: the Web3 path (`connectTrueOpenWeb3ChainClient`)

A browser wallet (MetaMask or any EIP-1193 provider, Keplr `signEthereum`) cannot produce a
DIRECT signature; it can only sign EIP-712 typed data. node accepts a second transaction envelope
for it (`app/account_ante.go`): one critical `/cosmos.evm.eip712.v1.ExtensionOptionsWeb3Tx`
option, `SIGN_MODE_LEGACY_AMINO_JSON`, and a 65-byte R||S||V signature over the "Cosmos Web3"
typed data (cosmos-evm v0.6.3 `WrapTxToTypedData`) of the canonical Amino sign doc.
`connectTrueOpenWeb3ChainClient` builds and broadcasts exactly that, returning the same
`ChainClient` (`createSession`, `updateSessionKey`, `cancelOrder` and the reads), so a browser app
can create a session with a registered session key with one wallet prompt for the transaction.

> The transactions this path builds are accepted by node's full ante handler (checked against the
> deployed node code, with the wire `session_key_amino_v1.json` vectors). It has not yet been tried
> with a real MetaMask or Keplr: the "Cosmos Web3" domain uses the string fields
> `verifyingContract: "cosmos"` and `salt: "0"`, and wallet-side acceptance of that domain is
> unverified. Smoke-test your wallet before relying on it.


```ts
import {
  TrueOpenClient, connectTrueOpenWeb3ChainClient, eip1193TypedDataSigner, toAccountAddress, HubReader,
} from 'trueopen-sdk';

const [address0x] = (await window.ethereum.request({ method: 'eth_requestAccounts' })) as string[];
const wallet = eip1193TypedDataSigner({ provider: window.ethereum, address: address0x });
const signatureChainId = BigInt((await window.ethereum.request({ method: 'eth_chainId' })) as string);
const userAddress = toAccountAddress(address0x);
const businessDenom = await new HubReader({ baseUrl: restUrl, fetch: (u) => fetch(u) }).getBusinessDenom();

const { client: chain } = await connectTrueOpenWeb3ChainClient({
  rpcUrl, restUrl, wallet, signerAddress: userAddress,
  typedDataChainId: signatureChainId, // the wallet's active network, same as signatureChainId below
  fee: { amount: [{ denom: businessDenom, amount: '7500' }], gas: '300000' }, // explicit, never 'auto'
});
const client = new TrueOpenClient({ chainId, userAddress, wallet, signatureChainId, chain, hub, taskReader, /* ... */ });

// One wallet prompt: the MsgCreateSession that also registers the session key.
const s = await client.createSession({ label: 'chat', initialBuilder, initialDeposit: '1000000', sessionKey: { expiryBlocks: 100, spendCap: 5_000_000n } });
saveSecurely('chat', s.sessionKey!.privateKey);
// Orders are now signed by the session key; renew / rotate / clear and cancelOrder are Web3 txs too.
```

- **Phase 1 fields.** The Amino `MsgCreateSession` always carries `initial_deposit` (`{ atomic_units }`,
  default `"0"`) and `initial_builder`; `MsgDepositSession` / `MsgWithdrawSession` have Amino forms
  too (wire `task/session_funding_amino_v1.json`).
- **Shape.** One Msg per transaction, signer = the wallet account, no fee payer / granter, default
  timeout, ordered. The fee must be explicit: node only simulates DIRECT transactions, so
  `fee: 'auto'` is refused (`SDK_LOCAL_TX_FEE_AUTO`).
- **The account must exist** (it pays the fee; `CHAIN_ACCOUNT_NOT_FOUND` otherwise). On its first
  transaction it has no public key on chain: the SDK recovers the key from the wallet's signature
  and puts it in the SignerInfo. When the chain has one, it must derive the signer address
  (`SDK_LOCAL_TX_PUBKEY_MISMATCH`, checked before the wallet is asked) and the signature must
  recover to it.
- **Domain chainId.** `typedDataChainId` is the signer-chosen EIP-712 domain chainId (1..MaxInt64),
  carried in the extension option; replay across chains is stopped by the Cosmos `chain_id`
  inside the signed document. MetaMask needs its active network here.
- The signature is recovered and checked against the signer before broadcast
  (`SDK_LOCAL_SIGNER_ADDRESS_MISMATCH`). `createTrueOpenWeb3ChainClient` takes an injected
  `Web3ChainRpc` (a CosmJS `StargateClient` connected with `ethAccountParser` satisfies it).

> ✅ Verified against the frozen wire vectors (`task/session_key_amino_v1.json`,
> `task/session_funding_amino_v1.json`,
> `shared/account_signing_v1.json` `msg_create_session_transaction`) and against node's own ante
> handler: the SDK's TxRaw bytes for all three Msgs, including a first transaction with no stored
> public key, were accepted, and tampered ones refused.

### ✅ Model manifest retrieval (`ManifestSource`)

The chain stores a profile's `manifest_hash` and a retrieval hint, `ProfileState.manifest_uri`.
`ManifestSource` turns them into a verified manifest. Trust comes only from `manifest_hash`:
`manifest_uri` is never trusted, and a dead URI costs availability, never correctness.

- **Fetch order:** local cache (keyed by `manifest_hash`) → `manifest_uri` → configured mirrors.
  Every source is verified the same way, and a failure moves on to the next one.
- **Verification order:** `H_V1("TRUEOPEN_MODEL_MANIFEST_V4", bytes)` must equal `manifest_hash` →
  strict parse and V4 schema check → the canonical JSON re-encoding must equal the fetched bytes →
  the projection fields must match `ProfileState`. `manifest_uri` always comes from the chain.
  With `registration: { chainId, registrationFee }`, the rebuilt projection's registration digest
  must also equal `ProfileState.registration_digest`, which binds every projection field.
- **`manifest_uri` syntax:** `parseManifestUri` follows `testdata/v1/hub/manifest_uri_v1.json`
  exactly: only `https://` or `ipfs://`, no userinfo or fragment, and strict host, port, percent
  and CID rules.
- **`ipfs://`** is fetched only through a configured `ipfsGateway`.

**Node (full downloader safety):**

```ts
import { HubReader } from 'trueopen-sdk';
import { createNodeManifestSource } from 'trueopen-sdk/node';

const source = createNodeManifestSource({
  reader: new HubReader({ baseUrl: 'https://node.example:1317', fetch }),
  mirrors: ['https://mirror.example/manifests/{manifest_hash}.json'], // optional
  ipfsGateway: 'http://127.0.0.1:8080', // optional; needed for ipfs:// URIs
});
const { manifest, bytes, source: from } = await source.fetchManifest(modelIdHex, 1n);
```

The Node downloader does the following for the chain-provided URI:

- It resolves the host and refuses loopback, private, CGNAT, link-local and metadata addresses.
  It also refuses unique-local, multicast, unspecified and reserved addresses. This applies to
  IPv4 and IPv6, including IPv4-mapped, NAT64 and 6to4 forms.
- It connects only to the address it checked, through a pinned lookup.
- It verifies TLS against the original host name.
- It re-resolves and re-checks on every retry and redirect hop, and follows at most 3 redirects.
  It never follows a redirect from https to http.
- It applies a connect timeout and a total timeout.
- It caps the body at 4 MiB, both by `Content-Length` and by the bytes actually read after
  gzip, deflate or br decompression. It refuses any other encoding.

Mirrors and the gateway are operator-configured. They get the same size and time limits, but
no address policy.

**Browsers.** A page cannot pin DNS or check which address it connects to, so the SDK never
fetches an on-chain `manifest_uri` directly from a browser. `new ManifestSource(...)` needs at
least one of these:

- **A `fetcher`**, for example the same-origin proxy described below.
- **`mirrors` and/or `ipfsGateway`**: sources you control, fetched with `boundedWebFetch` over
  the platform `fetch`.

This is the default behaviour. Without a `fetcher`, an `https` `manifest_uri` is skipped and
recorded in `attempts` as `MANIFEST_URI_SKIPPED`, and the mirrors are used instead.

**Recommended browser deployment: a same-origin proxy fetcher.** Serve a small endpoint from
your app's origin. It fetches the `manifest_uri` on the server with the Node downloader and
returns the bytes unchanged. In the browser, point the fetcher at it:

```ts
import { ManifestSource, HubReader, boundedWebFetch } from 'trueopen-sdk';
import type { ManifestFetcher } from 'trueopen-sdk';

// ManifestFetcher = (url, { maxBytes, timeoutMs }) => Promise<Uint8Array>
const proxyFetcher: ManifestFetcher = (url, limits) =>
  boundedWebFetch(`/manifest-proxy?url=${encodeURIComponent(url)}`, limits);

const source = new ManifestSource({
  reader: new HubReader({ baseUrl: 'https://node.example:1317', fetch }),
  fetcher: proxyFetcher,
  mirrors: ['https://mirror.example/manifests/{manifest_hash}.json'], // optional fallback
});
```

The proxy must enforce every downloader rule on the server. `createNodeManifestFetcher()` from
`trueopen-sdk/node` does this by default:

- Resolve the host, and refuse unless every address is public (IPv4 and IPv6, including
  IPv4-mapped, NAT64 and 6to4 forms).
- Connect only to the address it checked (no DNS rebinding).
- Verify TLS against the original host name.
- Re-check the address on every retry and every redirect hop. Follow at most 3 redirects, and
  never from https to http.
- Apply a connect timeout and a total timeout.
- Cap the body at 4 MiB after decompression, and allow only gzip, deflate or br.
- Accept only a URL that is valid `manifest_uri` syntax (`parseManifestUri`, https), so the
  endpoint is not an open proxy.
- Return the bytes exactly as fetched.

The proxy is trusted for network safety only, not for integrity. The browser SDK still re-checks
everything the proxy returns:

- the hash against `manifest_hash`;
- strict parsing;
- exact canonical bytes;
- the projection against `ProfileState`.

A proxy that alters the body therefore cannot get a manifest accepted.
[`examples/manifest-proxy.mjs`](examples/manifest-proxy.mjs) is a runnable example.

### ⚠️ Integration checkpoint (byte encoding conventions)

The order envelope sent to nexus is the protobuf `SignedOrderV2`, and the OpenTask header
signature covers its hex text. This header layer is nexus-side and has no wire fixture; it is
checked by a regression value and by live submissions.

### Protocol hard rule

The chain **never stores the output / input body**, only hashes / commitments. Delivering the
body always happens off-chain, and its authenticity is verified against the on-chain
`output_hash`.

**Image and video generation** (TrueOpen/imgvid-check): `checkImgvidRequest` /
`assertImgvidRequest` refuse a request outside the model registration before it is sent, and
`verifyImgvidDeliveredFile` checks a delivered PNG / MP4 against the request's Merkle root on chain
with the Worker's audit path (and the gateway's receipt). `imgvidSampleSteps` is the audit's step
formula. `imgvidOrderInputJson` writes the order input (prompt, negative_prompt, seed, guidance_milli; seed
drawn with `randomImgvidSeed`), and `assembleImgvidRequest` builds the full request from it and the
chain facts (registration_hash, task type, W, task id). They follow the Python reference byte for byte (see docs/reference.md §8.9). To order:
`client.prepareImgvidOrder` reads the profile's diffusion manifest and step checker registry and
returns the order fields for a spec's work units W (task type, input bytes, generation params with
max_output_tokens = W), which go into `openTask`; `client.fetchGeneratedFile` fetches the delivered
PNG / MP4 and checks its SHA-256 against the accepted receipt (docs/reference.md §8.10).

**Speech generation** (wire `docs/ANCHOR_SPEECH_GENERATION_V1.md`): a text-to-speech profile is a
diffusion-class profile whose registry entry is a speech entry. `client.prepareSpeechOrder` takes
phonemes (the application converts text before signing), a voice and an optional seed, picks the
smallest open input length tier that fits and returns the order fields (task type
`SPEECH_GENERATION`, input bytes, max_output_tokens = the tier's W); `client.fetchGeneratedFile`
fetches the delivered WAV (`audio/wav`) and checks its SHA-256 against the accepted receipt
(docs/reference.md §8.11).

---

## 5. Architecture / dependency injection

`trueopen-sdk` follows **ports & adapters**:

- **`ChainClient` (port)** -- chain reads (REST, `RestChainReader`) + chain writes (CosmJS,
  `CosmjsChainWriter`). The `createTrueOpenChainClient(...)` factory composes reader and writer
  synchronously; `connectTrueOpenChainClient(...)` first builds a `SigningStargateClient`
  (including the task registry) asynchronously, then composes them. `broadcaster` is supplied by
  the caller (a `SigningStargateClient` satisfies `TxBroadcaster`).
- **nexus `Transport` (port)** -- the `@connectrpc/connect` `Transport`, with Node and browser
  each injecting their own concrete implementation.

Both ports are injected via `TrueOpenClientConfig`. This makes the SDK **runtime-agnostic**, and
also lets you **unit test** with a fake broadcaster + stub fetch + in-memory transport, without a
real devnet.

---

## 6. Testing / building

| Command | Description |
|---|---|
| `npm test` | vitest |
| `npm run typecheck` | `tsc --noEmit` |
| `npm run build` | tsup -> ESM + CJS + `.d.ts` + `dist/cli.cjs` (bin, target es2022) |
| `npm run generate` | `buf generate` (generates protobuf-es from the wire submodule + nexus proto) |

> Chain / nexus integration tests are skipped without a live devnet (e.g.
> `test/integration/chain.integration.test.ts`). Canonical encoding / signing bytes are guarded
> by golden-vector unit tests to catch drift from the backend.

### proto source

The single authority for all proto is **[TrueOpen/wire](https://github.com/TrueOpen/wire)**,
pinned as a submodule at `third_party/wire` to wire `v0.5.1` (`1c9db9b`), carrying the
signer-chosen `signature_chain_id`, the `0x`-prefixed Hash32 text form (wire #44) and registered session keys (ADR-0037). **This repo no longer keeps
any proto of its own** -- a hand-copied subset would silently drift, and nexus applies
`DiscardUnknown` + `proto.Equal` to order bytes, so a single field-number mismatch gets the whole
order rejected. (wire also absorbs nexus's `nexus.v1.IngressAPI`, so the on-chain contract and
the nexus service surface come from the same commit.)

```bash
git clone --recurse-submodules <repo>        # first time
git submodule update --init --recursive       # already cloned
npm run generate                              # needs BSR network access (cosmos/gogo annotation deps)
```

| proto | source |
|---|---|
| `nexus.v1.IngressAPI` | `third_party/wire` (wire `v0.5.1` @ `1c9db9b`) |
| `task.v1` / `shared.v1` | `third_party/wire` (wire `v0.5.1` @ `1c9db9b`) |
| `cosmos.base.v1beta1` + gogoproto / cosmos_proto / amino annotations | BSR (commit pinned in `buf.lock`) |

The generation scope is limited by `buf.gen.yaml`'s `paths` to the transitive closure the SDK
needs (14 wire files + 5 annotation/type dependencies), not all 74 proto files in wire. RPCs the
SDK uses: `OpenTask` / `GetTaskStatus` / `GetTaskEvents` / `GetTaskDataMetadata` /
`FetchTaskData` / `SubscribeOutput` / `AckOutput` / `PrepareChallenge`. `task/v1/settlement.proto`
is generated as well, for the `TaskVerdict` / `TaskFailureClass` enums the SDK re-exports.

Upgrading the wire version: `git -C third_party/wire fetch --tags && git -C third_party/wire
checkout <tag>`, then recompute the import closure, update `buf.gen.yaml`'s `paths`, and run
`npm run generate && npm test`. The tests read directly from the submodule's `testdata/`, so the
vectors change along with the version -- intentionally: the vectors are the source of truth, not
copied into local constants.

## 7. CLI (the second production entry point)

Besides the library, `trueopen-sdk` ships the `trueopen` CLI -- a thin wrapper around the
`TrueOpenClient` facade (zero business logic; both entry points share the same core). After
`npm run build`, run it with `node dist/cli.cjs <cmd>` (after publishing, just `trueopen <cmd>`).

> 📖 **See [docs/cli.md](docs/cli.md) for the full command and argument reference, the
> order-file format, end-to-end examples, and a common-errors table.** Only a quick reference
> table follows below.

### Commands (mapped to facade methods)
| Command | Facade | Cost |
|---|---|---|
| `trueopen address` | mnemonic -> address | none |
| `trueopen builders` | discovers the nexus endpoint on-chain | none |
| `trueopen session create [label] --builder <trueopen1...> [--deposit <amount>]` / `session get <id>` | createSession / getSession | gas / none |
| `trueopen order submit --order-file <f> --session <id> --payload-file <f> [--seq <n>] [--idempotency-key <k>]` | openTask; records each sent order under `--state-dir`/`TRUEOPEN_STATE_DIR` (default `~/.trueopen`)`/opentask`, so re-running the command resends it instead of placing another; the key defaults to `<session>:<seq>` with `--seq`, else `<session>:<sha256(payload)>` (a deliberate second order with the same payload needs `--idempotency-key`) | freezes max_fee |
| `trueopen order cancel --session <id> --seq <n>` | cancelOrder | gas |
| `trueopen task status <session> <task>` / `task watch <session> <task>` | taskStatus / watchTask (streaming) | none |
| `trueopen output get <session> <task> [task-hash] [output-hash]` | fetchTaskOutput, anchors read from chain (requires `--auto`) | none |
| `trueopen output stream <session> <task> [task-hash] [worker-pubkey]` | streamOutput, anchors read from chain (per-frame signature + root verification) | none |
| `trueopen challenge prepare <session> <task> <kind>` | prepareChallenge | none |

### Order-file format for `order submit`

Since `TaskOrderV2`/`TaskOrderV3`, the fields have changed materially: fees are now **Amount
(decimal text, atomic units)** for the four fee fields (`priceBid` / `maxFee` /
`assignmentPriorityFee` / `txFeeReserve`), enums can be written by name, and the file **no
longer includes** `reward_bucket` / `profile_resource_tier` / `order_value` /
`infer_timeout_blocks` / `payload_hash` / `valid_after_height` -- the first four are derived by
the Keeper (submitting them gets the order rejected), and the last two are derived by the SDK
from `--payload-file` and the on-chain height.

```json
{
  "modelId": "0x<64hex>",
  "profileVersion": 1,
  "taskType": "TEXT_GENERATION",
  "inputBucket": 1,
  "outputBudgetBucket": 1,
  "maxOutputTokens": 128,
  "maxOutputDurationMs": 60000,
  "priceBid": "100000",
  "maxFee": "1000",
  "assignmentPriorityFee": "0",
  "txFeeReserve": "0",
  "earliestSubmitHeight": "100",
  "orderExpireHeight": "1100",
  "latencyClass": "STANDARD"
}
```

Every field is required and no other field is accepted (the CLI never fills in a default).
`taskType` accepts `TEXT_GENERATION` / `CHAT` / `EMBEDDING` / `CLASSIFICATION` /
`IMAGE_GENERATION` / `MULTIMODAL`; `latencyClass` accepts `ECONOMY` / `STANDARD` / `FAST` /
`EXPRESS` (or the corresponding numeric value directly).

`anchor / builder_set / parameter bucket versions` are not in the file -- the SDK reads them
from the chain at order time and signs them into the order.

### Configuration (priority: flag > env > default)
| flag | env | default |
|---|---|---|
| `--rest-url` | `TRUEOPEN_REST_URL` | - |
| `--rpc-url` | `TRUEOPEN_RPC_URL` | - |
| `--nexus-url` / `--auto` | `TRUEOPEN_NEXUS_URL` | `--auto` discovers on-chain |
| `--nexus-tls-pubkey-hash` | `TRUEOPEN_NEXUS_TLS_PUBKEY_HASH` | - (`--auto` reads it from the on-chain descriptor) |
| `--chain-id` | `TRUEOPEN_CHAIN_ID` | - |
| `--prefix` | `TRUEOPEN_ADDR_PREFIX` | `trueopen` |
| `--gas-price` | `TRUEOPEN_GAS_PRICE` | `0.025` in the chain `business_denom` (any other denom is refused) |
| `--fee-denom` | `TRUEOPEN_FEE_DENOM` | - (optional check; the chain `business_denom` is always used) |
| `--json` | - | human-readable |

**Connect only what you need**: read-only commands need only REST; commands that touch nexus
need nexus (`--auto` can discover it); commands that write to the chain (session create, order
cancel) need rpc + a key.

### Keys (production security)

The mnemonic is only ever read from `--key-file <path>` (a file, chmod 600 recommended) or the
`TRUEOPEN_MNEMONIC` environment variable, **never accepted as a plaintext command-line
argument**.

### Examples
```bash
npm run build
# read-only (no cost)
node dist/cli.cjs builders --rest-url https://<host>:1317
TRUEOPEN_MNEMONIC="..." node dist/cli.cjs address
# create a session (gas); use https once TLS is enabled on the node port (local testing can use http://127.0.0.1)
TRUEOPEN_RPC_URL=https://<host>:26657 TRUEOPEN_REST_URL=https://<host>:1317 \
  TRUEOPEN_MNEMONIC="..." node dist/cli.cjs session create --builder <trueopen1...> --deposit 1000000
# retrieve the output body (--auto discovers nexus, verifies the certificate against the on-chain tls_pubkey_hash)
TRUEOPEN_REST_URL=https://<host>:1317 TRUEOPEN_MNEMONIC="..." \
  node dist/cli.cjs output get <session> <task> --auto --json
```
Exit codes: 0 on success, 1 on error (with `--json`, errors are printed to stderr as `{error:{code,message}}`).

### Phase 1 migration (wire PR #49)

This checkout pins wire at `46dbfdf` (wire `main` after wire #72 merged: `v0.6.3` plus isolated sessions, wire #68, plus the shielded pool contract, wire #72). It targets a fresh Phase 1 chain; old sessions,
output checkpoints and signatures are incompatible. See [the migration guide](docs/phase1-migration.md)
for funding, recovery and output trust requirements. A Builder acknowledgement or signed Fin
is provisional; only chain admission and settlement establish the corresponding final facts.
