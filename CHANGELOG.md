# Changelog

## Unreleased

### Added: the dispatch fields of input attestation

- The dispatch proof takes `DispatchTicketV1.issue_height` / `answer_by_ms` (28, 29) and
  `DispatchAcceptV1.accept_height` / `input_held` (9, 10). Before, a stream whose ticket or accept
  carried one of them was refused as `unknown ... field`, so the client got no output for an order
  it paid for. A message without them keeps its digest.
- Every OpenTask carries `Trueopen-Input-Attestation: 1` (`INPUT_ATTESTATION_HEADER`); only then does a gateway
  issue a ticket with these fields. **Upgrade every instance that reads the outputs before, or set
  `declareInputAttestation: false` until then:** an older SDK cannot read an order opened with it.

### Added: a transaction refused by a node that has just started is sent again

- `classifyBroadcastError` marks sdk code 20 retriable. A wrong signature (sdk code 4) stays final.
- The chain writer and `Web3TxBroadcaster` repeat a broadcast only after the refusal "the node has
  just started and takes transactions after its next block": three times, after 1.5, 3 and 6 s
  (`startupRetry`). New: `isNodeStartingError`.

### Changed: the configuration is checked per feature; one spelling of task types; the draw check always needs the weight inputs

- **Added:** `TrueOpenClientConfig.features` names the features a client will serve
  (`CLIENT_FEATURES`); the constructor refuses a configuration that cannot
  (`SDK_LOCAL_CONFIG_INCOMPLETE`, naming every missing reader method or option), instead of the
  feature failing with an `*_UNCONFIGURED` error when it runs. `client.missingConfigFor(feature)`
  and `missingClientConfig(cfg, feature)` report the same list.
- **Breaking:** `ProfileInfo.taskTypes` carries the names without the `TASK_TYPE_` prefix
  (`CHAT`, not `TASK_TYPE_CHAT`), as `ProfileManifestState.taskTypes` always did.
- **Breaking:** `IMGVID_TASK_TYPE` is gone; use `TASK_TYPE.IMAGE_GENERATION` / `VIDEO_GENERATION`
  (`ImgvidTaskType` stays).
- **Breaking:** `CandidatePoolSnapshotMember.weightInputsPresent` is required; a custom reader
  must report it, and the dispatch draw check refuses an in-pool target without weight inputs.

### Added: image/video orders from the CLI and the examples; a switch for the manifest downloader's address policy

- **Added:** `trueopen order submit-imgvid` places an image/video order from the chain's facts
  (the verified manifest and registry, the spec by `--work-units`, the four-field input with a
  random or given seed, the price from the profile, `max_fee` from the quote); `--quote-only`
  prints the open specs and the quote without a key. `trueopen output get-file` fetches the
  delivered PNG / MP4 (`fetchGeneratedFile`) and writes it to a file. `examples/imgvid-order.mjs`
  does the same with the client, and the examples' client now carries a manifest source.
- **Added:** `NodeManifestFetcherOptions.allowPrivateAddresses` lets the Node downloader connect to
  non-public addresses for a trusted environment (a proxy whose DNS answers fake IPs, a private
  mirror); the bytes are still hash-checked. The refusal names the address and the switch. The CLI
  exposes it as `--allow-private-manifest-hosts` / `TRUEOPEN_ALLOW_PRIVATE_MANIFEST_HOSTS=1`, the
  examples as the same variable.

### Added: the quote before signing, the receipt's count, the timeout bucket's steps

- **Added:** `client.quoteOrder` and the pure `orderQuote`: the inference charge, the Verifier
  share, the order value against the profile's `min_order_value`, the fee rule 3 maxima at the
  rates in force and the smallest admissible `max_fee`, for a token or work-unit count at a bid
  (default: the profile's reference price). `prepareImgvidOrder`'s `quote` is the same
  (`ImgvidQuote = OrderQuote & { workUnits }`), so it now carries the maxima and `requiredMaxFee`.
- **Added:** `HubReader.getParameterBucket` reads the TIMEOUT bucket's steps
  (`ParameterBucketView.timeoutEntries`); `inferTimeoutBlocks(entries, maxOutputTokens)` is the
  inference timeout the chain gives an order, and `quoteOrder` reports it as `inferTimeoutBlocks`.
- **Added:** `InferReceiptView.generatedTokenCount` (the Worker-signed count the task is charged
  for: tokens, or the work units W of an image/video task); `fetchGeneratedFile` returns it as
  `workUnits`.

### Changed: output paths know a task's kind; a broadcast of unknown outcome can be settled; readers default to the platform fetch

- **Changed:** `resolveOutputTrustAnchors` reads the task's profile runtime class
  (`config.hub.getProfile`, once per profile) into `OutputTrustAnchors.runtimeClass`. With it,
  `fetchTaskOutput`, `fetchAssistantMessage` and `streamOutput` refuse an image/video task
  (`SDK_LOCAL_OUTPUT_IS_A_FILE`: its output is one delivered file, `fetchGeneratedFile`), and
  `fetchGeneratedFile` refuses a text task (`SDK_LOCAL_OUTPUT_NOT_A_FILE`). The chain's task view
  carries no task type, so the profile is the source; anchors without a runtime class are not
  checked.
- **Added:** `client.resumeCreateSession(txHash)` and `resumeCreateIsolatedSession(txHash, ownerKey)`
  settle a `CHAIN_TX_INCLUSION_UNKNOWN` broadcast (which now carries `details.txHash`) by one
  lookup of the hash, never by signing again: the handle once included, `undefined` while not,
  `CHAIN_TX_FAILED` when rejected. `CosmjsChainWriter` and `ChainClient` gain the matching
  `resumeCreateSession` / `resumeCreateIsolatedSession`; `SessionManager.adopt` builds a handle
  from a creation result. `IsolatedSessionHandle.adminReserve` is optional (absent on a handle
  resumed without `config.hub`).
- **Changed:** `HubReader` and `RestChainReader` default `fetch` to the platform `fetch`
  (`platformFetch()`, exported); a platform without one is `SDK_LOCAL_FETCH_UNAVAILABLE`.
### Added: speech generation orders (wire `docs/ANCHOR_SPEECH_GENERATION_V1.md`)

- **Added:** `TASK_TYPE.SPEECH_GENERATION` (8) and the reserved `TASK_TYPE.AUDIO_GENERATION` (9).
- **Added:** `client.speechRegistration` and `client.prepareSpeechOrder` (phonemes, voice, optional
  seed; W is that of the smallest open input length tier that fits, in Unicode code points), with
  `speechOrderParts`, `parseSpeechOrderInput`, `speechOrderInputJson`, `speechRequestFor`,
  `assembleSpeechRequest`, `speechRequestJson`, `speechModelForRegistration`,
  `speechSpecForPhonemes`, `speechUnits`, the canonical WAV check (`speechWavSampleFrames`,
  `speechWavHeader`) and the `AUD1` file leaf check (`speechFileLeafHash`, `speechLeafCount`,
  `checkSpeechDeliveredFile`, `verifySpeechDeliveredFile`), and
  `ManifestSource.fetchSpeechRegistry`. See reference §8.11.
- **Changed:** `client.fetchGeneratedFile` accepts task type `SPEECH_GENERATION` and media type
  `audio/wav` (the file must start with a RIFF/WAVE header). No input token count is signed for a
  speech order.
- **Changed:** `imgvidRegistryFromJson` no longer refuses a registry that holds a `kind: "speech"`
  entry: it leaves that entry out of its image/video models.
- **Changed:** `checkSpeechDeliveredFile` / `verifySpeechDeliveredFile` take the order's tier (`maxUnits`);
  with a Qwen3-TTS text-form model the delivered WAV must hold whole model frames (`samples_per_frame`) and
  at most the tier's `max_frames`, as the Task Builder requires (wire §5 item 2). `SpeechModel.samplesPerFrame`
  and `SpeechSpec.maxFrames` are read from the registry; `speechFramesWithinCap` is exported.
- wire is pinned to the candidate commit `00c4051` (wire#73 head; was `12ca85c`, docs and vectors only in between) of the speech generation contract (not yet on
  wire `main`); re-pin to the merge commit before this is merged.

### Added: shielded pool client (wire #72)

- **Added:** client side of `shield.v1` and `nexus.v1.ShieldRelayService`: circomlib Poseidon
  over BN254, shielded keys, notes, nullifiers and refund salts, a depth-32 `ShieldMerkleTree`
  with O(depth) current and historical proofs, the `H_FIELDS_V1` proof binding helpers,
  `MsgDepositShield` / `MsgWithdrawShield` (DIRECT and Web3 EIP-712), `ShieldRestReader`
  (strict parsing, `getCircuit` / `getCircuits`, params `meta`) with `syncShieldMerkleTree`
  as the private witness source, `ShieldRelayClient` with a pinned native gRPC transport
  (`shieldRelayTransport`, from `trueopen-sdk/node`), and `groth16` witness builders plus
  `snarkjs`-to-`gnark-crypto` proof/VK encoders. See reference §6.3.
- **Changed:** a `SHIELD_NOTE` refund target's `noteCommitment` must be a nonzero canonical
  BN254 Fr scalar in `MsgCreateIsolatedSession`, its Amino form and the owner proof
  (`SDK_LOCAL_SHIELD_INVALID_FR`), as the chain requires.
- wire is pinned to `46dbfdf`, the `main` merge commit of wire #72 (`v0.6.3` plus wire #68 and
  wire #72). The Amino JSON / EIP-712 encoding of `MsgDepositShield` and `MsgWithdrawShield` is
  cross-checked against the node's `LegacyAmino` and EIP-712 sign-doc builders.

### Added: isolated sessions (wire #68)

- **Added:** `client.createIsolatedSession` (`MsgCreateIsolatedSession`): an account-funded session
  owned by a one-time key, with the funder's refund fixed at creation. The caller passes the
  one-time owner key (`generateIsolatedOwnerKey`, persisted first); the SDK signs the
  `TRUEOPEN_ISOLATED_SESSION_OWNER_PROOF_V1` possession proof
  (`signIsolatedSessionOwnerProof`, `verifyIsolatedSessionOwnerProof`, preimage and digest
  helpers) and, with `config.hub`, checks the parameters (`hub.getIsolatedSessionParams`: enabled,
  funder kinds, admin reserve, `session_min_prefund`) before signing. A requested session key is
  returned, not loaded into the funder's client.
- `StreamStateView.funder` / `refundTarget` are read from the session; Amino JSON and EIP-712 now
  allow safe-integer JSON numbers (the refund target `kind`).
- wire is pinned to main `6edd8a6` (v0.6.3 plus wire #68; not yet a tagged release).

### Fixed: an order that was not dispatched no longer waits out the timeout (issues #37, #38)

- **Fixed (#37):** `waitForOutputTrustAnchors` (and `streamOutput` with `waitForAnchors`) watched
  the Builder event stream only for `DISPATCH_RECORDED`, so an order the Builder reported as
  `NO_CAPACITY`, `RECORD_REJECTED`, `ASSIGN_TIMEOUT` or `ORDER_EXPIRED` waited until
  `OUTPUT_TRUST_ANCHOR_TIMEOUT`. Such a report (after the last `ORDER_RECEIVED`), or a NotFound
  event stream, now starts a chain read, and when it finds no winner the wait ends with the new
  `OUTPUT_TRUST_ANCHOR_NOT_DISPATCHED` (`details.eventCode`, `ABANDONED` for NotFound).
- **Added (#38):** after a Builder refuses a sequence with a retry height
  (`details.dispatchAvailableHeight` of `NO_CAPACITY` / `DISPATCH_NOT_READY`), `openTask` for the
  same sequence to that Builder before the height is refused locally with
  `SDK_LOCAL_DISPATCH_RETRY_TOO_EARLY` and nothing is sent; within the epoch the Builder would
  refuse it again. Recovery to another Builder, and any send from the height on, are unaffected.
  The height itself was already read from the structured OpenTask error detail.

### Changed: the dispatch draw check requires the target's frozen weight inputs

- **Changed:** `verifyDispatchDraw` refuses a target that is in the snapshot but whose member view
  has no `weight_inputs` (`DATA_OUTPUT_DISPATCH_TARGET_NOT_IN_POOL`): PHASE1_CONTRACT calls such a
  snapshot invalid. `CandidatePoolSnapshotMember.weightInputsPresent` reports it (HubReader always
  sets it; a reader that leaves it undefined is not checked). The non-zero `candidate_weight` check
  stays the eligibility check: under both weight rules of wire #67 the view's weight is 0 exactly
  for an ineligible member.

### Added: image/video orders (wire#69, ANCHOR_DIFFUSION_STEP_SAMPLING_V1)

- **Added:** diffusion profiles end to end on the client side:
  - the diffusion manifest: `verifyManifestBytes` picks the manifest_hash domain by runtime class
    (`TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1` for `DIFFUSION_STEP_SAMPLE_V1`);
    `parseDiffusionModelManifestV1` reads `ivc_registry`, whose model_id must equal the evidence
    requirement's registration_hash; `HubReader` reads the profile's anchor `registrationHash`;
  - `ManifestSource.fetchIvcRegistry`: the step checker registry under the manifest's downloader
    obligations, accepted only when its SHA-256 is `registry_sha256` and the entry hashes to the
    model id;
  - ordering: `TASK_TYPE.VIDEO_GENERATION` (7), `diffusionGenerationParams(W)`,
    `imgvidOrderParts`, `client.imgvidRegistration` and `client.prepareImgvidOrder` (order input,
    task type and generation params for a spec's W, and a `quote` in work units); no input token
    count is signed for such an order, and the order-value message names work units;
  - `client.fetchGeneratedFile`: the delivered PNG / MP4, checked by SHA-256 against the receipt,
    with the media type checked against the task type and the file's signature; without a Builder
    it tries the Task Builders one at a time, resuming at the first missing byte
    (`DATA_OUTPUT_ALL_BUILDERS_FAILED` when none returns it).
- wire is upgraded to v0.6.3, which publishes wire#69.

### Added: image/video generation checks, client side (TrueOpen/imgvid-check)

- **Added:** a port of the client-side parts of imgvid-check's Python reference
  (`docs/图片视频模型检测方案_交付版_2026-12-04.md` §2.2, §2.4, §2.6):
  - the request check against the model registration (`imgvidRegistryFromJson`,
    `checkImgvidRequest`, `assertImgvidRequest` → `SDK_LOCAL_IMGVID_REQUEST_INVALID`), and each
    spec's work units W (`imgvidWorkUnits`, `SDK_LOCAL_IMGVID_SPEC_NOT_OPEN`), which ADR-0046
    (proposed) puts in the order's `max_output_tokens`. As the reference does, width, height, steps
    and frames must be integers and the registry `format` must be `ivc-registry-1`; a request_id
    with a lone surrogate is refused too (its UTF-8 bytes are not defined);
  - the typed Merkle commitment (`imgvidLeafHash`, `imgvidRoot`, `imgvidAuditPath`,
    `imgvidRootFromPath`, `imgvidLeafCount`, `imgvidLeafPosition`);
  - the delivered-file check against the root on chain (`checkImgvidDeliveredFile`,
    `verifyImgvidDeliveredFile` → `DATA_IMGVID_FILE_MISMATCH` / `DATA_IMGVID_RECEIPT_MISMATCH`);
  - the audit's sampled steps (`imgvidSampleSteps`);
  - the order input of TrueOpen/wire#69 §4.2 (`imgvidOrderInputJson`, `parseImgvidOrderInput`
    with the contract's rejection rules in order, `SDK_LOCAL_IMGVID_INPUT_INVALID`): prompt,
    negative_prompt, seed as a decimal string, `guidance_milli`; the seed drawn uniformly from
    [0, 2^63) before signing (`randomImgvidSeed`);
  - the request assembly of ADR-0046 decision 4 and wire#69 §4.3 (`assembleImgvidRequest`): model
    by the profile's `registration_hash` (model id recomputed from the registry entry,
    `imgvidModelId`, `SDK_LOCAL_IMGVID_MODEL_NOT_REGISTERED`), spec by the order's W and task type,
    request_id from the task id, guidance `guidance_milli / 1000`; `imgvidRequestJson` writes the
    request for `ivc` with the seed as a JSON integer.
- Vectors `test/fixtures/vectors/imgvid_v1.json` are generated from the reference's own functions
  by `scripts/gen-imgvid-vectors.py` (imgvid-check `bdba836`) and reproduce byte for byte. wire#69's
  `anchor_diffusion_v1.json` (`0131851`) is copied to
  `test/fixtures/vectors/wire69_anchor_diffusion_v1.json` until a wire release carries it; all of
  its model id, input, request, sampling and file path cases pass.
- Not wired into `openTask` or the fetch path yet: the chain and platform contract for image/video
  orders is not in wire.

### Added: fee rule 3 admission check and settlement items (ADR-0043, wire #66)

- **Changed:** with profile pricing, `buildTaskOrder` (and so `openTask`) requires `max_fee` to
  cover `order_value + routing_fee_max + model_revenue_max + tx_fee_reserve`
  (`SDK_LOCAL_MAX_FEE_TOO_LOW`, whose message now names the two maxima when they are non-zero).
  The rates come from the new `TaskOrderChainContext.feeRates`, read by
  `HubReader.getTaskFeeRates()` from `params.fee` (absent fields read as 0, so a chain before fee
  rule 3 checks exactly as before). New export `orderAdmissionCosts`, which reproduces every
  admission case of wire `revenue_split_v1.json`; a step that leaves u64 is
  `SDK_LOCAL_ORDER_AMOUNT_OVERFLOW`.
- **Added:** `TrueOpenClient.getSettlement(taskId, { sessionOwner? })` and
  `RestChainReader.querySettlement`: the `SettlementItemV1` list of a settled task, checked against
  the list derived from its plan (`itemsMatchPlan`) and against the prepayment (`balanced`). New
  exports `deriveSettlementItems`, `settlementItemsTotal`, `checkSettlement`,
  `SETTLEMENT_ITEM_KINDS`; all four item cases of `revenue_split_v1.json` are reproduced. Without
  `taskReader.querySettlement`: `SDK_LOCAL_SETTLEMENT_UNCONFIGURED`.
- Pinned to wire main at `20702ee` (`v0.6.2` plus wire #66; not yet tagged). Besides fee rule 3 it
  carries the display-only node inventory report and the glm47@1 parser vectors; the SDK does not
  implement the glm47 parsers.

### Added: signed input token count beside the order

- **New, off by default:** `TrueOpenConfig.inputTokenCounter`. When set, the SDK asks it for the
  order's input token count (the application supplies the Profile's tokenizer and chat template;
  the SDK ships none), has the order's signer sign `OrderInputTokensAttestationV1` (domain
  `TRUEOPEN_ORDER_INPUT_TOKENS_V1`, bound to the order's task hash) and sends it in
  `OpenTaskHeader.input_tokens_attestation`. This is one more signature per order: one more wallet
  prompt for a wallet-signed order, none with a registered session key. The signed order, its task
  hash and the request envelope are unchanged, and without a counter nothing is sent.
- `buildOpenTaskRequest` takes `inputTokenCount`; the result and the stored `SentOrderRecord` carry
  `inputTokensAttestationHex` (optional), so a retry under the same idempotency key resends the
  same statement without signing again.
- New exports: `orderInputTokensDigest`, `orderInputTokensTypedData`, `signOrderInputTokens`,
  `encodeOrderInputTokens`, `committedInputTokenCount`, `checkInputTokenCount` (compares the
  attested count with the count the accepted receipt commits to, per wire
  `docs/TOKEN_USAGE_V1.md`, and reports `match` / `mismatch` / `unavailable`), and
  `V1_MAX_TOKENS_PER_ARTIFACT` (8,388,607): an input or generated count above it is unavailable.
  `committedInputTokenCount` passes every `input_token_count_derivation` case of wire
  `token_ids_v1.json`.
- The signature is checked against the EIP-712 vector wire publishes
  (`testdata/v1/task/order_input_tokens_eip712_v1.json`); the SDK keeps no copy of it.
- Pinned to the wire `v0.6.2` release (`ac563a9`, wire #63: the Verifier-panel audit contract, the
  input token attestation, two-step sampling and the proof verdict result). The regenerated
  bindings only add fields; no existing encoding changes.

### Changed: the dispatch header check verifies the ticket's VRF draw

- **Changed (breaking):** `verifyDispatchResultHeader` (and so `streamOutput({ beforeRecord })`)
  now verifies the winner ticket's VRF draw against the user's own order, with reads from chain:
  the ticket's `vrf_epoch` and `reference_height` are those of
  `earliest_submit_height / epoch_length_blocks`; the epoch seed is the verified `proposer_vrf_v1`
  beacon of that height (a placeholder beacon is refused, epoch zero has no seed); the proof
  verifies (RFC 9381 ECVRF-EDWARDS25519-SHA512-ELL2) under the Builder's VRF key for that epoch
  over the order's own chain, session and sequence; `vrf_output` is the reduced output; and the
  target is a member of the ticket's candidate pool snapshot (of that epoch) with the ticket's
  slot and a non-zero weight for the order's model profile. New errors:
  `DATA_OUTPUT_DISPATCH_DRAW_UNVERIFIABLE`, `DATA_OUTPUT_DISPATCH_VRF_EPOCH_MISMATCH`,
  `DATA_OUTPUT_DISPATCH_VRF_SEED_UNAVAILABLE`, `DATA_OUTPUT_DISPATCH_VRF_KEY_UNAVAILABLE`,
  `DATA_OUTPUT_DISPATCH_VRF_INVALID`, `DATA_OUTPUT_DISPATCH_TARGET_NOT_IN_POOL`.
- **Still not verified:** the draw order and the roster. A Builder can still name any member of
  the pool as the winner until the chain records the dispatch.
- **Migration:** `VerifyDispatchResultHeaderParams` requires `draw` (a `DispatchDrawReader`;
  `HubReader` is one) and takes `orderSequence`, `modelId`, `profileVersion` and an optional
  `drawCache`. `StreamBeforeRecordOptions` takes `orderSequence`, `modelId` and `profileVersion`;
  an `OpenTaskResult` passed as is provides everything. A `beforeRecord` without
  `earliestSubmitHeight`, `orderSequence` and the model now has every header refused
  (`DATA_OUTPUT_DISPATCH_DRAW_UNVERIFIABLE`), and the hub reader must provide
  `getEpochLengthBlocks`, `getBeacon`, `getBuilderVrfKey`, `getCandidatePoolSnapshot` and
  `getCandidatePoolSnapshotMember` (`SDK_LOCAL_TRUST_ANCHORS_UNCONFIGURED` otherwise).
- **Added:** `HubReader.getEpochLengthBlocks`, `getBuilderVrfKey`, `getCandidatePoolSnapshot`,
  `getCandidatePoolSnapshotMember`; `verifyDispatchDraw`, `DispatchDrawCache`, `dispatchVrfAlpha`,
  `reduceDispatchRandomness`, `verifyDispatchVrf`, `dispatchEpochOf`, `resolveDispatchEpochSeed`,
  `ecvrfVerify`, `ecvrfEncodeToCurve`; types `BuilderVrfKey`, `CandidatePoolSnapshotHeader`,
  `CandidatePoolSnapshotMember`.
- **Latency:** the draw's reads start together with the service key reads, and are kept per
  client across streams (the epoch length and VRF keys for 60 s, committed facts until evicted);
  a verified ticket is remembered, so a re-sent header costs no read and no VRF computation.
- **Tests:** the VRF input, the epoch seed derivation and the VRF proof are checked against wire's
  `dispatch_v1.json` vectors byte for byte, and the VRF against the RFC 9381 examples.

### Changed: TASK_BUILDER_ALL_ENDPOINTS_FAILED names each Builder's reason

- **Changed:** the message of `TaskBuilderAllEndpointsFailedError` now ends with each Builder and
  its reason (`<builder>: <code>: <message>; ...`, each reason cut at 300 characters), so a refusal
  such as `NEXUS_INGRESS_NO_CAPACITY` is visible without reading `cause` or `results`.
  `details.rejections` carries the same as `BuilderRejection { endpoint, code?, reason }` (new
  exported type) with the reasons whole. The code, `results` and `cause` are unchanged; a caller
  that matched the old message exactly has to match its prefix instead.

### Changed: pin wire v0.6.1

- Pinned to the wire `v0.6.1` release (`b1f470f`), replacing wire PR #49 @ `a75f54a`. It carries
  Phase 1 (wire #49), the TaskFrozenParams query (wire #52), display-only input token counts
  (wire #54) and the ADR-0040 anchor audit (wire #50). The regenerated bindings add
  `EvidenceKind.WORKER_ANCHOR_OPENING` (5) and `VerificationParamsV1` fields 7-13; the SDK does
  not compute `TRUEOPEN_TASK_PARAMS_V1`, whose framing changed, so no SDK encoding changes.

### Added: WORKER_ANCHOR_OPENING evidence kind

- **Added:** `EVIDENCE_KIND.WORKER_ANCHOR_OPENING` (5), the Worker's anchor bundle. It is valid
  only for Worker evidence objects, and only Profiles that list kind 5 in
  `required_infer_evidence` produce it. The task-data object ref frame accepts it for Worker
  evidence objects and still refuses it for Verifier and non-evidence objects, so a request for
  an anchor object signs the body digest Cortex and Nexus compute.
- **Tests:** `EVIDENCE_KIND` must equal the generated `shared.v1.EvidenceKind` enum entry by
  entry, and the kind 5 body digests are checked against wire's `task_data_auth_v1.json` vectors.

### Fixed: openTask retries are idempotent (issue #7)

A retry of `openTask` after a lost response no longer re-signs the order (whose new `task_hash`
Builders refuse under the same idempotency key) and no longer places a second paid order at the
next sequence when `orderSequence` was omitted.

- **Fixed:** before the first byte of an order is sent, the client records it under the
  idempotency key (`SentOrderRecord`: the SignedOrderV2 bytes as sent, `task_hash`, sequence,
  input hash and size, window, fee, signer and context). A later `openTask` with that key returns
  the recorded order without sending anything once the chain has it (`status`
  `OpenTaskStatusV1.RECORDED`, empty `builders`; needs `config.taskReader`), and otherwise
  resends the exact recorded bytes (same `task_hash`) under a freshly signed request envelope to
  the Session's current bound Builder. The result keeps the first attempt's `taskId`, `taskHash`,
  `orderSequence` and `retryParams`.
- **Added:** `SDK_LOCAL_IDEMPOTENCY_SEQUENCE_CONSUMED` (conflict) when the recorded sequence went
  to another order or a cancel; `SDK_LOCAL_ORDER_EXPIRED` (pointing at `retryParams`) when the
  recorded order can no longer be admitted; `SDK_LOCAL_IDEMPOTENCY_KEY_REUSED` now also covers
  another session or `orderSequence` under the key; `SDK_LOCAL_OPEN_TASK_STORE_FAILED` and
  `SDK_LOCAL_OPEN_TASK_RECORD_INVALID` for the store.
- **Added:** `TrueOpenClientConfig.openTaskStore` (`OpenTaskStore`, `get` / `set`, sync or
  async), default `memoryOpenTaskStore()` per client; a failed write aborts the send. Exported
  `SentOrderRecord`, `SentOrderContextRecord`, `memoryOpenTaskStore`, `checkSentOrderRecord`,
  `SENT_ORDER_RECORD_VERSION`, and `openTaskInputForSignedOrder` (the request envelope for
  already-signed order bytes, shared by `buildOpenTaskRequest`).
- **Changed:** `openTaskWithRecovery` still re-signs on purpose, and each version it sends
  replaces the key's record; with a recorded key it returns the recorded order once the chain
  has it, and otherwise recovers the recorded sequence.
- **Changed (CLI):** `trueopen order submit` records sent orders in one JSON file per key under
  `--state-dir` / `TRUEOPEN_STATE_DIR` (default `~/.trueopen`) `/opentask`. Without `--seq` it no
  longer reads the sequence itself, and the default key is `<session>:<sha256(payload)>`
  (`<session>:<seq>` with `--seq`), so re-running a command resends or reports the same order.
  A deliberate second order with the same payload needs `--idempotency-key`.

### Fixed: assistantTurn can start right after openTask

- **Fixed:** `assistantTurn` read the trust anchors and the profile parsers from chain before
  streaming, so a turn started right after `openTask` failed with `OUTPUT_TRUST_ANCHOR_PENDING`.
  The anchors are now waited for by `streamOutput` with the caller's `waitForAnchors` /
  `pendingAnchors` / `admissionWait` / `beforeRecord`, or by default
  `waitForAnchors: { sessionId }`; the confirmation reads the task_hash and ticket after the
  receipt.
- **Added:** `AssistantTurnParams.model` (`{ modelId, profileVersion }`) reads the profile
  parsers without waiting for the task; an OpenTaskResult passed as `beforeRecord` provides it.
  Without either, the parsers are read from the task once the chain has it
  (`OUTPUT_TRUST_ANCHOR_TIMEOUT` if it never does).
- `examples/tool-call.mjs` drops its separate `waitForOutputTrustAnchors` call.

### Changed: parsers follow wire's settled spec and shared vectors (wire #51)

`hermes@1`, `qwen3_coder@1` and `qwen3@1` now follow `docs/TOOL_CALL_PARSER_V1.md` and
`docs/REASONING_PARSER_V1.md` as settled in wire #51 (pinned at `a75f54a`), and pass every
vector in wire's `testdata/v1/parser/` (`test/unit/parser-vectors.test.ts` reads them in place,
complete and streamed, with parsers resolved as the client resolves them).

- **Changed:** the built-in parsers are `vector-verified`. `BUILTIN_TOOL_CALL_PARSERS`
  (`hermes@1`, `qwen3_coder@1`) and `BUILTIN_REASONING_PARSERS` (`qwen3@1`) resolve without
  `allowUnverified`, so `assistantTurn`, `streamAssistantMessage`, `confirmAssistantMessage` and
  `fetchAssistantMessage` parse a profile's pinned parsers by default. `allowUnverified` still
  gates a custom parser registered `unverified`.
- **Breaking:** whitespace-only text between two tool-call blocks, or after the last one, is
  layout and is dropped from `content` (TOOL_CALL_PARSER_V1, Content); before, it was kept.
  Text before the first block, and any segment holding non-whitespace, is still kept verbatim.
  An unclosed or malformed block counts as a block. In the stream, whitespace after a block is
  held until it is known to be layout.
- **Breaking:** markers are matched on bytes, inside a JSON string or a parameter value alike
  (TOOL_CALL_PARSER_V1, Blocks). A `</tool_call>` inside a `hermes@1` argument string closes the
  block there (which is then malformed, so its bytes are content); a `<tool_call>` written in
  quoted prose opens a block. `MarkerStreamOptions.quoteAware` now defaults to `false`; a custom
  parser may still opt in.
- **Breaking:** `hermes@1` payloads are strict JSON (hermes@1, payload / strict JSON).
  `arguments`, when present, must be an object (`null`, a string, a number or an array is
  malformed; before, any value was passed through); `name` or `arguments` twice at the top level
  is malformed, keys compared after decoding (`"n\u0061me"` is `name`), and an escaped
  `"argu\u006dents"` key is matched; nesting deeper than 64, a `\u` escape for an unpaired
  surrogate, or bytes after the object are malformed. A malformed block is content.
- **Breaking:** `qwen3_coder@1` matches the payload grammar exactly (qwen3_coder@1, payload). A
  missing `</function>` is malformed (before, the function ended at the next `<function=` or the
  block end); an open parameter with no `</parameter>` left in the block is malformed; an omitted
  `</parameter>` followed by a later one makes the value run on to it, the next
  `<parameter=...>` included as plain bytes (before, a value ended at the next `<parameter=`); a
  KEY repeated within one function is malformed (before, first position, last value). `<`, `>`,
  `<parameter=` and `</function>` inside a value are plain bytes. Values are encoded by the
  spec's fixed JSON string rule.
- **Changed:** `qwen3@1` gives `reasoningContent: ""` (present, empty) for an empty span such as
  `<think>\n\n</think>\n\nok` or `</think>ok`; before, the field was absent. `ReasoningSplit`
  gains optional `hasReasoning` (a parser that leaves it out counts a non-empty span as present),
  and the reasoning stream emits one `{ kind: 'reasoning', text: '' }` for a span that is present
  but empty, before any content.
- **Fixed:** a leading U+FEFF in committed output is kept. `streamOutput`, `fetchTaskOutput`'s
  `text`, `OutputStreamVerifier.text()` and `confirmAssistantMessageWithReceipt` decoded with a
  default `TextDecoder`, which drops it; REASONING_PARSER_V1 reads it as text (not whitespace).
- **Fixed:** `streamOutput` decodes the frames of one attempt as one UTF-8 stream, so a
  multi-byte character split by a frame boundary arrives whole instead of as U+FFFD in the chunk
  text and in the reasoning, content and provisional calls derived from it (the confirmed message
  was not affected).

### Added: fewer chain round trips before an order

- **Changed:** `openTask` resolves only the dispatching Builder's service descriptor instead of
  every BuilderSet member's (`unresolvedBuilders` lists only that Builder; so does
  `resolveTaskBuilders`). With a passed `context` it reads the BuilderSet at the context's anchor
  alongside the other reads, and reads no latest height when `expiryHeight` is given; without
  `expiryHeight` it reuses a latest height read within about a block (1 s). An order makes 8
  reads in 3 rounds (was 10 in 3), or 5 in 2 with a caller's context (was 8 in 4).
- **Changed:** `openTaskWithRecovery` reads the session and the order context concurrently and
  hands that session read and the context's BuilderSet to its first submit: 8 reads in 4 rounds
  (was 15 in 9).
- **Changed:** a session grant (`config.session`) is checked for renewal against a latest height
  read within about a block instead of reading it again for each order. A new or renewed grant's
  expiry still counts from a fresh height (`SessionKeyManagerOptions.recentLatestHeight`).
- **Added:** `config.chainReadCache` (`true` or `{ ttlMs }`, opt-in): reuses the business denom,
  profile pricing, timeout bucket, generation limits, BuilderSet and Builder descriptors for at
  most `MAX_CHAIN_READ_CACHE_TTL_MS` (60 s). A warm order reads only the latest height and the
  session, in one round. The cache is dropped when a fresh BuilderSet or timeout bucket read
  differs, an order fails, `waitForAdmission` returns `rejected`, or a certificate re-read finds a
  new endpoint. Before signing, a cached BuilderSet that is not the context's or lacks the
  dispatching Builder is read again once (no extra wallet prompt); `openTask` retries once on
  fresh reads an order a Builder refused with `NEXUS_INGRESS_BUILDER_SET_STALE`, unless the
  caller passed `context`. See reference §1.3a for the trade-off (chain-only checks of the
  denom, pricing and bucket version).
- **Changed:** `openTask` checks before signing that the BuilderSet is the context's and the
  dispatching Builder is a member (`SDK_LOCAL_BUILDER_SET_MISMATCH`,
  `SDK_LOCAL_BUILDER_NOT_IN_SNAPSHOT`), instead of failing in routing after the wallet signed.
- **Added:** `TrueOpenClient.prefetch({ sessionId?, model? })` (`PrefetchParams`,
  `PrefetchResult`) warms the cache and the bound Builder's connection; it never rejects for a
  failed read. `invalidateChainReadCache()` drops the cache.
- **Added:** `ResolveTaskBuilderInput.dispatchingOnly`.

### Added: retry height after an exhausted dispatch

- **Added:** `dispatchRetryHeight(error)`: the height from which a re-signed order of the same
  sequence can dispatch at the Builder that refused it, from the typed OpenTask detail
  `details.dispatchAvailableHeight` of `NEXUS_INGRESS_DISPATCH_NOT_READY` or of a
  `NEXUS_INGRESS_NO_CAPACITY` refusing a retry whose draw is used up in its VRF epoch (the next
  epoch's first height). It reads through a one-Builder `TASK_BUILDER_ALL_ENDPOINTS_FAILED`
  (`openTask`). No new error code.
- **Changed:** `openTaskWithRecovery` records the retry height each Builder names and does not try
  it again before then. On `NEXUS_INGRESS_NO_CAPACITY` with no other Builder left it waits for the
  earliest named height (within `maxPolls`; it stops when the sequence is recorded, the Session
  closes or the signal aborts) and re-signs for that Builder instead of throwing; with another
  Builder it still routes there first.

### Added: stream output before the dispatch record lands

- **Added:** `streamOutput({ beforeRecord })` (`StreamBeforeRecordOptions` =
  `{ taskHash, builders, earliestSubmitHeight? }`; pass the `openTask` result). Output is
  delivered as soon as the Builder sends its signed `DispatchResultHeaderV1`, before the chain
  records the dispatch: the header, its winner ticket and the Worker's accept are verified, and
  frames are checked against that ticket as usual. Chunks carry `recorded: false` until the chain
  anchors name the same `task_hash`, ticket and Worker, then `recorded: true`. If the chain
  recorded another attempt, a `reset` switches to it; a REJECTED header ends the stream with
  `OUTPUT_RECORD_REJECTED`. `fin` and the ack only follow a confirmed record. Output marked
  `recorded: false` trusts the dispatching Builder about who won (the VRF draw and roster are not
  verified), bounded by `max_prerecord_output_tokens`. Without the option nothing changes and
  chunks have no `recorded` field.
- **Added:** `verifyDispatchResultHeader`, `selectServiceProofKey`,
  `verifyServiceDigestSignature`, `dispatchSigningPreimage` / `dispatchSigningDigest` and
  `dispatchTicketDigest` / `dispatchAcceptDigest` / `dispatchResultHeaderDigest`: wire's
  canonical dispatch signing projection for `DispatchResultHeaderV1`, `DispatchTicketV1` and
  `DispatchAcceptV1`, pinned by the `dispatch_v1.json` vectors, with the key chosen by each
  message's signed nonce (current, or previous / emergency-revoked below its cutoff).
- **Added:** `ServiceKeyBinding.revokedHeight` (REST `revoked_height`).
- **Added:** `examples/stream-output.mjs`, which prints the time to the first chunk.

### Breaking: Phase 1 (wire #49 @ b30fba8)

The SDK targets the fresh-genesis Phase 1 chain: direct dispatch, prefunded Sessions and
output bound to dispatch tickets. See `docs/phase1-migration.md`. This entry covers the update
from wire `495ea3e` to `b30fba8`:

- **Breaking:** an order's lifetime (`orderExpireHeight - earliestSubmitHeight`) must be at most
  the Session's frozen `max_order_lifetime_blocks` (1..7200 in V1), else
  `SDK_LOCAL_ORDER_LIFETIME_INVALID` before signing. `openTask` anchors the order at the latest
  height and keeps the requested lifetime, so a re-signed retry gets a later expiry. Orders built
  with the old `+ 50_000` default must use a shorter lifetime. `validateOrderLifetime` and
  `MAX_ORDER_LIFETIME_BLOCKS_V1` are exported and checked against `order_lifetime_v1.json`.
- **Added:** `StreamStateView.frozenParams` (`maxOrderLifetimeBlocks`, `recordDeadlineBlocks`),
  `paramsVersion` and `closedHeight` from the Session query.
- **Added:** `NEXUS_INGRESS_BUILDER_KEY_ROTATING` with `serviceKeyRotationEffectiveHeight`.
  `openTaskWithRecovery` routes past a rotating Builder as for `NO_CAPACITY` and, when every
  Builder is rotating, waits for the earliest activation height and re-signs.
- Regenerated `src/gen`: `service_authorization_nonce` on the retained dispatch messages and
  the result header, `OpenTaskResponse.service_key_rotation_effective_height`,
  `DispatchParamsV1.max_order_lifetime_blocks`, `StreamState.closed_height`,
  `OrderSequenceState.compensation_paid`.

### Merged main into Phase 1

Phase 1 now carries main's registered session keys, Web3 transactions, tool-call and reasoning
parsers, OpenAI SSE, early subscribe and connection prewarm. Where main's behavior assumed the
pre-Phase-1 chain, Phase 1 wins:

- **Breaking:** `createSession` takes main's options object, extended for Phase 1:
  `createSession({ label?, initialBuilder, initialDeposit?, sessionKey? })` (a string is still
  the label). The chain requires `initialBuilder`; a session key is registered in the same
  `MsgCreateSession`. The Phase 1 `createSession(label, input)` form is gone.
  `depositSession`, `withdrawSession` and `closeSession` are unchanged.
- **Breaking:** `updateSessionKey` is main's `(sessionId, { renew } | { rotate } | { clear: true })`.
  The Phase 1 `updateSessionKey(input)` and `openTask({ delegatedOrderSigner })` are removed: a
  loaded registered key (`createSession({ sessionKey })`, `useSessionKey`) signs the orders.
  Restrictive key changes are delayed (wire #49): when the chain answers with a pending change,
  `rotate` keeps the old key loaded and returns the new one with `effectiveHeight`; load it with
  `useSessionKey` once the chain applied it. `MsgUpdateSessionKeyResponse` gains
  `effectiveHeight` and `pendingChange`.
- **Removed:** `TaskOrderContextCache`, `orderContextReuse`, `DEFAULT_ANCHOR_REUSE_FRACTION`,
  `DEFAULT_ANCHOR_LAG` and `HubReader.getAnchorFreshnessWindowBlocks()`. wire #49 removed
  `anchor_freshness_window_blocks` and the session anchor block hash; the order is anchored at the
  latest height, and `resolveTaskOrderContextWithBuilderSet` still saves the second BuilderSet read.
- **Changed:** `openTask` sends to the Session's bound Builder only (or the recovery destination);
  prewarm and `resolveTaskBuilders` return that Builder.
- **Changed:** the task event hints follow Phase 1 nexus: `DISPATCH_RECORDED` triggers the chain
  read in `waitForOutputTrustAnchors` and `waitForAdmission`; `RECORD_REJECTED`, `NO_CAPACITY`,
  `ASSIGN_TIMEOUT` and `ORDER_EXPIRED` are a Builder's rejection report.
- **Changed:** `streamOutput` early subscribe also waits for the dispatch ticket.
  `admissionWait` is kept as `waitForAnchors` with the stream's `sessionId`; the Phase 1
  `waitForOutputTrustAnchors(sessionId, taskId, opts)` overload is replaced by main's
  `waitForOutputTrustAnchors(taskId, { sessionId, ... })`, and `OutputAdmissionWaitOptions` is
  removed.
- **Fixed:** every Fin check binds the dispatch ticket: the checkpoint's kept Fin
  (`acceptFin`, confirmation) and the stored Fin of `fetchTaskOutput`, which must also be for the
  chain's accepted attempt (`DATA_OUTPUT_ATTEMPT_MISMATCH`).
- **Added:** the `reset` of a voided dispatch attempt reaches the derived views:
  `deriveAssistantStream` / `streamAssistantMessage` and `assistantTurn` yield `{ kind: 'reset' }`
  and parse the replacement attempt from scratch.
- **Added:** Web3 (Amino JSON) transactions carry the Phase 1 `MsgCreateSession` fields and
  `MsgDepositSession` / `MsgWithdrawSession` (`aminoMsgDepositSession`,
  `aminoMsgWithdrawSession`), checked against wire `session_funding_amino_v1.json`.

### Added: OpenAI SSE for an assistant turn

- **Added:** `toOpenAIAssistantSSEIterable` / `toOpenAIAssistantSSE` turn one
  `assistantTurn` into OpenAI `chat.completion.chunk` SSE: content as it verifies, reasoning
  dropped (OpenAI's Chat Completions returns none), then, after the confirmed message, one chunk
  per tool call (`index`, an id in the required `toolCallIdFormat`, `type: "function"`, name and
  arguments as written) and the finish_reason (`stop` / `length` / `tool_calls`). Same chunk shape
  as `toOpenAIChatSSE`. It fails closed, with no terminal chunk and no `[DONE]`, when the turn has
  no confirmed message, the confirmed message is for another task or its content differs from what
  was streamed, or the protocol finish reason is unavailable.
- `usage` (`include_usage`) is still not produced: the receipt carries only the Worker-signed
  generated token count, and no prompt token count reaches the SDK.

### Added: qwen3_coder@1 tool-call parser

- `qwen3CoderParser` (`qwen3_coder@1`) parses Qwen3-Coder / Qwen3.5+ XML calls
  (`<tool_call><function=NAME><parameter=KEY>VALUE</parameter></function></tool_call>`)
  as specified in `docs/qwen3-coder-parser-v1.md`. It is built in, `unverified`
  (pass `allowUnverified`), like `hermes@1`.
- Every argument value is a JSON string: the raw text, less one wrapping newline each
  side, verbatim (wire #46). No value is coerced and no tool schema is read, so the
  parser takes no `tools`: its result depends on the committed output alone.
- It defines no unclosed-call recovery: a final block without `</tool_call>` is
  content, whatever the finish reason.
- `MarkerStreamOptions` gains `quoteAware`, and `parseCall` may return several calls.

### Changed: qwen3@1 has an implicit start marker

- **Breaking:** a reasoning parser declares the class of its start marker,
  `ReasoningParser.startMarkerClass: 'explicit' | 'implicit'` (Manifest S7.3 rule 6);
  `createMarkerReasoningParser` requires `startMarkerClass` in its `ReasoningMarkers`.
- **Breaking:** `qwen3@1` is implicit. The output opens in reasoning whether or not it
  starts with `<think>` (one `<think>` at the head is absorbed), and reasoning runs to the
  first `</think>`. With no `</think>`, no marker at all included, the whole output is
  `reasoningContent`, `content` is empty and no tool call is parsed (rule 8). Before, output
  without a leading `<think>` had no reasoning. A `<tool_call>` inside reasoning still never
  ends it (rule 7). This also covers forced-thinking Qwen3 output whose `<think>` is in the
  prompt. A profile whose template does not think pins no reasoning parser.

### Changed: align the parsers with wire #46 @ 5760ab7

- **Changed:** reasoning parsers treat only ASCII SP, HT, LF and CR as leading whitespace.
  `\uFEFF<think>abc</think>ok` now gives `qwen3@1` reasoning `\uFEFF<think>abc` (the marker is not
  absorbed); before, `\s` let a BOM or other Unicode space pass as whitespace.
- **Changed:** `hermes@1` no longer drops a partial closing marker (`</tool_`) before recovering
  an unclosed final call: the JSON is then invalid and the block is content.
- **Changed:** when a profile pins a reasoning parser this SDK does not use (unknown, or
  unverified without `allowUnverified`), its tool-call parser is not used either: the whole
  output is content with no tool calls (TOOL_CALL_PARSER_V1, Support).

### Changed: unclosed-call recovery is per parser, and STOP_TOKEN opens the gate

- **Changed:** an unclosed final call may be recovered when the verified Fin says
  `EOS_TOKEN`, `STOP_SEQUENCE` or `STOP_TOKEN` (`STOP_TOKEN` is new), and only if the parser
  defines recovery (Manifest S7.2 rule 6). `hermes@1` does (a complete JSON object with a
  string `name`); `qwen3_coder@1` does not. The body is judged on its raw committed bytes.
- **Added:** `MarkerStreamOptions.recoverUnclosed`, a parser's recovery rule; the shared
  state machine never recovers without one.

### Changed: the OpenAI chat SSE follows OpenAI's chunk shape

- **Changed:** `toOpenAIChatSSE` / `toOpenAIChatSSEIterable` send a first chunk with
  `delta: {"role":"assistant","content":""}` before the content (both delivery modes), every
  choice carries `logprobs: null`, and every chunk carries `system_fingerprint`. A consumer
  that counted chunks or read the first chunk as content sees one more leading chunk.
- **Added:** `OpenAIChatSseContext.systemFingerprint` (written on every chunk, `null` when
  omitted) and `OpenAIChatSseOptions.includeObfuscation` (a random alphanumeric `obfuscation`
  padding on every chunk, 8 to 48 characters; off by default, unlike OpenAI).
- **Fixed:** the reference doc listed the context as `{ id, model }`; it also requires `taskId`,
  `taskHash` and `created`.

### Added: Web3 transactions for EIP-712 wallets

- **Added:** `connectTrueOpenWeb3ChainClient({ rpcUrl, restUrl, wallet, signerAddress,
  typedDataChainId, fee })` and `createTrueOpenWeb3ChainClient` return the usual `ChainClient`
  (`createSession(grant?)`, `updateSessionKey`, `cancelOrder`, reads) signed by a
  `TypedDataSigner`, so MetaMask / EIP-1193 and Keplr users can create sessions, register / update
  session keys and cancel orders. Transactions use node's Web3 envelope: one critical
  `ExtensionOptionsWeb3Tx`, `SIGN_MODE_LEGACY_AMINO_JSON`, a 65-byte signature over the "Cosmos
  Web3" typed data (cosmos-evm v0.6.3 `WrapTxToTypedData` plus TrueOpen's type rename) of the
  canonical Amino sign doc. One Msg per tx, explicit fee (`'auto'` is `SDK_LOCAL_TX_FEE_AUTO`), no
  fee delegation; a first transaction's public key is recovered from the signature, a stored key
  of another account is `SDK_LOCAL_TX_PUBKEY_MISMATCH`, a missing account
  `CHAIN_ACCOUNT_NOT_FOUND`.
- **Added:** the building blocks: `Web3TxBroadcaster` (a `TxBroadcaster` for `CosmjsChainWriter`),
  `signWeb3Tx`, `assembleWeb3TxRaw`, `encodeExtensionOptionsWeb3Tx`, `aminoMsgCreateSession` /
  `aminoMsgUpdateSessionKey` / `aminoMsgCancelOrder`, `canonicalAminoSignDoc`, `canonicalJson`,
  `cosmosWeb3TypedData`, `cosmosWeb3Domain`, `AMINO_NAME`, `WEB3_EXTENSION_TYPE_URL`.
- **Added:** `createTrueOpenChainClient` takes an optional `inclusion` policy.
- **Changed:** a `MsgUpdateSessionKey` action is checked at runtime on both the protobuf and the
  Amino encoder: anything but exactly one of `set` (a grant) or `clear: true` is
  `SDK_LOCAL_SESSION_KEY_INVALID` (wire `session_key_amino_v1.json` negative cases).
- Tests reproduce `task/session_key_amino_v1.json` (create / set / clear: sign doc bytes, sha256,
  encode_type, hash_struct, domain_separator, signing_digest, signature_65) and
  `shared/account_signing_v1.json` `msg_create_session_transaction`; the produced TxRaw bytes were
  accepted by node's ante handler.

### Registered session keys sign orders (ADR-0037, wire PR #47, untagged; breaking for ChainClient implementers)

A session can have one registered key (a 20-byte eth-style address on chain). That key, not the
wallet, then signs the session's OpenTask orders and the session-allowed requests, so a browser
wallet prompts once per registration instead of once per order. **Enable it only once the chain
and the Task Builders support it**: a chain whose `max_session_key_blocks` is absent, 0 or below 2
is refused with `SDK_LOCAL_SESSION_KEY_UNSUPPORTED`.

- **Breaking (implementers):** `ChainClient.updateSessionKey(input)` is a new required method, and
  `StreamStateView` gains four required fields: `sessionKeyExpiryHeight`, `sessionKeySpendCap`,
  `sessionKeySpent` and `sessionKeySetHeight` (plus the optional `sessionKey`). A custom
  `ChainClient` / `ChainReader`, a test double, a wrapper (like the CLI's read-only chain) or code
  that builds a `StreamStateView` literal no longer compiles until updated. Migration, for a node
  without session keys: return `0n` / `"0"` for the four fields and no `sessionKey`, and have
  `updateSessionKey` throw if unsupported. Callers of the SDK's own clients need no change.
- **Added:** `createSession(label | { label?, sessionKey?: { expiryBlocks?, spendCap?, key? } })`.
  With `sessionKey` the SDK generates the key from a CSPRNG (or takes `key`, material from
  `generateSessionKey()` the caller persisted before the broadcast), registers it in the same
  `MsgCreateSession`, loads it, and returns it once in `SessionHandle.sessionKey`
  (`{ address, privateKey, expiryHeight, spendCap }`). `expiryBlocks` is an integer in
  `[2, max_session_key_blocks]` (default `max_session_key_blocks - 2`, at least 2; one block never
  lands). `spendCap` defaults to `"0"`, which is unlimited: a leaked key can then authorize orders
  up to the whole account balance.
- **Added:** `updateSessionKey(sessionId, { renew } | { rotate } | { clear: true })`, returning
  `{ response, newKey? }`. All three are `MsgUpdateSessionKey`, signed by the wallet; the session
  key never signs a transaction. `renew` keeps the loaded key (it must still be the chain's key);
  `rotate` generates a fresh key (or takes `rotate.key`), loads it and returns it as `newKey`;
  `clear` removes the registration and the loaded key. `renew` and `rotate` default the cap to the
  chain's current one; when the chain has no key (after a clear, which zeroes the cap) `rotate`
  requires an explicit `spendCap`. `spent` is never reset. `renew` checks the chain's key and then
  sends the tx, which is not atomic: a rotate on another device in between is overwritten.
- **Added:** `useSessionKey(sessionId, privateKey)`, `forgetSessionKey(sessionId)` and
  `sessionKeyState(sessionId)` (`registered`, `matchesLoadedKey`, `expiryHeight`, `spendCap`,
  `spent`, `setHeight`, `status`). Also exported: `generateSessionKey`, `sessionKeyFromPrivateKey`,
  `registeredSessionKey`, `RegisteredSessionKeys`, `sessionKeyAddressHex`,
  `DEFAULT_SESSION_KEY_ANCHOR_WAIT_MS`, `DEFAULT_REGISTERED_KEY_HEIGHT_MAX_AGE_MS` and the
  `SessionKeyOptions` / `RegisterSessionKeyOptions` / `SessionKeyUpdate` /
  `UpdateSessionKeyResult` / `SessionKeyState` / `SessionKeyHandle` /
  `RegisteredSessionKeysOptions` types.
- **Key custody:** the SDK generates the key and never derives it from a signature. It keeps keys in
  memory only and never logs them. **The caller persists `privateKey`** and reloads it with
  `useSessionKey` after a restart; it cannot be recovered.
- **Added:** `openTask` prechecks, before anything is signed, what the chain checks at admission:
  the session is not CLOSED, the registered key is the loaded one, the latest height is at or
  before the key's expiry, the session anchor is at or after the key's `set_height`,
  `spent + max_fee` fits a u64 (even with an unlimited cap), and (with a nonzero cap)
  `spent + max_fee <= cap`. A failed check never falls back to the wallet: renew or
  raise the cap, load the current key, or call `forgetSessionKey` to sign with the wallet. Right
  after a registration the anchor can still be below `set_height`, so `openTask` waits up to
  `sessionKeyAnchorWaitMs` (default 15 s; `sessionKeyAnchorPollMs`, default 1 s; 0 disables) for a
  fresh anchor; a caller-supplied `context` is used as is and refused if too old. Both settings
  are validated in the constructor (wait finite and `>= 0`, poll finite and `> 0`, else
  `SDK_LOCAL_SESSION_KEY_CONFIG_INVALID`).
- **Added:** requests fall back near the key's expiry. The client tracks the loaded key's expiry
  height (create, rotate, renew, `useSessionKey`, and every `openTask` / `sessionKeyState` read).
  From `sessionKeyRequestExpiryMarginBlocks` (default 3) blocks before it, the session-allowed
  requests are signed by the configured grant key, else the wallet: the margin keeps a request
  from being refused as expired on arrival, and output of orders admitted just before expiry stays
  readable. Orders never fall back. A
  registered-key `FetchTaskData` the Builder reports expired is not retried by `fetchTaskOutput`.
- **Added:** `HubReader.getMaxSessionKeyBlocks()` reads `params.session.max_session_key_blocks`
  (the `StreamStateView` fields are listed under Breaking above).
- **Added:** error codes `SDK_LOCAL_SESSION_KEY_INVALID`, `SDK_LOCAL_SESSION_KEY_UNSUPPORTED`,
  `SDK_LOCAL_SESSION_KEY_NOT_REGISTERED`, `SDK_LOCAL_SESSION_KEY_EXPIRED`,
  `SDK_LOCAL_SESSION_KEY_SPEND_CAP_EXCEEDED` (also for a u64 overflow, with `details.overflow`),
  `SDK_LOCAL_SESSION_KEY_ANCHOR_BEFORE_SET_HEIGHT` (retriable when the SDK resolved the context),
  `SDK_LOCAL_SESSION_KEY_CONFIG_INVALID` and `SDK_LOCAL_SESSION_CLOSED`, plus the nexus code
  `SDK_AUTH_SESSION_KEY_SPEND_CAP_EXCEEDED` (category `auth`). The chain's
  `ERR_SESSION_KEY_INVALID`, `ERR_SESSION_KEY_EXPIRED` and `ERR_SESSION_KEY_SPEND_CAP_EXCEEDED`
  appear in a Builder's tx result or a tx log.
- **Unchanged:** the order domain, EIP-712 types and digest. Only the recovered signer differs. A
  registered-key request carries `signer_address` = the owner, no `session_grant` and an all-zero
  `sessionGrantHash`, and is allowed only for the session-allowed requests (OUTPUT task data
  included). A `SessionGrant` key (the opt-in `session` config) still cannot sign orders. Requests
  never consume the cap; only admitted orders do.
- **Recovery:** there is no automatic resubmission on `ASSIGN_REJECTED`. `waitForAdmission`
  (below) diagnoses it; fix the cause (renew, raise the cap, load the current key, or sign with
  the wallet) and call `openTask(retry)`.
- **Added:** `waitForAdmission(res, { timeoutMs?, pollIntervalMs?, signal? })` waits for the chain
  to decide an order and resolves `accepted` (chain task has this `task_hash`), `superseded`
  (another `task_hash` for the `task_id`), `rejected` or `timeout`. The chain is the truth; every
  acking Builder's task events are hints (`ASSIGN_ACCEPTED` / `ASSIGNMENT_FINALIZED` trigger a
  read; `ASSIGN_REJECTED` / `ASSIGN_TIMEOUT` after the Builder's last `ORDER_RECEIVED`, or a
  NotFound event stream, are that Builder's report). `rejected` needs every acked Builder to have
  reported and a later chain read to show no task, since one Builder's rejection does not prove
  another did not get the order admitted; or, with no reports needed, the latest height past the
  order's `orderExpireHeight` and a later read with no task (a Builder may refuse the key-signed
  event stream once the key was rotated or cleared or the session closed). A task without a valid
  accepted task_hash decides nothing yet. It carries `diagnosis` (`reason`: `session-closed`,
  `cleared`, `rotated`, `expired`, `anchor-before-set-height`, `spend-cap` or `unrelated`;
  `sequenceFree`; the events; the session read) and `retry`. Abort throws
  `ORDER_ADMISSION_WAIT_ABORTED`; bad options are `SDK_LOCAL_POLL_INTERVAL_INVALID` /
  `SDK_LOCAL_TIMEOUT_INVALID`; a client without `taskReader` / `ingressTransportFactory` / `hub` is
  `SDK_LOCAL_ADMISSION_UNCONFIGURED`. Exported with `DEFAULT_ADMISSION_WAIT_MS`,
  `nextRetryIdempotencyKey` and the `WaitForAdmissionOptions` / `AdmissionOutcome` /
  `RejectionDiagnosis` / `RejectionReason` types.
- **Added:** `OpenTaskResult` gains `orderSequence`, `orderSignedBy` (`'wallet' | 'session-key'`),
  `orderSignerAddress` (the key's 20-byte address, never its private key), `maxFee`,
  `orderExpireHeight` and
  `retryParams`: the same params under the same sequence, without `context` / `expiryHeight`,
  with the idempotency key `<key>#retry<n>`. The re-signed order has a new `task_hash`, and an
  idempotency key only repeats the same one, so the retry needs a new key. `rejected.retry` drops
  `orderSequence` when the sequence was used up meanwhile (`sequenceFree: false`).
- **Added:** `openTask({ orderSigner: 'wallet' })` signs the order with the wallet while a key is
  loaded, skipping the key prechecks; the envelope is signed as without a key (grant, else
  wallet). The default `'auto'` is unchanged. An unknown value is `SDK_LOCAL_ORDER_SIGNER_INVALID`.
- The SDK never re-signs, renews, raises a cap or switches to the wallet by itself. Builders that
  abandoned a rejected order accept its retry; a task that reached the chain and finished refuses
  a new version (`NEXUS_INGRESS_TASK_TERMINAL`).
- **Interop with the deployed node (PR #34) and nexus (PR #56):**
  - **Fixed:** `waitForAdmission` on a retry no longer counts the previous attempt's
    `ASSIGN_REJECTED` / `ASSIGN_TIMEOUT`: Nexus keeps an abandoned task's journal and the event
    stream replays it, so a Builder's report is reset on every `ORDER_RECEIVED`.
  - **Fixed:** the admission hints are `ASSIGN_ACCEPTED` and `ASSIGNMENT_FINALIZED`; the chain
    codes `WORKER_ASSIGNMENT_FINALIZED` / `WORKER_HANDRAISES_ACCEPTED` never reach the SDK.
  - **Added:** a GetTaskEvents NotFound from a Builder that acked the order is its report
    (`ABANDONED_REPORT`, `'ABANDONED'`), so a fast rejection is not a wait until the deadline.
  - **Fixed:** `retryParams` keeps the order window relative (`OpenTaskParams.orderWindow`,
    `OrderWindowOffsets`), rebased on the retry's context, so a retry after a past-deadline
    rejection is not refused by every Builder. `openTask` refuses an order whose
    `orderExpireHeight` is below the latest height with `SDK_LOCAL_ORDER_EXPIRED`. An invalid
    `orderWindow` is `SDK_LOCAL_ORDER_WINDOW_INVALID`.
  - **Added:** a retry whose order is identical to the rejected one (the Builders keep a tombstone
    of its input) resolves one fresh context, then fails with `SDK_LOCAL_RETRY_ORDER_UNCHANGED`.
  - **Added:** a retry answered `NEXUS_INGRESS_ORDER_REPLACEMENT_UNSUPPORTED` by a Builder still
    tracking the rejected version is re-sent to it after `orderReplacementRetryMs` (default
    `DEFAULT_ORDER_REPLACEMENT_RETRY_MS`, 1000), at most `ORDER_REPLACEMENT_RETRY_ATTEMPTS` (3)
    times, with the envelope re-signed under a fresh nonce. A bad value is `SDK_LOCAL_CONFIG_INVALID`.
  - **Added:** Builders may lag a key change by up to `MAX_SESSION_KEY_CACHE_TTL_BLOCKS` (10)
    blocks. The client records each session's last key-change height (createSession with a key,
    rotate, renew, `useSessionKey`); within 10 blocks of it a key-signed request or OpenTask
    refused with `SDK_AUTH_INVALID_SIGNATURE` / `DATA_ACCESS_INVALID_SIGNATURE` /
    `*_SESSION_GRANT_EXPIRED` is re-signed with a fresh nonce and re-sent after
    `sessionKeyChangeRetryMs` (default `DEFAULT_KEY_CHANGE_RETRY_DELAY_MS`, 1000), at most
    `DEFAULT_KEY_CHANGE_RETRY_ATTEMPTS` (10) times. Outside the window those answers are final.
    `RegisteredSessionKeys` gains `retryAfterKeyChange`, `keyChangeHeight`, `noteKeyChange` and the
    `keyChangeRetryDelayMs` / `keyChangeRetryAttempts` / `sleep` options; `set` and `refreshExpiry`
    take an optional key-change / set height.
  - **Changed:** a `*_SESSION_GRANT_EXPIRED` answer to a request that carried no grant is
    `retriable: false` on every path (SDK envelopes, streams, Task Data, OpenTask fan-out
    results), outside the key-change window. A key-signed Task Data request answered
    `DATA_ACCESS_INVALID_SIGNATURE` (what a Builder without the local Task says) is
    `switchSource: true`.
  - **Added:** `openTask` with a registered key refuses an order whose `earliestSubmitHeight` is
    after the key's expiry (`SDK_LOCAL_SESSION_KEY_EXPIRED`; the Keeper checks the expiry at the
    admitting height); a window that only ends after it is sent with
    `OpenTaskResult.keyExpiresInOrderWindow`. `OpenTaskResult` gains `earliestSubmitHeight` and
    `sessionKeyExpiryHeight`. The `expired` diagnosis compares the expiry with the later of the
    latest height and `earliestSubmitHeight`.
  - **Added:** a spend cap above u64 max, or an expiry above 2^63 - 1, is
    `SDK_LOCAL_SESSION_KEY_INVALID` before any transaction (client and `MsgCreateSession` /
    `MsgUpdateSessionKey` encoders).
  - **Added:** registration tx failures are classified: `CHAIN_SESSION_KEY_INVALID` (task 1144),
    `CHAIN_SESSION_KEY_EXPIRED` (1145), `CHAIN_SESSION_KEY_SPEND_CAP_EXCEEDED` (1146),
    `CHAIN_SESSION_CLOSED` (1105 "session cannot update authorization") and
    `CHAIN_SESSION_NOT_OWNER` (sdk 4), matched on code and raw-log text (and codespace for
    CheckTx), with the generic code in `details.txFailure`; `sessionTxFailureCode` is exported.
    **Changed:** these failures no longer surface as `CHAIN_TX_FAILED` / `CHAIN_TX_REJECTED`.
  - **Added:** `updateSessionKey` `clear` and `rotate` (and `renew`) read the session first and send
    nothing for a CLOSED session (`SDK_LOCAL_SESSION_CLOSED`) or another user's
    (`SDK_LOCAL_SESSION_NOT_OWNER`).
- Pinned to wire `v0.5.1` (`1c9db9b`), the release of wire #47. Its proto and vectors are identical
  to the earlier `602cb18` pin (only wire's CHANGELOG and release metadata differ), so `src/gen` is
  unchanged.

### Lower time to first token

- **Added:** early subscribe. `streamOutput({ waitForAnchors })` (or `pendingAnchors`, a promise
  the caller already has) opens SubscribeOutput at once and waits for the trust anchors in
  parallel. Frames that arrive first are held unverified, bounded by `maxPendingFrames` (default
  `DEFAULT_MAX_PENDING_FRAMES`, 256; at the bound the SDK stops reading the subscription), and are
  released only once the anchors arrive and each frame verifies; nothing is delivered,
  checkpointed or acked before that. A Fin held before the anchors is checked after the frames
  before it. If the anchor wait fails, the SDK closes the subscription and throws that error. The
  checks are the same as before; the Worker service key is still read once, so a key rotated
  mid-stream is not covered. Calls with both `taskHash` and `workerServicePubKey` behave as
  before.
- **Added:** `streamOutput({ signal })`: aborting closes the subscription and any anchor wait and
  throws `OUTPUT_STREAM_ABORTED`.
- **Changed:** `streamOutput` resubscribes on the same source after the last verified frame,
  without using an attempt, when nexus drops a slow subscriber with ResourceExhausted after this
  subscription delivered new verified frames (at most `MAX_OVERFLOW_RESUBSCRIBES`, 64, times).
  With `waitForAnchors`, the `ASSIGNMENT_FINALIZED` hint is read from the first source when it is
  an `IngressClient`.
- **Changed:** `waitForOutputTrustAnchors`: an `ASSIGNMENT_FINALIZED` event that lands while a
  chain read is in flight starts the event's read at once instead of after it; an older read's
  "not yet" never overrides a newer read. `signal` now ends the wait at once, even mid-read.
- **Added:** connection warm-up. Transports from `nexusIngressTransport` for the same pinned
  certificate key now share one keep-alive agent (`sharedPinnedHttpsAgent`; opt out with
  `shareConnections: false`), and `prewarmNexusConnections(uri, hash, { connections })` leaves
  idle TLS connections in that agent's pool. `TrueOpenClientConfig.ingressPrewarm` makes
  `openTask` prewarm every selected Builder concurrently while the order is being signed;
  `prewarmTaskBuilders` does it on demand.
- **Changed:** `openTask` reads the fee denom, pricing, order sequence and context concurrently,
  resolves the selected Builders while the order is being signed, reads their descriptors
  concurrently, and no longer reads the anchor-height BuilderSet twice.
- **Added:** `resolveTaskBuilders({ sessionId, orderSequence?, context? })`: the Builders an
  order will go to, before anything is signed.
- **Added:** `TaskOrderContextCache` (used by `TrueOpenClient` unless
  `orderContextReuse: false`): reuses the session anchor across orders while
  `latest - anchor <= floor(anchor_freshness_window_blocks * 0.25)` and the anchor-height
  BuilderSet still reads back, re-reading the latest height, that set, the timeout bucket
  version, the generation limits and the window in one concurrent round.
  `HubReader.getAnchorFreshnessWindowBlocks()` reads the window. Also exported:
  `resolveTaskOrderContextWithBuilderSet`.

### Breaking: Hash32 text is 0x-prefixed (ADR-0034, wire #44)

Every client-facing string form of a Hash32 (a 32-byte digest or ID) is now `0x` followed by
exactly 64 lowercase hex characters, 66 in all. Input accepts only that form: a bare 64-hex
string, uppercase hex, `0X` or any other length is refused. There is no fallback for the bare
spelling, so the SDK must move together with the node and Nexus releases that adopt wire #44.

- **Breaking:** every Hash32 the SDK returns or accepts as a string is `0x` + 64 lowercase hex:
  `sessionId`, `taskId`, `taskHash`, `modelId`, `inputHash`, `outputHash` (and the output MMR root
  text), `manifestHash`, `tokenizerHash` / `schemaHash`, `registrationDigest`, `builderSetHash` /
  `setHash`, the session anchor block hash, `descriptorHash`, `tlsPubkeyHash`, `inferReceiptHash`,
  `rankHash`, `TaskDataObjectRef` hashes and the task-data `body_digest`. `deriveTaskId`,
  `deriveModelId`, `taskOrderHashHex`, `domainHashHex` and `tlsPubkeyHashOfCertificate` return
  that form, and `MODEL_ID_GRAMMAR` is `^0x[0-9a-f]{64}$`.
- **Breaking:** `strictHash32(field, text)` requires `^0x[0-9a-f]{64}$` and decodes the 64 hex
  after `0x`. Nexus ingress strings (`session_id`, `task_id`, `input_hash`, `TaskDataObjectRefV1`
  hashes, `body_digest`) are sent in the `0x` form, and an `OpenTask` ack whose `task_id` or
  `session_id` is set in any other form is refused (`NEXUS_RESPONSE_MALFORMED`).
- **Breaking:** `hash32ToHex` is renamed `restHash32`. Node REST Hash32 fields
  (`HASH32_LOWER_HEX`) are read through it: the `0x` form passes through, a protojson base64 value
  is converted to it, and a bare 64-hex string is refused. `RestChainReader` now decodes
  `session_id`, `task_id`, `task_hash`, `accepted_input_hash`, `output_hash` and
  `infer_receipt_hash` the same way. REST paths carry the `0x` string as is.
- **Breaking:** the output checkpoint JSON (`OUTPUT_STREAM_CHECKPOINT_JSON_V1`, schema version
  unchanged) writes and accepts `task_hash` and the MMR peak `hash` only as `0x` + 64 lowercase hex;
  `worker_service_pubkey` stays bare hex (33 bytes, not a Hash32). A checkpoint persisted by an
  earlier SDK version no longer deserializes.
- **Breaking:** a pinned nexus `tls_pubkey_hash` (and `--nexus-tls-pubkey-hash` /
  `TRUEOPEN_NEXUS_TLS_PUBKEY_HASH`) must be `0x` + 64 lowercase hex; it is no longer trimmed or
  lowercased.
- **Added:** `hash32Text(bytes)`, `isHash32Text(value)` and `HASH32_TEXT_RE` are exported.
- **Unchanged:** raw protobuf bytes, EIP-712 `bytes32` values and every hash or signature preimage
  stay raw 32 bytes. `payload_ref` stays `"nexus://sha256/" + bare lowercase hex`. Bech32 and EVM
  addresses, signatures, the 33-byte service key, nonces and the beacon `randomness_hex` keep
  their spelling. No digest changes.
- Pinned to wire `main` @ `41af15b` (wire #44, pre-v0.5.0); superseded by the `v0.5.1` pin (see the registered session keys entry above).

### Breaking: the SDK no longer strips a trailing EOS

Cortex strips the trailing EOS before committing (ADR-0022 `output_decoding.strip_trailing_eos`),
so the SDK's temporary tolerance is gone and the committed text is taken as is.

- **Breaking:** `fetchTaskOutput().text` and `streamOutput` chunk `text` are the committed bytes
  decoded, with no `<|im_end|>` stripped; `stripChatTemplateEos` is removed.
- **Breaking:** the `trailingEosMarkers` option is removed from `DerivedViewOptions` and the tool
  call / assistant-turn params, along with `stripTrailingEos`, `TrailingEosStripper`,
  `assertNoEndMarkerCollision` and `ToolCallParser.endMarkers`, which existed only for that
  stripping.

### Changed: a final call missing its closing marker is recovered after a natural stop

- **Changed:** when the Worker-signed Fin says the model stopped by itself (`EOS_TOKEN` /
  `STOP_SEQUENCE`; `STOP_TOKEN` too since the per-parser recovery change above) and the output
  ends inside a tool call whose body parses, the call is recovered instead of flushed as text, as
  vLLM and Dynamo do for Hermes (design S7 requirement 6). A truncated (`MAX_OUTPUT_TOKENS` / `MAX_OUTPUT_DURATION`), user-stopped or
  reason-unavailable output, or a body that does not parse, still flushes as plain text.
  `confirmAssistantMessage`, `assistantTurn`, `fetchAssistantMessage` and the provisional
  stream all follow the Fin.
- **Added:** `ToolCallParseOptions` (`recoverUnclosedAtEnd`), taken by
  `ToolCallParser.parseComplete(text, opts?)` and `ToolCallStreamState.finish(opts?)`;
  `DerivedViewOptions.finishReason` for `deriveAssistantMessage`; `unclosedCallRecovery`.

### Added: assistantTurn and profileParsers

- **Added:** `client.assistantTurn(params)`: one assistant turn, streamed then confirmed. It yields
  `reasoning` / `content` events as frames verify (never a call from unconfirmed frames), waits for
  the accepted InferReceipt (`receiptTimeoutMs`, `receiptPollIntervalMs`, `signal`), and yields
  `{ kind: 'confirmed', message }` with the executable calls and `finishReason`. The checkpoint is
  kept internally. Parsers default to the task profile's on-chain parsers; unverified ones need
  `allowUnverified`. A receipt that does not arrive in time is `OUTPUT_RECEIPT_TIMEOUT` (retriable).
- **Added:** `client.profileParsers(taskId)`: the `tool_call_parser` / `reasoning_parser` the task's
  profile pins on chain.

### Changed: hermes@1 ships in the built-in registry

- **Changed:** `BUILTIN_TOOL_CALL_PARSERS` registers `hermes@1` as `unverified`, as
  `BUILTIN_REASONING_PARSERS` already does for `qwen3@1`. Lookup still reports it unsupported unless
  the caller passes `allowUnverified`; a profile's pinned parser now resolves without the caller
  registering it.

### Added: call_id_format from the verified manifest

- **Added:** `toolCallIdFormatOf(manifest)` reads `tool_calling.call_id_format` from a verified V4
  manifest (undefined for `tool_calling = {}`; a non-empty block without a closed-set format is
  `MANIFEST_SCHEMA_INVALID`). `call_id_format` is not projected on chain (ADR-0028).
- **Added:** `TrueOpenClientConfig.manifestSource` and `client.toolCallIdFormat(modelId,
  profileVersion)`, which fetch the profile's manifest, verify it against the chain and read the
  format. `ToolCallIdFormat` / `TOOL_CALL_ID_FORMATS` now live in the manifest module (still
  exported from the package root).

### Added: OpenAI rules for the assistant message (sdk_详细设计 §5.5)

- **Added:** `openAIFinishReasonOf(confirmed)`: stop-class -> `"stop"` or `"tool_calls"` when the
  confirmed parse has calls; `MAX_OUTPUT_TOKENS` / `MAX_OUTPUT_DURATION` -> `"length"` even with
  calls (closed calls stay in `toolCalls`); `undefined` when the protocol reason is unavailable.
- **Added:** `newToolCallId(format)` with `ToolCallIdFormat` (`OPENAI_CALL_PREFIX` /
  `MISTRAL_ALNUM_9`): a random id in the profile's `call_id_format`. The Provider decides when to
  assign one and builds `type` / `index` / the envelope.

### Breaking: fetchAssistantMessage returns the confirmed message and can choose the Builder

- **Breaking:** `fetchAssistantMessage` returns a `ConfirmedAssistantMessage` (with `confirmation`
  and the stored Fin's `finishReason`), the same type the streaming path confirms to. It confirms
  against the accepted InferReceipt, so the anchors must carry it (resolved from chain when not
  passed; otherwise `SDK_LOCAL_RECEIPT_REQUIRED`). It no longer takes `taskHash` / `outputHash` /
  `workerServicePubKey`: they always come from the anchors.
- **Added:** `builderAddress` is optional. Without it the SDK asks the task's frozen Task Builders
  (`RestChainReader.queryTaskBuilders`, task.v1 `TaskBuilders`) concurrently: the first verified
  output with the signed Fin wins without waiting for slower Builders; with none, the
  highest-ranked verified output is returned with `finishReason` undefined. Every
  Builder failing is `DATA_OUTPUT_ALL_BUILDERS_FAILED` (retriable). Needs `taskReader` with
  `queryTaskBuilders`, `hub` and `ingressTransportFactory` (`SDK_LOCAL_BUILDER_ROUTING_UNCONFIGURED`).
- **Added:** `OutputTaskReader.queryTaskBuilders` (optional), and the `FetchTaskOutputParams` /
  `FetchAssistantMessageParams` types.

### Added: finish reason on the confirmed stream (sdk_详细设计 §5.5)

- **Added:** the stream keeps the Worker-signed Fin it verified: `OutputStreamVerifierCheckpoint` is
  now `schemaVersion: 2` with an optional `fin` (`VerifiedOutputFin`), and `onCheckpoint` fires once
  more after the Fin. Restoring a checkpoint re-verifies its Fin. Schema-1 checkpoints (and schema-1
  checkpoint JSON) still restore; the JSON codec writes `schema_version: 2` with an optional `fin`,
  whose `output_mmr_root` is Hash32 text (`0x` + 64 lowercase hex) and `worker_signature` bare hex.
- **Added:** `confirmOutputWithReceipt` / `confirmOutput` re-verify a kept Fin against the receipt-
  matched root and set `ConfirmedOutputEvent.finishReason`; `ConfirmedAssistantMessage.finishReason`
  carries the same value. A kept Fin that fails is `DATA_OUTPUT_CONFIRMATION_FIN_INVALID`. Without a
  kept Fin the reason is undefined (unavailable), never inferred.

### Added: finish reason on non-streaming retrieval

- **Added:** `fetchTaskOutput` returns `finishReason` from the Worker-signed Fin the Builder stores
  with the object (`TaskDataObjectMetadataV1.fin`, ADR-0027). It is checked as the stream checks its
  trailing frame -- `final_seq` is the last leaf, the root is the verified `output_hash`, and the
  Worker's signature verifies -- and a signed Fin that fails any of these throws
  (`DATA_OUTPUT_FIN_SIGNATURE_INVALID` / `_ROOT_MISMATCH` / `_SEQ_MISMATCH`). Without a Fin, or with
  an unsigned one, `finishReason` is undefined: unavailable, never inferred. A new optional
  `workerServicePubKey` parameter skips the chain read for the key.

### Breaking: session-signed OpenTask

- **Breaking:** with `session` configured, the session key now signs the OpenTask request
  envelope too, under a grant for the order's own user (wire PR #43). The order itself is still
  signed by the wallet, so a browser wallet prompts once per order instead of twice. A Builder
  that predates wire PR #43 refuses it with `SDK_AUTH_SESSION_METHOD_NOT_ALLOWED`; without
  `session`, OpenTask is wallet-signed as before.
- **Changed:** `SESSION_SDK_METHODS` includes `OpenTask`. `buildOpenTaskRequest` takes an
  optional `session`. `IngressClient.openTask` no longer refuses every session grant, only one
  whose user is not the order user (`SDK_LOCAL_REQUEST_MALFORMED`).

### Breaking: signer-selected signature_chain_id (wire pre-v0.5.0)

The EIP-712 domain `chainId` is no longer the chain's `evm_chain_id`; it is now a signer-chosen
`signature_chain_id` carried next to each signature (ADR-0033), so a browser wallet signs under its
active network and the chain needs no `eth_chainId` endpoint.

- **Breaking:** `TrueOpenClientConfig.evmChainId` becomes `signatureChainId`
  (`bigint | number | string`), defaulting to `1` (Ethereum mainnet) for session keys and server-side
  keys instead of reading `params.phase0.evm_chain_id` from the hub. `HubReader.getEvmChainId` is
  removed. `0`, negatives and values above `2^63-1` are refused locally
  (`SDK_LOCAL_SIGNATURE_CHAIN_ID_INVALID`).
- `SignedOrderV2`, `SessionGrantV1`, `TaskDataRequestAuthV1` and `SDKRequestEnvelopeV2` now carry
  `signature_chain_id` (fields 4, 7, 13, 14), equal to the domain chainId each digest was built with.
- Pinned to wire `feat/signature-chain-id` @ `8a4d726` (pre-v0.5.0); re-pin to the v0.5.0 tag once it
  ships. This is a breaking signing change with no transition window: the SDK must be upgraded
  together with node, Nexus and Cortex.

### Expired order code

- `NEXUS_INGRESS_ORDER_EXPIRED` is classified as `expired`, not retriable and not to be sent to
  another Builder. A Builder returns it (`FailedPrecondition`) for an `OpenTask` whose
  `order_expire_height` has passed; the chain would not admit the order either.

### Order version refusal codes

- `NEXUS_INGRESS_ORDER_REPLACEMENT_UNSUPPORTED` and `NEXUS_INGRESS_TASK_TERMINAL` are classified
  as `conflict`, not retriable, and not to be sent to another Builder. A Builder returns them
  (`FailedPrecondition`) for an `OpenTask` whose `task_hash` differs from the version it already
  holds for the same task, pending or finished; replacing a pending order is not supported yet.
  In `openTask` they appear as the per-Builder `error` of the refusing Builder.

### Breaking: EIP-712 request signing and session grants (wire v0.4.0)

Requests to Builder Ingress and USER Task data requests are signed as EIP-712 typed data that
a browser wallet can sign, following wire v0.4.0 (see the submodule note below). A Builder
on the previous rules rejects this SDK, and the other way round.

- **Breaking:** `TrueOpenClientConfig.wallet` (a `TypedDataSigner`) signs everything the user
  signs: the order, the request envelopes and the Task data requests. It replaces `signer`,
  `signerPubKey`, `orderSigner`, the separate `sdkSigner` / `sdkSignerPubKey` /
  `sdkSignerAddress` identity, and `addressPrefix`. Every signature is recovered and checked
  against `userAddress` before it is sent (`SDK_LOCAL_SIGNER_ADDRESS_MISMATCH`).
  `BuildOpenTaskInput` takes `wallet` in place of `orderSigner`, `signer` and `signerPubKey`.
- **Breaking:** `SDKRequestEnvelopeV2`. `request_domain` is `TRUEOPEN_SDK_REQUEST_V2`; the
  signature is 65 bytes over the EIP-712 `SDKRequest` ("TrueOpen SDK Request" v1, chainId =
  `evm_chain_id`); `method` is the bare name and `endpoint` `/nexus.v1.IngressAPI/<Method>`;
  `session_id` / `task_id` must be 64-character lowercase hex. `signer_pubkey` is no longer
  sent. Only OpenTask may use a chain-height expiry; every other request uses Unix
  milliseconds.
- **Breaking:** request bodies use the five registered `TRUEOPEN_SDK_BODY_*_V1` domains. The
  OpenTask body is `task_hash, session_id, order_sequence, user_address, input_size_bytes,
  input_hash, input_media_type, idempotency_key`; `payload_ref` is not signed but is still
  `nexus://sha256/<input_hash>`. SubscribeOutput signs `resume_after_seq` by presence and
  AckOutput signs `last_seq` (no longer `output_id`). `getTaskEventsBodyDigest` refuses a
  non-canonical `from_cursor`; `prepareChallengeBodyDigest` refuses a `local_evidence_digest`
  that is neither empty nor 32 bytes.
- **Breaking:** OpenTask has no outer order signature: `OpenTaskHeader.signature` and
  `signature_scheme` are sent empty, and `OpenTaskInput.signature` / `signatureScheme` are
  gone. The order is authorized by its EIP-712 signature alone; the user's account must hold
  its public key on chain (MsgCreateSession) before the first order. `buildOpenTaskRequest`
  refuses a `taskId` not derived from the order's session and sequence.
- **Breaking:** the USER Task data request signs "TrueOpen Task Data Request" **version 2**,
  whose struct ends with `sessionGrantHash`. Version 1 signatures are no longer accepted.
- **Breaking:** account addresses (`userAddress`, the OpenTask `user_address`, `signer_address`)
  must be canonical lowercase Bech32 with the account prefix `trueopen`, decoding to exactly 20
  bytes; anything else is refused locally. A 0x address, as an EIP-1193 wallet reports it, is
  converted (`toAccountAddress`). New: `canonicalAccountAddressBytes`,
  `ACCOUNT_ADDRESS_PREFIX`.
- **Breaking:** the envelope `chain_id` is always the configured chain; a request or an order
  context for another chain is refused locally (`SDK_LOCAL_CHAIN_ID_MISMATCH`).
- **Changed:** the Task data request expiry has its own window, `taskDataExpiryBlocks`
  (default 10, `DEFAULT_TASK_DATA_EXPIRY_BLOCKS`), which must fit the Builders'
  `max_service_material_expiry_blocks`; it no longer follows `requestTtlBlocks`.
- **Breaking:** the request nonce is 32 CSPRNG bytes (was 16), and a configured `nonce()` must
  return exactly 32 bytes.
- **Breaking, removed:** `frame4`, `i64be`, `u64be`, `sdkRequestSignBytes`, `bodyDigest`,
  `SdkRequestEnvelopeFields` (now `SdkRequestFields`), `orderEnvelopeSigningBytes`,
  `SIGN_DOMAINS.order`, `OPEN_TASK_HEADER_SIGNATURE_SCHEME`, the SHA-256 request signer
  (`privKeySecp256k1Signer`, `CosmosSecp256k1Signer`, `verifyCosmosSecp256k1`), and the exports
  of the digest-level `privKeyEip712Signer` / `Eip712Signer`.
- **Added:** `TypedDataSigner` with `privateKeyTypedDataSigner`, `eip1193TypedDataSigner`
  (`eth_signTypedData_v4`; the wallet's active chain must be `evm_chain_id`) and
  `keplrTypedDataSigner` (`signEthereum(..., EthSignType.EIP712)`), plus `typedDataJson`,
  `typedDataDigest`, `normalizeWalletSignature` and `signTypedDataAs`.
- **Added:** opt-in session grants. `session: { maxGrantBlocks, grantBlocks?, renewBeforeBlocks? }`
  makes the wallet sign one `SessionGrant` for an in-memory session key, which then signs
  SubscribeOutput, AckOutput, GetTaskEvents, PrepareChallenge and the OUTPUT
  GetTaskDataMetadata / FetchTaskData. OpenTask stays wallet-signed. The grant is renewed
  before it expires, and once more when a Builder reports it expired. New exports:
  `SessionKeyManager`, `sessionGrantTypedData`, `sessionGrantHash`, `sessionGrantMessage`,
  `SESSION_SDK_METHODS`, `SESSION_TASK_DATA_METHODS`, `TrueOpenClient.ingressAuth()`,
  `TrueOpenClient.sessionGrants`.
- **Added:** `evmChainId` defaults to `hub.getEvmChainId()`, read once.
- **Added:** error codes `SDK_AUTH_SESSION_GRANT_INVALID` / `_EXPIRED` /
  `_METHOD_NOT_ALLOWED`, `DATA_ACCESS_INVALID_SIGNATURE`, `DATA_ACCESS_DENIED`,
  `DATA_ACCESS_SESSION_*`, `NEXUS_INGRESS_CONTRACT_NOT_FROZEN` and
  `NEXUS_INGRESS_METHOD_RETIRED` are classified; `DATA_ACCESS_*` codes are now read from the
  message. An expired grant is retriable (renew and resend); the rest are not.
  `NEXUS_DATA_EXPIRED` (the request's own expiry) is re-signed and retried on the same Builder,
  while `DATA_EXPIRED` (retention passed) moves to another Builder.
- **Tests:** every positive EIP-712 section of `account_signing_v1.json` (domain separator,
  hash struct, digest and the exact signature from the fixture keys), every signed row of
  `request_auth_negative_cases`, and every base, tamper and replay row of
  `sdk_request_body_v1.json` are reproduced. The simulated Builders verify requests with an
  SDK-independent implementation of the wire rules (including the five-step check order), and
  new scenarios cover session-signed delivery, grant renewal, a grant on OpenTask and a
  tampered `last_seq`.

### Added

- Wire v0.3.3: model manifest retrieval. `ManifestSource` fetches from the local cache, then
  `ProfileState.manifest_uri`, then mirrors. It verifies each body in this order: hash
  (`TRUEOPEN_MODEL_MANIFEST_V4`), strict parse, canonical bytes, then projection fields.
  `HubReader.getProfileManifestState` reads `manifest_hash`, `manifest_uri` and the projection
  fields.
- `trueopen-sdk/node` entry with an SSRF-safe manifest downloader. It enforces an address
  policy, a pinned connection, TLS checked against the host name, and re-checks on retry and on
  each redirect (at most 3). It applies connect and total timeouts and caps the body at 4 MiB
  after decompression.
- `examples/manifest-proxy.mjs`: a same-origin manifest proxy, the recommended browser
  deployment. Browsers never fetch an on-chain `manifest_uri` directly.
- `parseManifestUri` / `isValidManifestUri`, matching `testdata/v1/hub/manifest_uri_v1.json`.
- `deriveModelId`, the `TRUEOPEN_MODEL_ID_V1` derivation from `chain_id`, `provider`, `repo_id`
  and the proposer address codec bytes. Checked against every vector in
  `testdata/v1/hub/model_id_v1.json`. Non-canonical input is rejected, never normalized, so the
  SDK derives the same identity the Hub Keeper recomputes from the registration signer.
- `hash32ToHex`, the single decoder every reader uses for a REST-encoded Hash32.
- `VerifiedManifest.projectionFullyBound` reports whether the registration digest bound the
  whole projection. Without `RegistrationCheck` only the scalars `ProfileState` exposes are
  compared, so fields such as `min_stake.denom` stay unbound.
- canonical_json_v1 encoder and strict parser (no HTML escaping), the H_V1 framing,
  `chainProjectionHash` and `registrationDigest` (`TRUEOPEN_MODEL_CHAIN_PROJECTION_V3`,
  `TRUEOPEN_MODEL_REGISTRATION_DIGEST_V3`).

- Resumable verified OUTPUT streaming with MMR checkpoints, strict duplicate-frame verification,
  idle timeout, and cross-Builder failover.
- Receipt confirmation against the locally verified MMR root, output leaf count, and byte size.
- OpenAI-compatible Chat Completion SSE adapters for Node `AsyncIterable` and browser
  `ReadableStream`, including provisional and confirmed-only delivery modes.
- Strict JSON V1 serialization for output checkpoints across Node and browser runtimes.

### Changed

- The `third_party/wire` submodule is pinned to wire **v0.4.0** (`586ea8f`): the EIP-712
  request signing and session grants. This release renames `SDKRequestEnvelopeV1` to `SDKRequestEnvelopeV2` and adds
  `SessionGrantV1`; see the breaking entries above.
- The examples and the README quick start are rewritten against the current facade:
  `create-session`, `open-task` and `fetch-output` read the EVM chain ID and fee denom from chain,
  start at order sequence 0, use the current amount fields, fetch output through the chain trust
  anchors, and use the insecure-http opt-in only for localnet. `examples/_shared.mjs` no longer
  downgrades https to http. `npm run typecheck:examples` checks the examples against the built
  types, and CI runs it.
- **Breaking:** errors are classified. `TrueOpenError` gains `category`, `switchSource` and
  `details`. `dataError` is no longer retriable: a hash mismatch, a bad chunk or Fin signature, a
  forbidden attachment or a bad range sets `switchSource` instead. `IngressClient` (including
  `raw`) now throws a `TrueOpenError` for every Connect error, coded by the nexus code in the
  message (for example `NEXUS_DATA_EXPIRED`), else `NEXUS_TRANSPORT_FAILED` for a local failure
  (including a refused or reset connection) or `NEXUS_CONNECT_<CODE>`; the Connect error stays as `cause`. A CheckTx failure is
  `CHAIN_TX_REJECTED` with the codespace, code and log in `details`. New `classifyNexusError` /
  `classifyBroadcastError`.
- **Breaking:** the order fee denom comes from the chain. `openTask` reads
  `params.phase0.business_denom` (`HubReader.getBusinessDenom`) and signs it; `feeDenom` in the
  config is now an optional check, and an order is refused locally
  (`SDK_LOCAL_FEE_DENOM_MISMATCH`) when it disagrees with the chain. The CLI no longer defaults
  to `uusdc`: `--fee-denom` / `TRUEOPEN_FEE_DENOM` is an optional check, and `--gas-price` is an
  amount whose denom is the chain `business_denom` (any other denom is refused).
- **Breaking:** `openTask` runs the profile pricing checks before signing. It reads the
  profile through `hub.getProfile` (or takes `params.pricing`) and refuses an order below
  `min_order_value` or whose `order_value + tx_fee_reserve` exceeds `max_fee`. It also refuses a
  zero `max_fee` and a non-zero `assignment_priority_fee`. Without pricing it fails with
  `SDK_LOCAL_PRICING_UNAVAILABLE` instead of skipping the checks.
- `openTask` returns `builders` (every selected Builder's address, rank, endpoint and ack or
  error), `unresolvedBuilders` and `feeDenom`. The first accepted ack stays at the top level.
- Output trust anchors come from the chain. New `resolveOutputTrustAnchors(taskId)` reads the
  accepted task_hash and winner Worker, the Worker's current service key (must be ACTIVE) and
  the accepted InferReceipt. `fetchTaskOutput` and `streamOutput` use it when `taskHash` /
  `outputHash` / `workerServicePubKey` are not given (new `taskReader` config), and the CLI
  `output get` / `output stream` no longer take them as required arguments. A task not on chain
  yet, a missing winner or a missing receipt is the retriable `OUTPUT_TRUST_ANCHOR_PENDING`.
- `fetchTaskOutput` fetches in ranges of at most 8 MiB (nexus's default max range), checks each
  range's `served_range` and chunk offsets, retries a range that failed on transport, checks
  the metadata against the accepted receipt, and does not fetch a size-0 object.
  `expiresAtHeight` defaults to latest height + 10.
- **Breaking:** the CLI order file requires every field and rejects unknown fields and unknown
  `taskType` / `latencyClass` values (`CLI_ORDER_FILE_INVALID`). The docs now use the parser's
  field names (`priceBid`, `maxFee`, `assignmentPriorityFee`, `txFeeReserve`).
- CLI `output get` requests expire at latest height + 10 instead of + 20 (nexus's TTL edge).

- **Breaking:** `streamOutput` requires a Worker-signed Fin by default
  (`finSignaturePolicy: 'require'`). An unsigned Fin no longer ends the stream, since a Builder
  could send one after any verified prefix and truncate the output. The `fin` event now carries
  `attested`. Under the explicit `'accept-unsigned'` opt-in an unsigned Fin ends the stream as
  `attested: false`, and it is never acked.
- **Breaking:** the nexus transport never downgrades https to plaintext. An https endpoint
  without a registered fingerprint is verified through the standard CA chain, and a handshake
  failure is an error. `PlaintextFallbackAgent`, `isPlaintextServerError` and the
  `plaintext-fallback` policy are removed. Plaintext `http://` / `grpc://` endpoints are refused
  unless the caller opts in with `allowInsecureHttp: true` or `TRUEOPEN_ALLOW_INSECURE_HTTP=1`
  (localnet only), which logs a warning. The default console sink says it once per endpoint per
  process; an injected `warn` sink sees every occurrence.
- **Breaking:** `openTask` reads the BuilderSet at the order's `session_anchor_height`, both for
  the signed `builder_set_id` / `builder_set_hash` and for routing, matching the chain's check.
  `TaskOrderContextReader` and `TaskBuilderReader` need `getBuilderSetAtHeight` instead of
  `getActiveBuilderSet`, `resolveTaskBuilderEndpoints` takes a required `sessionAnchorHeight`,
  and routing fails with `SDK_LOCAL_BUILDER_SET_MISMATCH` if the set at that height does not
  match the signed hash.
- **Breaking (wire v0.3.3):** orders are `TaskOrderV3`.
  - `model_id` is a raw Hash32. `TaskOrderRequest.modelId` is lowercase 64-hex, and legacy text
    slugs are rejected.
  - Three reserved plaintext fields are added: `payload_mode` = PLAINTEXT, a zero
    `input_key_commitment` and an empty `user_recipient_pubkey`.
  - The domain is `TRUEOPEN_TASK_ORDER_V3`.
  - The order's EIP-712 domain is version 3, with `modelId` typed as `bytes32`.
- **Breaking:** task data body digests use the V2 domains. The object ref frame gained
  `evidence_kind`, and `producer_operator` enters the preimage as address bytes.
- `FinishReasonV1` accepts `USER_STOP` (5) and `STOP_TOKEN` (6). Both map to OpenAI `stop`.
- Task data object refs with an illegal object_kind / evidence_kind combination are refused
  before any body digest is computed.
- **Breaking:** `queryTask` maps the compacted `terminal` arm of `TaskViewV1`
  (`view: 'terminal'`) instead of throwing. `acceptedInputHash`, `receiptStatus` and
  `assignmentStatus` are optional and absent on that arm, so callers must branch on `view`;
  reporting `""` would let code written against the active arm read a compacted task as one
  with an empty input hash and no receipt.
- `cancelOrder` no longer computes an owner signature: `MsgCancelOrder` is authorized by the
  account signature alone.

- The CLI now rotates across discovered Builder endpoints instead of hanging indefinitely on the
  first endpoint without output.
- Confirmed-only SSE delivery has a 16 MiB default memory limit, supports `AbortSignal`, propagates
  stream cancellation, and avoids upstream prefetch until consumer demand.

### Removed

- **Breaking:** the old local task-state model: `reduce`, `initialState`, `reconcile`,
  `phaseToState` and their types (`LocalTaskState`, `TaskEvent`, `AttentionIssue`,
  `ChainTaskView`, `TaskState`). The on-chain query is the task state.
- **Breaking:** `ChunkVerifier` and the chunk-chain types `OutputRef`, `RawChunk`,
  `VerifiedChunk`, `ChunkBoundary` and `CredentialUsage`. Output is verified by its MMR root.
- **Breaking:** `secp256k1Address` and `secp256k1AddressMatches`. They derive
  ripemd160(sha256(pubkey)), which is not this chain's address scheme; use
  `ethSecp256k1Address` / `ethSecp256k1AddressMatches`.
- **Breaking:** `signDetached`, `signOrderEnvelope` and `submitOrderBodyDigest`.
- **Breaking:** the deprecated retrieval-credential path: `TrueOpenClient.fetchOutputRef`,
  `IngressClient.fetchOutputRef` / `refreshCredential` / `submitOrder`,
  `fetchOutputRefBodyDigest`, `refreshCredentialBodyDigest`, the `SubmitOrderAck` and
  `AccessLevelName` types, the CLI `output ref` command and the `CREDENTIAL` error family. Output
  is fetched over the task data plane (`fetchTaskOutput`).
- **Breaking:** the hand-written `TaskPhase`, `TaskVerdict`, `TaskFailureClass`, `ChallengeKind`,
  `OptimisticFinalityStatus`, `EvidenceRequestStatus` and `ChallengeOutcome` types. The wire
  enums `TaskPhase`, `TaskVerdict`, `TaskFailureClass`, `TaskFinalityStatusV1`,
  `AssignmentStatus`, `ReceiptStatus`, `VerificationStatus` and `SettlementStatus` are
  re-exported instead (`task/v1/settlement.proto` is now generated). `prepareChallenge` takes the
  challenge kind as a string, which is what the wire carries.

- **Breaking:** `MsgUserChallenge` (encoding, registry entry, `client.challenge()`, the CLI
  `challenge submit` command and the `TRUEOPEN_USER_CHALLENGE_V1` signing bytes). Wire has no
  such Msg. On-chain challenges (`MsgOpenChallengeRound`) are not supported yet.
- **Breaking:** `querySettlementFinality`, `settlementFinalityToChainView`,
  `HubReader.listProfiles` and the reference bucket query; wire defines none of these routes.
- **Breaking:** `signCancelOrder`, `cancelOrderSigningBytes`, the `DOMAINS` table and the unused
  builder stage domains.

### Fixed

- An `ipfs://` `manifest_uri` can no longer escape `/ipfs/<cid>` on the configured gateway.
  `manifest_uri` is chosen by whoever registered the profile, and the gateway is fetched without
  the address policy, so dot segments in the path turned into a GET for an arbitrary path on
  that host. Dot segments are now refused, and the built URL is re-checked against the gateway
  prefix.
- `RestChainReader.queryTask` decodes `model_id` as a Hash32. It is `bytes` with
  `REST_BYTES_ENCODING_HASH32_LOWER_HEX` in wire, so reading it as an opaque string left
  `ChainTaskSnapshot.modelId` and `ProfileInfo.modelId` in encodings that never compare equal.
- The address policy refuses exactly `3fff::/20` (RFC 9637). It previously covered `3ff0::/12`,
  refusing 16 times that range.
- The manifest downloader bounds the compressed side of a response. A gzip stream of empty
  deflate blocks decodes to nothing, so the 4 MiB decompressed cap never tripped and the socket
  was read until the total timeout.
- `MemoryManifestCache` bounds its total bytes, not only its entry count, which allowed
  `maxEntries * MAX_MANIFEST_BYTES` (256 MiB at the defaults).
- The projection check compares `task_types` element by element. Joining on `","` made `["A,B"]`
  and `["A","B"]` compare equal and hid a length difference.
- `RestChainReader.queryTask` decodes the terminal arm's `model_id` as a Hash32 as well.
- An evidence object with no producer kind reports that, instead of the unhelpful
  "evidence_kind 0 is not a data-plane evidence kind for producer kind 0".
- A ranged output fetch backs off between retries. `Unavailable` and `ResourceExhausted` mean the
  peer is already past what it can serve, and the retry was immediate.
- The CLI order file rejects a zero `profileVersion` / `outputBudgetBucket` by name. Both are
  refused on chain and by `validateTaskOrderScalarScope`, which reported them as the field-less
  "task order scalar scope is invalid".
- `classifyBroadcastError` recognizes a CheckTx failure by shape alone. It also required a class
  name, which a bundler renames when it minifies, so `CHAIN_TX_REJECTED` and the retriable
  sequence-mismatch would have been lost in a minified consumer build.
- `openTask` works on Node 18 without `config.nonce`. Node exposes `globalThis.crypto` unflagged
  only from v19, while this package declares `engines: node >=18`, so the request nonce threw
  `SDK_LOCAL_NO_CRYPTO` on the minimum supported runtime.
