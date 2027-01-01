export const SDK_WIRE_VERSION = 'SDK_WIRE_V1' as const;

export { TrueOpenError, dataError } from './errors/errors';
export type { ErrorFamily, ErrorCategory, TrueOpenErrorOptions } from './errors/errors';
export { classifyNexusError, classifyBroadcastError, isNodeStartingError, nexusErrorCode, sessionTxFailureCode } from './errors/classify';

// Task lifecycle enums come straight from the wire contract.
export { TaskPhase, AssignmentStatus, ReceiptStatus, VerificationStatus, SettlementStatus } from './gen/task/v1/assignment_pb.js';
export { TaskVerdict, TaskFailureClass } from './gen/task/v1/settlement_pb.js';
export { TaskFinalityStatusV1 } from './gen/shared/v1/common_pb.js';

export { u64ToString, stringToU64, bytesToBase64, base64ToBytes, restHash32 } from './codec/wire';
export { HASH32_TEXT_RE, isHash32Text, hash32Text } from './codec/hash32';

export type { StreamStateView, ChainTaskSnapshot, InferReceiptView } from './types/node';

export type {
  ChainReader,
  ChainClient,
  CreateSessionResult,
  UpdateSessionKeyInput,
  CancelOrderInput,
  CancelOrderResult,
} from './transport/chain-client';
export { RestChainReader, withQueryRetry, DEFAULT_QUERY_RETRY } from './transport/rest-chain-reader';
export type { FetchLike, FetchResponse, RestChainReaderOptions, QueryRetryPolicy } from './transport/rest-chain-reader';
export { platformFetch } from './transport/rest-chain-reader';

export { HubReader } from './transport/hub-reader';
export type { HubReaderOptions } from './transport/hub-reader';
export { BUILDER_DESCRIPTOR_SCHEMA_V1, SERVICE_ENDPOINT_KIND_NEXUS_GRPC, nexusGrpcUri, nexusGrpcEndpoint, nexusHttpBaseUri } from './types/hub';
export type { ParticipantType, BuilderInfo, ServiceEndpointV1, ServiceDescriptorRef, BuilderDescriptorDoc, BuilderEndpoint, ModelState, ParserRefV1, ProfileInfo, ProfilePricing, TaskGenerationLimits, TaskFeeRates, BeaconView, ParameterBucketView, TimeoutBucketEntry } from './types/hub';
export { BUCKET_KIND, DEFAULT_PARAMETER_BUCKET_KEY, PARTICIPANT_TYPE, BEACON_SOURCE_PROPOSER_VRF_V1 } from './types/hub';
export type { ParticipantTypeName, ServiceKeyBinding, BuilderVrfKey, CandidatePoolSnapshotHeader, CandidatePoolSnapshotMember } from './types/hub';
export { verifyAndParseBuilderDescriptor, resolveBuilderEndpoints } from './hub/builder-discovery';
export type {
  DescriptorDocFetch,
  ResolveBuilderEndpointsOptions,
  ResolveBuilderEndpointsResult,
} from './hub/builder-discovery';
export type { BuilderSetSnapshot } from './types/hub';
export { selectTaskBuilders } from './hub/builder-selection';
export type { TaskBuilderSelectionInput, BuilderSetMember, SelectedBuilder } from './hub/builder-selection';
export { resolveTaskBuilderEndpoints } from './hub/stage1-routing';
export type { TaskBuilderReader, ResolveTaskBuilderInput, TaskBuilderEndpoint, ResolveTaskBuilderResult } from './hub/stage1-routing';
export { fanOutToEndpoints, TaskBuilderAllEndpointsFailedError } from './transport/fan-out-submit';
export { SETTLEMENT_ITEM_KINDS, deriveSettlementItems, settlementItemsTotal, checkSettlement } from './transport/settlement-items';
export type { SettlementItem, SettlementItemKind, SettlementPlanAmounts, TaskSettlementView, SettlementCheck } from './transport/settlement-items';
export type { BuilderRejection } from './transport/fan-out-submit';
export {
  nexusIngressTransport,
  nexusTransportOptions,
  PinnedHttpsAgent,
  sharedPinnedHttpsAgent,
  prewarmNexusConnections,
  createEndpointLookup,
  DEFAULT_PREWARM_CONNECTIONS,
  MAX_PREWARM_CONNECTIONS,
  DEFAULT_HTTP2_REPROBE_MS,
  tlsPubkeyHashOfCertificate,
  isTLSPubkeyMismatch,
  isEndpointAddressForbidden,
  tlsPubkeyHashRequiredByEnv,
  insecureHttpAllowedByEnv,
  privateAddressesAllowedByEnv,
  resolveAllowPrivateAddresses,
  NEXUS_TLS_PUBKEY_MISMATCH,
  NEXUS_ENDPOINT_ADDRESS_FORBIDDEN,
} from './transport/nexus-tls';
export type { NexusTransportPolicy, PrewarmNexusOptions, PinnedHttpsAgentOptions } from './transport/nexus-tls';
export type { NexusTransportOptions } from './transport/nexus-tls';
export type { EndpointLike, AcceptedLike, FanOutResult, FanOutResultItem } from './transport/fan-out-submit';

export { ProtoWriter, ProtoReader } from './codec/protobuf';
export {
  TYPE_URL,
  encodeMsgCreateSession,
  encodeMsgCreateIsolatedSession,
  encodeMsgCancelOrder,
  encodeMsgUpdateSessionKey,
  decodeMsgCreateSessionResponse,
  decodeMsgCreateIsolatedSessionResponse,
  decodeMsgCancelOrderResponse,
  decodeMsgUpdateSessionKeyResponse,
} from './transport/task-msgs';
export type {
  MsgCreateSession,
  MsgCreateSessionResponse,
  MsgCreateIsolatedSession,
  MsgCreateIsolatedSessionResponse,
  MsgCancelOrder,
  MsgCancelOrderResponse,
  MsgUpdateSessionKey,
  MsgUpdateSessionKeyResponse,
  SessionKeyGrant,
} from './transport/task-msgs';

export { taskRegistry } from './transport/cosmjs-registry';
export { CosmjsChainWriter, composeChainClient } from './transport/cosmjs-chain-writer';
export type { TxBroadcaster, CosmjsChainWriterOptions, StartupRetryPolicy, TxInclusionPolicy } from './transport/cosmjs-chain-writer';
export { DEFAULT_STARTUP_RETRY, DEFAULT_TX_INCLUSION } from './transport/cosmjs-chain-writer';

export {
  createTrueOpenChainClient,
  connectTrueOpenChainClient,
  createTrueOpenWeb3ChainClient,
  connectTrueOpenWeb3ChainClient,
} from './transport/trueopen-chain-client';
export type {
  CreateTrueOpenChainClientConfig,
  ConnectTrueOpenChainClientOptions,
  CreateTrueOpenWeb3ChainClientConfig,
  ConnectTrueOpenWeb3ChainClientOptions,
} from './transport/trueopen-chain-client';

// ---- Web3 (EIP-712 wallet) transaction path: LEGACY_AMINO_JSON + ExtensionOptionsWeb3Tx ----
export {
  AMINO_NAME,
  aminoMsgCreateSession,
  aminoMsgCreateIsolatedSession,
  aminoMsgUpdateSessionKey,
  aminoMsgCancelOrder,
  canonicalAminoSignDoc,
  canonicalJson,
} from './transport/amino-json';
export type { AminoMsg, AminoJsonValue, AminoSignDocInput } from './transport/amino-json';
export { cosmosWeb3TypedData, cosmosWeb3Domain } from './codec/cosmos-web3';
export {
  WEB3_EXTENSION_TYPE_URL,
  encodeExtensionOptionsWeb3Tx,
  assembleWeb3TxRaw,
  signWeb3Tx,
  Web3TxBroadcaster,
} from './transport/web3-tx';
export type {
  Web3TxRawInput,
  SignWeb3TxInput,
  SignedWeb3Tx,
  Web3ChainRpc,
  Web3TxBroadcasterOptions,
} from './transport/web3-tx';

export { SessionManager } from './session/session-manager';
export type { SessionHandle, SessionKeyHandle } from './session/session-manager';
export {
  ISOLATED_SESSION_OWNER_PROOF_DOMAIN,
  ISOLATED_SESSION_OWNER_PROOF_SCHEMA_VERSION,
  SESSION_FUNDER_KIND_NUM,
  SESSION_REFUND_KIND_NUM,
  deriveIsolatedOwnerAddress,
  generateIsolatedOwnerKey,
  isolatedOwnerKeyFromPrivateKey,
  validateSessionFunder,
  validateSessionRefundTarget,
  isolatedSessionOwnerProofPreimage,
  isolatedSessionOwnerProofDigest,
  signIsolatedSessionOwnerProof,
  verifyIsolatedSessionOwnerProof,
} from './session/isolated-session';
export type {
  SessionFunder,
  SessionRefundTarget,
  IsolatedOwnerKeyMaterial,
  IsolatedSessionOwnerProofInput,
  SignedIsolatedSessionOwnerProof,
} from './session/isolated-session';
export { parseSessionFunderJson, parseSessionRefundTargetJson } from './transport/rest-chain-reader';
export type { IsolatedSessionParamsView } from './types/hub';
export type { CreateIsolatedSessionInput, CreateIsolatedSessionResult } from './transport/chain-client';
export type { CreateIsolatedSessionOptions, IsolatedSessionHandle } from './client';
export {
  SessionKeyManager,
  SESSION_GRANT_EIP712_TYPES,
  SESSION_SDK_METHODS,
  SESSION_TASK_DATA_METHODS,
  sessionGrantTypedData,
  sessionGrantHash,
  sessionGrantMessage,
} from './session/session-grant';
export type {
  SessionGrantFields,
  SignedSessionGrant,
  ActiveSession,
  SessionAuthority,
  SessionKeyManagerOptions,
} from './session/session-grant';
export {
  generateSessionKey,
  sessionKeyFromPrivateKey,
  registeredSessionKey,
  RegisteredSessionKeys,
  sessionKeyAddressHex,
  DEFAULT_REGISTERED_KEY_HEIGHT_MAX_AGE_MS,
  DEFAULT_REGISTERED_KEY_EXPIRY_MARGIN_BLOCKS,
  MAX_SESSION_KEY_CACHE_TTL_BLOCKS,
  DEFAULT_KEY_CHANGE_RETRY_DELAY_MS,
  DEFAULT_KEY_CHANGE_RETRY_ATTEMPTS,
} from './session/registered-session-key';
export type { SessionKeyMaterial, RegisteredSessionKey, RegisteredSessionKeysOptions } from './session/registered-session-key';

export {
  validateModelId,
  isValidModelId,
  deriveModelId,
  MODEL_ID_GRAMMAR,
  MODEL_PROVIDER,
  DOMAIN_MODEL_ID_V1,
} from './order/model-id';
export type { ModelIdInput } from './order/model-id';

// ---- Frozen TaskOrderV3 / SignedOrderV2 ----
export {
  taskOrderHash,
  taskOrderHashHex,
  DOMAIN_TASK_ORDER_V3,
  TASK_ORDER_SCHEMA_VERSION_V3,
  PAYLOAD_MODE,
  GENERATION_PARAMS_SCHEMA_VERSION_V1,
  TASK_TYPE,
  DEADLINE_LATENCY_CLASS,
} from './order/task-order';
export type {
  TaskOrderV3,
  AmountV1,
  GenerationParamsV1,
  DecodingParamsV1,
  DeadlinePolicyV1,
} from './order/task-order';
export { DEFAULT_SIGNATURE_CHAIN_ID, signatureChainIdBigInt } from './signature-chain-id';
export { orderQuote, inferTimeoutBlocks } from './order/order-quote';
export { CLIENT_FEATURES, missingClientConfig } from './client-features';
export type { ClientFeature, FeatureConfigView } from './client-features';
export type { OrderQuote } from './order/order-quote';
export {
  buildTaskOrder,
  orderAdmissionCosts,
  resolveTaskOrderContext,
  resolveTaskOrderContextWithBuilderSet,
  defaultGenerationParams,
  diffusionGenerationParams,
  payloadRefFor,
} from './order/task-order-input';
export type {
  ResolvedTaskOrderContext,
  TaskOrderChainContext,
  TaskOrderContextReader,
  TaskOrderRequest,
  TaskOrderIntent,
  TaskOrderAmounts,
  OrderAdmissionCosts,
} from './order/task-order-input';
export { chatInferInputBytes } from './order/chat-input';
export type { ChatInferInput, ChatMessage, ChatTool, ChatToolCall, ChatJsonObject, ChatJsonValue } from './order/chat-input';
export {
  signAndEncodeOrder,
  encodeSignedOrder,
  decodeSignedOrder,
  taskOrderEip712Digest,
  taskOrderTypedData,
  SIGNATURE_SCHEME,
  ORDER_EIP712_TYPES,
  ORDER_EIP712_DOMAIN_NAME,
  ORDER_EIP712_DOMAIN_VERSION,
} from './order/signed-order';
export type { EncodedSignedOrder, OrderEip712Context } from './order/signed-order';
export {
  ORDER_INPUT_TOKENS_DOMAIN,
  ORDER_INPUT_TOKENS_SCHEMA_VERSION,
  ORDER_INPUT_TOKENS_EIP712_DOMAIN_NAME,
  ORDER_INPUT_TOKENS_EIP712_DOMAIN_VERSION,
  ORDER_INPUT_TOKENS_EIP712_TYPES,
  orderInputTokensDigest,
  orderInputTokensTypedData,
  signOrderInputTokens,
  encodeOrderInputTokens,
  committedInputTokenCount,
  V1_MAX_TOKENS_PER_ARTIFACT,
  checkInputTokenCount,
} from './order/input-tokens';
export type {
  OrderInputTokensFields,
  SignOrderInputTokensInput,
  InputTokenCounter,
  InputTokenCountRequest,
  InputTokenCountCheck,
} from './order/input-tokens';
export { buildOpenTaskRequest, openTaskInputForSignedOrder, OPEN_TASK_ENDPOINT, HEIGHT_EXPIRY_THRESHOLD } from './order/build-open-task';
export type { BuildOpenTaskInput, BuildOpenTaskResult, SignedOrderOpenTaskInput } from './order/build-open-task';
export { memoryOpenTaskStore, checkSentOrderRecord, SENT_ORDER_RECORD_VERSION } from './order/open-task-store';
export type { OpenTaskStore, SentOrderRecord, SentOrderContextRecord } from './order/open-task-store';

export {
  domainHash,
  domainHashHex,
  canonicalFrameBytes,
  canonicalHashBytes,
  uint32BE,
  int32BE,
  uint64BE,
  boolByte,
  enumBE,
  optionalV1,
} from './codec/domain-hash';
export {
  canonicalOperatorAddressBytes,
  canonicalAccountAddressBytes,
  toAccountAddress,
  ACCOUNT_ADDRESS_PREFIX,
} from './codec/address';
export { SIGN_DOMAINS } from './codec/domains';
export { deriveTaskId } from './order/order-signing';
export { MAX_ORDER_LIFETIME_BLOCKS_V1, validateOrderLifetime } from './order/order-lifetime';

// ---- EVM-style identity and EIP-712 (on-chain accounts use this scheme) ----
export {
  eip712EncodeType,
  eip712TypeHash,
  eip712HashStruct,
  eip712DomainSeparator,
  eip712SigningDigest,
  eip712Digest,
} from './codec/eip712';
export type { Eip712Field, Eip712Types, Eip712Value, Eip712Struct } from './codec/eip712';
export {
  uncompressedXY,
  ethAddressBytes,
  ethAddress0x,
  ethSecp256k1Address,
  ethSecp256k1AddressMatches,
  recoverEip712PubKey,
  recoverEip712Address,
  verifyEip712,
  TRUEOPEN_HD_PATH,
} from './signer/eth-secp256k1';
export { setEcdsaBackend, ecdsaBackend, defaultEcdsaBackend } from './signer/ecdsa';
export type { EcdsaBackend } from './signer/ecdsa';
export {
  privateKeyTypedDataSigner,
  eip1193TypedDataSigner,
  keplrTypedDataSigner,
  typedDataDigest,
  typedDataJson,
  normalizeWalletSignature,
  signTypedDataAs,
} from './signer/typed-data-signer';
export type { TypedData, TypedDataSigner, Eip1193Provider, KeplrEthereumSigner } from './signer/typed-data-signer';
export {
  EthSecp256k1DirectSigner,
  ethSecp256k1SignerFromMnemonic,
  ethAccountParser,
  ETH_SECP256K1_PUBKEY_TYPE_URL,
  ETH_ACCOUNT_TYPE_URL,
} from './signer/eth-direct-signer';

export {
  privKeySecp256k1DigestSigner,
  secp256k1PublicKey,
  verifySecp256k1Digest,
} from './signer/secp256k1';
export type { Secp256k1DigestSigner } from './signer/secp256k1';

export {
  SDK_REQUEST_DOMAIN,
  SDK_REQUEST_EIP712_DOMAIN_NAME,
  SDK_REQUEST_EIP712_DOMAIN_VERSION,
  SDK_REQUEST_EIP712_TYPES,
  INGRESS_SERVICE_PATH,
  sdkRequestEip712Domain,
  sdkRequestTypedData,
  sdkRequestEip712Digest,
  signSdkRequestEnvelope,
  ingressEndpoint,
  strictHash32,
} from './transport/sdk-request-envelope';
export {
  SDK_BODY_DOMAIN,
  openTaskBodyDigest,
  openTaskPayloadRef,
  subscribeOutputBodyDigest,
  ackOutputBodyDigest,
  getTaskEventsBodyDigest,
  parseFromCursor,
  prepareChallengeBodyDigest,
} from './transport/sdk-request-body';
export type { OpenTaskBody } from './transport/sdk-request-body';
export type { SdkRequestFields, SignedSdkRequestEnvelope } from './transport/sdk-request-envelope';

export { IngressClient, DEFAULT_OPEN_TASK_CHUNK_BYTES, envelopeMessage, isSessionGrantExpired } from './transport/ingress-client';
export {
  taskDataRequestSignBytes,
  taskDataRequestEip712Digest,
  taskDataRequestTypedData,
  taskDataMetadataBodyDigest,
  taskDataFetchBodyDigest,
  canonicalObjectRefFrame,
  TASK_DATA_BODY_DOMAIN,
  TASK_DATA_RPC_METHOD,
  TASK_DATA_OBJECT_KIND,
  TASK_DATA_REQUESTER_KIND,
  EVIDENCE_PRODUCER_KIND,
} from './transport/task-data-signbytes';
export type {
  TaskDataObjectRef,
  ByteRange,
  TaskDataRequestAuthFields,
} from './transport/task-data-signbytes';
export type { OpenTaskInput, OpenTaskAck, TaskStatusView, IngressAuth } from './transport/ingress-client';

// ---- MMR commitment for streamed output (wired into both the SubscribeOutput and retrieval paths) ----
export { mmrLeaf, mmrNode, mmrEmpty, mmrRoot, mmrPrefixRoot, MmrAccumulator } from './codec/mmr';
export type { MmrPeakCheckpoint, MmrAccumulatorCheckpoint } from './codec/mmr';
export {
  OUTPUT_MMR_DOMAIN,
  OUTPUT_CHUNK_DOMAIN,
  OUTPUT_FIN_DOMAIN,
  ACCEPTED_FINISH_REASONS,
  isAcceptedFinishReason,
  outputHash,
  outputChunkSigningDigest,
  verifyOutputChunkSignature,
  outputFinSigningDigest,
  verifyOutputFinSignature,
  OutputStreamVerifier,
} from './output/output-commitment';
export {
  DOMAIN_DISPATCH_RESULT_HEADER_V1,
  DOMAIN_DISPATCH_TICKET_V1,
  DOMAIN_DISPATCH_ACCEPT_V1,
  dispatchSigningPreimage,
  dispatchSigningDigest,
  dispatchTicketDigest,
  dispatchAcceptDigest,
  dispatchResultHeaderDigest,
  verifyServiceDigestSignature,
  selectServiceProofKey,
  verifyDispatchResultHeader,
} from './output/dispatch-proof';
export type {
  DispatchSignedMessageName,
  DispatchProofKeyReader,
  VerifyDispatchResultHeaderParams,
  VerifiedDispatchResult,
} from './output/dispatch-proof';
export {
  DOMAIN_DISPATCH_VRF_INPUT_V1,
  DISPATCH_RANDOMNESS_REDUCTION_DOMAIN,
  DISPATCH_DRAW_MUTABLE_READ_TTL_MS,
  DISPATCH_DRAW_CACHE_MAX_ENTRIES,
  DispatchDrawCache,
  dispatchVrfInputPreimage,
  dispatchVrfAlpha,
  reduceDispatchRandomness,
  verifyDispatchVrf,
  dispatchEpochOf,
  resolveDispatchEpochSeed,
  verifyDispatchDraw,
} from './output/dispatch-draw';
export type {
  DispatchVrfInput,
  DispatchEpochSeed,
  DispatchDrawReader,
  DispatchDrawCacheOptions,
  VerifyDispatchDrawParams,
} from './output/dispatch-draw';
export { ECVRF_PUBLIC_KEY_BYTES, ECVRF_PROOF_BYTES, ECVRF_OUTPUT_BYTES, ecvrfVerify, ecvrfEncodeToCurve } from './codec/ecvrf';
export { confirmOutputWithReceipt, verifyStreamCheckpointOutput } from './output/output-confirmation';
export type {
  ConfirmOutputWithReceiptInput,
  VerifyStreamCheckpointInput,
  ConfirmedOutputEvent,
} from './output/output-confirmation';
export {
  DEFAULT_CONFIRMED_ONLY_MAX_BUFFERED_BYTES,
  OPENAI_SSE_OBFUSCATION_MIN_LENGTH,
  OPENAI_SSE_OBFUSCATION_MAX_LENGTH,
  openAIFinishReason,
  toOpenAIChatSSEIterable,
  toOpenAIChatSSE,
} from './output/openai-sse';
export type {
  VerifiedOutputChunkEvent,
  VerifiedOutputFinEvent,
  VerifiedOutputEvent,
  OpenAIChatSseContext,
  OpenAIChatSseOptions,
  OutputDeliveryMode,
  OpenAIFinishReason,
} from './output/openai-sse';
export { TOOL_CALL_ID_FORMATS, newToolCallId, openAIFinishReasonOf } from './output/openai-assistant';
export type { OpenAIAssistantFinishReason, ToolCallIdFormat } from './output/openai-assistant';
export { toOpenAIAssistantSSEIterable, toOpenAIAssistantSSE } from './output/openai-assistant-sse';
export type { OpenAIAssistantSseEvent, OpenAIAssistantSseOptions } from './output/openai-assistant-sse';
export { FinishReasonV1 } from './gen/task/v1/evidence_pb.js';
export {
  OUTPUT_STREAM_CHECKPOINT_JSON_FORMAT_V1,
  serializeOutputStreamCheckpoint,
  deserializeOutputStreamCheckpoint,
} from './output/output-checkpoint-codec';
export type { OutputStreamCheckpointJsonV1 } from './output/output-checkpoint-codec';
export type {
  OutputChunkSigningFields,
  OutputFinSigningFields,
  OutputFrame,
  OutputStreamVerifierConfig,
  OutputStreamVerifierCheckpoint,
  OutputFrameAcceptance,
  VerifiedOutputFin,
} from './output/output-commitment';

export {
  TrueOpenClient,
  DEFAULT_MAX_RANGE_BYTES,
  DEFAULT_TASK_DATA_EXPIRY_BLOCKS,
  DEFAULT_TRUST_ANCHOR_POLL_MS,
  DEFAULT_TRUST_ANCHOR_WAIT_MS,
  DEFAULT_SESSION_KEY_ANCHOR_WAIT_MS,
  DEFAULT_MAX_PENDING_FRAMES,
  MAX_OVERFLOW_RESUBSCRIBES,
  DEFAULT_ADMISSION_WAIT_MS,
  nextRetryIdempotencyKey,
  ABANDONED_REPORT,
  DEFAULT_ORDER_REPLACEMENT_RETRY_MS,
  ORDER_REPLACEMENT_RETRY_ATTEMPTS,
} from './client';
export { MAX_CHAIN_READ_CACHE_TTL_MS } from './transport/chain-read-cache';
export { resolveFeeDenom } from './order/fee-denom';
export type {
  TrueOpenClientConfig,
  FacadeHubReader,
  OutputTaskReader,
  FetchTaskOutputParams,
  FetchAssistantMessageParams,
  AssistantTurnParams,
  AssistantTurnEvent,
  ProfileParsers,
  OutputTrustAnchors,
  WaitForOutputTrustAnchorsOptions,
  OpenTaskBuilderResult,
  OpenTaskParams,
  OpenTaskResult,
  OutputStreamSource,
  StreamOutputParams,
  StreamBeforeRecordOptions,
  OutputStreamEvent,
  ConfirmOutputParams,
  ToolCallParams,
  SessionKeyOptions,
  RegisterSessionKeyOptions,
  CreateSessionOptions,
  SessionKeyUpdate,
  UpdateSessionKeyResult,
  SessionKeyState,
  WaitForAdmissionOptions,
  AdmissionOutcome,
  RejectionDiagnosis,
  RejectionReason,
  OrderWindowOffsets,
  PrefetchParams,
  PrefetchResult,
} from './client';

// --- Tool calling: derived views over committed output (ADR-0022). Never part of the protocol. ---
export {
  confirmAssistantMessageWithReceipt,
  deriveAssistantMessage,
  deriveAssistantStream,
  unclosedCallRecovery,
  type DerivedViewOptions,
} from './toolcall/assistant-view';
export { createMarkerStreamState, type MarkerStreamOptions } from './toolcall/stream-state';
export { partialMarkerSuffix, pendingMarkerSuffix } from './toolcall/marker-scan';
export {
  BUILTIN_TOOL_CALL_PARSERS,
  createToolCallRegistry,
  resolveToolCalling,
  type ParserConformance,
  type RegistryEntry,
  type ToolCallRegistry,
} from './toolcall/registry';
export { hermesParser } from './toolcall/parsers/hermes';
export { qwen3CoderParser } from './toolcall/parsers/qwen3-coder';
export {
  BUILTIN_REASONING_PARSERS,
  createMarkerReasoningParser,
  createReasoningRegistry,
  qwen3ReasoningParser,
  type ReasoningMarkers,
  type ReasoningParser,
  type ReasoningRegistry,
  type ReasoningRegistryEntry,
  type ReasoningSplit,
  type ReasoningStartMarkerClass,
  type ReasoningStreamEvent,
  type ReasoningStreamState,
  type ReasoningSupport,
} from './toolcall/reasoning';
export type {
  AssistantStreamEvent,
  ConfirmedAssistantMessage,
  DerivedAssistantMessage,
  DerivedToolCall,
  ParserRef,
  ToolCallParseOptions,
  ToolCallFinishOptions,
  ToolCallParser,
  ToolCallStreamEvent,
  ToolCallStreamState,
  ToolCallSupport,
  UnsupportedReason,
} from './toolcall/types';

// ---- Model manifest retrieval. The SSRF-safe Node downloader lives in "trueopen-sdk/node". ----
export {
  ManifestSource,
  MemoryManifestCache,
  boundedWebFetch,
} from './manifest/manifest-source';
export type {
  ManifestSourceOptions,
  ManifestFetcher,
  ManifestFetchLimits,
  ManifestCache,
  ProfileManifestReader,
  ManifestFetchResult,
  ManifestAttempt,
  ManifestSourceKind,
  IvcRegistryFetchResult,
  SpeechRegistryFetchResult,
  TranscribeRegistryFetchResult,
} from './manifest/manifest-source';
export {
  verifyManifestBytes,
  parseModelManifestV4,
  modelManifestHash,
  projectionFromManifest,
  chainProjectionHash,
  registrationDigest,
  DOMAIN_MODEL_MANIFEST_V4,
  DOMAIN_MODEL_CHAIN_PROJECTION_V3,
  DOMAIN_MODEL_REGISTRATION_DIGEST_V3,
  MAX_MANIFEST_BYTES,
  toolCallIdFormatOf,
  parseDiffusionModelManifestV1,
  parseDiffusionManifest,
  diffusionModelManifestHash,
  isDiffusionManifest,
  isDiffusionLikeRuntimeClass,
  DOMAIN_DIFFUSION_MODEL_MANIFEST_V1,
  RUNTIME_CLASS_TEXT,
  RUNTIME_CLASS_DIFFUSION,
  RUNTIME_CLASS_IVC4,
  RUNTIME_CLASS_SPEECH_TRANSCRIBE,
  WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES,
} from './manifest/model-manifest';
export type {
  ModelManifestV4,
  DiffusionModelManifestV1,
  WholeFileVerifiableRuntimeClass,
  IvcRegistryRefV1,
  ProfileManifestState,
  ProjectionChainInputs,
  RegistrationCheck,
  RegistrationDigestInput,
  VerifiedManifest,
} from './manifest/model-manifest';
export { parseManifestUri, isValidManifestUri, DEFAULT_MAX_MANIFEST_URI_BYTES } from './manifest/manifest-uri';
export type { ManifestUri } from './manifest/manifest-uri';
export { isPublicAddress } from './manifest/address-policy';
export { canonicalJsonBytes, parseStrictJson } from './codec/canonical-json';
export type { CanonicalJsonValue } from './codec/canonical-json';
export { framedHashV1, framedV1Preimage } from './codec/domain-hash';

export type { CreateSessionInput, DepositSessionInput, WithdrawSessionInput, DepositSessionResult, WithdrawSessionResult } from './transport/session-funding';

export { resumeOutputBodyDigest, getDispatchRosterBodyDigest } from './transport/sdk-request-body';


export { dispatchRetryHeight, recoverDispatch } from './transport/dispatch-recovery';
export type { DispatchRecoveryPolicy, DispatchRecoveryPort } from './transport/dispatch-recovery';
export {
  DEFAULT_FAST_HEIGHT_TTL_MS,
  DEFAULT_FAST_MAX_STALE_HEIGHT_MS,
  DEFAULT_FAST_METADATA_TTL_MS,
  DEFAULT_FAST_SEQUENCE_LOCK_TIMEOUT_MS,
  DEFAULT_FAST_ORDER_LIFETIME_BLOCKS,
  FastInferenceSession,
} from './fast-session';
export type {
  FastBuilderStreamClient,
  FastTaskTelemetry,
  FastWarmupResult,
  FastOpenOrderParams,
  FastOpenOrderOutcome,
  FastStreamTaskParams,
  FastTaskStream,
  FastTaskResult,
  FastInferenceSessionConfig,
} from './fast-session';
export * from './imgvid/index';
export * from './shield/index';
export * from './adr0047/index';
