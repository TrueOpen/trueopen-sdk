# Examples

Runnable scripts that use `TrueOpenClient` the way an application does, against a real chain and
nexus. They import from `../dist`.

## Prerequisites

```bash
npm run build                 # the examples import dist/index.js
npm run typecheck:examples    # optional: checks them against the built types
```

Node >= 18 (uses global `fetch`). All configuration is via environment variables.

## Environment variables

| Variable | Purpose | Example |
|---|---|---|
| `TRUEOPEN_REST_URL` | node gRPC-gateway REST | `http://<rest-host>:1317` |
| `TRUEOPEN_RPC_URL` | node CometBFT RPC (only for chain writes) | `http://<rpc-host>:26657` |
| `TRUEOPEN_CHAIN_ID` | Cosmos chain ID | `trueopen-localnet-1` |
| `TRUEOPEN_MNEMONIC` | mnemonic of a funded test account | `"flee cover ..."` |
| `TRUEOPEN_ADDR_PREFIX` | bech32 prefix (default `trueopen`) | `trueopen` |
| `TRUEOPEN_SIGNATURE_CHAIN_ID` | EIP-712 domain chainId the wallet signs under (ADR-0033; default `1`) | `1` |
| `TRUEOPEN_ALLOW_INSECURE_HTTP` | `1` allows plain `http://` / `grpc://` nexus endpoints. **Localnet only.** | `1` |
| `TRUEOPEN_ALLOW_PRIVATE_ADDRESSES` | `1` allows loopback / private nexus endpoint addresses (ignored when `NEXUS_TLS_PUBKEY_HASH_REQUIRED=1`). **Localnet only.** | `1` |
| `TRUEOPEN_FEE_AMOUNT` / `TRUEOPEN_GAS` | tx fee amount and gas for chain writes (defaults `7500` / `300000`) | - |
| `TRUEOPEN_MODEL_ID` | Hash32 model ID, `0x` + 64 lowercase hex (open-task) | - |
| `TRUEOPEN_SESSION_ID` / `TRUEOPEN_TASK_ID` | the session and task to use | - |
| `TRUEOPEN_PROMPT` / `TRUEOPEN_TOOL_DIR` / `TRUEOPEN_MAX_TURNS` | the user message, the directory `list_files` may list (default: the current directory) and the turn limit (default 3) (tool-call; stream-output reads `TRUEOPEN_PROMPT` too) | - |
| `TRUEOPEN_MAX_OUTPUT_TOKENS` / `TRUEOPEN_PRICE_BID` / `TRUEOPEN_MAX_FEE` | per-turn output budget (default 512) and amounts (defaults `4000000` / `4000`); a thinking model may need a larger budget, and `max_fee` must cover it (tool-call) | `2048` / - / `10000` |
| `TRUEOPEN_INITIAL_BUILDER` / `TRUEOPEN_INITIAL_DEPOSIT` | Builder operator address the new Session is bound to, and its prefunded balance in atomic units (create-session) | `trueopen1...` / `1000000` |
| `TRUEOPEN_WORK_UNITS` / `TRUEOPEN_GUIDANCE_MILLI` / `TRUEOPEN_NEGATIVE_PROMPT` / `TRUEOPEN_SEED` / `TRUEOPEN_QUOTE_ONLY` | the spec by its work units W, guidance × 1000 (default 4500), the negative prompt, a fixed seed, and `1` to only print the quote (imgvid-order) | `260` / `4500` / - / - / `1` |
| `TRUEOPEN_ALLOW_PRIVATE_MANIFEST_HOSTS` | `1` lets the manifest and registry downloader connect to non-public addresses (a proxy with fake-IP DNS); the bytes are still hash-checked | `1` |

Nothing chain-specific is hard-coded: the fee denom (`business_denom`, used for the order signature
and for tx fees) is read from `params.phase0` on chain. The EIP-712 domain chainId is not a chain
parameter but the signer's choice (ADR-0033): `TRUEOPEN_SIGNATURE_CHAIN_ID`, default `1`.

nexus endpoints come from the Builders' on-chain descriptors. An https endpoint is checked against
the certificate fingerprint registered on chain and is never downgraded to http. A localnet whose
endpoints are plain http needs `TRUEOPEN_ALLOW_INSECURE_HTTP=1`.

## The flow

```bash
export TRUEOPEN_REST_URL=http://<rest-host>:1317 TRUEOPEN_RPC_URL=http://<rpc-host>:26657
export TRUEOPEN_CHAIN_ID=trueopen-localnet-1 TRUEOPEN_MNEMONIC="..."
export TRUEOPEN_ALLOW_INSECURE_HTTP=1   # localnet only

node examples/read.mjs            # 0. read-only: chain params and nexus endpoints
node examples/create-session.mjs  # 1. create a session (gas); prints TRUEOPEN_SESSION_ID
TRUEOPEN_MODEL_ID=<0x+64hex> node examples/open-task.mjs   # 2. place an order; prints TRUEOPEN_TASK_ID
node examples/fetch-output.mjs    # 3. wait for the receipt, fetch and verify the output
TRUEOPEN_MODEL_ID=<0x+64hex> node examples/tool-call.mjs   # a multi-turn tool call, one order per turn
TRUEOPEN_MODEL_ID=<0x+64hex> node examples/stream-output.mjs   # stream before the record; prints time to first chunk
TRUEOPEN_MODEL_ID=<0x+64hex> TRUEOPEN_WORK_UNITS=260 TRUEOPEN_PROMPT="a red fox" node examples/imgvid-order.mjs   # an image/video order
```

### read.mjs -- read-only, costs nothing
Prints the chain's business denom, the nexus endpoint of each active Builder, and,
when set, the session, task and infer receipt.

### create-session.mjs -- spends gas
Broadcasts `MsgCreateSession` (`createSession({ initialBuilder, initialDeposit })`) with an explicit
fee in the chain business denom. The Session is bound to `TRUEOPEN_INITIAL_BUILDER`, which receives
all its orders. A new session's first order sequence is 0.

### open-task.mjs -- places an order
Reads the next order sequence from chain (0 for a new session), builds and signs the order, and
sends it to the Session-bound Builder. Before signing, the SDK checks the
order against the chain's generation limits and the model profile's pricing, and refuses one the
chain would reject. It prints the bound Builder's outcome.

> An `accepted` ack is local acceptance by nexus. The chain decides whether the task exists; once
> it is assigned, funds up to `max_fee` are frozen.

### fetch-output.mjs -- fetches and verifies the output
Reads the trust anchors from chain (`resolveOutputTrustAnchors`): the accepted task hash, the
winner Worker's service key and the accepted infer receipt. It waits while the receipt is not
there yet, then fetches the output from the Builders with `fetchTaskOutput`, which checks the MMR
root, size and leaf count against the receipt.

### tool-call.mjs -- a multi-turn tool call
Offers the model one tool, `list_files`, and runs the conversation one CHAT order per turn: the
input is the whole conversation, encoded with `chatInferInputBytes`. `assistantTurn` streams each
turn, verifies every frame, waits for the receipt and yields the confirmed message, with tool calls
parsed by the parsers the model profile pins on chain (the built-in parsers are vector-verified,
so no opt-in is needed). Only confirmed calls are run, locally, on paths inside
`TRUEOPEN_TOOL_DIR`; the next turn replays them as an assistant message with `tool_calls` plus one
`tool` message per result. It stops when the model answers in text, or after `TRUEOPEN_MAX_TURNS`.
Each turn is an order with its own sequence and `max_fee` (default 4000 for 512 output tokens).

```bash
TRUEOPEN_MODEL_ID=<0x+64hex> TRUEOPEN_PROMPT="List the files in the current directory" \
  node examples/tool-call.mjs
```

### stream-output.mjs -- streams before the dispatch record lands
Places one CHAT order (`TRUEOPEN_PROMPT`) and streams it with `streamOutput({ beforeRecord: res })`.
The SDK verifies the Builder-signed dispatch header (winner ticket, Worker accept, signatures, a
Builder the order went to) and prints verified chunks at once, marked `recorded: false`, before
the chain records the dispatch. Once the chain names the same attempt, chunks carry
`recorded: true`; `fin` only comes after that. It prints the time to the openTask ack, the first
chunk, the first confirmed chunk and the fin.

```bash
TRUEOPEN_MODEL_ID=<0x+64hex> TRUEOPEN_PROMPT="Say hello" node examples/stream-output.mjs
```

### imgvid-order.mjs -- an image or video order
Reads and verifies the profile's diffusion manifest and step checker registry
(`imgvidRegistration`), prints the open specs, and builds the order for the spec with
`TRUEOPEN_WORK_UNITS` work units (`prepareImgvidOrder`): the four-field input with a random seed,
`max_output_tokens` = W, the price at the profile's reference price, `max_fee` at the quote's
`requiredMaxFee`. It prints the quote (and stops there with `TRUEOPEN_QUOTE_ONLY=1`), places the
order, waits for the receipt, then fetches the delivered PNG / MP4 from the Builders with
`fetchGeneratedFile`, which checks its SHA-256 against the receipt, and writes it to the current
directory.

```bash
TRUEOPEN_MODEL_ID=<0x+64hex> TRUEOPEN_WORK_UNITS=260 TRUEOPEN_PROMPT="a red fox in snow" \
  TRUEOPEN_SESSION_ID=<session id> node examples/imgvid-order.mjs
```

## Notes
- Local facade logic is covered by `test/unit/*.test.ts`, and `test/integration/smoke.test.ts`
  runs the whole journey against a fake backend.
- Assertion-style checks against a live chain are in `test/integration/chain.integration.test.ts`
  (skipped unless its environment variables are set).

### manifest-proxy.mjs -- same-origin manifest proxy for browser apps
A server-side endpoint, `GET /manifest-proxy?url=<manifest_uri>`, for the recommended browser
deployment. It accepts only a valid https `manifest_uri` and fetches it with
`createNodeManifestFetcher()`, which applies the address policy, the pinned connection, TLS,
redirect and timeout limits, and the 4 MiB cap. It returns the bytes unchanged. The browser
`ManifestSource` still verifies the hash and canonical bytes.
```bash
npm run build && PORT=8787 node examples/manifest-proxy.mjs
```

Phase 1: before creating a Session, set `TRUEOPEN_INITIAL_BUILDER` to a current Builder
operator address and `TRUEOPEN_INITIAL_DEPOSIT` to a canonical atomic-unit amount.
Creation funds Session escrow in addition to paying transaction gas. Orders spend Session
balance. Existing Sessions must belong to the same fresh Phase 1 chain as this SDK.

`TRUEOPEN_SIGNATURE_CHAIN_ID` selects the EIP-712 signing domain (default `1`); it is not queried from Hub.
