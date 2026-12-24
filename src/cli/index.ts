import { Command } from 'commander';
import { resolveConfig, loadMnemonic } from './config';
import type { CliOptions, CliConfig } from './config';
import { printResult, printError, toJsonSafe } from './output';
import { cmdAddress, cmdBuilders } from './commands/misc';
import { cmdSessionCreate, cmdSessionGet, cmdSessionFunds } from './commands/session';
import { cmdOrderSubmit, cmdOrderSubmitImgvid, cmdOrderCancel, cmdOrderRunFast } from './commands/order';
import type { OrderSubmitImgvidArgs } from './commands/order';
import { cmdTaskStatus, cmdTaskWatch } from './commands/task';
import { cmdOutputStream, cmdOutputGet, cmdOutputGetFile } from './commands/output';
import { cmdChallengePrepare } from './commands/challenge';
import {
  cmdShieldInit,
  cmdShieldSync,
  cmdShieldStatus,
  cmdShieldPrepareDeposit,
  cmdShieldBuilders,
  cmdShieldCreateSession,
} from './commands/shield';

const program = new Command();
program
  .name('trueopen')
  .description('TrueOpen SDK CLI -- a thin wrapper around the TrueOpenClient facade')
  .version('0.1.0')
  .option('--rest-url <url>', 'node gRPC-gateway REST root')
  .option('--rpc-url <url>', 'node CometBFT RPC root')
  .option('--nexus-url <url>', 'nexus IngressAPI endpoint (http/https)')
  .option('--nexus-tls-pubkey-hash <hex>', 'when manually specifying --nexus-url, verify against this certificate public key sha256 (0x + 64 lowercase hex); nexus certificates are self-signed, so https endpoints should provide this')
  .option('--auto', 'discover the endpoint on chain when nexus is not specified')
  .option('--chain-id <id>', 'chain ID')
  .option('--prefix <p>', 'bech32 address prefix', undefined)
  .option('--fee-denom <denom>', 'optional check on the order fee denom; the chain business_denom is used, and a different value is refused')
  .option('--gas-price <p>', 'gas price amount (e.g. 0.025); the denom defaults to the chain business_denom, and any other denom is refused')
  .option('--key-file <path>', 'path to the mnemonic file')
  .option('--state-dir <dir>', 'local state directory (order submit records sent orders under <dir>/opentask); default ~/.trueopen, env TRUEOPEN_STATE_DIR')
  .option('--allow-private-addresses', 'allow non-public nexus endpoint addresses for local development or loopback testing (ignored when NEXUS_TLS_PUBKEY_HASH_REQUIRED=1); env TRUEOPEN_ALLOW_PRIVATE_ADDRESSES=1')
  .option('--allow-private-manifest-hosts', 'let the manifest and registry downloader connect to non-public addresses (a proxy with fake-IP DNS, a private mirror); the bytes are still hash-checked; env TRUEOPEN_ALLOW_PRIVATE_MANIFEST_HOSTS=1')
  .option('--json', 'JSON output')
  .option('--verbose', 'print stack trace');

function config(): CliConfig {
  return resolveConfig(program.opts<CliOptions>(), process.env);
}

/** Unified execution: assemble -> call the command -> print; on error, print it and set exit code 1. */
async function run(fn: (cfg: CliConfig, mnemonic: string) => Promise<unknown>, needKey = true): Promise<void> {
  const cfg = config();
  try {
    const mnemonic = needKey ? loadMnemonic(program.opts<CliOptions>(), process.env) : '';
    printResult(await fn(cfg, mnemonic));
  } catch (e) {
    printError(e, cfg.json);
    if (cfg.verbose && e instanceof Error && e.stack) console.error(e.stack);
    process.exitCode = 1;
  }
}

program.command('address').description('mnemonic -> address').action(() => run((cfg, m) => cmdAddress(cfg, m)));
program.command('builders').description('discover nexus endpoints on chain').action(() => run((cfg) => cmdBuilders(cfg), false));

const session = program.command('session');
session.command('create').argument('[label]').requiredOption('--builder <address>', 'initial bound Builder operator').option('--deposit <amount>', 'initial native atomic units', '0').description('create a funded, bound session').action((label: string | undefined, options: { builder: string; deposit: string }) => run((cfg, m) => cmdSessionCreate(cfg, m, label, { initialBuilder: options.builder, initialDeposit: options.deposit })));
for (const action of ['deposit', 'withdraw'] as const) {
  session.command(action).argument('<sessionId>').argument('<amount>').description(`${action} native atomic units`).action((id: string, amount: string) => run((cfg, m) => cmdSessionFunds(cfg, m, action, id, amount)));
}
session.command('close').argument('<sessionId>').description('register delayed session close').action((id: string) => run((cfg, m) => cmdSessionFunds(cfg, m, 'close', id)));

session.command('get').argument('<sessionId>').description('query a session').action((id: string) => run((cfg) => cmdSessionGet(cfg, id), false));

const order = program.command('order');
order
  .command('submit')
  .requiredOption('--order-file <f>', 'TaskOrder JSON file (the intent portion of the frozen TaskOrderV3)')
  .requiredOption('--session <id>')
  .option('--seq <n>', 'order_sequence; defaults to StreamState.next_expected_sequence on chain (or the recorded order\'s, on a retry); an explicit value is only for RBF resubmission with the same sequence')
  .requiredOption('--payload-file <f>', 'plaintext input body file (the V1 data plane transmits plaintext); the SDK derives input_hash / input_size_bytes / payload_ref from it')
  .option('--idempotency-key <k>', 'the idempotency key; defaults to <session>:<seq> with --seq, else <session>:<sha256(payload)>; a retry under the same key resends the recorded order, so a deliberate second order with the same payload needs a new key')
  .description('submit an order (OpenTask: three-layer signing -> Task Builders selected by task_builder_seed)')
  .action((a: { orderFile: string; session: string; seq?: string; payloadFile: string; idempotencyKey?: string }) =>
    run((cfg, m) => cmdOrderSubmit(cfg, m, a)),
  );
order
  .command('submit-imgvid')
  .requiredOption('--model <id>', 'model id (0x + 64 lowercase hex) of an image/video profile')
  .option('--profile-version <n>', 'profile version', '1')
  .requiredOption('--work-units <W>', 'the spec to order, by its work units W (--quote-only lists the open specs)')
  .option('--prompt <text>')
  .option('--prompt-file <f>', 'the prompt read from a UTF-8 file')
  .option('--negative-prompt <text>', 'empty when omitted')
  .option('--seed <n>', 'the seed, in [0, 2^63); drawn at random when omitted and printed in the result (repeat it to retry the same order)')
  .requiredOption('--guidance-milli <n>', 'guidance x 1000, an integer in (1000, 20000]')
  .option('--price-bid <amount>', 'atomic units per million work units; defaults to the profile reference price')
  .option('--max-fee <amount>', 'defaults to the quote\'s requiredMaxFee plus --tx-fee-reserve')
  .option('--tx-fee-reserve <amount>', 'atomic units', '0')
  .option('--expire-blocks <n>', 'order lifetime in blocks from the latest height', '1000')
  .option('--latency-class <c>', 'ECONOMY | STANDARD | FAST | EXPRESS', 'STANDARD')
  .option('--input-bucket <n>', '', '1')
  .option('--output-budget-bucket <n>', 'must be positive; the chain looks the timeout up by W', '1')
  .option('--session <id>', 'session id; required unless --quote-only')
  .option('--seq <n>', 'order_sequence; defaults to the chain\'s next_expected_sequence (or the recorded order\'s, on a retry)')
  .option('--idempotency-key <k>', 'defaults to <session>:<seq> with --seq, else <session>:<sha256(input)>')
  .option('--quote-only', 'print the open specs, the input and the quote; sign and send nothing (needs no key)')
  .description('submit an image/video order: the spec by W from the verified registry, the four-field input, the price from the profile; prints the quote')
  .action((a: OrderSubmitImgvidArgs) => run((cfg, m) => cmdOrderSubmitImgvid(cfg, m, a), a.quoteOnly !== true));
order
  .command('cancel')
  .requiredOption('--session <id>')
  .requiredOption('--seq <n>')
  .description('cancel order (gas)')
  .action((a: { session: string; seq: string }) => run((cfg, m) => cmdOrderCancel(cfg, m, a)));
order
  .command('run-fast')
  .requiredOption('--order-file <f>', 'TaskOrder JSON file')
  .requiredOption('--session <id>')
  .option('--seq <n>')
  .requiredOption('--payload-file <f>', 'plaintext input body file')
  .option('--idempotency-key <k>')
  .option('--shielded-session', 'sign off-chain with encrypted one-time shielded session key from <state-dir>/shield')
  .option('--passphrase-file <path>', 'shield wallet passphrase file (or TRUEOPEN_SHIELD_PASSPHRASE)')
  .description('submit and stream pre-record output immediately via FastInferenceSession (multi-Builder hedged TTFT)')
  .action((a: {
    orderFile: string;
    session: string;
    seq?: string;
    payloadFile: string;
    idempotencyKey?: string;
    shieldedSession?: boolean;
    passphraseFile?: string;
  }) => run((cfg, m) => cmdOrderRunFast(cfg, m, a), a.shieldedSession !== true));

const task = program.command('task');
task.command('status').argument('<session>').argument('<task>').description('task status snapshot').action((s: string, t: string) => run((cfg) => cmdTaskStatus(cfg, s, t), false));
task
  .command('watch')
  .argument('<session>')
  .argument('<task>')
  .option('--from-cursor <c>')
  .description('subscribe to the task event stream')
  .action((s: string, t: string, a: { fromCursor?: string }) => watch(s, t, a.fromCursor));

const output = program.command('output');
output
  .command('get')
  .argument('<session>')
  .argument('<task>')
  .argument('[task-hash]', 'override: the accepted_task_hash (0x + 64 lowercase hex); read from chain by default')
  .argument('[output-hash]', 'override: the InferReceipt.output_hash (0x + 64 lowercase hex); read from chain by default')
  .description('retrieve the output body (GetTaskDataMetadata + ranged FetchTaskData, verified against the on-chain receipt; requires --auto)')
  .action((s: string, t: string, th?: string, oh?: string) => run((cfg, m) => cmdOutputGet(cfg, m, s, t, th, oh)));
output
  .command('get-file')
  .argument('<session>')
  .argument('<task>')
  .option('--out <path>', 'where to write the file; default <task>.png / .mp4 in the current directory')
  .description('retrieve the delivered file of an image/video task (fetchGeneratedFile: SHA-256 against the on-chain receipt; requires --auto)')
  .action((s: string, t: string, a: { out?: string }) => run((cfg, m) => cmdOutputGetFile(cfg, m, s, t, a)));
output
  .command('stream')
  .argument('<session>')
  .argument('<task>')
  .argument('[task-hash]', 'override: the accepted_task_hash (0x + 64 lowercase hex); read from chain by default')
  .argument('[worker-pubkey]', 'override: the winner Worker service key (33-byte compressed, hex); read from chain by default')
  .option('--no-ack', 'do not report local delivery progress')
  .description('stream-subscribe to output (SubscribeOutput, verify per-frame signatures + the MMR root)')
  .action((s: string, t: string, th: string | undefined, wp: string | undefined, a: { ack?: boolean }) =>
    run((cfg, m) => cmdOutputStream(cfg, m, s, t, th, wp, a.ack !== false)),
  );

const challenge = program.command('challenge');
challenge
  .command('prepare')
  .argument('<session>')
  .argument('<task>')
  .argument('<kind>')
  .option('--evidence-file <f>')
  .description('prepare challenge materials')
  .action((s: string, t: string, k: string, a: { evidenceFile?: string }) => run((cfg, m) => cmdChallengePrepare(cfg, m, s, t, k, a.evidenceFile)));

const shield = program.command('shield').description('shielded pool wallet, incremental note scanner & anonymous session relay');
shield
  .command('init')
  .requiredOption('--deposit-address <addr>', 'depositor trueopen1... address bound to anti-transfer lock')
  .option('--passphrase-file <path>', 'passphrase file for scrypt+AES-256-GCM store (or TRUEOPEN_SHIELD_PASSPHRASE)')
  .option('--secret-file <path>', 'optional 32-byte hex spend secret file to import')
  .option('--force', 'overwrite existing encrypted shield wallet')
  .description('initialize encrypted local shield wallet (<state-dir>/shield/wallet.enc.json)')
  .action((a: { depositAddress: string; passphraseFile?: string; secretFile?: string; force?: boolean }) =>
    run((cfg) => cmdShieldInit(cfg, a), false),
  );
shield
  .command('sync')
  .option('--passphrase-file <path>', 'passphrase file (or TRUEOPEN_SHIELD_PASSPHRASE)')
  .option('--page-limit <n>', 'sequential /TrueOpen/shield/v1/notes page size', '200')
  .option(
    '--discover-refund-events',
    'opt in to CometBFT /block_results queries for owned refund heights (warning: querying single heights reveals candidate refund heights to the RPC node)',
  )
  .description('incrementally sync notes & decrypt owned deposit/change/refund memos via 2-Byte View Tag')
  .action((a: { passphraseFile?: string; pageLimit?: string; discoverRefundEvents?: boolean }) =>
    run((cfg) => cmdShieldSync(cfg, a), false),
  );
shield
  .command('status')
  .option('--passphrase-file <path>', 'passphrase file (or TRUEOPEN_SHIELD_PASSPHRASE)')
  .description('display locally tracked shielded notes and spendable balance (0 network queries)')
  .action((a: { passphraseFile?: string }) => run((cfg) => cmdShieldStatus(cfg, a), false));
shield
  .command('prepare-deposit')
  .requiredOption('--amount <atomic>', 'shield denomination in atomic units')
  .option('--passphrase-file <path>', 'passphrase file (or TRUEOPEN_SHIELD_PASSPHRASE)')
  .description('generate note commitment and 72-byte encrypted memo for MsgDepositShield')
  .action((a: { amount: string; passphraseFile?: string }) => run((cfg) => cmdShieldPrepareDeposit(cfg, a), false));
shield
  .command('builders')
  .description('discover active Builders supporting HTTP/2 TLS gRPC ShieldRelayService')
  .action(() => run((cfg) => cmdShieldBuilders(cfg), false));
shield
  .command('create-session')
  .requiredOption('--deposit <atomic>', 'initial session deposit in atomic units')
  .requiredOption('--admin-reserve <atomic>', 'canonical isolated_session_admin_reserve in atomic units')
  .requiredOption('--relay-fee <atomic>', 'relay fee in atomic units')
  .requiredOption('--relayer <addr>', 'relayer account address from GetShieldRelayPolicy')
  .option('--builder <addr>', 'initial dispatching Builder operator address')
  .requiredOption('--wasm <path>', 'path to shield_joinsplit_v2.wasm')
  .requiredOption('--zkey <path>', 'path to audited shield_joinsplit_v2_final.zkey')
  .option('--passphrase-file <path>', 'passphrase file (or TRUEOPEN_SHIELD_PASSPHRASE)')
  .description('prove ShieldJoinSplitV2 CreateShieldedSession, relay anonymously, and save encrypted session key')
  .action((a: {
    deposit: string;
    adminReserve: string;
    relayFee: string;
    relayer: string;
    builder?: string;
    wasm: string;
    zkey: string;
    passphraseFile?: string;
  }) => run((cfg) => cmdShieldCreateSession(cfg, a), false));

/** Streaming command: print events line by line, exit cleanly on SIGINT. */
async function watch(s: string, t: string, fromCursor?: string): Promise<void> {
  const cfg = config();
  try {
    const m = loadMnemonic(program.opts<CliOptions>(), process.env);
    const { stream, dispose } = await cmdTaskWatch(cfg, m, s, t, fromCursor);
    const stop = (): void => {
      void dispose().finally(() => process.exit(0));
    };
    process.on('SIGINT', stop);
    try {
      for await (const ev of stream) console.log(toJsonSafe(ev, 0));
    } finally {
      await dispose();
    }
  } catch (e) {
    printError(e, cfg.json);
    process.exitCode = 1;
  }
}

program.parseAsync(process.argv);
