// Image/video order example: price a spec, place the order, wait for the receipt, fetch the file.
//
// The profile's manifest and step checker registry are read and verified (prepareImgvidOrder),
// the spec is picked by its work units W, the four-field input is built with a random seed, and
// the price is the profile's reference price. After the receipt is accepted on chain, the
// delivered PNG / MP4 is fetched from the Builders and checked by SHA-256 (fetchGeneratedFile).
//
// Run:
//   TRUEOPEN_REST_URL=... TRUEOPEN_RPC_URL=... TRUEOPEN_CHAIN_ID=trueopen-localnet-1 TRUEOPEN_MNEMONIC="..." \
//   TRUEOPEN_MODEL_ID=<0x + 64-hex model id of an image/video profile> TRUEOPEN_WORK_UNITS=260 \
//   TRUEOPEN_PROMPT="a red fox in snow, watercolor" \
//   TRUEOPEN_SESSION_ID=<session id> \      # or TRUEOPEN_INITIAL_BUILDER + TRUEOPEN_INITIAL_DEPOSIT to create one
//   node examples/imgvid-order.mjs
//
// TRUEOPEN_QUOTE_ONLY=1 prints the open specs and the quote and sends nothing.
// TRUEOPEN_ALLOW_PRIVATE_MANIFEST_HOSTS=1 lets the manifest download reach non-public addresses
// (a proxy with fake-IP DNS); the bytes are still hash-checked.
import { writeFileSync } from 'node:fs';
import { DEADLINE_LATENCY_CLASS } from '../dist/index.js';
import { setup, env, poll, show } from './_shared.mjs';

const quoteOnly = process.env.TRUEOPEN_QUOTE_ONLY === '1';
const needsSession = process.env.TRUEOPEN_SESSION_ID === undefined || process.env.TRUEOPEN_SESSION_ID === '';
const { id, hub, client, clientFor, disconnect } = await setup({ write: needsSession && !quoteOnly });

try {
  const modelId = env('TRUEOPEN_MODEL_ID');
  const profileVersion = BigInt(env('TRUEOPEN_PROFILE_VERSION', '1'));
  const registration = await client.imgvidRegistration(modelId, profileVersion);
  show('open specs (registry entry ' + registration.registered.name + ')', registration.openSpecs);

  const parts = await client.prepareImgvidOrder({
    modelId,
    profileVersion,
    workUnits: BigInt(env('TRUEOPEN_WORK_UNITS')),
    prompt: env('TRUEOPEN_PROMPT'),
    negativePrompt: process.env.TRUEOPEN_NEGATIVE_PROMPT ?? '',
    guidanceMilli: Number(env('TRUEOPEN_GUIDANCE_MILLI', '4500')),
    ...(process.env.TRUEOPEN_SEED ? { seed: BigInt(process.env.TRUEOPEN_SEED) } : {}),
  });
  // The quote is what the user signs for: inference charge + Verifier share, the fee rule 3
  // maxima, the smallest admissible max_fee, and the inference timeout the chain gives the order.
  show('quote (per million work units)', { taskType: parts.taskType, spec: parts.spec, seed: parts.input.seed, ...parts.quote });
  if (quoteOnly) process.exit(0);

  const sessionId = needsSession
    ? (await client.createSession({ label: 'example-imgvid', initialBuilder: env('TRUEOPEN_INITIAL_BUILDER'), initialDeposit: env('TRUEOPEN_INITIAL_DEPOSIT') })).sessionId
    : env('TRUEOPEN_SESSION_ID');
  const orderSequence = await client.nextOrderSequence(sessionId);
  const height = await hub.getLatestHeight();
  const res = await client.openTask({
    sessionId,
    orderSequence,
    // Keep this key (the seed is in the input) to retry the same order after a lost response.
    idempotencyKey: `${sessionId}:${orderSequence}`,
    inputMediaType: parts.inputMediaType,
    order: {
      modelId,
      profileVersion: Number(profileVersion),
      taskType: parts.taskType,
      payload: parts.payload,
      inputBucket: 1,
      outputBudgetBucket: 1,
      generationParams: parts.generationParams, // max_output_tokens = W
      amounts: {
        priceBid: { atomicUnits: parts.quote.priceBid.toString() },
        maxFee: { atomicUnits: parts.quote.requiredMaxFee.toString() },
        assignmentPriorityFee: { atomicUnits: '0' },
        txFeeReserve: { atomicUnits: '0' },
      },
      earliestSubmitHeight: height,
      orderExpireHeight: height + 1000n,
      latencyClass: DEADLINE_LATENCY_CLASS.STANDARD,
    },
  });
  show('openTask', { user: id.address, sessionId, orderSequence, taskId: res.taskId, accepted: res.accepted, builders: res.builders.map((b) => ({ address: b.address, accepted: b.ack?.accepted ?? false })) });

  // The Builder releases the file only after the chain accepted the receipt.
  const anchors = await poll(() => client.resolveOutputTrustAnchors(res.taskId), { label: 'waiting for the receipt', attempts: 240, intervalMs: 5000 });
  show('receipt', { outputHash: anchors.outputHash, sizeBytes: anchors.receipt?.outputSizeBytes, workUnits: anchors.receipt?.generatedTokenCount, winner: anchors.winnerWorker });

  const failures = [];
  for (const b of res.builders) {
    try {
      const file = await clientFor(b.serviceEndpoint, b.tlsPubkeyHash ?? '').fetchGeneratedFile({ sessionId, taskId: res.taskId, anchors, taskType: parts.taskType, builderAddress: b.address });
      const out = `${res.taskId.slice(2, 18)}.${file.mediaType === 'video/mp4' ? 'mp4' : 'png'}`;
      writeFileSync(out, file.bytes);
      show('delivered file (SHA-256 checked against the receipt)', { builder: b.address, mediaType: file.mediaType, sizeBytes: file.sizeBytes, sha256: file.outputHash, workUnits: file.workUnits, savedTo: out });
      process.exit(0);
    } catch (e) {
      failures.push(`${b.address}: ${e?.code ?? ''} ${e?.message ?? String(e)}`);
    }
  }
  console.log('\nno Builder returned the file:\n  ' + failures.join('\n  '));
  process.exitCode = 1;
} catch (e) {
  console.log('\nimgvid order failed:', e?.code ?? '', '|', e?.message ?? String(e));
  process.exitCode = 1;
} finally {
  disconnect();
}
