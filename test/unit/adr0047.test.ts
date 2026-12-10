import { secp256k1 } from '@noble/curves/secp256k1';
import { describe, expect, it } from 'vitest';
import {
  ADR0047_QUANT_SPHERE,
  ADR0047_TRACK,
  DOMAIN_MST_2D_V1,
  IVC_ENV_CLASS_MATCH,
  SUBLEASE_DRAINING_BLOCKS,
  SUBLEASE_ROLLING_EPOCH_SPAN,
  SUBLEASE_ROLLING_WINDOW_SECONDS,
  TrueOpenError,
  assertVoucherMSTConservation,
  buildMST2D,
  buildMediaCasDescriptor,
  buildMultimodalCasOrderInput,
  buildQwenCloneCasOrderInput,
  buildRolling120sSubLeaseCert,
  buildSpeechTranscribeCasOrderInput,
  buildSubLeaseCert,
  encodeVoicePrompt,
  hashSpeechVoicePromptForCas,
  isADR0047QuantSphere,
  isADR0047TrackId,
  parseMediaCasUri,
  parseQwenCloneCasOrderInput,
  proveMST2D,
  secp256k1PublicKey,
  selectMST2DByWorkOffset,
  signSubLeaseCert,
  signSubLeaseCertSync,
  subLeaseCertDigest,
  verifyMST2DProof,
  verifyMST2DWorkSelectionProof,
  verifySecp256k1DigestCompact64,
  verifySubLeaseCert,
} from '../../src/index';

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe('ADR-0047 v4.0 SubLeaseCert, MST2D & Multimodal CAS (Go wire/dispatch parity)', () => {
  it('matches Go wire/dispatch SubLeaseCert FieldFrame digest and compact low-S 64B signature byte-for-byte', async () => {
    const privKey = fromHex('0101010101010101010101010101010101010101010101010101010101010101');
    const pubKey33 = secp256k1PublicKey(privKey);
    expect(toHex(pubKey33)).toBe('031b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f');

    const sessionId = new Uint8Array(32);
    for (let i = 0; i < 32; i++) sessionId[i] = i + 1;

    const certFields = {
      chainId: 'trueopen-devnet-1',
      sessionId,
      nexusOperator: 'trueopen1w9chzut3w9chzut3w9chzut3w9chzut30plamu',
      epochStart: 100n,
      epochEnd: 102n,
      subLeaseSeq: 7n,
      maxCapMicro: 2_500_000n,
    };

    const digest = subLeaseCertDigest(certFields);
    expect(toHex(digest)).toBe('2254164268d3075477850ed391824213925ac1c40fb63bcaccd0679c60ef8b3d');

    const signedSync = signSubLeaseCertSync(certFields, privKey);
    expect(signedSync.sessionSig.length).toBe(64);
    expect(toHex(signedSync.sessionSig)).toBe(
      '86d177c53c427eed7c7eaf8a0faf9613a3012393b1896610bcb26ec4c7d9b0e636340cf2d25b20de95de4cc01fb2c298267fece10479ddefa98021d924e81409',
    );
    expect(verifySubLeaseCert(signedSync, pubKey33)).toBe(true);

    const signedAsync = await signSubLeaseCert(certFields, async (d) => signedSync.sessionSig.slice(0, d.length * 2));
    expect(verifySubLeaseCert(signedAsync, pubKey33)).toBe(true);

    // Rolling 120s (2-epoch) helper
    expect(SUBLEASE_ROLLING_EPOCH_SPAN).toBe(2n);
    expect(SUBLEASE_ROLLING_WINDOW_SECONDS).toBe(120);
    expect(SUBLEASE_DRAINING_BLOCKS).toBe(30n);
    const rolling = buildRolling120sSubLeaseCert({
      chainId: 'trueopen-devnet-1',
      sessionId: toHex(sessionId),
      nexusOperator: certFields.nexusOperator,
      currentEpoch: 100,
      subLeaseSeq: 7,
      maxCapMicro: 2_500_000,
    });
    expect(toHex(subLeaseCertDigest(rolling))).toBe(toHex(digest));

    // Reject >2-epoch span, non-canonical Bech32, uncompressed 65B pubkey, 65B sig, and high-S malleability
    expect(() =>
      buildSubLeaseCert({
        ...certFields,
        epochEnd: 103n,
      }),
    ).toThrow(/rolling cap/);

    expect(() =>
      buildSubLeaseCert({
        ...certFields,
        nexusOperator: certFields.nexusOperator.toUpperCase(),
      }),
    ).toThrow();

    const uncompressed65 = secp256k1.getPublicKey(privKey, false);
    expect(verifySecp256k1DigestCompact64(digest, signedSync.sessionSig, uncompressed65)).toBe(false);

    const sig65 = new Uint8Array(65);
    sig65.set(signedSync.sessionSig, 0);
    expect(verifySecp256k1DigestCompact64(digest, sig65, pubKey33)).toBe(false);

    // High-S malleable signature must be strictly rejected
    const n = secp256k1.CURVE.n;
    const rHex = toHex(signedSync.sessionSig.subarray(0, 32));
    const sVal = BigInt('0x' + toHex(signedSync.sessionSig.subarray(32, 64)));
    const highSHex = (n - sVal).toString(16).padStart(64, '0');
    const highSSig = fromHex(rHex + highSHex);
    expect(verifySecp256k1DigestCompact64(digest, highSSig, pubKey33)).toBe(false);
  });

  it('matches Go wire/dispatch BuildMST2D, SelectMST2DByWorkOffset, and VerifyMST2DWorkSelectionProof fixed vectors byte-for-byte', () => {
    const emptyRoot = buildMST2D([], DOMAIN_MST_2D_V1);
    expect(toHex(emptyRoot.hash)).toBe('7b6a40fa367d401852b92e15d17c891adc9cadef6405e921cbaf9ee0a73c894e');
    expect(emptyRoot.feeMicro).toBe(0n);
    expect(emptyRoot.auditWorkTokens).toBe(0n);

    const makePayload = (tag: number): Uint8Array => {
      const h = new Uint8Array(32);
      for (let i = 0; i < 32; i++) h[i] = (tag + i) & 0xff;
      return h;
    };

    const leaves = [
      { payloadHash: makePayload(0x10), feeMicro: 120_000n, auditWorkTokens: 1_024n },
      { payloadHash: makePayload(0x20), feeMicro: 230_000n, auditWorkTokens: 2_048n },
      { payloadHash: makePayload(0x30), feeMicro: 340_000n, auditWorkTokens: 4_096n },
      { payloadHash: makePayload(0x40), feeMicro: 110_000n, auditWorkTokens: 512n },
      { payloadHash: makePayload(0x50), feeMicro: 200_000n, auditWorkTokens: 3_000n },
    ];

    const root5 = buildMST2D(leaves, DOMAIN_MST_2D_V1);
    expect(root5.feeMicro).toBe(1_000_000n);
    expect(root5.auditWorkTokens).toBe(10_680n);
    expect(toHex(root5.hash)).toBe('840ab8f286d619214f59359621e29a848aceb5975080b99bf29237c5af38e123');

    const sel = selectMST2DByWorkOffset(leaves, 5_000n, DOMAIN_MST_2D_V1);
    expect(sel.index).toBe(2n);
    expect(sel.localWorkOffset).toBe(1_928n);
    expect(sel.proof.length).toBe(3);

    // Verify every proof step matches Go GOLDEN_MST2D_STEP_0..2 verbatim
    expect(toHex(sel.proof[0]!.sibling.hash)).toBe('11d4b18f1de133005228b6134a4f787da6548ddf2eefac9d1a74136cb59fa1b6');
    expect(sel.proof[0]!.sibling.feeMicro).toBe(110_000n);
    expect(sel.proof[0]!.sibling.auditWorkTokens).toBe(512n);
    expect(sel.proof[0]!.isRight).toBe(true);

    expect(toHex(sel.proof[1]!.sibling.hash)).toBe('e6a71092bdadfaaa9a9f101c728b536f9fd98d737f109cee769ad89b3e524ab7');
    expect(sel.proof[1]!.sibling.feeMicro).toBe(350_000n);
    expect(sel.proof[1]!.sibling.auditWorkTokens).toBe(3_072n);
    expect(sel.proof[1]!.isRight).toBe(false);

    expect(toHex(sel.proof[2]!.sibling.hash)).toBe('5625b174698eb014e3e4656bb9ad5f869ceca32d1955116e01435a72e652c715');
    expect(sel.proof[2]!.sibling.feeMicro).toBe(200_000n);
    expect(sel.proof[2]!.sibling.auditWorkTokens).toBe(3_000n);
    expect(sel.proof[2]!.isRight).toBe(true);

    const verified = verifyMST2DWorkSelectionProof({
      root: root5,
      leaf: sel.leaf,
      index: sel.index,
      count: leaves.length,
      targetWorkOffset: 5_000n,
      proof: sel.proof,
      domain: DOMAIN_MST_2D_V1,
    });
    expect(verified).toEqual({ valid: true, localWorkOffset: 1_928n });

    // Wrong targetWorkOffset outside leaf 2's [3072, 7168) window must fail
    expect(
      verifyMST2DWorkSelectionProof({
        root: root5,
        leaf: sel.leaf,
        index: sel.index,
        count: leaves.length,
        targetWorkOffset: 3_071n,
        proof: sel.proof,
      }).valid,
    ).toBe(false);
    expect(
      verifyMST2DWorkSelectionProof({
        root: root5,
        leaf: sel.leaf,
        index: sel.index,
        count: leaves.length,
        targetWorkOffset: 7_168n,
        proof: sel.proof,
      }).valid,
    ).toBe(false);

    // Odd-promoted leaf 4 proof has only 1 sibling (left subtree of leaves 0..3)
    const proof4 = proveMST2D(leaves, 4);
    expect(proof4.length).toBe(1);
    expect(
      verifyMST2DProof({
        root: root5,
        leaf: leaves[4]!,
        index: 4,
        count: 5,
        proof: proof4,
      }),
    ).toEqual({ valid: true, workBefore: 7_680n });

    // Overflow & voucher 1:1 conservation checks
    expect(() =>
      buildMST2D([
        { payloadHash: makePayload(1), feeMicro: 0xffff_ffff_ffff_ffffn, auditWorkTokens: 1n },
        { payloadHash: makePayload(2), feeMicro: 1n, auditWorkTokens: 1n },
      ]),
    ).toThrow(/overflow/);

    assertVoucherMSTConservation(250_000n, 1_250_000n, root5.feeMicro);
    expect(() => assertVoucherMSTConservation(250_000n, 1_250_001n, root5.feeMicro)).toThrow(/does not match/);
  });

  it('enforces Media CAS references, voice_prompt_sha256 for Qwen3-TTS clone orders, and ADR-0047 track types', () => {
    // Track & quantization sphere support
    expect(isADR0047TrackId(ADR0047_TRACK.SLP9_VL)).toBe(true);
    expect(isADR0047TrackId(ADR0047_TRACK.SLP9_ENC)).toBe(true);
    expect(isADR0047TrackId(ADR0047_TRACK.IVC4)).toBe(true);
    expect(isADR0047TrackId(ADR0047_TRACK.SPEECH_TRANSCRIBE_V1)).toBe(true);
    expect(isADR0047QuantSphere(ADR0047_QUANT_SPHERE.W8A8_E4M3_G128)).toBe(true);
    expect(IVC_ENV_CLASS_MATCH).toBe('IVC_ENV_CLASS_MATCH');

    // Hash voice prompt off-chain into Media CAS (`cas/voice/<sha256>`)
    const vp = encodeVoicePrompt({
      mode: 'xvec',
      spkEmb: [0.25, -0.5, 0.125, 0.75],
    });
    const hashedVp = hashSpeechVoicePromptForCas(vp);
    expect(hashedVp.voicePromptSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(hashedVp.cas.uri).toBe(`cas/voice/${hashedVp.voicePromptSha256}`);
    expect(parseMediaCasUri(hashedVp.cas.uri).sha256Hex).toBe(hashedVp.voicePromptSha256);

    // Valid Qwen3-TTS clone order input using 32-byte hex voice_prompt_sha256 + CAS descriptor
    const built = buildQwenCloneCasOrderInput({
      text: 'Hello TrueOpen 3000-GPU network.',
      language: 'English',
      voicePromptSha256: hashedVp.voicePromptSha256,
      voicePromptCas: hashedVp.cas,
      seed: 42n,
    });
    expect(built.json).not.toContain('spk_emb');
    expect(built.json).not.toContain('ref_codes');
    expect(built.json).toContain(`"voice_prompt_sha256":"${hashedVp.voicePromptSha256}"`);
    expect(built.json).toContain(`"voice_prompt_cas":"cas/voice/${hashedVp.voicePromptSha256}"`);

    const roundTripped = parseQwenCloneCasOrderInput(built.payload);
    expect(roundTripped.voicePromptSha256).toBe(hashedVp.voicePromptSha256);
    expect(roundTripped.voicePromptCas.uri).toBe(hashedVp.cas.uri);
    expect(roundTripped.seed).toBe(42n);

    // Strictly forbid inline plaintext voice_prompt / spk_emb / ref_codes!
    for (const badField of [
      { voicePrompt: vp },
      { voice_prompt: vp },
      { spkEmb: vp.spkEmb },
      { spk_emb: vp.spkEmb },
      { refCodes: 'AAAA' },
      { ref_codes: 'AAAA' },
    ]) {
      expect(() =>
        buildQwenCloneCasOrderInput({
          text: 'Forbidden inline clone prompt',
          language: 'English',
          voicePromptSha256: hashedVp.voicePromptSha256,
          seed: 1n,
          ...badField,
        }),
      ).toThrowError(TrueOpenError);

      try {
        buildQwenCloneCasOrderInput({
          text: 'Forbidden inline clone prompt',
          language: 'English',
          voicePromptSha256: hashedVp.voicePromptSha256,
          seed: 1n,
          ...badField,
        });
      } catch (err) {
        expect((err as TrueOpenError).code).toBe('SDK_LOCAL_INLINE_VOICE_PROMPT_FORBIDDEN');
      }
    }

    expect(() =>
      parseQwenCloneCasOrderInput(
        JSON.stringify({
          text: 'Inline attack',
          language: 'English',
          seed: '1',
          voice_prompt: { mode: 'xvec', spk_emb: vp.spkEmb },
        }),
      ),
    ).toThrow(/forbids inline plaintext/);

    // SPEECH_TRANSCRIBE_V1 CAS order input & slp9-vl / ivc4 multimodal CAS order inputs
    const audioDesc = buildMediaCasDescriptor({
      kind: 'audio-in',
      bytes: new TextEncoder().encode('RIFF....WAVEfmt '),
      mediaType: 'audio/wav',
    });
    const asrOrder = buildSpeechTranscribeCasOrderInput({
      audioCas: audioDesc,
      language: 'Chinese',
    });
    expect(asrOrder.input.track).toBe('SPEECH_TRANSCRIBE_V1');
    expect(asrOrder.json).toContain(`"audio_cas":"cas/audio-in/${audioDesc.sha256Hex}"`);

    const imgDesc = buildMediaCasDescriptor({
      kind: 'image',
      bytes: new Uint8Array([0x89, 0x50, 0x4e, 0x47]),
      mediaType: 'image/png',
    });
    const vlmOrder = buildMultimodalCasOrderInput({
      track: ADR0047_TRACK.SLP9_VL,
      quantSphere: ADR0047_QUANT_SPHERE.W8A8_E4M3_G128,
      prompt: 'Describe this diagram concisely.',
      mediaRefs: [imgDesc],
      seed: 7n,
    });
    expect(vlmOrder.input.track).toBe('slp9-vl');
    expect(vlmOrder.input.quantSphere).toBe('W8A8_E4M3_G128');
    expect(vlmOrder.json).toContain(`"media_cas_refs":["cas/image/${imgDesc.sha256Hex}"]`);
  });
});
