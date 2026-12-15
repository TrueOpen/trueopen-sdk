import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1';
import { describe, expect, it } from 'vitest';
import { sha256 } from '../../src/codec/hash';
import {
  ADR0047_QUANT_SPHERE,
  ADR0047_TRACK,
  CAS_AUTH_HEADERS,
  CAS_PARTICIPANT_ROLE,
  DOMAIN_CAS_PARTICIPANT_AUTH_V1,
  DOMAIN_MST_2D_V1,
  IVC_ENV_CLASS_MATCH,
  ManifestSource,
  RUNTIME_CLASS_DIFFUSION,
  RUNTIME_CLASS_IVC4,
  RUNTIME_CLASS_SPEECH_TRANSCRIBE,
  SUBLEASE_DRAINING_BLOCKS,
  SUBLEASE_ROLLING_EPOCH_SPAN,
  SUBLEASE_ROLLING_WINDOW_SECONDS,
  TASK_TYPE,
  TASK_TYPE_SPEECH_TRANSCRIPTION,
  TVP1_ALG,
  TVP1_ALG_AES_256_GCM,
  TVP1_ALG_CHACHA20_POLY1305,
  TVP1_ENVELOPE_MAGIC,
  TrueOpenClient,
  TrueOpenError,
  WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES,
  assertVoucherMSTConservation,
  authorizeOnChainCasParticipant,
  buildCasParticipantAuthHeaders,
  buildCasParticipantAuthHeadersSync,
  buildMST2D,
  buildMediaCasDescriptor,
  buildMultimodalCasOrderInput,
  buildQwenCloneCasOrderInput,
  buildRolling120sSubLeaseCert,
  buildSpeechTranscribeCasOrderInput,
  buildSubLeaseCert,
  canonicalJsonBytes,
  canonicalTVP1AAD,
  casParticipantAuthDigest,
  chainProjectionHash,
  checkImgvidRequest,
  diffusionModelManifestHash,
  encodeVoicePrompt,
  hash32Text,
  hashSpeechVoicePromptForCas,
  imgvidModelId,
  imgvidOrderInputJson,
  imgvidRegistryFromJson,
  isADR0047QuantSphere,
  isADR0047TrackId,
  isDiffusionLikeRuntimeClass,
  isDiffusionManifest,
  openTVP1Envelope,
  parseDiffusionManifest,
  parseDiffusionModelManifestV1,
  parseImgvidOrderInput,
  parseMediaCasUri,
  parseQwenCloneCasOrderInput,
  parseSpeechTranscribeCasOrderInput,
  parseStrictJson,
  projectionFromManifest,
  proveMST2D,
  registrationDigest,
  sealTVP1Envelope,
  secp256k1PublicKey,
  selectMST2DByWorkOffset,
  signSubLeaseCert,
  signSubLeaseCertSync,
  subLeaseCertDigest,
  verifyCasParticipantAuth,
  verifyMST2DProof,
  verifyMST2DWorkSelectionProof,
  verifyManifestBytes,
  verifySecp256k1DigestCompact64,
  verifySubLeaseCert,
} from '../../src/index';
import type { ProfileManifestState } from '../../src/index';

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

    // [W-2] Positive fee with zero audit work MUST be rejected across build/prove/select/verify
    expect(() =>
      buildMST2D([
        { payloadHash: makePayload(1), feeMicro: 100n, auditWorkTokens: 256n },
        { payloadHash: makePayload(2), feeMicro: 500_000n, auditWorkTokens: 0n },
      ]),
    ).toThrow(/zero audit work/);
    expect(
      verifyMST2DProof({
        root: root5,
        leaf: { payloadHash: makePayload(2), feeMicro: 500_000n, auditWorkTokens: 0n },
        index: 0,
        count: 5,
        proof: [],
      }).valid,
    ).toBe(false);
  });

  it('[P0-SDK-01] & [P0-SDK-02] enforces exact 4-key qwen-clone and SPEECH_TRANSCRIBE_V1 order inputs without voice_prompt_cas / audio_cas / track / auto', () => {
    expect(TASK_TYPE_SPEECH_TRANSCRIPTION).toBe(10);
    expect(TASK_TYPE.SPEECH_TRANSCRIPTION).toBe(10);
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

    // [P0-SDK-01] Qwen3-TTS clone order input MUST have ONLY the 4 exact keys:
    // {"language", "seed", "text", "voice_prompt_sha256"} and NEVER "voice_prompt_cas"!
    const built = buildQwenCloneCasOrderInput({
      text: 'Hello TrueOpen 3000-GPU network.',
      language: 'English',
      voicePromptSha256: hashedVp.voicePromptSha256,
      voicePromptCas: hashedVp.cas,
      seed: 42n,
    });
    expect(built.json).not.toContain('spk_emb');
    expect(built.json).not.toContain('ref_codes');
    expect(built.json).not.toContain('voice_prompt_cas');
    expect(Object.keys(JSON.parse(built.json) as Record<string, unknown>).sort()).toEqual([
      'language',
      'seed',
      'text',
      'voice_prompt_sha256',
    ]);
    expect(Object.keys(built.input).sort()).toEqual(['language', 'seed', 'text', 'voicePromptSha256']);
    expect(built.cas?.uri).toBe(`cas/voice/${hashedVp.voicePromptSha256}`);

    const roundTripped = parseQwenCloneCasOrderInput(built.payload);
    expect(roundTripped).toEqual({
      text: 'Hello TrueOpen 3000-GPU network.',
      language: 'English',
      voicePromptSha256: hashedVp.voicePromptSha256,
      seed: 42n,
    });

    // parseQwenCloneCasOrderInput MUST reject any payload carrying "voice_prompt_cas"!
    expect(() =>
      parseQwenCloneCasOrderInput(
        JSON.stringify({
          text: 'Hello',
          language: 'English',
          seed: '42',
          voice_prompt_sha256: hashedVp.voicePromptSha256,
          voice_prompt_cas: hashedVp.cas.uri,
        }),
      ),
    ).toThrow(/unknown key "voice_prompt_cas"/);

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

    // [P0-SDK-02] SPEECH_TRANSCRIBE_V1 order input MUST have ONLY the 4 exact keys:
    // {"audio_sha256", "language", "task", "temperature_milli": 0}, NEVER "audio_cas", "track", or language "auto"!
    const audioDesc = buildMediaCasDescriptor({
      kind: 'audio-in',
      bytes: new TextEncoder().encode('RIFF....WAVEfmt '),
      mediaType: 'audio/wav',
    });
    const asrOrder = buildSpeechTranscribeCasOrderInput({
      audioCas: audioDesc,
      task: 'transcribe',
      language: 'zh',
    });
    expect(asrOrder.json).not.toContain('audio_cas');
    expect(asrOrder.json).not.toContain('track');
    expect(JSON.parse(asrOrder.json)).toEqual({
      audio_sha256: audioDesc.sha256Hex,
      language: 'zh',
      task: 'transcribe',
      temperature_milli: 0,
    });
    expect(parseSpeechTranscribeCasOrderInput(asrOrder.payload)).toEqual({
      audioSha256: audioDesc.sha256Hex,
      task: 'transcribe',
      language: 'zh',
      temperatureMilli: 0,
    });

    const translateOrder = buildSpeechTranscribeCasOrderInput({
      audioSha256: audioDesc.sha256Hex,
      task: 'translate',
      language: 'en',
      temperatureMilli: 0,
    });
    expect(JSON.parse(translateOrder.json)).toEqual({
      audio_sha256: audioDesc.sha256Hex,
      language: 'en',
      task: 'translate',
      temperature_milli: 0,
    });

    // Reject language: "auto" / "AUTO", "audio_cas", "track", and non-zero temperature_milli!
    expect(() =>
      buildSpeechTranscribeCasOrderInput({
        audioSha256: audioDesc.sha256Hex,
        language: 'auto',
      }),
    ).toThrow(/forbids language "auto"/);
    expect(() =>
      buildSpeechTranscribeCasOrderInput({
        audioSha256: audioDesc.sha256Hex,
        language: 'AUTO',
      }),
    ).toThrow(/forbids language "auto"/);
    expect(() =>
      parseSpeechTranscribeCasOrderInput(
        JSON.stringify({
          audio_sha256: audioDesc.sha256Hex,
          task: 'transcribe',
          language: 'auto',
          temperature_milli: 0,
        }),
      ),
    ).toThrow(/forbids language "auto"/);
    expect(() =>
      parseSpeechTranscribeCasOrderInput(
        JSON.stringify({
          audio_sha256: audioDesc.sha256Hex,
          audio_cas: audioDesc.uri,
          task: 'transcribe',
          language: 'en',
          temperature_milli: 0,
        }),
      ),
    ).toThrow(/unknown key "audio_cas"/);
    expect(() =>
      parseSpeechTranscribeCasOrderInput(
        JSON.stringify({
          audio_sha256: audioDesc.sha256Hex,
          track: 'SPEECH_TRANSCRIBE_V1',
          task: 'transcribe',
          language: 'en',
          temperature_milli: 0,
        }),
      ),
    ).toThrow(/unknown key "track"/);
    expect(() =>
      parseSpeechTranscribeCasOrderInput(
        JSON.stringify({
          audio_sha256: audioDesc.sha256Hex,
          task: 'transcribe',
          language: 'en',
          temperature_milli: 200,
        }),
      ),
    ).toThrow(/temperature_milli/);

    // slp9-vl / ivc4 multimodal CAS order inputs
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

  it('matches Go wire/dispatch TVP1 private MediaCAS envelope and TRUEOPEN_CAS_AUTH_V1 digest/signature byte-for-byte', async () => {
    expect(TVP1_ENVELOPE_MAGIC).toBe('TVP1');
    expect(TVP1_ALG.CHACHA20_POLY1305).toBe(1);
    expect(TVP1_ALG.AES_256_GCM).toBe(2);
    expect(DOMAIN_CAS_PARTICIPANT_AUTH_V1).toBe('TRUEOPEN_CAS_AUTH_V1');

    const privKey = fromHex('0202020202020202020202020202020202020202020202020202020202020202');
    const plain = new TextEncoder().encode('trueopen-private-voice-prompt-v1');
    const taskId = new Uint8Array(32);
    for (let i = 0; i < 32; i++) taskId[i] = 0xa0 + i;
    const unixSec = 1_765_350_000n;

    const plainShaHex = 'e6394534afaae29882ccc617543772d251abb7ab95560075e7674055f64807de';
    const aad = canonicalTVP1AAD('voice', plainShaHex);
    expect(new TextDecoder().decode(aad)).toBe(`TRUEOPEN_CAS_V1:voice:${plainShaHex}`);

    // Exact byte-for-byte parity with Go wire/dispatch CASParticipantAuthDigest & SignCASParticipantAuth!
    const digest = casParticipantAuthDigest({
      kind: 'voice',
      objectPlainSha256: plainShaHex,
      taskId,
      role: CAS_PARTICIPANT_ROLE.WINNER_WORKER,
      unixSec,
    });
    expect(toHex(digest)).toBe('c100710e99fea5a9aebbdd3399531816f1727efa831ff30839e332dac86e38c7');

    const authSync = buildCasParticipantAuthHeadersSync(
      {
        kind: 'voice',
        objectPlainSha256: plainShaHex,
        taskId,
        role: CAS_PARTICIPANT_ROLE.WINNER_WORKER,
        unixSec,
      },
      privKey,
    );
    expect(authSync.headers[CAS_AUTH_HEADERS.PUBKEY]).toBe(
      '024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766',
    );
    expect(authSync.headers[CAS_AUTH_HEADERS.SIGNATURE]).toBe(
      '51158acdd753ed4607079e7f6f5b7f9367cbcbc3e5591b2594f4de0468a76cbe38d7c6d14b67b7f21db39e8391e9acc44dd9a612b980d0ad9ad17ff63392cfae',
    );
    expect(authSync.headers[CAS_AUTH_HEADERS.ROLE]).toBe('winner_worker');
    expect(authSync.headers[CAS_AUTH_HEADERS.TIMESTAMP]).toBe('1765350000');
    expect(authSync.headers[CAS_AUTH_HEADERS.TASK_ID]).toBe(toHex(taskId));

    expect(
      verifyCasParticipantAuth({
        pubKeyCompressed: authSync.headers[CAS_AUTH_HEADERS.PUBKEY],
        kind: 'voice',
        objectPlainSha256: plainShaHex,
        taskId,
        role: authSync.headers[CAS_AUTH_HEADERS.ROLE],
        unixSec,
        signature: authSync.headers[CAS_AUTH_HEADERS.SIGNATURE],
      }),
    ).toBe(true);

    // Reject unknown role
    expect(
      verifyCasParticipantAuth({
        pubKeyCompressed: authSync.headers[CAS_AUTH_HEADERS.PUBKEY],
        kind: 'voice',
        objectPlainSha256: plainShaHex,
        taskId,
        role: 'attacker_role',
        unixSec,
        signature: authSync.headers[CAS_AUTH_HEADERS.SIGNATURE],
      }),
    ).toBe(false);

    const authAsync = await buildCasParticipantAuthHeaders(
      {
        kind: 'voice',
        objectPlainSha256: plainShaHex,
        taskId,
        role: CAS_PARTICIPANT_ROLE.PANEL_VERIFIER,
        unixSec,
      },
      {
        pubKeyCompressed: authSync.pubKeyCompressed,
        signer: async (d) => secp256k1.sign(d, privKey, { lowS: true }).toCompactRawBytes(),
      },
    );
    expect(
      verifyCasParticipantAuth({
        pubKeyCompressed: authAsync.pubKeyCompressed,
        kind: 'voice',
        objectPlainSha256: plainShaHex,
        taskId,
        role: CAS_PARTICIPANT_ROLE.PANEL_VERIFIER,
        unixSec,
        signature: authAsync.signature,
      }),
    ).toBe(true);

    // TVP1 round-trip & tamper rejection for both alg=1 (ChaCha20-Poly1305) and alg=2 (AES-256-GCM)
    const key = new Uint8Array(32);
    for (let i = 0; i < 32; i++) key[i] = 0x31 + i;

    for (const alg of [TVP1_ALG_CHACHA20_POLY1305, TVP1_ALG_AES_256_GCM] as const) {
      const sealed = sealTVP1Envelope({
        alg,
        key,
        kind: 'voice',
        plaintext: plain,
      });
      expect(sealed.plainSha256Hex).toBe(plainShaHex);
      expect(new TextDecoder().decode(sealed.envelope.subarray(0, 4))).toBe('TVP1');
      expect(sealed.envelope[4]).toBe(alg);
      expect(sealed.envelope.length).toBe(4 + 1 + 12 + plain.length + 16);

      const opened = openTVP1Envelope({
        key,
        kind: 'voice',
        expectedPlainSha256: plainShaHex,
        envelope: sealed.envelope,
      });
      expect(toHex(opened)).toBe(toHex(plain));

      // Wrong CAS kind changes AAD -> AEAD authentication failure
      expect(() =>
        openTVP1Envelope({
          key,
          kind: 'audio-in',
          expectedPlainSha256: plainShaHex,
          envelope: sealed.envelope,
        }),
      ).toThrow(/authentication failed/);

      // Tampered tag byte -> AEAD authentication failure
      const tampered = new Uint8Array(sealed.envelope);
      tampered[tampered.length - 1]! ^= 0xff;
      expect(() =>
        openTVP1Envelope({
          key,
          kind: 'voice',
          expectedPlainSha256: plainShaHex,
          envelope: tampered,
        }),
      ).toThrow(/authentication failed/);
    }
  });

  it('supports ivc4 distilled video top-level guidance_milli_min = 1000 (guidance_scale = 1.0) while preserving legacy ivc1/2/3 (1000, 20000]', async () => {
    const envClassId = 'ab'.repeat(32);
    const fastwanEntry = {
      repo: 'Wan-AI/Wan2.2-FastWan-Diffusers',
      revision: '20261210a0b1c2d3e4f50123456789abcdef0124',
      pipeline: 'WanPipeline',
      denoiser: 'transformer',
      dtype: 'bf16',
      cfg_rule: 'none',
      calls_per_step: 1,
      leaf_dtype: 'bf16',
      kind: 'video',
      profile: 'ivc4',
      b_lat: 2,
      w_warmup: 2,
      min_psnr_db: 36,
      fps: 24,
      crf: 18,
      guidance_milli_min: 1000,
      guidance_milli_max: 20000,
      specs: [
        { width: 832, height: 480, frames: 121, steps: 4, batch_cap: 1, work_units: 2200 },
        { width: 1280, height: 720, frames: 121, steps: 4, batch_cap: 1, work_units: 5800 },
      ],
    };
    const legacyEntry = {
      kind: 'video',
      calls_per_step: 2,
      specs: [{ width: 832, height: 480, frames: 81, steps: 20, batch_cap: 1, work_units: 5000 }],
    };
    const fastwanModelId = imgvidModelId(envClassId, fastwanEntry);
    const legacyModelId = imgvidModelId(envClassId, legacyEntry);

    const registryRaw = {
      format: 'ivc-registry-1',
      env_class_id: envClassId,
      model_ids: {
        'wan2.2-fastwan': fastwanModelId,
        'legacy-wan': legacyModelId,
      },
      models: {
        'wan2.2-fastwan': fastwanEntry,
        'legacy-wan': legacyEntry,
      },
    };

    const reg = imgvidRegistryFromJson(registryRaw);
    const fastwan = reg.models['wan2.2-fastwan']!;
    expect(fastwan.profile).toBe('ivc4');
    expect(fastwan.cfgRule).toBe('none');
    expect(fastwan.guidanceMilliMin).toBe(1000);
    expect(fastwan.guidanceMilliMax).toBe(20000);
    expect(fastwan.orderInput).toBeUndefined();

    // Legacy ivc1/2/3 entry keeps undefined top-level guidance bounds and rejects guidance = 1.0
    const legacy = reg.models['legacy-wan']!;
    expect(legacy.guidanceMilliMin).toBeUndefined();
    expect(
      checkImgvidRequest(reg, {
        requestId: 'req-legacy',
        model: 'legacy-wan',
        prompt: 'ocean waves',
        negativePrompt: '',
        seed: 7n,
        steps: 20,
        width: 832,
        height: 480,
        frames: 81,
        guidance: 1.0,
      }),
    ).toEqual(['guidance must be in (1, 20]: at <= 1 the pipeline drops CFG and the call layout changes']);

    // ivc4 accepts guidance = 1.0 and rejects < 1.0 or > 20.0
    expect(
      checkImgvidRequest(reg, {
        requestId: 'req-ivc4',
        model: 'wan2.2-fastwan',
        prompt: 'cyberpunk neon street',
        negativePrompt: '',
        seed: 42n,
        steps: 4,
        width: 832,
        height: 480,
        frames: 121,
        guidance: 1.0,
      }),
    ).toEqual([]);
    expect(
      checkImgvidRequest(reg, {
        requestId: 'req-ivc4-low',
        model: 'wan2.2-fastwan',
        prompt: 'cyberpunk neon street',
        negativePrompt: '',
        seed: 42n,
        steps: 4,
        width: 832,
        height: 480,
        frames: 121,
        guidance: 0.9,
      }),
    ).toEqual(['guidance must be in [1, 20]']);

    // imgvidOrderInputJson & parseImgvidOrderInput preserve 1001..20000 without 2nd arg, and accept 1000 with ivc4 model or bounds
    const input1000 = { prompt: 'cyberpunk neon street', negativePrompt: '', seed: 42n, guidanceMilli: 1000 };
    expect(() => imgvidOrderInputJson(input1000)).toThrow(expect.objectContaining({ code: 'SDK_LOCAL_IMGVID_INPUT_INVALID' }));
    const json4Key = imgvidOrderInputJson(input1000, fastwan);
    expect(json4Key).toBe('{"guidance_milli":1000,"negative_prompt":"","prompt":"cyberpunk neon street","seed":"42"}');
    expect(imgvidOrderInputJson(input1000, { guidanceMilliMin: 1000 })).toBe(json4Key);

    const encoded4Key = new TextEncoder().encode(json4Key);
    expect(parseImgvidOrderInput(encoded4Key)).toEqual({ ok: false, reason: 'guidance_range' });
    expect(parseImgvidOrderInput(encoded4Key, fastwan)).toEqual({ ok: true, input: input1000 });
    expect(parseImgvidOrderInput(encoded4Key, { guidanceMilliMin: 1000, guidanceMilliMax: 20000 })).toEqual({
      ok: true,
      input: input1000,
    });

    // End-to-end prepareImgvidOrder on runtime_class = "ivc4" profile (both explicit guidanceMilli: 1000 and omitted default)
    const P = JSON.parse(readFileSync('third_party/wire/testdata/v1/hub/model_profile_diffusion_v1.json', 'utf8'));
    const registryBytes = new TextEncoder().encode(JSON.stringify(registryRaw));
    const registrySha = hash32Text(sha256(registryBytes));
    const ivc4ManifestObj = JSON.parse(JSON.stringify(P.manifest));
    ivc4ManifestObj.runtime_requirements.runtime_class = 'ivc4';
    ivc4ManifestObj.profile_spec.task_types = ['VIDEO_GENERATION'];
    ivc4ManifestObj.ivc_registry = {
      registry_uri: 'https://registry.example/ivc4-registry.json',
      registry_sha256: registrySha,
      entry: 'wan2.2-fastwan',
      model_id: `0x${fastwanModelId}`,
      env_class_id: envClassId,
    };
    ivc4ManifestObj.verification_profile.evidence_schema.required_infer_evidence[0].registration_hash = `0x${fastwanModelId}`;
    const ivc4ManifestBytes = canonicalJsonBytes(parseStrictJson(new TextEncoder().encode(JSON.stringify(ivc4ManifestObj))));
    const ivc4ManifestHash = hash32Text(diffusionModelManifestHash(ivc4ManifestBytes));

    const ivc4State: ProfileManifestState = {
      modelId: P.projection.model_id,
      profileVersion: 1n,
      manifestHash: ivc4ManifestHash,
      manifestUri: 'https://registry.example/ivc4-manifest.json',
      previousProfileVersion: 0n,
      tokenizerHash: P.projection.tokenizer_hash,
      schemaHash: P.projection.schema_hash,
      runtimeClass: 'ivc4',
      requiredTopK: 0n,
      taskTypes: ['VIDEO_GENERATION'],
      generationType: P.projection.generation_type,
      resourceTier: BigInt(P.projection.resource_tier),
      minStake: BigInt(P.projection.min_stake.amount),
      challengeOpenWindowBlocks: BigInt(P.projection.challenge_open_window_blocks),
      pricing: {
        initialOutputPrice: BigInt(P.projection.pricing_profile.initial_output_price),
        minOrderValue: BigInt(P.projection.pricing_profile.min_order_value),
        verifyRatioBps: BigInt(P.projection.pricing_profile.verify_ratio_bps),
      },
      registrationDigest: '',
      proposerAddress: P.proposer_address,
      registrationHash: `0x${fastwanModelId}`,
    };
    const manifestSource = new ManifestSource({
      reader: { getProfileManifestState: async () => ivc4State },
      fetcher: async (url) => {
        if (url === ivc4State.manifestUri) return ivc4ManifestBytes;
        if (url === 'https://registry.example/ivc4-registry.json') return registryBytes;
        throw new Error(`unexpected url ${url}`);
      },
    });
    const client = new TrueOpenClient({
      chainId: 'trueopen-devnet-1',
      userAddress: 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037',
      wallet: { signTypedData: async () => new Uint8Array(65) },
      chain: {} as never,
      ingressTransport: {} as never,
      manifestSource,
    });

    const explicit1000 = await client.prepareImgvidOrder({
      modelId: ivc4State.modelId,
      profileVersion: 1n,
      workUnits: 2200,
      prompt: 'cyberpunk neon street',
      seed: 99n,
      guidanceMilli: 1000,
    });
    expect(explicit1000.taskType).toBe(TASK_TYPE.VIDEO_GENERATION);
    expect(explicit1000.input.guidanceMilli).toBe(1000);
    expect(new TextDecoder().decode(explicit1000.payload)).toBe(
      '{"guidance_milli":1000,"negative_prompt":"","prompt":"cyberpunk neon street","seed":"99"}',
    );

    const defaulted1000 = await client.prepareImgvidOrder({
      modelId: ivc4State.modelId,
      profileVersion: 1n,
      workUnits: 2200,
      prompt: 'cyberpunk neon street',
      seed: 99n,
    });
    expect(defaulted1000.input.guidanceMilli).toBe(1000);
    expect(new TextDecoder().decode(defaulted1000.payload)).toBe(
      '{"guidance_milli":1000,"negative_prompt":"","prompt":"cyberpunk neon street","seed":"99"}',
    );
  });

  it('recognizes WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES (DIFFUSION_STEP_SAMPLE_V1, ivc4, SPEECH_TRANSCRIBE_V1) in manifest verification & ASR registry', async () => {
    expect(WHOLE_FILE_VERIFIABLE_RUNTIME_CLASSES).toEqual([
      RUNTIME_CLASS_DIFFUSION,
      RUNTIME_CLASS_IVC4,
      RUNTIME_CLASS_SPEECH_TRANSCRIBE,
    ]);
    expect(isDiffusionLikeRuntimeClass('DIFFUSION_STEP_SAMPLE_V1')).toBe(true);
    expect(isDiffusionLikeRuntimeClass('ivc4')).toBe(true);
    expect(isDiffusionLikeRuntimeClass('SPEECH_TRANSCRIBE_V1')).toBe(true);
    expect(isDiffusionLikeRuntimeClass('CAUSAL_LM_PREFILL_LOGPROBS_V1')).toBe(false);
    expect(isDiffusionLikeRuntimeClass(undefined)).toBe(false);

    const P = JSON.parse(readFileSync('third_party/wire/testdata/v1/hub/model_profile_diffusion_v1.json', 'utf8'));
    const envClassId = 'cd'.repeat(32);
    const whisperEntry = {
      repo: 'openai/whisper-large-v3-turbo',
      revision: '41f01f3fe87f28c78e2fbf8b568835947dd65ed9',
      kind: 'speech',
      line: 'ASR-1',
      engine: 'transcribe',
      dtype: 'fp16',
      delivery: 'json-transcript-v1',
      speech: { input: 'speech-transcribe-v1', sample_rate: 16000, channels: 1, chunk_samples: 480000 },
      transcribe: { languages: ['en', 'zh'], tasks: ['transcribe', 'translate'], n_mels: 128, chunk_seconds: 30, temperature_milli: 0 },
      specs: [
        { max_chunks: 1, batch_cap: 1, work_units: 120 },
        { max_chunks: 2, batch_cap: 1, work_units: 230 },
      ],
    };
    const whisperModelId = imgvidModelId(envClassId, whisperEntry);
    const asrRegistryBytes = new TextEncoder().encode(
      JSON.stringify({
        format: 'ivc-registry-1',
        env_class_id: envClassId,
        model_ids: { 'whisper-large-v3-turbo': whisperModelId },
        models: { 'whisper-large-v3-turbo': whisperEntry },
      }),
    );
    const asrRegistrySha = hash32Text(sha256(asrRegistryBytes));

    for (const rc of ['ivc4', 'SPEECH_TRANSCRIBE_V1'] as const) {
      const doc = JSON.parse(JSON.stringify(P.manifest));
      doc.runtime_requirements.runtime_class = rc;
      doc.profile_spec.task_types = rc === 'ivc4' ? ['VIDEO_GENERATION'] : ['SPEECH_TRANSCRIPTION'];
      doc.ivc_registry = {
        registry_uri: 'https://registry.example/asr.json',
        registry_sha256: asrRegistrySha,
        entry: 'whisper-large-v3-turbo',
        model_id: `0x${whisperModelId}`,
        env_class_id: envClassId,
      };
      doc.verification_profile.evidence_schema.required_infer_evidence[0].registration_hash = `0x${whisperModelId}`;
      const bytes = canonicalJsonBytes(parseStrictJson(new TextEncoder().encode(JSON.stringify(doc))));
      const mHash = hash32Text(diffusionModelManifestHash(bytes));
      const parsed = parseDiffusionModelManifestV1(bytes);
      expect(parseDiffusionManifest(bytes)).toEqual(parsed);
      expect(isDiffusionManifest(parsed)).toBe(true);

      const regFee = { amount: BigInt(P.projection.registration_fee.amount), denom: P.projection.registration_fee.denom };
      const proj = projectionFromManifest(parsed, {
        manifestHash: mHash,
        manifestUri: 'https://registry.example/manifest.json',
        registrationFee: regFee,
      });
      const regDigest = hash32Text(
        registrationDigest({
          chainId: P.chain_id,
          chainProjectionHash: chainProjectionHash(proj),
          manifestHash: mHash,
          profileVersion: 1n,
          proposerAddress: P.proposer_address,
        }),
      );
      const verified = verifyManifestBytes(
        bytes,
        {
          modelId: P.projection.model_id,
          profileVersion: 1n,
          manifestHash: mHash,
          manifestUri: 'https://registry.example/manifest.json',
          previousProfileVersion: 0n,
          tokenizerHash: P.projection.tokenizer_hash,
          schemaHash: P.projection.schema_hash,
          runtimeClass: rc,
          requiredTopK: 0n,
          taskTypes: doc.profile_spec.task_types,
          generationType: P.projection.generation_type,
          resourceTier: BigInt(P.projection.resource_tier),
          minStake: BigInt(P.projection.min_stake.amount),
          challengeOpenWindowBlocks: BigInt(P.projection.challenge_open_window_blocks),
          pricing: {
            initialOutputPrice: BigInt(P.projection.pricing_profile.initial_output_price),
            minOrderValue: BigInt(P.projection.pricing_profile.min_order_value),
            verifyRatioBps: BigInt(P.projection.pricing_profile.verify_ratio_bps),
          },
          registrationDigest: regDigest,
          proposerAddress: P.proposer_address,
          registrationHash: `0x${whisperModelId}`,
        },
        { chainId: P.chain_id, registrationFee: regFee },
      );
      expect(verified.projectionFullyBound).toBe(true);
      expect(isDiffusionManifest(verified.manifest)).toBe(true);

      // Mismatched on-chain runtimeClass vs manifest runtime_class is strictly rejected
      expect(() =>
        verifyManifestBytes(bytes, {
          modelId: P.projection.model_id,
          profileVersion: 1n,
          manifestHash: mHash,
          manifestUri: 'https://registry.example/manifest.json',
          previousProfileVersion: 0n,
          tokenizerHash: P.projection.tokenizer_hash,
          schemaHash: P.projection.schema_hash,
          runtimeClass: 'DIFFUSION_STEP_SAMPLE_V1',
          requiredTopK: 0n,
          taskTypes: doc.profile_spec.task_types,
          generationType: P.projection.generation_type,
          resourceTier: BigInt(P.projection.resource_tier),
          minStake: BigInt(P.projection.min_stake.amount),
          challengeOpenWindowBlocks: BigInt(P.projection.challenge_open_window_blocks),
          pricing: {
            initialOutputPrice: BigInt(P.projection.pricing_profile.initial_output_price),
            minOrderValue: BigInt(P.projection.pricing_profile.min_order_value),
            verifyRatioBps: BigInt(P.projection.pricing_profile.verify_ratio_bps),
          },
          registrationDigest: '',
          proposerAddress: P.proposer_address,
          registrationHash: `0x${whisperModelId}`,
        }),
      ).toThrow(expect.objectContaining({ code: 'MANIFEST_PROJECTION_MISMATCH' }));

      if (rc === 'SPEECH_TRANSCRIBE_V1') {
        const src = new ManifestSource({
          reader: { getProfileManifestState: async () => ({} as never) },
          fetcher: async (u) => {
            if (u === 'https://registry.example/asr.json') return asrRegistryBytes;
            throw new Error(u);
          },
        });
        const fetchedAsr = await src.fetchTranscribeRegistry(parsed);
        expect(fetchedAsr.model.name).toBe('whisper-large-v3-turbo');
        expect(fetchedAsr.model.model.specs).toEqual([
          { maxChunks: 1, batchCap: 1, workUnits: 120 },
          { maxChunks: 2, batchCap: 1, workUnits: 230 },
        ]);
      }
    }
  });

  it('authorizes on-chain CAS participants (winner_worker & panel_verifier) against L5 task, anchor_audit, and CORTEX service keys', async () => {
    const taskId = 'ef'.repeat(32);
    const workerPriv = fromHex('11'.repeat(32));
    const workerPub33 = secp256k1PublicKey(workerPriv);
    const workerPubB64 = Buffer.from(workerPub33).toString('base64');

    const verifierPriv = fromHex('22'.repeat(32));
    const verifierPub33 = secp256k1PublicKey(verifierPriv);
    const verifierPubB64 = Buffer.from(verifierPub33).toString('base64');

    const roguePriv = fromHex('33'.repeat(32));
    const roguePubHex = toHex(secp256k1PublicKey(roguePriv));

    const workerOp = 'trueopen1w9chzut3w9chzut3w9chzut3w9chzut30plamu';
    const verifierOp = 'trueopen1jah6xx0ve056wgl3cxlxhe393ywwwyuamfl037';

    const restMock = async (path: string): Promise<unknown> => {
      if (path === `/TrueOpen/task/v1/task/0x${taskId}`) {
        return {
          task: {
            active: {
              core: { task_phase: 'TASK_PHASE_COMMITTING', receipt_status: 'RECEIPT_STATUS_RECEIPT_ACCEPTED' },
              assignment: { task_id: `0x${taskId}`, winner_worker: workerOp },
            },
          },
        };
      }
      if (path === `/TrueOpen/task/v1/task/0x${taskId}/anchor_audit`) {
        return {
          audit: {
            task_id: `0x${taskId}`,
            audit_mode: 2,
            panel_round: 2,
            final_height: '0',
            panel_rounds: [
              {
                panel_round: 2,
                assignment_height: '105',
                closed_height: '0',
                members: [verifierOp],
              },
            ],
          },
        };
      }
      if (path === `/TrueOpen/hub/v1/current_service_key/PARTICIPANT_TYPE_CORTEX/${encodeURIComponent(workerOp)}`) {
        return {
          binding: {
            participant_type: 'PARTICIPANT_TYPE_CORTEX',
            operator_address: workerOp,
            service_pubkey: workerPubB64,
            cortex_service_key_status: 'SERVICE_KEY_STATUS_ACTIVE',
          },
        };
      }
      if (path === `/TrueOpen/hub/v1/current_service_key/PARTICIPANT_TYPE_CORTEX/${encodeURIComponent(verifierOp)}`) {
        return {
          binding: {
            participant_type: 'PARTICIPANT_TYPE_CORTEX',
            operator_address: verifierOp,
            service_pubkey: verifierPubB64,
            cortex_service_key_status: 'SERVICE_KEY_STATUS_ACTIVE',
          },
        };
      }
      return null;
    };

    expect(
      await authorizeOnChainCasParticipant({
        taskId,
        role: 'winner_worker',
        signerPubkeyHex: toHex(workerPub33),
        getJson: restMock,
      }),
    ).toBe(true);

    expect(
      await authorizeOnChainCasParticipant({
        taskId: `0x${taskId}`,
        role: 'panel_verifier',
        signerPubkeyHex: toHex(verifierPub33),
        getJson: restMock,
      }),
    ).toBe(true);

    // Role confusion (worker claiming panel_verifier or vice versa) and rogue miner -> false!
    expect(
      await authorizeOnChainCasParticipant({
        taskId,
        role: 'panel_verifier',
        signerPubkeyHex: toHex(workerPub33),
        getJson: restMock,
      }),
    ).toBe(false);
    expect(
      await authorizeOnChainCasParticipant({
        taskId,
        role: 'winner_worker',
        signerPubkeyHex: roguePubHex,
        getJson: restMock,
      }),
    ).toBe(false);
  });
});
