import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { ed25519, ED25519_TORSION_SUBGROUP } from '@noble/curves/ed25519';
import { ecvrfEncodeToCurve, ecvrfVerify } from '../../src/codec/ecvrf';
import { reduceDispatchRandomness, verifyDispatchVrf } from '../../src/output/dispatch-draw';
import { fromHex, toHex } from '../../src/util/bytes';
import { ecvrfProve, ecvrfPublicKey } from '../helpers/ecvrf-prove';

// ECVRF-EDWARDS25519-SHA512-ELL2 verification, pinned by the RFC 9381 appendix B.3 examples and
// by the proof wire publishes for the dispatch VRF (made by the chain's Go implementation).

interface RfcExample {
  readonly name: string;
  readonly sk: string;
  readonly pk: string;
  readonly alpha: string;
  /** The point H the example lists for encode_to_curve. */
  readonly h: string;
  readonly pi: string;
  readonly beta: string;
}

const RFC: readonly RfcExample[] = [
  {
    name: 'example 16',
    sk: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    pk: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    alpha: '',
    h: 'b8066ebbb706c72b64390324e4a3276f129569eab100c26b9f05011200c1bad9',
    pi: '7d9c633ffeee27349264cf5c667579fc583b4bda63ab71d001f89c10003ab46f14adf9a3cd8b8412d9038531e865c341cafa73589b023d14311c331a9ad15ff2fb37831e00f0acaa6d73bc9997b06501',
    beta: '9d574bf9b8302ec0fc1e21c3ec5368269527b87b462ce36dab2d14ccf80c53cccf6758f058c5b1c856b116388152bbe509ee3b9ecfe63d93c3b4346c1fbc6c54',
  },
  {
    name: 'example 17',
    sk: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    pk: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    alpha: '72',
    h: '76ac3ccb86158a9104dff819b1ca293426d305fd76b39b13c9356d9b58c08e57',
    pi: '47b327393ff2dd81336f8a2ef10339112401253b3c714eeda879f12c509072ef055b48372bb82efbdce8e10c8cb9a2f9d60e93908f93df1623ad78a86a028d6bc064dbfc75a6a57379ef855dc6733801',
    beta: '38561d6b77b71d30eb97a062168ae12b667ce5c28caccdf76bc88e093e4635987cd96814ce55b4689b3dd2947f80e59aac7b7675f8083865b46c89b2ce9cc735',
  },
  {
    name: 'example 18',
    sk: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    pk: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    alpha: 'af82',
    h: '13d2a8b5ca32db7e98094a61f656a08c6c964344e058879a386a947a4e189ed1',
    pi: '926e895d308f5e328e7aa159c06eddbe56d06846abf5d98c2512235eaa57fdce35b46edfc655bc828d44ad09d1150f31374e7ef73027e14760d42e77341fe05467bb286cc2c9d7fde29120a0b2320d04',
    beta: '121b7f9b9aaaa29099fc04a94ba52784d44eac976dd1a3cca458733be5cd090a7b5fbd148444f17f8daf1fb55cb04b1ae85a626e30a54b4b0f8abf4a43314a58',
  },
];

// The same three inputs proven under the pre-publication drafts (challenge without the public
// key): those proofs must not verify.
const DRAFT_10_PROOFS: readonly string[] = [
  '7d9c633ffeee27349264cf5c667579fc583b4bda63ab71d001f89c10003ab46f25898f6bd7d4ed4c75f0282b0f7bb9d0e61b387b76db60b3cbf34bf09109ccb33fab742a8bddc0c8ba3caf5c0b75bb04',
  '47b327393ff2dd81336f8a2ef10339112401253b3c714eeda879f12c509072ef9bf1a234f833f72d8fff36075fd9b836da28b5569e74caa418bae7ef521f2ddd35f5727d271ecc70b4a83c1fc8ebc40c',
  '926e895d308f5e328e7aa159c06eddbe56d06846abf5d98c2512235eaa57fdce6187befa109606682503b3a1424f0f729ca0418099fbd86a48093e6a8de26307b8d93e02da927e6dd5b73c8f119aee0f',
];

const wire = (JSON.parse(readFileSync('third_party/wire/testdata/v1/task/dispatch_v1.json', 'utf8')) as {
  vrf: { alpha_hex: string; codec: string; private_seed_hex: string; proof_hex: string; public_key_hex: string; randomness_hex: string; reduction_context: string };
}).vrf;

const GROUP_ORDER = ed25519.CURVE.n;
const le = (b: Uint8Array): bigint => b.reduceRight((v, x) => (v << 8n) | BigInt(x), 0n);
const toLE32 = (v: bigint): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => Number((v >> BigInt(8 * i)) & 0xffn));
const flip = (bytes: Uint8Array, byte: number, bit = 0): Uint8Array => {
  const out = Uint8Array.from(bytes);
  out[byte]! ^= 1 << bit;
  return out;
};

describe('ECVRF-EDWARDS25519-SHA512-ELL2: RFC 9381 appendix B.3', () => {
  for (const [i, e] of RFC.entries()) {
    it(`${e.name}: encode_to_curve, verify and output`, () => {
      const pk = fromHex(e.pk);
      const alpha = fromHex(e.alpha);
      // Hash to curve with the suite's DST gives the point the RFC lists.
      expect(toHex(ecvrfEncodeToCurve(pk, alpha))).toBe(e.h);
      expect(toHex(ecvrfVerify(pk, alpha, fromHex(e.pi))!)).toBe(e.beta);
      // The test prover reproduces the RFC proof byte for byte.
      expect(toHex(ecvrfPublicKey(fromHex(e.sk)))).toBe(e.pk);
      expect(toHex(ecvrfProve(fromHex(e.sk), alpha))).toBe(e.pi);
      expect(ecvrfVerify(pk, alpha, fromHex(DRAFT_10_PROOFS[i]!))).toBeUndefined();
    });
  }
});

describe('ECVRF: the proof wire publishes for the dispatch VRF', () => {
  const pk = fromHex(wire.public_key_hex);
  const alpha = fromHex(wire.alpha_hex);
  const proof = fromHex(wire.proof_hex);
  const randomness = fromHex(wire.randomness_hex);

  it('is the codec and reduction this module implements', () => {
    expect(wire.codec).toBe('ecvrf_edwards25519_sha512_ell2_v1');
    expect(wire.reduction_context).toBe('TRUEOPEN_DISPATCH_RANDOMNESS_V1');
  });

  it('verifies, and its reduced output is the published randomness', () => {
    const beta = ecvrfVerify(pk, alpha, proof);
    expect(beta).toBeDefined();
    expect(beta!.length).toBe(64);
    expect(toHex(reduceDispatchRandomness(beta!))).toBe(wire.randomness_hex);
    expect(verifyDispatchVrf(pk, alpha, proof, randomness)).toBe(true);
  });

  it('is reproduced byte for byte from the published seed', () => {
    const seed = fromHex(wire.private_seed_hex);
    expect(toHex(ecvrfPublicKey(seed))).toBe(wire.public_key_hex);
    expect(toHex(ecvrfProve(seed, alpha))).toBe(wire.proof_hex);
  });

  it('refuses any single flipped bit of the proof', () => {
    for (let byte = 0; byte < proof.length; byte++) {
      for (const bit of [0, 7]) {
        expect(ecvrfVerify(pk, alpha, flip(proof, byte, bit)), `byte ${byte} bit ${bit}`).toBeUndefined();
      }
    }
  });

  it('refuses another input, another key and another output', () => {
    for (let byte = 0; byte < alpha.length; byte++) expect(ecvrfVerify(pk, flip(alpha, byte), proof), `alpha byte ${byte}`).toBeUndefined();
    expect(ecvrfVerify(pk, alpha.subarray(1), proof)).toBeUndefined();
    expect(ecvrfVerify(ecvrfPublicKey(new Uint8Array(32).fill(7)), alpha, proof)).toBeUndefined();
    expect(verifyDispatchVrf(pk, alpha, proof, flip(randomness, 0))).toBe(false);
    expect(verifyDispatchVrf(pk, alpha, proof, new Uint8Array(32))).toBe(false);
    // The ticket carries the reduced output, never the raw beta or a part of it.
    expect(verifyDispatchVrf(pk, alpha, proof, ecvrfVerify(pk, alpha, proof)!.subarray(0, 32))).toBe(false);
  });

  it('refuses wrong shapes', () => {
    expect(ecvrfVerify(pk.subarray(1), alpha, proof)).toBeUndefined();
    expect(ecvrfVerify(pk, alpha, proof.subarray(1))).toBeUndefined();
    expect(ecvrfVerify(pk, alpha, Uint8Array.from([...proof, 0]))).toBeUndefined();
    expect(verifyDispatchVrf(pk, alpha.subarray(1), proof, randomness)).toBe(false);
    expect(verifyDispatchVrf(pk, alpha, proof, randomness.subarray(1))).toBe(false);
    expect(() => reduceDispatchRandomness(new Uint8Array(32))).toThrow(/64 bytes/);
  });

  it('refuses s at or above the group order', () => {
    const s = le(proof.subarray(48));
    expect(s < GROUP_ORDER).toBe(true);
    // s + L is the same scalar modulo the group order: only the canonical encoding verifies.
    const high = Uint8Array.from([...proof.subarray(0, 48), ...toLE32(s + GROUP_ORDER)]);
    expect(le(high.subarray(48))).toBe(s + GROUP_ORDER);
    expect(ecvrfVerify(pk, alpha, high)).toBeUndefined();
    const order = Uint8Array.from([...proof.subarray(0, 48), ...toLE32(GROUP_ORDER)]);
    expect(ecvrfVerify(pk, alpha, order)).toBeUndefined();
  });
});

describe('ECVRF: refused keys and encodings', () => {
  const alpha = fromHex(wire.alpha_hex);
  const proof = fromHex(wire.proof_hex);
  const pk = fromHex(wire.public_key_hex);

  it('refuses every small-order public key', () => {
    expect(ED25519_TORSION_SUBGROUP.length).toBe(8);
    for (const point of ED25519_TORSION_SUBGROUP) {
      expect(ecvrfVerify(fromHex(point), alpha, proof), point).toBeUndefined();
      // Also with a proof whose Gamma is that point, c = 0 and s = 0: U and V are then the
      // identity, which a verifier that skipped key validation would have to hash and compare.
      const degenerate = Uint8Array.from([...fromHex(point), ...new Uint8Array(48)]);
      expect(ecvrfVerify(fromHex(point), alpha, degenerate), `${point} degenerate`).toBeUndefined();
    }
  });

  // y >= p (the same point as y - p), and x = 0 with the sign bit set.
  const NON_CANONICAL: readonly [string, string][] = [
    ['y = p (the point y = 0)', 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'],
    ['y = p + 1 (the identity)', 'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'],
    ['y = p with the sign bit', 'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'],
    ['y = 2^255 - 1', 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'],
    ['the identity with the sign bit', '0100000000000000000000000000000000000000000000000000000000000080'],
    ['y = -1 with the sign bit', 'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'],
  ];

  it('refuses non-canonical public key encodings', () => {
    for (const [name, encoding] of NON_CANONICAL) {
      expect(ecvrfVerify(fromHex(encoding), alpha, proof), name).toBeUndefined();
    }
  });

  it('refuses a non-canonical or off-curve Gamma', () => {
    for (const [name, encoding] of NON_CANONICAL) {
      const bad = Uint8Array.from([...fromHex(encoding), ...proof.subarray(32)]);
      expect(ecvrfVerify(pk, alpha, bad), name).toBeUndefined();
    }
    // y = 2 is not the y of any curve point.
    const offCurve = Uint8Array.from([2, ...new Uint8Array(31), ...proof.subarray(32)]);
    expect(ecvrfVerify(pk, alpha, offCurve)).toBeUndefined();
    expect(ecvrfVerify(Uint8Array.from([2, ...new Uint8Array(31)]), alpha, proof)).toBeUndefined();
  });

  it('accepts a small-order Gamma only as an invalid proof, never as an error', () => {
    for (const point of ED25519_TORSION_SUBGROUP) {
      const bad = Uint8Array.from([...fromHex(point), ...proof.subarray(32)]);
      expect(ecvrfVerify(pk, alpha, bad), point).toBeUndefined();
    }
  });
});
