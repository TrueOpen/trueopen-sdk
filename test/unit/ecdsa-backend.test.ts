import { afterEach, describe, expect, it } from 'vitest';
import { secp256k1 } from '@noble/curves/secp256k1';
import { defaultEcdsaBackend, ecdsaBackend, setEcdsaBackend } from '../../src/signer/ecdsa';
import type { EcdsaBackend } from '../../src/signer/ecdsa';
import { privKeyEip712Signer, recoverEip712PubKey } from '../../src/signer/eth-secp256k1';
import { verifyServiceDigestSignature } from '../../src/output/dispatch-proof';

const key = new Uint8Array(32).fill(7);
const pub = secp256k1.getPublicKey(key, true);
const digest = new Uint8Array(32).fill(9);

function counting(): { backend: EcdsaBackend; calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    backend: {
      sign: (d, k) => (calls.push('sign'), defaultEcdsaBackend.sign(d, k)),
      recover: (d, c, r) => (calls.push('recover'), defaultEcdsaBackend.recover(d, c, r)),
      verify: (d, c, p) => (calls.push('verify'), defaultEcdsaBackend.verify(d, c, p)),
    },
  };
}

afterEach(() => setEcdsaBackend());

describe('setEcdsaBackend', () => {
  it('routes order signing, recovery and service signature checks through the installed backend', async () => {
    const want = await privKeyEip712Signer(key)(digest);
    const { backend, calls } = counting();
    // The signer is built first: the backend is read at each call.
    const sign = privKeyEip712Signer(key);
    setEcdsaBackend(backend);
    calls.length = 0;
    const sig = await sign(digest);
    expect(sig).toEqual(want);
    expect(recoverEip712PubKey(digest, sig)).toEqual(pub);
    expect(verifyServiceDigestSignature(pub, digest, sig.subarray(0, 64))).toBe(true);
    expect(calls).toEqual(['sign', 'recover', 'verify']);
    setEcdsaBackend();
    expect(ecdsaBackend()).toBe(defaultEcdsaBackend);
  });

  const broken: [string, Partial<EcdsaBackend>][] = [
    ['other signature bytes', { sign: (d, k) => ({ ...defaultEcdsaBackend.sign(d, k), compact: new Uint8Array(64).fill(1) }) }],
    ['wrong recovery bit', { sign: (d, k) => { const s = defaultEcdsaBackend.sign(d, k); return { ...s, recovery: 1 - s.recovery }; } }],
    ['wrong public key', { recover: () => new Uint8Array(33) }],
    ['accepts everything', { verify: () => true }],
    ['refuses everything', { verify: () => false }],
    ['accepts a high S', { verify: (d, c, p) => secp256k1.verify(c, d, p, { lowS: false, prehash: false }) }],
    ['throws', { sign: () => { throw new Error('no library'); } }],
  ];
  it.each(broken)('refuses a backend that differs (%s) and keeps the one in use', (_name, part) => {
    const { backend } = counting();
    setEcdsaBackend(backend);
    expect(() => setEcdsaBackend({ ...defaultEcdsaBackend, ...part })).toThrowError(
      expect.objectContaining({ code: 'SDK_LOCAL_ECDSA_BACKEND_MISMATCH' }),
    );
    expect(ecdsaBackend()).toBe(backend);
  });
});
