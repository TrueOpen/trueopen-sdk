import { secp256k1 } from '@noble/curves/secp256k1';
import { TrueOpenError } from '../errors/errors';

/**
 * The ECDSA operations the SDK runs for every order: sign, recover and verify, each directly
 * over a 32-byte digest. The default is the pure JavaScript library, which runs everywhere.
 *
 * A server that signs many orders can install a faster implementation with `setEcdsaBackend`.
 * The SDK takes no dependency on one, so browsers keep the default.
 *
 * An implementation must give the same bytes as the default: RFC 6979 nonces with no extra
 * entropy, and low S.
 */
export interface EcdsaBackend {
  /** Signs a 32-byte digest: 64-byte R||S with low S, and the recovery bit (0 or 1). */
  sign(digest: Uint8Array, privKey: Uint8Array): { compact: Uint8Array; recovery: number };
  /** The 33-byte compressed public key behind a 64-byte low-S signature. Throws when there is none. */
  recover(digest: Uint8Array, compact: Uint8Array, recovery: number): Uint8Array;
  /** Checks a 64-byte R||S. A high S is refused. Returns false or throws on malformed input. */
  verify(digest: Uint8Array, compact: Uint8Array, pubKey: Uint8Array): boolean;
}

export const defaultEcdsaBackend: EcdsaBackend = {
  sign(digest, privKey) {
    const sig = secp256k1.sign(digest, privKey, { lowS: true, prehash: false });
    return { compact: sig.toCompactRawBytes(), recovery: sig.recovery };
  },
  recover(digest, compact, recovery) {
    return secp256k1.Signature.fromCompact(compact).addRecoveryBit(recovery).recoverPublicKey(digest).toRawBytes(true);
  },
  verify(digest, compact, pubKey) {
    return secp256k1.verify(compact, digest, pubKey, { lowS: true, prehash: false });
  },
};

let current: EcdsaBackend = defaultEcdsaBackend;

/** The implementation in use. */
export function ecdsaBackend(): EcdsaBackend {
  return current;
}

function same(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/**
 * Installs an implementation for the whole process; no argument restores the default.
 *
 * It is first compared with the default on a few fixed inputs, and refused with
 * SDK_LOCAL_ECDSA_BACKEND_MISMATCH if any answer differs. The one in use then stays in use.
 */
export function setEcdsaBackend(backend: EcdsaBackend = defaultEcdsaBackend): void {
  if (backend !== defaultEcdsaBackend) selfTest(backend);
  current = backend;
}

function selfTest(backend: EcdsaBackend): void {
  const fail = (what: string, cause?: unknown): never => {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_ECDSA_BACKEND_MISMATCH', `the ECDSA backend differs from the default: ${what}`, cause !== undefined ? { cause } : undefined);
  };
  for (let i = 1; i <= 16; i++) {
    const key = new Uint8Array(32).fill(i);
    const digest = new Uint8Array(32).fill(0xff - i);
    const pub = secp256k1.getPublicKey(key, true);
    const want = defaultEcdsaBackend.sign(digest, key);
    const highS = secp256k1.Signature.fromCompact(want.compact);
    const high = new secp256k1.Signature(highS.r, secp256k1.CURVE.n - highS.s).toCompactRawBytes();
    const other = Uint8Array.from(digest);
    other[31]! ^= 1;
    let got: ReturnType<EcdsaBackend['sign']>;
    let recovered: Uint8Array;
    let accepted: boolean;
    let acceptedOther: boolean;
    try {
      got = backend.sign(digest, key);
      recovered = backend.recover(digest, want.compact, want.recovery);
      accepted = backend.verify(digest, want.compact, pub);
      acceptedOther = backend.verify(other, want.compact, pub);
    } catch (cause) {
      return fail('it threw on valid input', cause);
    }
    let acceptedHigh = false;
    try {
      acceptedHigh = backend.verify(digest, high, pub);
    } catch {
      // Throwing is also a refusal.
    }
    if (!same(got.compact, want.compact) || got.recovery !== want.recovery) fail('signature');
    if (!same(recovered, pub)) fail('recovered public key');
    if (accepted !== true) fail('a valid signature was refused');
    if (acceptedOther !== false) fail('a signature over another digest was accepted');
    if (acceptedHigh !== false) fail('a high-S signature was accepted');
  }
}
