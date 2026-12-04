import { sha256 } from '../codec/hash';
import { TrueOpenError } from '../errors/errors';
import { concatBytes, fromHex } from '../util/bytes';
import { isWellFormedUtf16 } from './request';

const SAMPLE_DOMAIN = new TextEncoder().encode('IVC-SAMPLE-1');

/**
 * The two denoising steps an audit recomputes (TrueOpen/imgvid-check `ivc/verifier.py`
 * `derive_sample`): h = SHA256("IVC-SAMPLE-1" || beacon || request_id); first = u64be(h[0:8]) mod
 * floor(S/2); second = floor(S/2) + u64be(h[8:16]) mod (S - floor(S/2)). The beacon is the chain's
 * randomness drawn after the root was recorded. Returns the steps in ascending order. Needs S >= 2.
 */
export function imgvidSampleSteps(beacon: string | Uint8Array, requestId: string, steps: number): [number, number] {
  if (!Number.isSafeInteger(steps) || steps < 2) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_STEPS_INVALID', `sampling needs at least 2 steps, got ${steps}`);
  }
  if (!isWellFormedUtf16(requestId)) {
    throw new TrueOpenError('SDK_LOCAL', 'SDK_LOCAL_IMGVID_REQUEST_INVALID', 'request_id is not well-formed Unicode (no lone surrogate)');
  }
  const b = typeof beacon === 'string' ? fromHex(beacon.startsWith('0x') ? beacon.slice(2) : beacon) : beacon;
  const h = sha256(concatBytes(SAMPLE_DOMAIN, b, new TextEncoder().encode(requestId)));
  const u64 = (o: number): bigint => h.slice(o, o + 8).reduce((acc, x) => (acc << 8n) | BigInt(x), 0n);
  const half = Math.floor(steps / 2);
  const first = Number(u64(0) % BigInt(half));
  const second = half + Number(u64(8) % BigInt(steps - half));
  return [first, second];
}
