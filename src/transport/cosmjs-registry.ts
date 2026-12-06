import { SESSION_FUNDING_TYPE_URL, encodeDepositSession, encodeWithdrawSession } from './session-funding';
import { Registry } from '@cosmjs/proto-signing';
import type { GeneratedType } from '@cosmjs/proto-signing';
import { defaultRegistryTypes } from '@cosmjs/stargate';
import {
  SHIELD_TYPE_URL,
  encodeMsgDepositShield,
  encodeMsgWithdrawShield,
} from '../shield/shield-msgs';
import {
  TYPE_URL,
  encodeMsgCreateSession,
  encodeMsgCreateIsolatedSession,
  encodeMsgCancelOrder,
  encodeMsgUpdateSessionKey,
} from './task-msgs';

/**
 * Wraps a hand-written encoder as a CosmJS GeneratedType (only outgoing Msg encoding is needed).
 * Registry.encode calls type.encode(value).finish(), so returning a thin shell with finish() is enough.
 */
function outgoingType(encode: (m: never) => Uint8Array): GeneratedType {
  return {
    encode: (message: unknown) => ({ finish: () => encode(message as never) }) as never,
    decode: () => {
      throw new Error('task outgoing Msg: decode not supported (SDK decodes responses directly)');
    },
    fromPartial: (o: unknown) => o,
  };
}

/** Registry containing the Cosmos default types plus the task user Msgs, for use with SigningStargateClient. */
export function taskRegistry(): Registry {
  const registry = new Registry(defaultRegistryTypes);
  registry.register(TYPE_URL.createSession, outgoingType(encodeMsgCreateSession));
  registry.register(TYPE_URL.createIsolatedSession, outgoingType(encodeMsgCreateIsolatedSession));
  registry.register(TYPE_URL.cancelOrder, outgoingType(encodeMsgCancelOrder));
  registry.register(TYPE_URL.updateSessionKey, outgoingType(encodeMsgUpdateSessionKey));
  registry.register(SESSION_FUNDING_TYPE_URL.depositSession, outgoingType(encodeDepositSession));
  registry.register(SESSION_FUNDING_TYPE_URL.withdrawSession, outgoingType(encodeWithdrawSession));
  registry.register(SHIELD_TYPE_URL.depositShield, outgoingType(encodeMsgDepositShield));
  registry.register(SHIELD_TYPE_URL.withdrawShield, outgoingType(encodeMsgWithdrawShield));
  return registry;
}
