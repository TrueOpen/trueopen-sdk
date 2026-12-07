/**
 * What a TrueOpenClient needs configured for each of its features. The facade's readers are
 * optional and several of their methods are too, so a missing piece used to surface only when
 * the feature ran (SDK_LOCAL_*_UNCONFIGURED). `TrueOpenClientConfig.features` names the features
 * an application will use, and the constructor refuses a configuration that cannot serve one,
 * naming every missing piece.
 */

export const CLIENT_FEATURES = [
  'order',
  'admission',
  'output',
  'builder-routing',
  'pre-record-stream',
  'session-key',
  'settlement',
  'manifest',
  'imgvid',
  'tx-resume',
] as const;
export type ClientFeature = (typeof CLIENT_FEATURES)[number];

/** The parts of the configuration the features check, by presence of a method or a reader. */
export interface FeatureConfigView {
  readonly hub?: object;
  readonly taskReader?: object;
  readonly chain?: object;
  readonly ingressTransportFactory?: unknown;
  readonly manifestSource?: unknown;
}

type Need = { readonly reader: 'hub' | 'taskReader' | 'chain'; readonly method?: string } | { readonly option: 'ingressTransportFactory' | 'manifestSource' };

const hub = (method?: string): Need => (method === undefined ? { reader: 'hub' } : { reader: 'hub', method });
const taskReader = (method?: string): Need => (method === undefined ? { reader: 'taskReader' } : { reader: 'taskReader', method });
const INGRESS_FACTORY: Need = { option: 'ingressTransportFactory' };
const MANIFEST: Need = { option: 'manifestSource' };

/** What each feature needs; a feature named here is the one its error code names when it runs. */
const NEEDS: Readonly<Record<ClientFeature, readonly Need[]>> = {
  // openTask: the order context (builder set, timeout bucket, limits, business denom, latest height) and Builder routing.
  order: [hub('getLatestHeight'), hub('getBuilderSetAtHeight'), hub('getParameterBucket'), hub('getTaskGenerationLimits'), hub('getBusinessDenom'), INGRESS_FACTORY],
  // waitForAdmission: the task on chain, the Builder event streams, the latest height.
  admission: [taskReader('queryTask'), INGRESS_FACTORY, hub('getLatestHeight')],
  // resolveOutputTrustAnchors (fetchTaskOutput, fetchGeneratedFile, streamOutput by default): the task, the receipt, the Worker's key.
  output: [taskReader('queryTask'), taskReader('queryInferReceipt'), hub('getCurrentServiceKey')],
  // fetchAssistantMessage / fetchGeneratedFile without a Builder: the frozen Task Builders and their endpoints.
  'builder-routing': [taskReader('queryTaskBuilders'), hub('getServiceDescriptor'), INGRESS_FACTORY],
  // streamOutput({ beforeRecord }): the dispatch draw is verified from chain facts.
  'pre-record-stream': [
    taskReader('queryTask'), hub('getCurrentServiceKey'), hub('getEpochLengthBlocks'), hub('getBeacon'), hub('getBuilderVrfKey'),
    hub('getCandidatePoolSnapshot'), hub('getCandidatePoolSnapshotMember'),
  ],
  // Registered session keys: the chain's maximum grant length and the latest height.
  'session-key': [hub('getMaxSessionKeyBlocks'), hub('getLatestHeight')],
  settlement: [taskReader('querySettlement')],
  // toolCallIdFormat and everything read from a verified manifest.
  manifest: [MANIFEST],
  // imgvidRegistration / prepareImgvidOrder: the manifest and registry, the profile's pricing and fee rates.
  imgvid: [MANIFEST, hub('getProfile')],
  // resumeCreateSession / resumeCreateIsolatedSession.
  'tx-resume': [{ reader: 'chain', method: 'resumeCreateSession' }, { reader: 'chain', method: 'resumeCreateIsolatedSession' }],
};

function has(obj: object | undefined, method: string | undefined): boolean {
  if (obj === undefined) return false;
  if (method === undefined) return true;
  return typeof (obj as Record<string, unknown>)[method] === 'function';
}

/**
 * The configuration a feature lacks, as `config.<reader>.<method>` / `config.<option>` names;
 * empty when the client can serve it.
 */
export function missingClientConfig(cfg: FeatureConfigView, feature: ClientFeature): string[] {
  const needs = NEEDS[feature];
  if (needs === undefined) throw new RangeError(`unknown client feature ${JSON.stringify(feature)}; one of ${CLIENT_FEATURES.join(', ')}`);
  const missing: string[] = [];
  for (const need of needs) {
    if ('option' in need) {
      if (cfg[need.option] === undefined) missing.push(`config.${need.option}`);
    } else if (!has(cfg[need.reader], need.method)) {
      missing.push(need.method === undefined ? `config.${need.reader}` : `config.${need.reader}.${need.method}`);
    }
  }
  return missing;
}
