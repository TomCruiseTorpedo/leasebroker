/**
 * Agent identity: verify Workload Authorization Grants from registered
 * Workload Identity Providers. leasebroker stays a relying party, not an
 * identity provider. See `config.ts` for what the operator registers.
 */
export {
  DEFAULT_ALLOWED_ALGS,
  IDENTITY_CONFIG_FILE,
  IdentityConfigError,
  IdentityConfigSchema,
  WidpRegistrationSchema,
  loadIdentityConfig,
  parseIdentityConfig,
  type IdentityConfig,
  type IdentityMode,
  type WidpRegistration,
} from './config.js';
export { InMemoryJtiStore, type JtiStore, type StoredJti } from './jti-store.js';
export {
  WAG_TYP,
  isVerifiedAgent,
  verifyWag,
  type VerifiedAgent,
  type VerifyWagOptions,
  type VerifyWagResult,
  type WagActor,
  type WagRejection,
} from './verify.js';
