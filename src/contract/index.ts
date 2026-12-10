/**
 * Contract barrel — re-exports all types, interfaces, and schemas.
 *
 * Consumers import from here:
 *   import type { Lease, Signer } from 'leasebroker/contract';
 *   import { LeaseSchema, CapabilitySchema } from 'leasebroker/contract';
 */

export type {
  // Capability
  CapabilityKind,
  FsReadCapability,
  FsWriteCapability,
  HttpCallCapability,
  SpendCapability,
  Capability,
  Scope,
  // Core types
  AgentIdentity,
  LeaseRequest,
  Lease,
  Decision,
  MatchedRule,
  AuditEventType,
  AuditEvent,
  AuditEventInput,
  VerifyResult,
  SettleOutcome,
  Action,
  PolicyRule,
} from './types.js';

export type {
  // Interfaces
  Signer,
  PolicyEngine,
  AuditSink,
  PendingStore,
  RevocationList,
  SpendLedger,
  DurationLedger,
  Enforcer,
  EnforceResult,
} from './interfaces.js';

export {
  // Zod schemas
  CapabilitySchema,
  AgentIdentitySchema,
  LeaseRequestSchema,
  LeaseSchema,
  PolicyRuleSchema,
  // Path canonicalization — the single normalizer both matchers must use.
  canonicalizePath,
} from './schemas.js';

export type {
  // Inferred schema input types
  CapabilityInput,
  LeaseRequestInput,
  LeaseInput,
  PolicyRuleInput,
} from './schemas.js';
