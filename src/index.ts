export { AgentRegistrar, type VerifyOptions } from "./client.js";
export {
  AgentRegistrarError,
  isAgentRegistrarError,
} from "./errors.js";
export {
  parseAttestation,
  type AttestationClaims,
  type AttestationKey,
  type ParsedAttestation,
} from "./attestation.js";
export type { ReceiptRequest } from "./receipts.js";
export { parseWebhook, verifyWebhookSignature } from "./webhooks.js";
export {
  JwksCache,
  verifyAssertion,
  verifySignupTerms,
  type SigJwk,
} from "./verify.js";
export { sha256Tag as hashDocument } from "./crypto.js";
export {
  SUPPORTED_SIGNING_ALGS,
  type SupportedSigningAlg,
} from "./jws.js";

export type {
  AbuseCaseUpdatedData,
  AbuseReportFailure,
  AbuseReportInput,
  AbuseReportResult,
  AbuseReportSuccess,
  AbuseVerificationStatus,
  AffectedAccount,
  AgentRegistrarConfig,
  AgentStatusChangedData,
  AttestationExpiringData,
  AttestationOption,
  AttestationSource,
  AttestationStatusChangedData,
  AuthorizationInput,
  ClientWebhookOptions,
  ClientWebhookVerifyInput,
  ContextInput,
  ContextPointer,
  DiscoveryDocument,
  IssuedReceipt,
  KnownWebhookEvent,
  Purpose,
  ReceiptActorClaims,
  ReceiptClaims,
  ReceiptConfig,
  ReceiptDeliveryResult,
  ReceiptHumanClaims,
  ReceiptInput,
  ReceiptServiceClaims,
  ReceiptTermsClaims,
  Resolver,
  ServiceHealthChangedData,
  SignupConfirmedData,
  SignupConflictData,
  TermsAcceptance,
  TermsCheckResult,
  TermsOverride,
  UnknownWebhookEvent,
  VerifiedAgent,
  VerifiedHuman,
  VerifiedIdentity,
  VerifyConfig,
  VerifyFailure,
  VerifyResult,
  WebhookEvent,
  WebhookEventOf,
  WebhookHeaders,
  WebhookInput,
  WebhookOptions,
  WebhookParseResult,
  WebhookTestData,
  WebhookVerifyInput,
} from "./types.js";
