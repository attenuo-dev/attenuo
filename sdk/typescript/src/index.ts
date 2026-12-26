/**
 * TypeScript SDK for the attenuo authorization server.
 *
 * ```ts
 * import { AdminClient, AttenuoClient, capability, prefix, DeniedError } from "@attenuo/sdk";
 *
 * const admin = new AdminClient("http://127.0.0.1:8080", "admin-token");
 * const root = await admin.mintRootDev("alice", "https://idp.example", "planner", {
 *   capabilities: "github:*",
 * }); // development only
 *
 * const ob = new AttenuoClient("http://127.0.0.1:8080");
 * const coder = await ob.exchange(root, "coder", [
 *   capability("github", "read_file", { repo: prefix("alice/") }),
 * ]);
 * try {
 *   console.log((await ob.callTool(coder, "github", "read_file", { repo: "alice/docs" })).text);
 * } catch (e) {
 *   if (e instanceof DeniedError) console.log("denied:", e.reason, e.decisionId);
 *   else throw e;
 * }
 * ```
 */

export { AdminClient } from "./admin.js";
export {
  APPROVAL_TOKEN_TYPE,
  META_APPROVAL_KEY,
  callHash,
  verifyApprovalToken,
} from "./approval.js";
export type { ApprovalClaims, ApprovalVerifyOptions } from "./approval.js";
export {
  ENTRY_HASH_SEALED_VERSION,
  ENTRY_HASH_VERSION,
  EXPORT_FORMAT,
  EXPORT_FORMAT_V3,
  EXPORT_FORMAT_V4,
  ExportError,
  GENESIS_HASH,
  PRUNE_TOOL,
  SHIPPED_ANCHOR_FORMAT,
  SHIPPED_FORMAT,
  TENANCY_ENABLE_TOOL,
  TENANT_IMPORT_TOOL,
  crossCheck,
  entryHash,
  parseShipped,
  parseShippedAnchors,
  verifyExport,
  verifyExports,
} from "./audit.js";
export type {
  AnchorCheckReport,
  AnchorFields,
  BadAnchor,
  BadCheckpoint,
  CheckpointFields,
  CrossCheckOptions,
  CrossCheckReport,
  ExportChain,
  ExportReport,
  ExportsReport,
  ExportSource,
  LinkProblem,
  ShippedAnchor,
  ShippedLine,
  ShippedMismatch,
  VerifyExportOptions,
} from "./audit.js";
export type {
  AdminIdentity,
  AgentsReload,
  AgentsReloadOptions,
  AnchorPage,
  ApprovalBy,
  ApprovalQuery,
  AuditAnchor,
  AuditCheckpoint,
  AuditEntry,
  AuditEntryDetail,
  AuditExportFilter,
  ApprovalPage,
  AuditPage,
  AuditQuery,
  AutoPrune,
  AutoPruneRun,
  BudgetLimit,
  BudgetRefund,
  CheckpointPage,
  ClientListChanges,
  Decision,
  EvaluationBudget,
  EvaluationLabels,
  EvaluationUsage,
  KeysReload,
  KeysReloadOptions,
  KeysWithdrawal,
  LeaseBudget,
  LeaseLimit,
  LeaseNode,
  LeaseSelector,
  LeaseState,
  LeaseStatus,
  LeaseTree,
  LeaseUsage,
  LeaseUserWindow,
  LeaseUserWindows,
  LimitKind,
  MintRootOptions,
  OperatorsReload,
  PolicyCheck,
  PolicyEvaluateOptions,
  PolicyEvaluation,
  PolicyReload,
  PolicySet,
  PruneGuards,
  PruneOptions,
  PrunePlan,
  PruneResult,
  PruneShipped,
  RevokeBySelectorOptions,
  RevokeResult,
  SelectorRevocation,
  SpanCountMismatch,
  StatedApproval,
  StatedBudget,
  StatedSession,
  StatedUsage,
  StoredCheckpoint,
  UnopenedAgent,
  VerifyReport,
} from "./admin.js";
export {
  argLimit,
  capabilitiesToJson,
  capability,
  countedArg,
  equals,
  formatCapability,
  oneOf,
  parseCapability,
  pathPrefix,
  pathProblem,
  prefix,
  range,
  withLimits,
} from "./capability.js";
export type {
  ArgLimit,
  Capability,
  CapabilityLike,
  Constraint,
  Derive,
  Limits,
  RangeBounds,
} from "./capability.js";
export {
  accessTokenHash,
  DpopKey,
  isUseDpopNonce,
  jwkThumbprint,
  NONCE_HEADER,
  NonceCache,
  PROOF_TYPE,
  USE_DPOP_NONCE,
} from "./dpop.js";
export type { DpopKeyLike, Jwk } from "./dpop.js";
export {
  DEFAULT_DISCOVERY_TIMEOUT_MS,
  DEFAULT_MAX_METADATA_BYTES,
  MAX_CHALLENGE_LENGTH,
  ResourceDiscoveryError,
  discoverResource,
  metadataUrl,
  parseChallenges,
} from "./discovery.js";
export type { Challenge, DiscoverResourceOptions, MetadataUrlOptions } from "./discovery.js";
export { AttenuoClient } from "./client.js";
export type {
  ApprovalWaitOptions,
  AuditKeys,
  CallToolOptions,
  CallToolStreamOptions,
  CallWithApprovalOptions,
  ClientOptions,
  InspectOptions,
  McpOptions,
} from "./client.js";
export {
  ApiError,
  ApprovalDeclinedError,
  ApprovalNotGrantedError,
  ApprovalRequiredError,
  DeniedError,
  AttenuoError,
  RateLimitedError,
  RefreshError,
  RpcError,
  TransportError,
  TransportTimeoutError,
  UnauthorizedError,
  UnavailableError,
  VerificationError,
} from "./errors.js";
export type { RunUsage, UntrustedArg, UserWindow, WindowUsage } from "./errors.js";
export type { FetchLike, HttpOptions } from "./http.js";
export { tlsFetch, type TlsOptions } from "./tls.js";
export { TokenRefresher } from "./refresh.js";
export { DEFAULT_MAX_EVENT_BYTES, SseParser } from "./sse.js";
export type { SseEvent, StreamEvent } from "./sse.js";
export type { RefresherOptions } from "./refresh.js";
export { mcpFetch, mcpHeaders, mcpUrl } from "./mcp.js";
export { decodeToken, Token, TOKEN_TYPE, verifyToken } from "./token.js";
export type { Jwks, TokenAlgorithm } from "./jws.js";
export type { Chain, Hop, User, VerifyOptions } from "./token.js";
export type {
  Approval,
  AuthzenAction,
  AuthzenActionPage,
  AuthzenConfiguration,
  AuthzenDecision,
  AuthzenEntryError,
  AuthzenEvaluation,
  AuthzenEvaluationLike,
  AuthzenSearchOptions,
  EvaluationsSemantic,
  ExchangeOptions,
  Lease,
  Tool,
  ToolResult,
} from "./wire.js";
