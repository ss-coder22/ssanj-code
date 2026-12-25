export interface SsanjClientOptions {
  baseUrl?: string;
  headers?: Record<string, string>;
  fetchImpl?: typeof globalThis.fetch;
}

export interface RequestOptions {
  signal?: AbortSignal;
}

export interface SandboxCapabilities {
  platform?: string;
  mode: 'strict' | 'degraded' | 'unavailable' | 'unknown';
  unshareAvailable?: boolean;
  userNamespacesAllowed?: boolean;
  bwrapAvailable?: boolean;
  seatbeltAvailable?: boolean;
  notes: string[];
}

export interface HealthResponse {
  status: 'ok';
  version: string;
  sessions: number;
  sandbox: SandboxCapabilities;
}

export interface AstFinding {
  ruleId: string;
  severity: string;
  message: string;
  snippet?: string;
}

export interface AstVerdict {
  allowed: boolean;
  engine: string;
  riskLevel?: 'low' | 'medium' | 'high' | 'critical';
  findings: AstFinding[];
}

export interface EgressLogEntry {
  host: string;
  port?: number;
  allowed: boolean;
  status: number;
  reason?: string;
}

export interface RollbackResult {
  rolledBack: boolean;
  durationMs: number;
}

export interface Hunk {
  id: string;
  sessionId: string;
  laneId: string;
  branch: string | null;
  walPath: string | null;
  files: string[];
  diffText: string;
  astVerdict: AstVerdict;
  status: 'pending' | 'approved' | 'rejected' | 'conflict' | 'blocked' | 'failed' | 'rolled_back';
  conflictFiles: string[];
  applied: boolean;
  error: string | null;
  rollback: RollbackResult | null;
  createdAt: string;
  updatedAt: string;
  decidedAt: string | null;
}

export interface Session {
  id: string;
  name: string;
  repoRoot: string;
  allowHosts: string[];
  metadata: Record<string, unknown>;
  status: string;
  laneIds: string[];
  hunkIds: string[];
  hunks: Hunk[];
  walPaths: string[];
  eventsCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSessionInput {
  name?: string;
  repoRoot?: string;
  allowHosts?: string[];
  metadata?: Record<string, unknown>;
}

export interface LaneEdit {
  path: string;
  content?: string;
  action?: 'write' | 'delete';
}

export interface SwarmLaneInput {
  laneId?: string;
  baseRef?: string;
  diffText?: string;
  edits?: LaneEdit[];
  command?: string;
  commands?: string[];
}

export interface SwarmDispatchInput {
  sessionId: string;
  lanes: SwarmLaneInput[];
}

export interface LaneConflict {
  file: string;
  lanes: string[];
}

export interface ConflictReport {
  hasConflicts: boolean;
  conflicts: LaneConflict[];
}

export interface LaneSummary {
  laneId: string;
  hunkId: string;
  branch: string | null;
  files: string[];
  status: Hunk['status'];
  astAllowed: boolean;
  conflictFiles: string[];
  rollback: RollbackResult | null;
  error: string | null;
}

export interface SwarmDispatchResponse {
  sessionId: string;
  conflicts: ConflictReport;
  lanes: LaneSummary[];
  hunks: Hunk[];
}

export interface SessionEvent {
  id: string;
  seq: number;
  sessionId: string;
  type: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

export interface SessionEventsResponse {
  sessionId: string;
  events: SessionEvent[];
}

export interface StreamEventsOptions extends RequestOptions {
  since?: number;
  onEvent: (event: SessionEvent) => void;
}

export interface ApproveHunkInput {
  approved: boolean;
  apply?: boolean;
}

export interface CiVerifyInput {
  repoRoot?: string;
  diffText?: string;
  diffFile?: string;
  allowHosts?: string[];
  testCommand?: string;
  outputDir?: string;
  privateKeyPem?: string;
  publicKeyPem?: string;
  timeoutMs?: number;
  requireStrict?: boolean;
}

export interface CiTestSummary {
  exitCode: number;
  stdout: string;
  stderr: string;
  mode: 'strict' | 'degraded';
  backend: string;
  envStripped: boolean;
  durationMs: number;
  timedOut: boolean;
}

export interface CiVerifyReport {
  version: string;
  status: 'pass' | 'policy_violation' | 'runtime_error';
  exitCode: 0 | 1 | 2;
  reason: string | null;
  error: string | null;
  repoRoot: string | null;
  diffSha256: string | null;
  touchedFiles: string[];
  allowHosts: string[];
  testCommand: string | null;
  ast: AstVerdict;
  egressLog: EgressLogEntry[];
  test: CiTestSummary | null;
  rollback: RollbackResult | null;
  proof: {
    eventCount: number;
    headHash: string | null;
    keyId: string | null;
  };
  timestamp: string;
}

export interface CiVerifyResponse {
  exitCode: 0 | 1 | 2;
  status: 'pass' | 'policy_violation' | 'runtime_error';
  report: CiVerifyReport;
  auditJsonl: string;
  publicKeyPem: string;
  diffText: string;
}

export class SsanjApiError extends Error {
  status: number;
  code: string;
  body: unknown;
  constructor(status: number, code: string, message: string, body?: unknown);
}

export class SsanjClient {
  baseUrl: string;
  headers: Record<string, string>;
  constructor(options?: SsanjClientOptions);

  health(options?: RequestOptions): Promise<HealthResponse>;
  createSession(input?: CreateSessionInput, options?: RequestOptions): Promise<Session>;
  getSession(sessionId: string, options?: RequestOptions): Promise<Session>;
  dispatchSwarm(input: SwarmDispatchInput, options?: RequestOptions): Promise<SwarmDispatchResponse>;
  getSessionEvents(sessionId: string, options?: RequestOptions & { since?: number }): Promise<SessionEventsResponse>;
  streamSessionEvents(sessionId: string, options: StreamEventsOptions): Promise<void>;
  approveHunk(hunkId: string, input: ApproveHunkInput, options?: RequestOptions): Promise<Hunk>;
  ciVerify(input?: CiVerifyInput, options?: RequestOptions): Promise<CiVerifyResponse>;
}

export function createClient(options?: SsanjClientOptions): SsanjClient;
