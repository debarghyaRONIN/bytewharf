// Typed client for the Bytewharf API.

export type Role = 'reader' | 'writer' | 'admin' | 'none'

export interface User {
  id: number
  username: string
  email: string
  isAdmin: boolean
  createdAt: number
  disabled: boolean
  source: string
  twoFactor: boolean
}

export interface Project {
  id: number
  slug: string
  name: string
  description: string
  isPublic: boolean
  createdAt: number
}

export interface ProjectWithRole extends Project {
  role: Role
  permissions: string[]
  limited: boolean
}

export interface Member {
  userId: number
  username: string
  role: Role
}

export interface Repo {
  id: number
  slug: string
  project: string
  description: string
  defaultBranch: string
  cloneUrl: string
  /** Present when the server accepts Git over SSH. */
  sshCloneUrl: string | null
  empty: boolean
  createdAt: number
  /** 'importing' or 'failed' while being imported; null once ready. */
  importStatus: 'importing' | 'failed' | null
  importError: string | null
  /** The URL this repository is a read-only mirror of. */
  mirrorOf: string | null
}

export interface SshKey {
  id: number
  name: string
  publicKey: string
  fingerprint: string
  createdAt: number
  lastUsedAt: number | null
}

/** Another server to import from or mirror to. */
export interface RemoteInput {
  url: string
  username?: string
  password?: string
  mirror?: boolean
  intervalMinutes?: number
}

export interface Remote {
  id: number
  direction: 'pull' | 'push'
  url: string
  hasCredentials: boolean
  intervalMinutes: number
  syncedAt: number | null
  syncError: string | null
  createdAt: number
}

export interface Branch {
  name: string
  commit: string
}

export interface TreeEntry {
  name: string
  path: string
  type: 'dir' | 'file' | 'submodule'
  size: number
}

export interface Blob {
  path: string
  size: number
  binary: boolean
  truncated: boolean
  content: string
}

export interface Commit {
  sha: string
  shortSha: string
  title: string
  authorName: string
  authorEmail: string
  authoredAt: number
  /** Present when the commit is signed. */
  verification?: Verification
}

export interface Verification {
  verified: boolean
  signer: string | null
  reason: string | null
}

export interface GpgKey {
  id: number
  fingerprint: string
  emails: string[]
  createdAt: number
}

export interface ApiToken {
  id: number
  name: string
  createdAt: number
  lastUsedAt: number | null
}

export type PrState = 'open' | 'closed' | 'merged'
export type MergeMethod = 'merge' | 'squash' | 'rebase' | 'fast-forward'

export interface BranchRuleSettings {
  pattern: string
  requirePullRequest: boolean
  requiredApprovals: number
  dismissStaleApprovals: boolean
  requirePipeline: boolean
  blockForcePush: boolean
  blockDeletion: boolean
  adminsBypass: boolean
  requireCodeOwnerReview: boolean
  requireSignedCommits: boolean
  requireMergeQueue: boolean
}

export interface BranchRule extends BranchRuleSettings {
  id: number
  createdAt: number
  updatedAt: number
}

export interface Protection {
  rules: string[]
  requiredApprovals: number
  approvals: number
  requirePipeline: boolean
  blockers: string[]
  canBypass: boolean
  requireCodeOwnerReview: boolean
  requireSignedCommits: boolean
  requireMergeQueue: boolean
}

export interface OwnerGroup {
  owners: string[]
  paths: string[]
  approvedBy: string | null
}

export interface CodeOwnership {
  file: string | null
  groups: OwnerGroup[]
  errors: string[]
}

export interface QueueEntry {
  id: number
  prNumber: number
  prTitle: string
  targetBranch: string
  method: MergeMethod
  enqueuedBy: string
  status: 'waiting' | 'testing' | 'failed'
  baseSha: string | null
  headSha: string | null
  mergeSha: string | null
  runNumber: number | null
  error: string | null
  enqueuedAt: number
}

export const WEBHOOK_EVENTS = ['push', 'pull_request', 'pull_request_review', 'pull_request_comment', 'pipeline', 'deployment'] as const

export interface Webhook {
  id: number
  repo: string | null
  url: string
  hasSecret: boolean
  events: string[]
  active: boolean
  createdAt: number
  updatedAt: number
  lastStatus: 'delivered' | 'failed' | 'pending' | null
}

export interface WebhookInput {
  url: string
  repo?: string | null
  events: string[]
  active: boolean
  /** Leave out to keep the current secret; '' removes it. */
  secret?: string
}

export interface Delivery {
  id: number
  guid: string
  event: string
  payload: string
  status: 'delivered' | 'failed' | 'pending'
  attempts: number
  nextAttemptAt: number | null
  responseStatus: number | null
  responseBody: string | null
  error: string | null
  durationMs: number | null
  createdAt: number
  updatedAt: number
}

export interface PipelineTrigger {
  id: number
  name: string
  branch: string
  createdBy: string
  createdAt: number
  lastUsedAt: number | null
}

export interface PullRequest {
  number: number
  title: string
  body: string
  sourceBranch: string
  targetBranch: string
  author: string
  state: PrState
  mergeSha: string | null
  mergedBy: string | null
  createdAt: number
  updatedAt: number
  closedAt: number | null
}

export interface MergeCheck {
  upToDate: boolean
  canFastForward: boolean
  clean: boolean
  conflicts: string[]
}

export interface PullRequestView extends PullRequest {
  sourceSha: string | null
  targetSha: string | null
  mergeCheck: MergeCheck | null
  approvedBy: string[]
  changesRequestedBy: string[]
  check: Run | null
  protection: Protection | null
  codeOwners: CodeOwnership | null
  queue: QueueEntry | null
  permissions: { canComment: boolean; canReview: boolean; canMerge: boolean; canClose: boolean; canEdit: boolean }
}

export interface PrEvent {
  id: number
  author: string
  kind: 'comment' | 'approve' | 'request_changes' | 'closed' | 'reopened' | 'merged'
  body: string
  commitSha: string | null
  createdAt: number
}

export interface FileDiff {
  path: string
  oldPath: string | null
  status: 'added' | 'deleted' | 'renamed' | 'modified'
  additions: number
  deletions: number
  binary: boolean
  tooLarge: boolean
  patch: string
}

export interface Comparison {
  baseSha: string
  headSha: string
  mergeBase: string | null
  commits: Commit[]
  behind: number
  files: FileDiff[]
  filesTruncated: boolean
}

export type RunStatus = 'queued' | 'running' | 'success' | 'failure' | 'cancelled' | 'error'

export interface Run {
  number: number
  commitSha: string
  branch: string
  event: 'push' | 'pull_request' | 'manual' | 'merge_queue' | 'webhook' | 'schedule' | 'pipeline'
  prNumber: number | null
  status: RunStatus
  error: string
  triggeredBy: string | null
  runner: string | null
  cancelRequested: boolean
  createdAt: number
  startedAt: number | null
  finishedAt: number | null
}

export interface RunStep {
  idx: number
  jobId: number
  name: string
  image: string
  status: 'pending' | 'running' | 'success' | 'failure' | 'skipped' | 'cancelled'
  exitCode: number | null
  startedAt: number | null
  finishedAt: number | null
}

export type JobStatus = 'pending' | 'queued' | 'running' | 'waiting' | 'success' | 'failure' | 'cancelled' | 'skipped' | 'error'

/** Another run, as a link. */
export interface RunRef {
  repo: string
  number: number
  status: RunStatus
}

export interface JobApproval {
  username: string
  approved: boolean
  comment: string
  createdAt: number
}

export interface RunJob {
  id: number
  idx: number
  name: string
  group: string
  kind: 'steps' | 'approval' | 'trigger'
  status: JobStatus
  error: string
  attempt: number
  runner: string | null
  createdAt: number
  queuedAt: number | null
  startedAt: number | null
  finishedAt: number | null
  needs: string[]
  if: string | null
  matrix: Record<string, string>
  retries: number
  runsOn: string[]
  debug: boolean
  approval: {
    approvers: string[]
    minApprovals: number
    message: string
    approvals: JobApproval[]
    canApprove: boolean
  } | null
  downstream: RunRef | null
  steps: RunStep[]
}

export interface RunView extends Run {
  jobs: RunJob[]
  steps: RunStep[]
  upstream: RunRef | null
}

export interface PipelineSchedule {
  id: number
  name: string
  cron: string
  branch: string
  active: boolean
  nextRunAt: number | null
  lastRunAt: number | null
  lastRun: number | null
  lastError: string | null
  createdBy: string | null
  createdAt: number
}

export interface LogChunk {
  content: string
  nextOffset: number
  complete: boolean
}

export interface SecretPolicy {
  repos: string[]
  branches: string[]
  events: string[]
  allowPullRequests: boolean
}

export interface SecretMeta {
  name: string
  currentVersion: number
  versionCount: number
  rotateEveryDays: number | null
  rotatedAt: number | null
  nextRotationAt: number | null
  rotationDue: boolean
  connector: string | null
  connectorId: number | null
  externalRef: string
  policy: SecretPolicy
  createdAt: number
  updatedAt: number
}

export interface SecretVersion {
  version: number
  note: string
  createdBy: string
  createdAt: number
  active: boolean
}

export interface SecretUpsertInput {
  value?: string
  note?: string
  rotateEveryDays?: number | null
  connector?: string | null
  externalRef?: string
  policy?: SecretPolicy
}

export type ConnectorKind = 'vault' | 'aws_secrets_manager' | 'azure_key_vault'

export interface SecretConnector {
  id: number
  projectId: number | null
  scope: 'org' | 'project'
  slug: string
  name: string
  kind: ConnectorKind
  authMode: string
  config: Record<string, unknown>
  hasSecret: boolean
  enabled: boolean
  lastTestedAt: number | null
  lastStatus: 'ok' | 'error' | null
  lastError: string
  createdAt: number
  updatedAt: number
}

export interface ConnectorInput {
  slug: string
  name: string
  kind: ConnectorKind
  authMode: string
  config: Record<string, unknown>
  secret?: string
  enabled: boolean
}

export interface Runner {
  id: number
  name: string
  createdAt: number
  lastSeenAt: number | null
  labels: string[]
  paused: boolean
  version: string
  capacity: number
  executor: string
  /** A site admin confirmed it sandboxes jobs on a machine of its own. */
  isolated: boolean
  online: boolean
  jobs: { runnerId: number; repo: string; runNumber: number; job: string; startedAt: number | null }[]
}

export interface QueueReport {
  queued: number
  oldestQueuedAt: number | null
  byLabels: { labels: string[]; queued: number; oldestQueuedAt: number | null; runners: number }[]
  runnersOnline: number
  runnersPaused: number
  runningJobs: number
  capacity: number
}

export interface Artifact {
  id: number
  job: string | null
  path: string
  size: number
  sha256: string
  createdAt: number
  expiresAt: number | null
  available: boolean
}

export interface TestCase {
  job: string
  suite: string
  classname: string
  name: string
  status: 'passed' | 'failed' | 'error' | 'skipped'
  durationMs: number
  message: string
  attempts: number
  flaky: boolean
}

export interface RunTests {
  summary: { total: number; passed: number; failed: number; skipped: number; flaky: number; durationMs: number }
  tests: TestCase[]
}

export interface TestSummary {
  classname: string
  name: string
  runs: number
  failures: number
  flakyCommits: number
  avgDurationMs: number
  lastStatus: string
  lastRun: number
}

export interface TestRun {
  runNumber: number
  branch: string
  commitSha: string
  job: string
  attempt: number
  status: string
  durationMs: number
  message: string
  createdAt: number
}

export interface PipelineCache {
  id: number
  key: string
  /** The branch whose jobs saved it; jobs restore their own branch's caches, then the default branch's. */
  branch: string
  complete: boolean
  size: number
  createdAt: number
  lastUsedAt: number
}

export interface AppNotification {
  id: number
  kind: string
  title: string
  body: string
  link: string
  createdAt: number
  readAt: number | null
}

export interface PipelinePreview {
  error: string | null
  jobs: { name: string; group: string; kind: 'steps' | 'approval' | 'trigger'; needs: string[]; if: string | null; runsOn: string[]; steps: string[] }[]
  branches: string[]
  triggers: string[]
}

export interface ImageSummary {
  name: string
  tagCount: number
  createdAt: number
  updatedAt: number
}

export interface ImageTag {
  name: string
  digest: string
  mediaType: string
  totalSize: number
  updatedAt: number
}

export type WorkspaceStatus = 'starting' | 'running' | 'stopping' | 'stopped' | 'failed'

export interface WorkspaceTemplate {
  id: number
  projectId: number | null
  scope: 'org' | 'project'
  slug: string
  name: string
  description: string
  image: string
  homeDir: string
  cpus: string
  memory: string
  env: Record<string, string>
  ports: number[]
  setupScript: string
  createdAt: number
  updatedAt: number
}

export interface WorkspaceTemplateInput {
  slug: string
  name: string
  description: string
  image: string
  homeDir: string
  cpus: string
  memory: string
  env: Record<string, string>
  ports: number[]
  setupScript: string
}

export interface ForwardedPort {
  port: number
  url: string | null
}

export interface Workspace {
  id: number
  userId: number
  username: string
  repoId: number
  project: string
  repo: string
  label: string
  branch: string
  status: WorkspaceStatus
  error: string | null
  templateId: number | null
  templateName: string
  image: string
  homeDir: string
  cpus: string
  memory: string
  env: Record<string, string>
  secretNames: string[]
  ports: number[]
  forwardedPorts: ForwardedPort[]
  sshCommand: string | null
  setupScript: string
  snapshotId: number | null
  createdAt: number
  updatedAt: number
}

export interface WorkspaceList {
  enabled: boolean
  idleMinutes: number
  workspaces: Workspace[]
}

export interface ContainerStats {
  cpuPercent: string
  memUsage: string
  memPercent: string
  netIo: string
  blockIo: string
  pids: string
}

export interface WorkspaceMetrics {
  running: boolean
  stats: ContainerStats | null
  uptimeSeconds: number | null
  hostPort: number | null
  forwardedPorts: ForwardedPort[]
}

export interface WorkspaceSnapshot {
  id: number
  workspaceId: number | null
  userId: number
  username: string
  repoId: number
  project: string
  repo: string
  name: string
  description: string
  imageTag: string
  sizeBytes: number
  createdAt: number
}

export type LoginResult = User | { twoFactorRequired: true; ticket: string }

export interface TwoFactorStatus {
  enabled: boolean
  recoveryCodesLeft: number
  required: boolean
}

export interface TwoFactorSetup {
  secret: string
  uri: string
  qrSvg: string
}

export interface SessionInfo {
  id: string
  expiresAt: number
  current: boolean
}

export interface LinkedIdentity {
  provider: string
  providerName: string
  subject: string
  createdAt: number
  lastLogin: number | null
}

export interface PermissionInfo {
  key: string
  description: string
  org: boolean
}

export interface RoleDef {
  id: number
  name: string
  description: string
  permissions: string[]
  builtin: boolean
  bindings: number
}

export interface Group {
  id: number
  name: string
  description: string
  provider: string | null
  members: number
  createdAt: number
}

export interface GroupMember {
  userId: number
  username: string
  email: string
}

export interface ResourceGroup {
  id: number
  name: string
  description: string
  projects: string[]
  createdAt: number
}

export type BindingScope = 'org' | 'resource_group' | 'project' | 'repo'

export interface Binding {
  id: number
  scope: BindingScope
  scopeId: number
  scopeName: string
  subjectKind: 'user' | 'group'
  subjectId: number
  subjectName: string
  roleId: number
  role: string
  createdAt: number
}

export interface BindingInput {
  user?: string
  group?: string
  role: string
}

export interface MyAccess {
  orgPermissions: string[]
  groups: Group[]
  bindings: Binding[]
}

export interface UserAccessDetail extends MyAccess {
  identities: LinkedIdentity[]
}

export interface OrgSettings {
  openSignup: boolean
  requireTwoFactor: boolean
  passwordLogin: 'everyone' | 'admins'
  projectCreation: 'everyone' | 'permitted'
  allowPublicProjects: boolean
  sessionHours: number
  defaultBranch: string
  workspacesEnabled: boolean
  defaultMaxRepos: number
  defaultMaxStorageMb: number
  defaultMaxConcurrentRuns: number
  defaultMaxWorkspaces: number
  maintenanceMode: boolean
  /** Pipelines of untrusted projects run only on isolated runners. */
  requireIsolatedRunners: boolean
  /** Ids of projects whose jobs may also run on runners that are not isolated. */
  trustedRunnerProjects: number[]
}

export interface BackupRecord {
  id: number
  filename: string
  kind: 'full' | 'repo'
  repoId: number | null
  projectSlug: string
  repoSlug: string
  sizeBytes: number
  sha256: string
  schemaVersion: string
  createdBy: number | null
  createdAt: number
  notes: string
}

export interface VerifyBackupView {
  ok: boolean
  sha256Match: boolean
  archiveEntries: number
  databaseIntegrityOk: boolean
  kind: string
  schemaVersion: string
}

export interface RestoreResult {
  restored: boolean
  kind: string
  schemaVersion: string
  filesRestored: number
}

export interface ProjectQuota {
  projectId: number
  maxRepos: number
  maxStorageBytes: number
  maxConcurrentRuns: number
  maxWorkspaces: number
  defaultJobCpus: string
  defaultJobMemory: string
  updatedAt: number
}

export interface EffectiveQuota {
  maxRepos: number
  maxStorageBytes: number
  maxConcurrentRuns: number
  maxWorkspaces: number
  defaultJobCpus: string
  defaultJobMemory: string
  source: 'project' | 'org'
}

export interface RetentionPolicy {
  projectId: number | null
  pipelineRunDays: number
  artifactDays: number
  cacheDays: number
  webhookDeliveryDays: number
  backupKeepCount: number
  updatedAt: number
}

export interface RetentionSweepResult {
  deletedRuns: number
  deletedArtifacts: number
  deletedCaches: number
  deletedDeliveries: number
  deletedBackups: number
}

export interface ProjectUsageView {
  projectId: number
  projectSlug: string
  projectName: string
  reposCount: number
  activeRunsCount: number
  totalRunsCount: number
  workspacesCount: number
  gitBytes: number
  lfsBytes: number
  registryBytes: number
  buildFilesBytes: number
  snapshotBytes: number
  totalStorageBytes: number
  quota: EffectiveQuota
  retention: RetentionPolicy
}

export interface UsageTotals {
  projects: number
  repos: number
  activeRuns: number
  workspaces: number
  gitBytes: number
  lfsBytes: number
  registryBytes: number
  buildFilesBytes: number
  snapshotBytes: number
  totalStorageBytes: number
  backupsBytes: number
}

export interface OrgUsageView {
  projects: ProjectUsageView[]
  totals: UsageTotals
}

export interface SystemHealthView {
  status: string
  version: string
  instanceId: string
  uptimeSeconds: number
  maintenanceMode: boolean
  db: {
    migrations: string[]
    schemaVersion: string
    walMode: boolean
    foreignKeys: boolean
    integrityOk: boolean
    usersCount: number
    projectsCount: number
    reposCount: number
    totalRunners: number
    onlineRunners: number
    pausedRunners: number
    activeWebhooks: number
    pendingDeliveries: number
    failedDeliveries24h: number
    enabledSsoProviders: number
  }
  dbSizeBytes: number
  storage: {
    dataDir: string
    gitBytes: number
    lfsBytes: number
    registryBytes: number
    buildFilesBytes: number
    snapshotsBytes: number
    backupsBytes: number
    totalBytes: number
  }
  gitVersion: string
  dockerVersion: string | null
  sshEnabled: boolean
  auditEvents: number
  auditIntact: boolean
  upgrade: {
    currentVersion: string
    currentSchema: string
    updateChannel: string
    backupCount: number
    lastBackupAt: number | null
    checklist: string[]
  }
}

export interface DeploymentManifestsView {
  baseUrl: string
  version: string
  systemd: string
  dockerCompose: string
  kubernetes: string
  privateCloudEnv: string
  remoteRunner: string
}

export interface EnvironmentGroup {
  id: number
  projectId: number
  slug: string
  name: string
  description: string
  createdAt: number
}

export interface EnvironmentProtectionRules {
  minApprovals: number
  requiredApprovers: string[]
  allowedBranches: string[]
}

export interface FreezeWindow {
  id: number
  projectId: number | null
  name: string
  description: string
  environmentPattern: string
  startsAt: number
  endsAt: number
  active: boolean
  createdBy: number | null
  createdAt: number
}

export interface EnvironmentView {
  id: number
  projectId: number
  groupId: number | null
  slug: string
  name: string
  tier: 'development' | 'staging' | 'production' | 'other'
  url: string
  description: string
  protectionRules: EnvironmentProtectionRules
  variables: Record<string, string>
  createdAt: number
  updatedAt: number
  secretNames: { name: string; updatedAt: number }[]
  activeFreeze: FreezeWindow | null
  latestDeployment: DeploymentView | null
}

export interface DeploymentTemplate {
  id: number
  projectId: number | null
  slug: string
  name: string
  description: string
  strategy: 'basic' | 'rolling' | 'multi_env'
  stepsScript: string
  variables: Record<string, string>
  minApprovals: number
  createdAt: number
  updatedAt: number
}

export interface PipelineStage {
  environmentSlug: string
  autoPromote: boolean
  templateId?: number | null
}

export interface DeploymentPipeline {
  id: number
  projectId: number
  slug: string
  name: string
  repoId: number | null
  description: string
  stages: PipelineStage[]
  createdAt: number
  updatedAt: number
}

export interface DeploymentApproval {
  id: number
  deploymentId: number
  userId: number
  username: string
  decision: 'approved' | 'rejected'
  comment: string
  createdAt: number
}

export interface DeploymentView {
  id: number
  projectId: number
  repoId: number | null
  environmentId: number
  environmentSlug: string
  environmentName: string
  environmentTier: string
  templateId: number | null
  pipelineId: number | null
  stageIndex: number
  runId: number | null
  jobId: number | null
  number: number
  releaseRef: string
  commitSha: string
  strategy: string
  status: string
  summary: string
  variables: Record<string, string>
  rolledBackFromId: number | null
  triggeredBy: number | null
  triggeredByUsername: string | null
  createdAt: number
  startedAt: number | null
  finishedAt: number | null
  requiredApprovals: number
  approvals: DeploymentApproval[]
}

export type TargetKind = 'kubernetes' | 'docker' | 'ssh' | 'cloud'

export interface DeploymentTarget {
  id: number
  projectId: number | null
  slug: string
  name: string
  kind: TargetKind
  description: string
  config: Record<string, unknown>
  labels: string[]
  hasCredentials: boolean
  status: 'unknown' | 'healthy' | 'unreachable'
  statusMessage: string
  lastCheckedAt: number | null
  createdAt: number
  updatedAt: number
}

export interface HelmRelease {
  id: number
  projectId: number
  environmentId: number | null
  targetId: number
  name: string
  namespace: string
  chart: string
  version: string
  valuesYaml: string
  envValues: Record<string, string>
  revision: number
  status: string
  notes: string
  createdAt: number
  updatedAt: number
}

export interface HelmRevision {
  id: number
  releaseId: number
  revision: number
  chart: string
  version: string
  valuesYaml: string
  manifestRendered: string
  action: string
  status: string
  createdAt: number
}

export interface HelmReleaseDetail extends HelmRelease {
  mergedValuesYaml: string
  revisions: HelmRevision[]
}

export interface ManifestIssue {
  document: number
  severity: string
  message: string
}

export interface KubeManifest {
  id: number
  projectId: number
  environmentId: number | null
  targetId: number | null
  slug: string
  name: string
  namespace: string
  manifestYaml: string
  validationOk: boolean
  validationErrors: ManifestIssue[]
  lastAppliedAt: number | null
  lastAppliedStatus: string
  createdAt: number
  updatedAt: number
}

export interface MultiDeployResponse {
  allOk: boolean
  results: {
    targetId: number
    targetName: string
    kind: string
    ok: boolean
    message: string
  }[]
}

export interface RolloutStep {
  weight: number
  label: string
  pauseApproval: boolean
}

export interface HealthCheckSpec {
  name: string
  kind: 'http_health' | 'kubernetes_rollout'
  url: string
  expectedStatus: number
  maxLatencyMs: number
  namespace: string
  workload: string
}

export interface MetricRuleSpec {
  name: string
  url: string
  jsonKey: string
  maxThreshold: number | null
  minThreshold: number | null
  unit: string
}

export interface RolloutStrategy {
  id: number
  projectId: number
  slug: string
  name: string
  kind: 'canary' | 'blue_green' | 'rolling'
  description: string
  steps: RolloutStep[]
  healthChecks: HealthCheckSpec[]
  metricsRules: MetricRuleSpec[]
  autoRollback: boolean
  createdAt: number
  updatedAt: number
}

export interface DeploymentVerification {
  id: number
  rolloutId: number
  stepIndex: number
  checkName: string
  checkKind: string
  status: 'pass' | 'fail'
  value: number
  threshold: number
  unit: string
  latencyMs: number
  details: string
  checkedAt: number
}

export interface RolloutView {
  id: number
  projectId: number
  deploymentId: number
  environmentId: number
  targetId: number | null
  strategyId: number | null
  strategyKind: 'canary' | 'blue_green' | 'rolling'
  releaseRef: string
  status: string
  currentStep: number
  totalSteps: number
  currentWeight: number
  activeSlot: string
  candidateSlot: string
  steps: RolloutStep[]
  autoRollback: boolean
  summary: string
  startedAt: number
  updatedAt: number
  finishedAt: number | null
  verifications?: DeploymentVerification[]
}

export interface DriftItem {
  resource: string
  kind: string
  namespace: string
  reason: string
  fields: string[]
}

export interface GitopsApp {
  id: number
  projectId: number
  repoId: number
  targetId: number
  environmentId: number | null
  slug: string
  name: string
  branch: string
  path: string
  namespace: string
  autoSync: boolean
  prune: boolean
  selfHeal: boolean
  intervalSeconds: number
  syncStatus: string
  healthStatus: string
  lastCommitSha: string
  lastSyncedAt: number | null
  lastCheckedAt: number | null
  lastError: string
  driftSummary: DriftItem[]
}

export interface GitopsSyncEvent {
  id: number
  appId: number
  commitSha: string
  action: string
  status: string
  resourceCount: number
  driftedResources: DriftItem[]
  details: string
  createdAt: number
}

export interface CrdPackage {
  id: number
  projectId: number
  slug: string
  name: string
  groupName: string
  kind: string
  plural: string
  scope: 'Namespaced' | 'Cluster'
  description: string
  latestVersion: string
}

export interface CrdVersion {
  id: number
  crdId: number
  version: string
  crdYaml: string
  dependencies: { crdSlug: string; minVersion: string }[]
  validationOk: boolean
  published: boolean
  createdAt: number
}

export interface CrdInstallation {
  id: number
  crdId: number
  crdSlug: string
  targetId: number
  version: string
  status: string
  lastMessage: string
}

export interface CustomResourceRecord {
  id: number
  crdId: number
  targetId: number
  namespace: string
  name: string
  crYaml: string
  validationOk: boolean
  validationErrors: string[]
  status: string
  lastMessage: string
}

export interface ProjectOverrides {
  defaultBranch?: string | null
  workspacesEnabled?: boolean | null
  requireTwoFactor?: boolean | null
}

export interface EffectiveProjectSettings {
  defaultBranch: string
  workspacesEnabled: boolean
  requireTwoFactor: boolean
  projectCreation: string
  allowPublicProjects: boolean
}

export interface ProjectSettingsView {
  overrides: ProjectOverrides
  effective: EffectiveProjectSettings
}

export type SsoKind = 'oidc' | 'oauth2' | 'saml' | 'ldap'

export interface PublicSsoProvider {
  slug: string
  name: string
  kind: SsoKind
}

export interface SsoProvider {
  id: number
  slug: string
  name: string
  kind: SsoKind
  config: Record<string, unknown>
  hasSecret: boolean
  enabled: boolean
  createdAt: number
  redirectUri: string
  acsUrl: string
  spEntityId: string
}

export interface SsoProviderInput {
  slug: string
  name: string
  kind: SsoKind
  config: Record<string, unknown>
  secret?: string
  enabled: boolean
}

export interface AuditEvent {
  id: number
  at: number
  actorId: number | null
  actor: string
  action: string
  target: string
  projectId: number | null
  project: string | null
  ip: string
  status: number
  details: Record<string, unknown>
  prevHash: string
  hash: string
}

export interface AuditVerification {
  events: number
  intact: boolean
  firstBroken: number | null
  lastHash: string
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public code?: string,
  ) {
    super(message)
  }
}

// ---- Supply chain ----------------------------------------------------------------------------

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown'

export interface SigningKeyInfo {
  id: number
  keyId: string
  publicKey: string
  pem: string
  active: boolean
  createdAt: number
  retiredAt: number | null
}

export interface FindingCounts {
  critical: number
  high: number
  medium: number
  low: number
  unknown: number
}

export interface Sbom {
  id: number
  subjectKind: 'repo' | 'package' | 'image' | 'artifact'
  subjectName: string
  subjectVersion: string
  subjectDigest: string
  source: 'generated' | 'uploaded'
  format: 'cyclonedx' | 'spdx'
  repoId: number | null
  commitSha: string
  componentCount: number
  createdBy: string | null
  createdAt: number
  scannedAt: number | null
  openFindings: FindingCounts
}

export interface SbomCreated {
  sbom: Sbom
  files: string[]
  warnings: string[]
  findings: number
}

export interface SbomComponent {
  id: number
  sbomId: number
  ecosystem: string
  name: string
  version: string
  purl: string
  license: string
  origin: string
}

export interface VulnerabilityFinding {
  id: number
  sbomId: number
  subjectKind: string
  subjectName: string
  subjectVersion: string
  advisoryId: string
  aliases: string[]
  summary: string
  ecosystem: string
  componentName: string
  componentVersion: string
  severity: Severity
  fixedVersion: string
  status: 'open' | 'ignored'
  ignoreReason: string
  ignoredBy: string | null
  createdAt: number
}

export interface SbomDetail {
  sbom: Sbom
  components: SbomComponent[]
  findings: VulnerabilityFinding[]
  licenses: Record<string, number>
}

export interface ComponentUse {
  sbomId: number
  subjectKind: string
  subjectName: string
  subjectVersion: string
  ecosystem: string
  name: string
  version: string
  purl: string
}

export interface Advisory {
  id: number
  advisoryId: string
  aliases: string[]
  summary: string
  details: string
  severity: Severity
  publishedAt: number | null
  modifiedAt: number | null
  importedAt: number
  withdrawn: boolean
  references: string[]
  packages: { ecosystem: string; name: string; fixedVersion: string; versions: string[] }[]
}

export interface Attestation {
  id: number
  subjectName: string
  subjectDigest: string
  predicateType: string
  statement: Record<string, unknown>
  envelope: Record<string, unknown>
  keyId: string
  runId: number | null
  sbomId: number | null
  createdBy: string | null
  createdAt: number
}

export interface VerifyPolicy {
  requireProvenance?: boolean
  requireSbom?: boolean
  failOn?: 'critical' | 'high' | 'medium' | 'low' | 'none'
}

export interface VerifyResult {
  digest: string
  verified: boolean
  attestations: {
    id: number
    predicateType: string
    subjectName: string
    keyId: string
    signatureValid: boolean
    builder: string | null
    runId: number | null
    createdAt: number
  }[]
  provenance: boolean
  sbom: boolean
  sboms: number
  vulnerabilities: FindingCounts
  reasons: string[]
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { 'X-Bytewharf-Request': '1' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  })
  if (res.status === 204) return undefined as T
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText, data.code)
  return data as T
}

const enc = encodeURIComponent
const repoPath = (project: string, repo: string) => `/projects/${enc(project)}/repos/${enc(repo)}`
const pullPath = (project: string, repo: string, n: number) => `${repoPath(project, repo)}/pulls/${n}`
const query = (params: Record<string, string | undefined>) => {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v)
  const s = q.toString()
  return s ? `?${s}` : ''
}

export const api = {
  setup: () => request<{ needsFirstUser: boolean; signupOpen: boolean }>('GET', '/setup'),
  signup: (username: string, email: string, password: string) =>
    request<User>('POST', '/auth/signup', { username, email, password }),
  login: (login: string, password: string) => request<LoginResult>('POST', '/auth/login', { login, password }),
  loginSecondFactor: (ticket: string, code: string) =>
    request<User>('POST', '/auth/login/two-factor', { ticket, code }),
  logout: () => request<void>('POST', '/auth/logout'),
  me: () => request<User>('GET', '/user'),
  changePassword: (currentPassword: string, newPassword: string) =>
    request<void>('PUT', '/user/password', { currentPassword, newPassword }),
  sessions: () => request<SessionInfo[]>('GET', '/user/sessions'),
  endSession: (id: string) => request<void>('DELETE', `/user/sessions/${enc(id)}`),
  endOtherSessions: () => request<void>('DELETE', '/user/sessions/others'),
  twoFactorStatus: () => request<TwoFactorStatus>('GET', '/user/two-factor'),
  twoFactorSetup: () => request<TwoFactorSetup>('POST', '/user/two-factor/setup'),
  twoFactorEnable: (code: string) => request<{ recoveryCodes: string[] }>('POST', '/user/two-factor/enable', { code }),
  twoFactorDisable: (code: string) => request<void>('POST', '/user/two-factor/disable', { code }),
  twoFactorRecoveryCodes: (code: string) =>
    request<{ recoveryCodes: string[] }>('POST', '/user/two-factor/recovery-codes', { code }),
  identities: () => request<LinkedIdentity[]>('GET', '/user/identities'),
  unlinkIdentity: (provider: string) => request<void>('DELETE', `/user/identities/${enc(provider)}`),
  myAccess: () => request<MyAccess>('GET', '/user/access'),
  searchUsers: (q?: string) => request<{ id: number; username: string }[]>('GET', `/users${query({ q })}`),
  publicSsoProviders: () =>
    request<{ providers: PublicSsoProvider[]; settings: { passwordLogin: 'everyone' | 'admins' } }>('GET', '/sso/providers'),

  permissions: () => request<PermissionInfo[]>('GET', '/permissions'),
  roles: () => request<RoleDef[]>('GET', '/roles'),
  createRole: (r: { name: string; description: string; permissions: string[] }) =>
    request<RoleDef>('POST', '/admin/roles', r),
  updateRole: (id: number, r: { name: string; description: string; permissions: string[] }) =>
    request<RoleDef>('PUT', `/admin/roles/${id}`, r),
  deleteRole: (id: number) => request<void>('DELETE', `/admin/roles/${id}`),

  groups: () => request<Group[]>('GET', '/groups'),
  groupMembers: (id: number) => request<GroupMember[]>('GET', `/groups/${id}/members`),
  createGroup: (g: { name: string; description: string; provider?: string | null }) =>
    request<Group>('POST', '/admin/groups', g),
  updateGroup: (id: number, g: { name: string; description: string; provider?: string | null }) =>
    request<Group>('PUT', `/admin/groups/${id}`, g),
  deleteGroup: (id: number) => request<void>('DELETE', `/admin/groups/${id}`),
  addGroupMember: (id: number, username: string) =>
    request<void>('PUT', `/admin/groups/${id}/members/${enc(username)}`, {}),
  removeGroupMember: (id: number, username: string) =>
    request<void>('DELETE', `/admin/groups/${id}/members/${enc(username)}`),

  resourceGroups: () => request<ResourceGroup[]>('GET', '/admin/resource-groups'),
  createResourceGroup: (rg: { name: string; description: string; projects: string[] }) =>
    request<ResourceGroup>('POST', '/admin/resource-groups', rg),
  updateResourceGroup: (id: number, rg: { name: string; description: string; projects: string[] }) =>
    request<ResourceGroup>('PUT', `/admin/resource-groups/${id}`, rg),
  deleteResourceGroup: (id: number) => request<void>('DELETE', `/admin/resource-groups/${id}`),
  resourceGroupBindings: (id: number) => request<Binding[]>('GET', `/admin/resource-groups/${id}/access`),
  addResourceGroupBinding: (id: number, b: BindingInput) =>
    request<Binding>('POST', `/admin/resource-groups/${id}/access`, b),
  removeResourceGroupBinding: (id: number, binding: number) =>
    request<void>('DELETE', `/admin/resource-groups/${id}/access/${binding}`),

  orgBindings: () => request<Binding[]>('GET', '/admin/access'),
  addOrgBinding: (b: BindingInput) => request<Binding>('POST', '/admin/access', b),
  removeOrgBinding: (id: number) => request<void>('DELETE', `/admin/access/${id}`),

  adminUsers: () => request<User[]>('GET', '/admin/users'),
  adminCreateUser: (u: { username: string; email: string; password: string }) =>
    request<User>('POST', '/admin/users', u),
  adminUpdateUser: (username: string, u: { isAdmin?: boolean; disabled?: boolean }) =>
    request<User>('PATCH', `/admin/users/${enc(username)}`, u),
  adminResetTwoFactor: (username: string) =>
    request<void>('DELETE', `/admin/users/${enc(username)}/two-factor`),
  adminUserAccess: (username: string) => request<UserAccessDetail>('GET', `/admin/users/${enc(username)}/access`),

  orgSettings: () => request<OrgSettings>('GET', '/admin/settings'),
  updateOrgSettings: (s: Partial<OrgSettings>) => request<OrgSettings>('PATCH', '/admin/settings', s),
  ssoProviders: () => request<SsoProvider[]>('GET', '/admin/sso-providers'),
  createSsoProvider: (p: SsoProviderInput) => request<SsoProvider>('POST', '/admin/sso-providers', p),
  updateSsoProvider: (id: number, p: SsoProviderInput) => request<SsoProvider>('PUT', `/admin/sso-providers/${id}`, p),
  deleteSsoProvider: (id: number) => request<void>('DELETE', `/admin/sso-providers/${id}`),

  adminAudit: (f?: { actor?: string; action?: string; project?: string; limit?: number }) =>
    request<AuditEvent[]>(
      'GET',
      `/admin/audit${query({ actor: f?.actor, action: f?.action, project: f?.project, limit: f?.limit ? String(f.limit) : undefined })}`,
    ),
  verifyAudit: () => request<AuditVerification>('GET', '/admin/audit/verify'),
  auditExportUrl: (format: 'jsonl' | 'csv', f?: { actor?: string; action?: string; project?: string }) =>
    `/api/v1/admin/audit/export${query({ format, actor: f?.actor, action: f?.action, project: f?.project })}`,

  projectAccess: (slug: string) =>
    request<{ bindings: Binding[]; inherited: Binding[] }>('GET', `/projects/${enc(slug)}/access`),
  addProjectBinding: (slug: string, b: BindingInput) =>
    request<Binding>('POST', `/projects/${enc(slug)}/access`, b),
  removeProjectBinding: (slug: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(slug)}/access/${id}`),
  repoAccess: (project: string, repo: string) =>
    request<Binding[]>('GET', `${repoPath(project, repo)}/access`),
  addRepoBinding: (project: string, repo: string, b: BindingInput) =>
    request<Binding>('POST', `${repoPath(project, repo)}/access`, b),
  removeRepoBinding: (project: string, repo: string, id: number) =>
    request<void>('DELETE', `${repoPath(project, repo)}/access/${id}`),
  projectSettings: (slug: string) => request<ProjectSettingsView>('GET', `/projects/${enc(slug)}/settings`),
  updateProjectSettings: (slug: string, s: ProjectOverrides) =>
    request<ProjectSettingsView>('PATCH', `/projects/${enc(slug)}/settings`, s),
  editProject: (slug: string, p: { name?: string; description?: string; isPublic?: boolean }) =>
    request<Project>('PATCH', `/projects/${enc(slug)}`, p),
  projectAudit: (slug: string, f?: { actor?: string; action?: string; limit?: number }) =>
    request<AuditEvent[]>(
      'GET',
      `/projects/${enc(slug)}/audit${query({ actor: f?.actor, action: f?.action, limit: f?.limit ? String(f.limit) : undefined })}`,
    ),

  tokens: () => request<ApiToken[]>('GET', '/user/tokens'),
  createToken: (name: string) => request<ApiToken & { token: string }>('POST', '/user/tokens', { name }),
  deleteToken: (id: number) => request<void>('DELETE', `/user/tokens/${id}`),
  sshKeys: () => request<SshKey[]>('GET', '/user/keys'),
  addSshKey: (k: { name: string; publicKey: string }) => request<SshKey>('POST', '/user/keys', k),
  deleteSshKey: (id: number) => request<void>('DELETE', `/user/keys/${id}`),
  gpgKeys: () => request<GpgKey[]>('GET', '/user/gpg-keys'),
  addGpgKey: (armoredKey: string) => request<GpgKey>('POST', '/user/gpg-keys', { armoredKey }),
  deleteGpgKey: (id: number) => request<void>('DELETE', `/user/gpg-keys/${id}`),

  projects: () => request<Project[]>('GET', '/projects'),
  project: (slug: string) => request<ProjectWithRole>('GET', `/projects/${enc(slug)}`),
  createProject: (p: { slug: string; name: string; description: string; isPublic: boolean }) =>
    request<Project>('POST', '/projects', p),
  members: (slug: string) => request<Member[]>('GET', `/projects/${enc(slug)}/members`),
  setMember: (slug: string, username: string, role: Role) =>
    request<Member>('PUT', `/projects/${enc(slug)}/members/${enc(username)}`, { role }),
  removeMember: (slug: string, username: string) =>
    request<void>('DELETE', `/projects/${enc(slug)}/members/${enc(username)}`),

  repos: (project: string) => request<Repo[]>('GET', `/projects/${enc(project)}/repos`),
  createRepo: (project: string, r: { slug: string; description: string; defaultBranch: string; import?: RemoteInput }) =>
    request<Repo>('POST', `/projects/${enc(project)}/repos`, r),
  repo: (project: string, repo: string) => request<Repo>('GET', repoPath(project, repo)),
  deleteRepo: (project: string, repo: string) => request<void>('DELETE', repoPath(project, repo)),
  remotes: (project: string, repo: string) => request<Remote[]>('GET', `${repoPath(project, repo)}/remotes`),
  addRemote: (project: string, repo: string, r: RemoteInput) => request<Remote>('POST', `${repoPath(project, repo)}/remotes`, r),
  deleteRemote: (project: string, repo: string, id: number) =>
    request<void>('DELETE', `${repoPath(project, repo)}/remotes/${id}`),
  syncRemote: (project: string, repo: string, id: number) =>
    request<void>('POST', `${repoPath(project, repo)}/remotes/${id}/sync`, {}),
  branches: (project: string, repo: string) => request<Branch[]>('GET', `${repoPath(project, repo)}/branches`),
  tree: (project: string, repo: string, ref: string, path: string) =>
    request<TreeEntry[]>('GET', `${repoPath(project, repo)}/tree${query({ ref, path })}`),
  file: (project: string, repo: string, ref: string, path: string) =>
    request<Blob>('GET', `${repoPath(project, repo)}/file${query({ ref, path })}`),
  commits: (project: string, repo: string, ref: string, path?: string) =>
    request<Commit[]>('GET', `${repoPath(project, repo)}/commits${query({ ref, path })}`),

  compare: (project: string, repo: string, base: string, head: string) =>
    request<Comparison & { mergeCheck: MergeCheck }>('GET', `${repoPath(project, repo)}/compare${query({ base, head })}`),
  pulls: (project: string, repo: string, state: PrState | 'all') =>
    request<PullRequest[]>('GET', `${repoPath(project, repo)}/pulls${query({ state })}`),
  createPull: (project: string, repo: string, p: { title: string; body: string; sourceBranch: string; targetBranch: string }) =>
    request<PullRequest>('POST', `${repoPath(project, repo)}/pulls`, p),
  pull: (project: string, repo: string, n: number) => request<PullRequestView>('GET', `${pullPath(project, repo, n)}`),
  editPull: (project: string, repo: string, n: number, title: string, body: string) =>
    request<void>('PATCH', pullPath(project, repo, n), { title, body }),
  pullEvents: (project: string, repo: string, n: number) => request<PrEvent[]>('GET', `${pullPath(project, repo, n)}/events`),
  pullDiff: (project: string, repo: string, n: number) => request<Comparison>('GET', `${pullPath(project, repo, n)}/diff`),
  commentPull: (project: string, repo: string, n: number, body: string) =>
    request<PrEvent>('POST', `${pullPath(project, repo, n)}/comments`, { body }),
  reviewPull: (project: string, repo: string, n: number, verdict: 'approve' | 'request_changes', body: string) =>
    request<PrEvent>('POST', `${pullPath(project, repo, n)}/reviews`, { verdict, body }),
  mergePull: (project: string, repo: string, n: number, method: MergeMethod, message: string, bypassRules = false) =>
    request<PullRequest>('POST', `${pullPath(project, repo, n)}/merge`, { method, message, bypassRules }),
  branchRules: (project: string, repo: string) => request<BranchRule[]>('GET', `${repoPath(project, repo)}/branch-rules`),
  createBranchRule: (project: string, repo: string, r: BranchRuleSettings) =>
    request<BranchRule>('POST', `${repoPath(project, repo)}/branch-rules`, r),
  updateBranchRule: (project: string, repo: string, id: number, r: BranchRuleSettings) =>
    request<BranchRule>('PUT', `${repoPath(project, repo)}/branch-rules/${id}`, r),
  deleteBranchRule: (project: string, repo: string, id: number) =>
    request<void>('DELETE', `${repoPath(project, repo)}/branch-rules/${id}`),
  queue: (project: string, repo: string) => request<QueueEntry[]>('GET', `${repoPath(project, repo)}/queue`),
  enqueuePull: (project: string, repo: string, n: number, method: MergeMethod) =>
    request<QueueEntry>('POST', `${pullPath(project, repo, n)}/queue`, { method }),
  dequeuePull: (project: string, repo: string, n: number) => request<void>('DELETE', `${pullPath(project, repo, n)}/queue`),

  webhooks: (project: string) => request<Webhook[]>('GET', `/projects/${enc(project)}/webhooks`),
  createWebhook: (project: string, w: WebhookInput) => request<Webhook>('POST', `/projects/${enc(project)}/webhooks`, w),
  updateWebhook: (project: string, id: number, w: WebhookInput) =>
    request<Webhook>('PUT', `/projects/${enc(project)}/webhooks/${id}`, w),
  deleteWebhook: (project: string, id: number) => request<void>('DELETE', `/projects/${enc(project)}/webhooks/${id}`),
  deliveries: (project: string, id: number) =>
    request<Delivery[]>('GET', `/projects/${enc(project)}/webhooks/${id}/deliveries`),
  redeliver: (project: string, id: number, delivery: number) =>
    request<void>('POST', `/projects/${enc(project)}/webhooks/${id}/deliveries/${delivery}/redeliver`, {}),
  pingWebhook: (project: string, id: number) => request<void>('POST', `/projects/${enc(project)}/webhooks/${id}/ping`, {}),
  triggers: (project: string, repo: string) => request<PipelineTrigger[]>('GET', `${repoPath(project, repo)}/triggers`),
  createTrigger: (project: string, repo: string, t: { name: string; branch: string }) =>
    request<PipelineTrigger & { url: string }>('POST', `${repoPath(project, repo)}/triggers`, t),
  deleteTrigger: (project: string, repo: string, id: number) =>
    request<void>('DELETE', `${repoPath(project, repo)}/triggers/${id}`),

  closePull: (project: string, repo: string, n: number) => request<PullRequest>('POST', `${pullPath(project, repo, n)}/close`),
  reopenPull: (project: string, repo: string, n: number) => request<PullRequest>('POST', `${pullPath(project, repo, n)}/reopen`),

  runs: (project: string, repo: string) => request<Run[]>('GET', `${repoPath(project, repo)}/runs`),
  startRun: (project: string, repo: string, branch: string) =>
    request<Run>('POST', `${repoPath(project, repo)}/runs`, { branch }),
  run: (project: string, repo: string, n: number) => request<RunView>('GET', `${repoPath(project, repo)}/runs/${n}`),
  cancelRun: (project: string, repo: string, n: number) =>
    request<void>('POST', `${repoPath(project, repo)}/runs/${n}/cancel`),
  retryRun: (project: string, repo: string, n: number, debug = false) =>
    request<void>('POST', `${repoPath(project, repo)}/runs/${n}/retry`, { debug }),
  approveJob: (project: string, repo: string, n: number, job: number, approve: boolean, comment: string) =>
    request<void>('POST', `${repoPath(project, repo)}/runs/${n}/jobs/${job}/approve`, { approve, comment }),
  schedules: (project: string, repo: string) => request<PipelineSchedule[]>('GET', `${repoPath(project, repo)}/schedules`),
  createSchedule: (project: string, repo: string, s: { name: string; cron: string; branch: string; active: boolean }) =>
    request<PipelineSchedule>('POST', `${repoPath(project, repo)}/schedules`, s),
  updateSchedule: (project: string, repo: string, id: number, s: { name: string; cron: string; branch: string; active: boolean }) =>
    request<PipelineSchedule>('PUT', `${repoPath(project, repo)}/schedules/${id}`, s),
  deleteSchedule: (project: string, repo: string, id: number) =>
    request<void>('DELETE', `${repoPath(project, repo)}/schedules/${id}`),
  runSchedule: (project: string, repo: string, id: number) =>
    request<Run>('POST', `${repoPath(project, repo)}/schedules/${id}/run`, {}),
  stepLog: (project: string, repo: string, n: number, idx: number, offset: number) =>
    request<LogChunk>('GET', `${repoPath(project, repo)}/runs/${n}/steps/${idx}/log?offset=${offset}`),

  secrets: (project: string) => request<SecretMeta[]>('GET', `/projects/${enc(project)}/secrets`),
  setSecret: (project: string, name: string, input: SecretUpsertInput) =>
    request<void>('PUT', `/projects/${enc(project)}/secrets/${enc(name)}`, input),
  deleteSecret: (project: string, name: string) => request<void>('DELETE', `/projects/${enc(project)}/secrets/${enc(name)}`),
  secretVersions: (project: string, name: string) =>
    request<SecretVersion[]>('GET', `/projects/${enc(project)}/secrets/${enc(name)}/versions`),
  rollbackSecret: (project: string, name: string, version: number) =>
    request<SecretMeta>('POST', `/projects/${enc(project)}/secrets/${enc(name)}/rollback`, { version }),
  rotateSecret: (project: string, name: string, body: { value?: string; generate?: boolean; note?: string }) =>
    request<SecretMeta>('POST', `/projects/${enc(project)}/secrets/${enc(name)}/rotate`, body),

  orgConnectors: () => request<SecretConnector[]>('GET', '/admin/connectors'),
  createOrgConnector: (c: ConnectorInput) => request<SecretConnector>('POST', '/admin/connectors', c),
  updateOrgConnector: (id: number, c: ConnectorInput) => request<SecretConnector>('PUT', `/admin/connectors/${id}`, c),
  deleteOrgConnector: (id: number) => request<void>('DELETE', `/admin/connectors/${id}`),
  testOrgConnector: (id: number) =>
    request<{ ok: boolean; error: string; connector: SecretConnector }>('POST', `/admin/connectors/${id}/test`, {}),

  projectConnectors: (project: string) => request<SecretConnector[]>('GET', `/projects/${enc(project)}/connectors`),
  createProjectConnector: (project: string, c: ConnectorInput) =>
    request<SecretConnector>('POST', `/projects/${enc(project)}/connectors`, c),
  updateProjectConnector: (project: string, id: number, c: ConnectorInput) =>
    request<SecretConnector>('PUT', `/projects/${enc(project)}/connectors/${id}`, c),
  deleteProjectConnector: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/connectors/${id}`),
  testProjectConnector: (project: string, id: number) =>
    request<{ ok: boolean; error: string; connector: SecretConnector }>('POST', `/projects/${enc(project)}/connectors/${id}/test`, {}),

  images: (project: string) =>
    request<{ registry: string; images: ImageSummary[] }>('GET', `/projects/${enc(project)}/images`),
  imageTags: (project: string, name: string) =>
    request<ImageTag[]>('GET', `/projects/${enc(project)}/images/tags${query({ name })}`),
  deleteImageTag: (project: string, name: string, tag: string) =>
    request<void>('DELETE', `/projects/${enc(project)}/images/tags/${enc(tag)}${query({ name })}`),
  deleteImage: (project: string, name: string) =>
    request<void>('DELETE', `/projects/${enc(project)}/images${query({ name })}`),

  workspaces: (all = false) => request<WorkspaceList>('GET', `/workspaces${all ? '?all=true' : ''}`),
  createWorkspace: (
    project: string,
    repo: string,
    branch: string,
    opts?: { template?: string; env?: Record<string, string>; secretNames?: string[]; ports?: number[]; snapshotId?: number },
  ) => request<Workspace>('POST', '/workspaces', { project, repo, branch, ...opts }),
  updateWorkspaceConfig: (
    id: number,
    cfg: { env?: Record<string, string>; secretNames?: string[]; ports?: number[] },
  ) => request<Workspace>('PATCH', `/workspaces/${id}`, cfg),
  workspaceMetrics: (id: number) => request<WorkspaceMetrics>('GET', `/workspaces/${id}/metrics`),
  startWorkspace: (id: number) => request<Workspace>('POST', `/workspaces/${id}/start`),
  stopWorkspace: (id: number) => request<Workspace>('POST', `/workspaces/${id}/stop`),
  deleteWorkspace: (id: number) => request<void>('DELETE', `/workspaces/${id}`),
  openWorkspace: (id: number) => request<{ url: string }>('POST', `/workspaces/${id}/open`),

  orgWorkspaceTemplates: () => request<WorkspaceTemplate[]>('GET', '/admin/workspace-templates'),
  createOrgWorkspaceTemplate: (t: WorkspaceTemplateInput) =>
    request<WorkspaceTemplate>('POST', '/admin/workspace-templates', t),
  updateOrgWorkspaceTemplate: (id: number, t: WorkspaceTemplateInput) =>
    request<WorkspaceTemplate>('PUT', `/admin/workspace-templates/${id}`, t),
  deleteOrgWorkspaceTemplate: (id: number) => request<void>('DELETE', `/admin/workspace-templates/${id}`),

  projectWorkspaceTemplates: (project: string) =>
    request<WorkspaceTemplate[]>('GET', `/projects/${enc(project)}/workspace-templates`),
  createProjectWorkspaceTemplate: (project: string, t: WorkspaceTemplateInput) =>
    request<WorkspaceTemplate>('POST', `/projects/${enc(project)}/workspace-templates`, t),
  updateProjectWorkspaceTemplate: (project: string, id: number, t: WorkspaceTemplateInput) =>
    request<WorkspaceTemplate>('PUT', `/projects/${enc(project)}/workspace-templates/${id}`, t),
  deleteProjectWorkspaceTemplate: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/workspace-templates/${id}`),

  workspaceSnapshots: (all = false) =>
    request<WorkspaceSnapshot[]>('GET', `/workspaces/snapshots${all ? '?all=true' : ''}`),
  createWorkspaceSnapshot: (id: number, body: { name: string; description: string }) =>
    request<WorkspaceSnapshot>('POST', `/workspaces/${id}/snapshots`, body),
  deleteWorkspaceSnapshot: (id: number) => request<void>('DELETE', `/workspaces/snapshots/${id}`),

  runners: () => request<Runner[]>('GET', '/admin/runners'),
  createRunner: (name: string, executor = 'docker', isolated = false) =>
    request<{ runner: Runner; token: string }>('POST', '/admin/runners', { name, executor, isolated }),
  setRunnerIsolated: (id: number, isolated: boolean) => request<Runner>('PUT', `/admin/runners/${id}`, { isolated }),
  deleteRunner: (id: number) => request<void>('DELETE', `/admin/runners/${id}`),
  pauseRunner: (id: number, paused: boolean) => request<Runner>('PUT', `/admin/runners/${id}`, { paused }),
  runnerQueue: () => request<QueueReport>('GET', '/admin/runners/queue'),
  notifications: () => request<{ unread: number; items: AppNotification[] }>('GET', '/user/notifications'),
  readNotifications: (id?: number) => request<void>('POST', '/user/notifications/read', id === undefined ? {} : { id }),
  runArtifacts: (project: string, repo: string, n: number) =>
    request<Artifact[]>('GET', `${repoPath(project, repo)}/runs/${n}/artifacts`),
  artifactUrl: (project: string, repo: string, n: number, id: number) =>
    `/api/v1${repoPath(project, repo)}/runs/${n}/artifacts/${id}`,
  runTests: (project: string, repo: string, n: number) => request<RunTests>('GET', `${repoPath(project, repo)}/runs/${n}/tests`),
  repoTests: (project: string, repo: string) => request<TestSummary[]>('GET', `${repoPath(project, repo)}/tests`),
  testHistory: (project: string, repo: string, classname: string, name: string) =>
    request<TestRun[]>(
      'GET',
      `${repoPath(project, repo)}/tests/history?classname=${encodeURIComponent(classname)}&name=${encodeURIComponent(name)}`,
    ),
  caches: (project: string, repo: string) => request<PipelineCache[]>('GET', `${repoPath(project, repo)}/caches`),
  deleteCache: (project: string, repo: string, id: number) => request<void>('DELETE', `${repoPath(project, repo)}/caches/${id}`),
  validatePipeline: (project: string, repo: string, source: string, branch?: string) =>
    request<PipelinePreview>('POST', `${repoPath(project, repo)}/pipeline/validate`, { source, branch }),
  commitFile: (
    project: string,
    repo: string,
    edit: { branch: string; path: string; content: string; message: string; baseSha?: string; newBranch?: string },
  ) => request<{ branch: string; commit: string }>('PUT', `${repoPath(project, repo)}/files`, edit),

  adminBackups: () => request<BackupRecord[]>('GET', '/admin/backups'),
  createBackup: (notes = '') => request<BackupRecord>('POST', '/admin/backups', { notes }),
  backupDownloadUrl: (id: number) => `/api/v1/admin/backups/${id}/download`,
  verifyBackup: (id: number) => request<VerifyBackupView>('POST', `/admin/backups/${id}/verify`, {}),
  restoreBackup: (id: number) => request<RestoreResult>('POST', `/admin/backups/${id}/restore`, {}),
  deleteBackup: (id: number) => request<void>('DELETE', `/admin/backups/${id}`),

  repoBackups: (project: string, repo: string) =>
    request<BackupRecord[]>('GET', `${repoPath(project, repo)}/backups`),
  createRepoBackup: (project: string, repo: string, notes = '') =>
    request<BackupRecord>('POST', `${repoPath(project, repo)}/backups`, { notes }),
  repoBackupDownloadUrl: (project: string, repo: string, id: number) =>
    `/api/v1${repoPath(project, repo)}/backups/${id}/download`,
  restoreRepoBackup: (project: string, repo: string, id: number) =>
    request<RestoreResult>('POST', `${repoPath(project, repo)}/backups/${id}/restore`, {}),
  deleteRepoBackup: (project: string, repo: string, id: number) =>
    request<void>('DELETE', `${repoPath(project, repo)}/backups/${id}`),

  orgRetention: () => request<RetentionPolicy>('GET', '/admin/retention'),
  updateOrgRetention: (p: Omit<RetentionPolicy, 'projectId' | 'updatedAt'>) =>
    request<RetentionPolicy>('PUT', '/admin/retention', p),
  runRetention: () => request<RetentionSweepResult>('POST', '/admin/retention/run', {}),
  projectRetention: (project: string) =>
    request<RetentionPolicy>('GET', `/projects/${enc(project)}/retention`),
  updateProjectRetention: (project: string, p: Omit<RetentionPolicy, 'projectId' | 'updatedAt'>) =>
    request<RetentionPolicy>('PUT', `/projects/${enc(project)}/retention`, p),

  adminUsage: () => request<OrgUsageView>('GET', '/admin/usage'),
  projectUsage: (project: string) => request<ProjectUsageView>('GET', `/projects/${enc(project)}/usage`),
  adminQuotas: () => request<ProjectQuota[]>('GET', '/admin/quotas'),
  updateProjectQuota: (
    project: string,
    q: Omit<ProjectQuota, 'projectId' | 'updatedAt'>,
  ) => request<ProjectQuota>('PUT', `/admin/quotas/${enc(project)}`, q),

  adminSystem: () => request<SystemHealthView>('GET', '/admin/system'),
  setMaintenance: (maintenanceMode: boolean) =>
    request<OrgSettings>('POST', '/admin/system/maintenance', { maintenanceMode }),
  vacuumDb: () =>
    request<{ integrityOk: boolean; dbSizeBytes: number }>('POST', '/admin/system/vacuum', {}),
  adminDeployment: () => request<DeploymentManifestsView>('GET', '/admin/deployment'),

  orgFreezes: () => request<FreezeWindow[]>('GET', '/admin/freeze-windows'),
  createOrgFreeze: (f: { name: string; description: string; environmentPattern: string; startsAt: number; endsAt: number; active: boolean }) =>
    request<FreezeWindow>('POST', '/admin/freeze-windows', f),
  deleteOrgFreeze: (id: number) => request<void>('DELETE', `/admin/freeze-windows/${id}`),

  orgDeploymentTemplates: () => request<DeploymentTemplate[]>('GET', '/admin/deployment-templates'),
  createOrgDeploymentTemplate: (t: { slug?: string; name: string; description: string; strategy: string; stepsScript: string; variables: Record<string, string>; minApprovals: number }) =>
    request<DeploymentTemplate>('POST', '/admin/deployment-templates', t),
  deleteOrgDeploymentTemplate: (id: number) => request<void>('DELETE', `/admin/deployment-templates/${id}`),

  environmentGroups: (project: string) => request<EnvironmentGroup[]>('GET', `/projects/${enc(project)}/environment-groups`),
  createEnvironmentGroup: (project: string, body: { slug?: string; name: string; description: string }) =>
    request<EnvironmentGroup>('POST', `/projects/${enc(project)}/environment-groups`, body),
  deleteEnvironmentGroup: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/environment-groups/${id}`),

  environments: (project: string) => request<EnvironmentView[]>('GET', `/projects/${enc(project)}/environments`),
  createEnvironment: (
    project: string,
    body: {
      slug?: string
      name: string
      tier: string
      url: string
      description: string
      groupId?: number | null
      protectionRules: EnvironmentProtectionRules
      variables: Record<string, string>
    },
  ) => request<EnvironmentView>('POST', `/projects/${enc(project)}/environments`, body),
  deleteEnvironment: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/environments/${id}`),
  setEnvSecret: (project: string, envId: number, name: string, value: string) =>
    request<void>('PUT', `/projects/${enc(project)}/environments/${envId}/secrets/${enc(name)}`, { value }),
  deleteEnvSecret: (project: string, envId: number, name: string) =>
    request<void>('DELETE', `/projects/${enc(project)}/environments/${envId}/secrets/${enc(name)}`),

  projectFreezes: (project: string) => request<FreezeWindow[]>('GET', `/projects/${enc(project)}/freeze-windows`),
  createProjectFreeze: (
    project: string,
    f: { name: string; description: string; environmentPattern: string; startsAt: number; endsAt: number; active: boolean },
  ) => request<FreezeWindow>('POST', `/projects/${enc(project)}/freeze-windows`, f),
  deleteProjectFreeze: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/freeze-windows/${id}`),

  projectDeploymentTemplates: (project: string) =>
    request<DeploymentTemplate[]>('GET', `/projects/${enc(project)}/deployment-templates`),
  createProjectDeploymentTemplate: (
    project: string,
    t: { slug?: string; name: string; description: string; strategy: string; stepsScript: string; variables: Record<string, string>; minApprovals: number },
  ) => request<DeploymentTemplate>('POST', `/projects/${enc(project)}/deployment-templates`, t),
  deleteProjectDeploymentTemplate: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/deployment-templates/${id}`),

  deploymentPipelines: (project: string) =>
    request<DeploymentPipeline[]>('GET', `/projects/${enc(project)}/deployment-pipelines`),
  createDeploymentPipeline: (
    project: string,
    p: { slug?: string; name: string; repoId?: number | null; description: string; stages: PipelineStage[] },
  ) => request<DeploymentPipeline>('POST', `/projects/${enc(project)}/deployment-pipelines`, p),
  deleteDeploymentPipeline: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/deployment-pipelines/${id}`),
  triggerDeploymentPipeline: (project: string, id: number, releaseRef: string, commitSha = '', summary = '') =>
    request<DeploymentView>('POST', `/projects/${enc(project)}/deployment-pipelines/${id}/trigger`, {
      releaseRef,
      commitSha,
      summary,
    }),

  deployments: (project: string, environment?: string) =>
    request<DeploymentView[]>('GET', `/projects/${enc(project)}/deployments${query({ environment })}`),
  createDeployment: (
    project: string,
    body: { environment: string; releaseRef: string; commitSha?: string; strategy?: string; summary?: string; templateId?: number | null },
  ) => request<DeploymentView>('POST', `/projects/${enc(project)}/deployments`, body),
  approveDeployment: (project: string, id: number, comment = '') =>
    request<DeploymentView>('POST', `/projects/${enc(project)}/deployments/${id}/approve`, { comment }),
  rejectDeployment: (project: string, id: number, comment = '') =>
    request<DeploymentView>('POST', `/projects/${enc(project)}/deployments/${id}/reject`, { comment }),
  completeDeployment: (project: string, id: number, status: 'succeeded' | 'failed' | 'cancelled', summary?: string) =>
    request<DeploymentView>('POST', `/projects/${enc(project)}/deployments/${id}/complete`, { status, summary }),
  promoteDeployment: (project: string, id: number) =>
    request<DeploymentView>('POST', `/projects/${enc(project)}/deployments/${id}/promote`, {}),
  rollbackDeployment: (project: string, id: number, targetDeploymentId?: number) =>
    request<DeploymentView>('POST', `/projects/${enc(project)}/deployments/${id}/rollback`, { targetDeploymentId }),

  orgTargets: () => request<DeploymentTarget[]>('GET', '/admin/targets'),
  createOrgTarget: (t: {
    name: string
    kind: TargetKind
    description: string
    config: Record<string, unknown>
    labels: string[]
    credentials?: Record<string, unknown>
  }) => request<DeploymentTarget>('POST', '/admin/targets', t),
  deleteOrgTarget: (id: number) => request<void>('DELETE', `/admin/targets/${id}`),
  testOrgTarget: (id: number) => request<DeploymentTarget>('POST', `/admin/targets/${id}/test`, {}),

  projectTargets: (project: string) => request<DeploymentTarget[]>('GET', `/projects/${enc(project)}/targets`),
  createProjectTarget: (
    project: string,
    t: {
      name: string
      kind: TargetKind
      description: string
      config: Record<string, unknown>
      labels: string[]
      credentials?: Record<string, unknown>
    },
  ) => request<DeploymentTarget>('POST', `/projects/${enc(project)}/targets`, t),
  deleteProjectTarget: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/targets/${id}`),
  testProjectTarget: (project: string, id: number) =>
    request<DeploymentTarget>('POST', `/projects/${enc(project)}/targets/${id}/test`, {}),
  multiTargetDeploy: (
    project: string,
    body: { targetIds: number[]; releaseRef: string; manifestId?: number; environment?: string },
  ) => request<MultiDeployResponse>('POST', `/projects/${enc(project)}/targets/deploy`, body),

  helmReleases: (project: string) => request<HelmRelease[]>('GET', `/projects/${enc(project)}/helm-releases`),
  helmReleaseDetail: (project: string, id: number, environment?: string) =>
    request<HelmReleaseDetail>('GET', `/projects/${enc(project)}/helm-releases/${id}${query({ environment })}`),
  installHelmRelease: (
    project: string,
    body: {
      targetId: number
      environment?: string
      name: string
      namespace: string
      chart: string
      version: string
      valuesYaml: string
      envValues: Record<string, string>
      notes?: string
      applyToCluster?: boolean
    },
  ) => request<HelmReleaseDetail>('POST', `/projects/${enc(project)}/helm-releases`, body),
  upgradeHelmRelease: (
    project: string,
    id: number,
    body: { version?: string; valuesYaml?: string; envValues?: Record<string, string>; notes?: string },
  ) => request<HelmReleaseDetail>('POST', `/projects/${enc(project)}/helm-releases/${id}/upgrade`, body),
  rollbackHelmRelease: (project: string, id: number, toRevision?: number) =>
    request<HelmReleaseDetail>('POST', `/projects/${enc(project)}/helm-releases/${id}/rollback`, { toRevision }),
  deleteHelmRelease: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/helm-releases/${id}`),

  validateKubeManifest: (project: string, manifestYaml: string) =>
    request<{ ok: boolean; resourceCount: number; issues: ManifestIssue[] }>(
      'POST',
      `/projects/${enc(project)}/kube-manifests/validate`,
      { manifestYaml },
    ),
  kubeManifests: (project: string) => request<KubeManifest[]>('GET', `/projects/${enc(project)}/kube-manifests`),
  createKubeManifest: (
    project: string,
    body: { name: string; namespace: string; targetId?: number | null; manifestYaml: string },
  ) => request<KubeManifest>('POST', `/projects/${enc(project)}/kube-manifests`, body),
  applyKubeManifest: (project: string, id: number, targetIds: number[]) =>
    request<MultiDeployResponse>('POST', `/projects/${enc(project)}/kube-manifests/${id}/apply`, { targetIds }),
  deleteKubeManifest: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/kube-manifests/${id}`),

  rolloutStrategies: (project: string) =>
    request<RolloutStrategy[]>('GET', `/projects/${enc(project)}/rollout-strategies`),
  createRolloutStrategy: (
    project: string,
    body: {
      name: string
      kind: 'canary' | 'blue_green' | 'rolling'
      description: string
      steps?: RolloutStep[]
      healthChecks?: HealthCheckSpec[]
      metricsRules?: MetricRuleSpec[]
      autoRollback: boolean
    },
  ) => request<RolloutStrategy>('POST', `/projects/${enc(project)}/rollout-strategies`, body),
  deleteRolloutStrategy: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/rollout-strategies/${id}`),

  rollouts: (project: string) => request<RolloutView[]>('GET', `/projects/${enc(project)}/rollouts`),
  getRollout: (project: string, id: number) =>
    request<RolloutView>('GET', `/projects/${enc(project)}/rollouts/${id}`),
  createRollout: (
    project: string,
    body: {
      environment: string
      strategyKind: 'canary' | 'blue_green' | 'rolling'
      strategyId?: number | null
      targetId?: number | null
      releaseRef: string
      autoRollback: boolean
      healthChecks?: HealthCheckSpec[]
      metricsRules?: MetricRuleSpec[]
      summary?: string
      verifyImmediately?: boolean
    },
  ) => request<RolloutView>('POST', `/projects/${enc(project)}/rollouts`, body),
  verifyRollout: (project: string, id: number) =>
    request<RolloutView & { allPassed: boolean }>('POST', `/projects/${enc(project)}/rollouts/${id}/verify`, {}),
  advanceRollout: (project: string, id: number) =>
    request<RolloutView>('POST', `/projects/${enc(project)}/rollouts/${id}/advance`, {}),
  pauseRollout: (project: string, id: number) =>
    request<RolloutView>('POST', `/projects/${enc(project)}/rollouts/${id}/pause`, {}),
  rollbackRollout: (project: string, id: number) =>
    request<RolloutView>('POST', `/projects/${enc(project)}/rollouts/${id}/rollback`, {}),

  gitopsApps: (project: string) => request<GitopsApp[]>('GET', `/projects/${enc(project)}/gitops-apps`),
  gitopsAppDetail: (project: string, id: number) =>
    request<GitopsApp & { events: GitopsSyncEvent[] }>('GET', `/projects/${enc(project)}/gitops-apps/${id}`),
  createGitopsApp: (
    project: string,
    body: {
      name: string
      repoId: number
      targetId: number
      branch: string
      path: string
      namespace: string
      autoSync: boolean
      selfHeal: boolean
      intervalSeconds: number
    },
  ) => request<GitopsApp>('POST', `/projects/${enc(project)}/gitops-apps`, body),
  deleteGitopsApp: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/gitops-apps/${id}`),
  syncGitopsApp: (project: string, id: number) =>
    request<{ app: GitopsApp; event: GitopsSyncEvent }>('POST', `/projects/${enc(project)}/gitops-apps/${id}/sync`, {}),
  driftGitopsApp: (project: string, id: number) =>
    request<{ app: GitopsApp; event: GitopsSyncEvent }>('POST', `/projects/${enc(project)}/gitops-apps/${id}/drift`, {}),
  remediateGitopsApp: (project: string, id: number) =>
    request<{ app: GitopsApp; event: GitopsSyncEvent }>('POST', `/projects/${enc(project)}/gitops-apps/${id}/remediate`, {}),

  crds: (project: string) => request<CrdPackage[]>('GET', `/projects/${enc(project)}/crds`),
  crdDetail: (project: string, id: number) =>
    request<CrdPackage & { versions: CrdVersion[] }>('GET', `/projects/${enc(project)}/crds/${id}`),
  createCrd: (
    project: string,
    body: { name: string; description: string; version: string; crdYaml: string; publish: boolean },
  ) => request<{ package: CrdPackage; version: CrdVersion }>('POST', `/projects/${enc(project)}/crds`, body),
  publishCrdVersion: (project: string, id: number, ver: string) =>
    request<CrdVersion>('POST', `/projects/${enc(project)}/crds/${id}/versions/${enc(ver)}/publish`, {}),
  installCrd: (project: string, id: number, targetId: number, version?: string) =>
    request<CrdInstallation>('POST', `/projects/${enc(project)}/crds/${id}/install`, { targetId, version }),
  crdInstallations: (project: string) =>
    request<CrdInstallation[]>('GET', `/projects/${enc(project)}/crds/installations`),
  deleteCrd: (project: string, id: number) => request<void>('DELETE', `/projects/${enc(project)}/crds/${id}`),
  customResources: (project: string) =>
    request<CustomResourceRecord[]>('GET', `/projects/${enc(project)}/custom-resources`),
  deployCustomResource: (
    project: string,
    body: { crdId: number; targetId: number; namespace: string; crYaml: string },
  ) => request<CustomResourceRecord>('POST', `/projects/${enc(project)}/custom-resources`, body),

  // Registry operations
  retentionPolicies: (project: string) =>
    request<ArtifactRetentionPolicy[]>('GET', `/projects/${enc(project)}/registry/retention-policies`),
  createRetentionPolicy: (project: string, input: RetentionPolicyInput) =>
    request<ArtifactRetentionPolicy>('POST', `/projects/${enc(project)}/registry/retention-policies`, input),
  deleteRetentionPolicy: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/registry/retention-policies/${id}`),
  runRetentionPolicies: (project: string, dryRun: boolean) =>
    request<RetentionSweepResult>('POST', `/projects/${enc(project)}/registry/retention-policies/run`, { dryRun }),
  upstreamProxies: (project: string) =>
    request<UpstreamProxy[]>('GET', `/projects/${enc(project)}/registry/upstream-proxies`),
  createUpstreamProxy: (project: string, input: UpstreamProxyInput) =>
    request<UpstreamProxy>('POST', `/projects/${enc(project)}/registry/upstream-proxies`, input),
  deleteUpstreamProxy: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/registry/upstream-proxies/${id}`),
  purgeUpstreamProxy: (project: string, id: number) =>
    request<{ deletedVersions: number }>('POST', `/projects/${enc(project)}/registry/upstream-proxies/${id}/purge`, {}),
  replicationRules: (project: string) =>
    request<ReplicationRule[]>('GET', `/projects/${enc(project)}/registry/replication-rules`),
  createReplicationRule: (project: string, input: ReplicationRuleInput) =>
    request<ReplicationRule>('POST', `/projects/${enc(project)}/registry/replication-rules`, input),
  deleteReplicationRule: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/registry/replication-rules/${id}`),
  runReplicationRule: (project: string, id: number) =>
    request<ReplicationSummary>('POST', `/projects/${enc(project)}/registry/replication-rules/${id}/run`, {}),
  syncReplications: (project: string) =>
    request<ReplicationSummary>('POST', `/projects/${enc(project)}/registry/replication-sync`, {}),
  replicationRuns: (project: string) =>
    request<ReplicationRun[]>('GET', `/projects/${enc(project)}/registry/replication-runs`),
  artifactPromotions: (project: string) =>
    request<ArtifactPromotion[]>('GET', `/projects/${enc(project)}/registry/promotions`),
  promoteArtifact: (project: string, input: PromoteArtifactInput) =>
    request<ArtifactPromotion>('POST', `/projects/${enc(project)}/registry/promotions`, input),
  artifactMetadata: (project: string, name?: string) =>
    request<ArtifactMetadata[]>('GET', `/projects/${enc(project)}/registry/metadata${query({ name })}`),
  saveArtifactMetadata: (project: string, input: ArtifactMetadataInput) =>
    request<ArtifactMetadata>('PUT', `/projects/${enc(project)}/registry/metadata`, input),
  deleteArtifactMetadata: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/registry/metadata/${id}`),
  // Supply chain
  signingKeys: (project: string) => request<SigningKeyInfo[]>('GET', `/projects/${enc(project)}/supply-chain/keys`),
  rotateSigningKey: (project: string) =>
    request<SigningKeyInfo>('POST', `/projects/${enc(project)}/supply-chain/keys/rotate`),
  sboms: (project: string) => request<Sbom[]>('GET', `/projects/${enc(project)}/sboms`),
  sbom: (project: string, id: number) => request<SbomDetail>('GET', `/projects/${enc(project)}/sboms/${id}`),
  sbomDocumentUrl: (project: string, id: number) => `/api/v1/projects/${enc(project)}/sboms/${id}/document`,
  generateSbom: (project: string, input: { repo: string; ref?: string; subjectDigest?: string }) =>
    request<SbomCreated>('POST', `/projects/${enc(project)}/sboms/generate`, input),
  uploadSbom: (
    project: string,
    input: { subjectKind: string; subjectName: string; subjectVersion: string; subjectDigest: string; document: unknown },
  ) => request<SbomCreated>('POST', `/projects/${enc(project)}/sboms`, input),
  deleteSbom: (project: string, id: number) => request<void>('DELETE', `/projects/${enc(project)}/sboms/${id}`),
  rescanSbom: (project: string, id: number) => request<Sbom>('POST', `/projects/${enc(project)}/sboms/${id}/scan`),
  findComponents: (project: string, q: string) =>
    request<ComponentUse[]>('GET', `/projects/${enc(project)}/components${query({ q })}`),
  vulnerabilities: (project: string, filter: { status?: string; sbom?: string }) =>
    request<VulnerabilityFinding[]>('GET', `/projects/${enc(project)}/vulnerabilities${query(filter)}`),
  setVulnerabilityStatus: (project: string, id: number, status: 'open' | 'ignored', reason = '') =>
    request<void>('PATCH', `/projects/${enc(project)}/vulnerabilities/${id}`, { status, reason }),
  attestations: (project: string, filter: { digest?: string; run?: string }) =>
    request<Attestation[]>('GET', `/projects/${enc(project)}/attestations${query(filter)}`),
  attestationEnvelopeUrl: (project: string, id: number) =>
    `/api/v1/projects/${enc(project)}/attestations/${id}/envelope`,
  createAttestation: (
    project: string,
    input: { subjectName: string; subjectDigest: string; predicateType: string; predicate: unknown },
  ) => request<Attestation>('POST', `/projects/${enc(project)}/attestations`, input),
  verifyDigest: (project: string, digest: string, policy: VerifyPolicy) =>
    request<VerifyResult>('POST', `/projects/${enc(project)}/supply-chain/verify`, { digest, policy }),
  advisories: (q: string) =>
    request<{ total: number; advisories: Advisory[] }>('GET', `/advisories${query({ q })}`),
  importAdvisories: (doc: unknown) =>
    request<{ imported: number; added: number }>('POST', '/advisories', doc),
  syncAdvisories: (url: string) =>
    request<{ imported: number; added: number }>('POST', '/advisories/sync', { url }),
  deleteAdvisory: (id: number) => request<void>('DELETE', `/advisories/${id}`),
  artifactAudit: (project: string, filter: { format?: string; action?: string }) =>
    request<ArtifactAuditEvent[]>('GET', `/projects/${enc(project)}/registry/audit${query(filter)}`),

  packages: (project: string, format?: string) =>
    request<PackageSummary[]>('GET', `/projects/${enc(project)}/packages${query({ format })}`),
  packageDetail: (project: string, id: number) =>
    request<PackageDetail>('GET', `/projects/${enc(project)}/packages/${id}`),
  deletePackage: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/packages/${id}`),
  deletePackageVersion: (project: string, id: number, version: string) =>
    request<void>('DELETE', `/projects/${enc(project)}/packages/${id}/versions/${enc(version)}`),
  helmLint: (
    project: string,
    body: { chartYaml: string; valuesYaml: string; templates: { path: string; content: string }[] },
  ) => request<HelmLintResult>('POST', `/projects/${enc(project)}/helm/lint`, body),
  helmPackage: (
    project: string,
    body: {
      chartYaml: string
      valuesYaml: string
      templates: { path: string; content: string }[]
      publish: boolean
      checkDependencies?: boolean
    },
  ) => request<HelmPackageResult>('POST', `/projects/${enc(project)}/helm/package`, body),
  adminContainerRegistries: () => request<ContainerRegistryIntegration[]>('GET', '/admin/container-registries'),
  adminCreateContainerRegistry: (body: ContainerRegistryInput) =>
    request<ContainerRegistryIntegration>('POST', '/admin/container-registries', body),
  adminTestContainerRegistry: (id: number) =>
    request<ContainerRegistryIntegration>('POST', `/admin/container-registries/${id}/test`, {}),
  adminDeleteContainerRegistry: (id: number) =>
    request<void>('DELETE', `/admin/container-registries/${id}`),
  projectContainerRegistries: (project: string) =>
    request<ContainerRegistryIntegration[]>('GET', `/projects/${enc(project)}/container-registries`),
  createProjectContainerRegistry: (project: string, body: ContainerRegistryInput) =>
    request<ContainerRegistryIntegration>('POST', `/projects/${enc(project)}/container-registries`, body),
  testProjectContainerRegistry: (project: string, id: number) =>
    request<ContainerRegistryIntegration>('POST', `/projects/${enc(project)}/container-registries/${id}/test`, {}),
  deleteProjectContainerRegistry: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/container-registries/${id}`),

  // Security scanning & findings (Phase 22)
  adminSecurityScanners: () => request<ScannerIntegration[]>('GET', '/admin/security/scanners'),
  adminCreateSecurityScanner: (body: ScannerIntegrationInput) =>
    request<ScannerIntegration>('POST', '/admin/security/scanners', body),
  adminTestSecurityScanner: (id: number) =>
    request<ScannerIntegration>('POST', `/admin/security/scanners/${id}/test`, {}),
  adminDeleteSecurityScanner: (id: number) =>
    request<void>('DELETE', `/admin/security/scanners/${id}`),
  projectSecurityScanners: (project: string) =>
    request<ScannerIntegration[]>('GET', `/projects/${enc(project)}/security/scanners`),
  createProjectSecurityScanner: (project: string, body: ScannerIntegrationInput) =>
    request<ScannerIntegration>('POST', `/projects/${enc(project)}/security/scanners`, body),
  testProjectSecurityScanner: (project: string, id: number) =>
    request<ScannerIntegration>('POST', `/projects/${enc(project)}/security/scanners/${id}/test`, {}),
  deleteProjectSecurityScanner: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/security/scanners/${id}`),
  securityPolicies: (project: string) =>
    request<SecurityPolicy[]>('GET', `/projects/${enc(project)}/security/policies`),
  createSecurityPolicy: (project: string, body: SecurityPolicyInput) =>
    request<SecurityPolicy>('POST', `/projects/${enc(project)}/security/policies`, body),
  deleteSecurityPolicy: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/security/policies/${id}`),
  evaluateSecurityGate: (project: string) =>
    request<SecurityGateEvaluation>('POST', `/projects/${enc(project)}/security/evaluate`, {}),
  securityScans: (project: string) =>
    request<SecurityScanRun[]>('GET', `/projects/${enc(project)}/security/scans`),
  runSecurityScan: (project: string, body: RunSecurityScanInput) =>
    request<SecurityScanRun>('POST', `/projects/${enc(project)}/security/scans`, body),
  ingestSarif: (project: string, body: { scanner?: string; category?: string; branch?: string; sarif: unknown }) =>
    request<SecurityScanRun>('POST', `/projects/${enc(project)}/security/ingest`, body),
  securityFindings: (project: string, filter: { category?: string; severity?: string; status?: string }) =>
    request<SecurityFinding[]>('GET', `/projects/${enc(project)}/security/findings${query(filter)}`),
  updateSecurityFinding: (
    project: string,
    id: number,
    body: { status?: string; priorityTier?: string; priorityScore?: number; resolutionNote?: string },
  ) => request<SecurityFinding>('PATCH', `/projects/${enc(project)}/security/findings/${id}`, body),
  remediateSecurityFinding: (project: string, id: number, body: { markResolved: boolean; resolutionNote?: string }) =>
    request<SecurityRemediationResult>('POST', `/projects/${enc(project)}/security/findings/${id}/remediate`, body),
  securityDashboard: (project: string) =>
    request<SecurityDashboard>('GET', `/projects/${enc(project)}/security/dashboard`),
  securityAudit: (project: string) =>
    request<SecurityAuditEvent[]>('GET', `/projects/${enc(project)}/security/audit`),
  complianceReports: (project: string) =>
    request<SecurityComplianceReport[]>('GET', `/projects/${enc(project)}/security/compliance-reports`),
  generateComplianceReport: (project: string, framework: string) =>
    request<SecurityComplianceReport>('POST', `/projects/${enc(project)}/security/compliance-reports`, { framework }),

  // Infrastructure as code (Phase 23)
  adminIacTemplates: () => request<IacTemplate[]>('GET', '/admin/iac/templates'),
  adminCreateIacTemplate: (body: { name: string; engine: string; cloudProvider: string; definitionHcl: string }) =>
    request<IacTemplate>('POST', '/admin/iac/templates', body),
  adminDeleteIacTemplate: (id: number) => request<void>('DELETE', `/admin/iac/templates/${id}`),
  projectIacTemplates: (project: string) =>
    request<IacTemplate[]>('GET', `/projects/${enc(project)}/iac/templates`),
  createProjectIacTemplate: (project: string, body: { name: string; engine: string; cloudProvider: string; definitionHcl: string }) =>
    request<IacTemplate>('POST', `/projects/${enc(project)}/iac/templates`, body),
  deleteProjectIacTemplate: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/iac/templates/${id}`),
  iacModules: (project: string) =>
    request<IacModule[]>('GET', `/projects/${enc(project)}/iac/modules`),
  publishIacModule: (
    project: string,
    body: { namespace: string; name: string; provider: string; engine: string; version: string; definitionHcl: string },
  ) => request<unknown>('POST', `/projects/${enc(project)}/iac/modules`, body),
  iacPolicies: (project: string) =>
    request<IacPolicy[]>('GET', `/projects/${enc(project)}/iac/policies`),
  createIacPolicy: (
    project: string,
    body: {
      name: string
      maxMonthlyCostUsd: number
      maxMonthlyDeltaUsd: number
      blockDestroy: boolean
      forbidPublicIngress: boolean
      requireEncryption: boolean
      allowedClouds: string[]
    },
  ) => request<IacPolicy>('POST', `/projects/${enc(project)}/iac/policies`, body),
  iacWorkspaces: (project: string) =>
    request<IacWorkspace[]>('GET', `/projects/${enc(project)}/iac/workspaces`),
  createIacWorkspace: (
    project: string,
    body: {
      name: string
      engine: string
      cloudProviders: string[]
      inlineHcl: string
      requiresApproval: boolean
      autoApply: boolean
    },
  ) => request<IacWorkspace>('POST', `/projects/${enc(project)}/iac/workspaces`, body),
  iacWorkspaceDetail: (project: string, id: number) =>
    request<{
      workspace: IacWorkspace
      runs: IacRun[]
      states: { id: number; serial: number; resourcesCount: number }[]
      resources: IacResourceRecord[]
    }>('GET', `/projects/${enc(project)}/iac/workspaces/${id}`),
  runIacPlanOrApply: (project: string, id: number, body: { apply: boolean; destroy: boolean }) =>
    request<IacRun>('POST', `/projects/${enc(project)}/iac/workspaces/${id}/plan`, body),
  approveIacRun: (project: string, runId: number) =>
    request<IacRun>('POST', `/projects/${enc(project)}/iac/runs/${runId}/approve`, {}),
  rejectIacRun: (project: string, runId: number) =>
    request<IacRun>('POST', `/projects/${enc(project)}/iac/runs/${runId}/reject`, {}),
  rollbackIacWorkspace: (project: string, id: number, targetSerial: number) =>
    request<IacRun>('POST', `/projects/${enc(project)}/iac/workspaces/${id}/rollback`, { targetSerial }),
  checkIacDrift: (project: string, id: number) =>
    request<{ drifted: boolean; items: unknown[]; run: IacRun }>('POST', `/projects/${enc(project)}/iac/workspaces/${id}/drift`, {}),
  remediateIacDrift: (project: string, id: number) =>
    request<IacRun>('POST', `/projects/${enc(project)}/iac/workspaces/${id}/remediate`, {}),
  lockIacWorkspace: (project: string, id: number) =>
    request<IacWorkspace>('POST', `/projects/${enc(project)}/iac/workspaces/${id}/lock`, {}),
  unlockIacWorkspace: (project: string, id: number) =>
    request<IacWorkspace>('POST', `/projects/${enc(project)}/iac/workspaces/${id}/unlock`, {}),
  projectIacResources: (project: string) =>
    request<{
      totalResources: number
      totalMonthlyCostUsd: number
      driftedResources: number
      resources: IacResourceRecord[]
    }>('GET', `/projects/${enc(project)}/iac/resources`),

  // Database DevOps (Phase 24)
  dbEnvironments: (project: string) =>
    request<DbEnvironment[]>('GET', `/projects/${enc(project)}/db/environments`),
  createDbEnvironment: (
    project: string,
    body: { name: string; dialect: string; requiresApproval: boolean; autoRollback: boolean },
  ) => request<DbEnvironment>('POST', `/projects/${enc(project)}/db/environments`, body),
  deleteDbEnvironment: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/db/environments/${id}`),
  dbSchema: (project: string, envId: number) =>
    request<DbSchemaSnapshot>('GET', `/projects/${enc(project)}/db/environments/${envId}/schema`),
  checkDbDrift: (project: string, envId: number) =>
    request<{ drifted: boolean; diffs: unknown[]; liveSchema: DbSchemaSnapshot }>(
      'POST',
      `/projects/${enc(project)}/db/environments/${envId}/drift`,
      {},
    ),
  rollbackDbEnv: (project: string, envId: number) =>
    request<DbDeployment>('POST', `/projects/${enc(project)}/db/environments/${envId}/rollback`, {}),
  validateDbSql: (project: string, body: { upSql: string; downSql: string; allowDestructive: boolean }) =>
    request<SqlValidationReport>('POST', `/projects/${enc(project)}/db/validate`, body),
  dbVersions: (project: string) =>
    request<DbSchemaVersion[]>('GET', `/projects/${enc(project)}/db/versions`),
  createDbVersion: (
    project: string,
    body: { version: string; name: string; upSql: string; downSql: string; testSql: string; allowDestructive: boolean },
  ) => request<DbSchemaVersion>('POST', `/projects/${enc(project)}/db/versions`, body),
  testDbVersion: (project: string, vid: number, dbEnvId?: number) =>
    request<{ passed: boolean; rollbackVerified: boolean; error: string }>(
      'POST',
      `/projects/${enc(project)}/db/versions/${vid}/test`,
      { dbEnvId },
    ),
  dbPipelines: (project: string) =>
    request<DbPipeline[]>('GET', `/projects/${enc(project)}/db/pipelines`),
  createDbPipeline: (
    project: string,
    body: { name: string; stages: number[]; requireTests: boolean; stopOnDrift: boolean },
  ) => request<DbPipeline>('POST', `/projects/${enc(project)}/db/pipelines`, body),
  orchestrateDbRelease: (project: string, pid: number, schemaVersionId: number) =>
    request<DbDeployment[]>('POST', `/projects/${enc(project)}/db/pipelines/${pid}/orchestrate`, { schemaVersionId }),
  deployDbMigration: (project: string, body: { dbEnvId: number; schemaVersionId: number }) =>
    request<DbDeployment>('POST', `/projects/${enc(project)}/db/deploy`, body),
  dbDeployments: (project: string) =>
    request<DbDeployment[]>('GET', `/projects/${enc(project)}/db/deployments`),
  approveDbDeployment: (project: string, id: number) =>
    request<DbDeployment>('POST', `/projects/${enc(project)}/db/deployments/${id}/approve`, {}),
  rejectDbDeployment: (project: string, id: number) =>
    request<DbDeployment>('POST', `/projects/${enc(project)}/db/deployments/${id}/reject`, {}),
  dbAudit: (project: string) =>
    request<DbAuditEvent[]>('GET', `/projects/${enc(project)}/db/audit`),

  // Feature flags & experiments (Phase 25)
  flagSegments: (project: string) =>
    request<FlagSegment[]>('GET', `/projects/${enc(project)}/flags/segments`),
  createFlagSegment: (
    project: string,
    body: { key: string; name: string; rules: unknown[]; included: string[]; excluded: string[] },
  ) => request<FlagSegment>('POST', `/projects/${enc(project)}/flags/segments`, body),
  featureFlags: (project: string) => request<FeatureFlag[]>('GET', `/projects/${enc(project)}/flags`),
  createFeatureFlag: (
    project: string,
    body: { key: string; name: string; kind: string; defaultVariation?: string },
  ) => request<FeatureFlag>('POST', `/projects/${enc(project)}/flags`, body),
  featureFlagDetail: (project: string, id: number) =>
    request<FeatureFlagDetail>('GET', `/projects/${enc(project)}/flags/${id}`),
  updateFlagEnv: (
    project: string,
    id: number,
    env: string,
    body: { enabled: boolean; fallthrough?: unknown; rules?: unknown[]; targets?: unknown[]; progressive?: unknown; requireApproval?: boolean; note?: string },
  ) => request<{ applied: boolean; config?: FlagEnvConfig; changeRequest?: FlagChangeRequest }>('PUT', `/projects/${enc(project)}/flags/${id}/environments/${enc(env)}`, body),
  advanceFlagRollout: (project: string, id: number, env: string) =>
    request<FlagEnvConfig>('POST', `/projects/${enc(project)}/flags/${id}/environments/${enc(env)}/advance`, {}),
  rollbackFlagEnv: (project: string, id: number, env: string, version: number) =>
    request<FlagEnvConfig>('POST', `/projects/${enc(project)}/flags/${id}/environments/${enc(env)}/rollback`, { version }),
  setFlagLifecycle: (project: string, id: number, status: string) =>
    request<FeatureFlag>('PATCH', `/projects/${enc(project)}/flags/${id}/lifecycle`, { status }),
  cleanupStaleFlags: (project: string, archive: boolean) =>
    request<{ affected: number }>('POST', `/projects/${enc(project)}/flags/cleanup`, { archive }),
  flagChangeRequests: (project: string) =>
    request<FlagChangeRequest[]>('GET', `/projects/${enc(project)}/flags/change-requests`),
  approveFlagChangeRequest: (project: string, crId: number) =>
    request<FlagChangeRequest>('POST', `/projects/${enc(project)}/flags/change-requests/${crId}/approve`, {}),
  flagSdkKeys: (project: string) =>
    request<FlagSdkKey[]>('GET', `/projects/${enc(project)}/flags/sdk-keys`),
  createFlagSdkKey: (project: string, environment: string, name: string) =>
    request<{ sdkKey: FlagSdkKey; secret: string }>('POST', `/projects/${enc(project)}/flags/sdk-keys`, { environment, name }),
  evaluateFlags: (project: string, body: { flagKey?: string; environment: string; userKey: string; attributes?: Record<string, string> }) =>
    request<{ results: FlagEvalResult[] }>('POST', `/projects/${enc(project)}/flags/evaluate`, body),
  flagAnalytics: (project: string, id: number) =>
    request<{ flagKey: string; evaluationsCount: number; breakdown: Record<string, Record<string, number>> }>('GET', `/projects/${enc(project)}/flags/${id}/analytics`),
  experiments: (project: string) => request<Experiment[]>('GET', `/projects/${enc(project)}/experiments`),
  createExperiment: (
    project: string,
    body: { flagId: number; environment: string; key: string; name: string; hypothesis: string; primaryMetric: string },
  ) => request<Experiment>('POST', `/projects/${enc(project)}/experiments`, body),
  experimentDetail: (project: string, id: number) =>
    request<{ experiment: Experiment; comparison: ExperimentComparison }>('GET', `/projects/${enc(project)}/experiments/${id}`),
  completeExperiment: (project: string, id: number, winnerVariation: string) =>
    request<Experiment>('POST', `/projects/${enc(project)}/experiments/${id}/complete`, { winnerVariation, rolloutWinner: true }),
  testingDashboard: (project: string) =>
    request<TestingDashboardSummary>('GET', `/projects/${enc(project)}/testing/dashboard`),
  testEnvironments: (project: string) =>
    request<TestEnvironment[]>('GET', `/projects/${enc(project)}/testing/environments`),
  createTestEnvironment: (
    project: string,
    body: { name: string; kind: string; baseUrl: string; branch?: string; commitSha?: string; ttlMinutes?: number; envVars?: Record<string, string> },
  ) => request<TestEnvironment>('POST', `/projects/${enc(project)}/testing/environments`, body),
  teardownTestEnvironment: (project: string, id: number) =>
    request<TestEnvironment>('POST', `/projects/${enc(project)}/testing/environments/${id}/teardown`, {}),
  testSuites: (project: string) =>
    request<TestSuite[]>('GET', `/projects/${enc(project)}/testing/suites`),
  createTestSuite: (
    project: string,
    body: { name: string; kind: string; description?: string; config: Record<string, unknown>; retries?: number; timeoutMs?: number },
  ) => request<TestSuite>('POST', `/projects/${enc(project)}/testing/suites`, body),
  runTestSuite: (
    project: string,
    id: number,
    body: { testEnvId?: number; baseUrl?: string; branch?: string; commitSha?: string; browser?: string; viewport?: string; skipQuarantined?: boolean },
  ) => request<{ run: TestSuiteRun; cases: TestCaseExecution[] }>('POST', `/projects/${enc(project)}/testing/suites/${id}/run`, body),
  testRuns: (project: string) =>
    request<TestSuiteRun[]>('GET', `/projects/${enc(project)}/testing/runs`),
  testRunDetail: (project: string, id: number) =>
    request<{ run: TestSuiteRun; cases: TestCaseExecution[] }>('GET', `/projects/${enc(project)}/testing/runs/${id}`),
  coverageReports: (project: string) =>
    request<CoverageReport[]>('GET', `/projects/${enc(project)}/testing/coverage`),
  ingestCoverage: (
    project: string,
    body: { format: string; payload: string; branch?: string; commitSha?: string; minThresholdPct?: number },
  ) => request<CoverageReport>('POST', `/projects/${enc(project)}/testing/coverage`, body),
  flakyTests: (project: string) =>
    request<FlakyTestEntry[]>('GET', `/projects/${enc(project)}/testing/flakiness`),
  setTestQuarantine: (
    project: string,
    body: { testKey: string; suiteName?: string; reason?: string; flakeRate?: number; quarantined: boolean },
  ) => request<unknown>('POST', `/projects/${enc(project)}/testing/quarantine`, body),
  failureClusters: (project: string) =>
    request<TestFailureCluster[]>('GET', `/projects/${enc(project)}/testing/failures`),
  triageFailureCluster: (
    project: string,
    id: number,
    body: { status: string; issueRef?: string },
  ) => request<TestFailureCluster>('PATCH', `/projects/${enc(project)}/testing/failures/${id}`, body),
  chaosPolicy: (project: string) =>
    request<ChaosBlastPolicy>('GET', `/projects/${enc(project)}/chaos/policy`),
  updateChaosPolicy: (project: string, body: Omit<ChaosBlastPolicy, 'projectId' | 'updatedAt'>) =>
    request<ChaosBlastPolicy>('PUT', `/projects/${enc(project)}/chaos/policy`, body),
  chaosExperiments: (project: string) =>
    request<ChaosExperiment[]>('GET', `/projects/${enc(project)}/chaos/experiments`),
  createChaosExperiment: (
    project: string,
    body: {
      name: string
      description?: string
      targetKind: string
      faultType: string
      environmentName?: string
      targetSelector?: Record<string, unknown>
      faultParams?: Record<string, unknown>
      hypothesis?: Record<string, unknown>
      blastRadiusPct?: number
      maxAffectedTargets?: number
      scheduleCron?: string
    },
  ) => request<ChaosExperiment>('POST', `/projects/${enc(project)}/chaos/experiments`, body),
  runChaosExperiment: (project: string, id: number, body: { approved?: boolean; keepRunning?: boolean }) =>
    request<ChaosExperimentRun>('POST', `/projects/${enc(project)}/chaos/experiments/${id}/run`, body),
  scheduleChaosExperiment: (project: string, id: number, scheduleCron: string) =>
    request<ChaosExperiment>('POST', `/projects/${enc(project)}/chaos/experiments/${id}/schedule`, { scheduleCron }),
  chaosRuns: (project: string) =>
    request<ChaosExperimentRun[]>('GET', `/projects/${enc(project)}/chaos/runs`),
  rollbackChaosRun: (project: string, id: number, reason?: string) =>
    request<ChaosExperimentRun>('POST', `/projects/${enc(project)}/chaos/runs/${id}/rollback`, { reason: reason ?? '' }),
  chaosGameDays: (project: string) =>
    request<ChaosGameDay[]>('GET', `/projects/${enc(project)}/chaos/gamedays`),
  createChaosGameDay: (project: string, body: { name: string; description?: string; experimentIds: number[] }) =>
    request<ChaosGameDay>('POST', `/projects/${enc(project)}/chaos/gamedays`, body),
  runChaosGameDay: (project: string, id: number) =>
    request<{ gameday: ChaosGameDay; runs: ChaosExperimentRun[] }>('POST', `/projects/${enc(project)}/chaos/gamedays/${id}/run`, {}),
  chaosReport: (project: string) =>
    request<ChaosResilienceReport>('GET', `/projects/${enc(project)}/chaos/report`),
  obsDashboard: (project: string) =>
    request<ReliabilityDashboard>('GET', `/projects/${enc(project)}/observability/dashboard`),
  obsIntegrations: (project: string) =>
    request<ObsIntegration[]>('GET', `/projects/${enc(project)}/observability/integrations`),
  createObsIntegration: (
    project: string,
    body: { name: string; kind: string; category?: string; endpointUrl?: string },
  ) => request<ObsIntegration>('POST', `/projects/${enc(project)}/observability/integrations`, body),
  testObsIntegration: (project: string, id: number) =>
    request<ObsIntegration>('POST', `/projects/${enc(project)}/observability/integrations/${id}/test`, {}),
  obsLogs: (project: string, params?: { service?: string; level?: string; q?: string }) => {
    const qs = new URLSearchParams()
    if (params?.service) qs.set('service', params.service)
    if (params?.level) qs.set('level', params.level)
    if (params?.q) qs.set('q', params.q)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<ObsLogEntry[]>('GET', `/projects/${enc(project)}/observability/logs${suffix}`)
  },
  ingestObsLogs: (
    project: string,
    logs: { service: string; level: string; message: string; traceId?: string }[],
  ) => request<{ ingested: number }>('POST', `/projects/${enc(project)}/observability/logs`, { logs }),
  obsMetrics: (project: string) =>
    request<ObsMetricPoint[]>('GET', `/projects/${enc(project)}/observability/metrics`),
  ingestObsMetrics: (
    project: string,
    metrics: { kind: string; service: string; metricName: string; value: number; unit?: string }[],
  ) => request<{ ingested: number }>('POST', `/projects/${enc(project)}/observability/metrics`, { metrics }),
  obsTraces: (project: string) =>
    request<ObsTraceSummary[]>('GET', `/projects/${enc(project)}/observability/traces`),
  obsErrors: (project: string) =>
    request<ObsErrorIssue[]>('GET', `/projects/${enc(project)}/observability/errors`),
  recordObsError: (
    project: string,
    body: { service: string; errorType: string; message: string; stackTrace?: string; releaseSha?: string },
  ) => request<ObsErrorIssue>('POST', `/projects/${enc(project)}/observability/errors`, body),
  updateObsError: (project: string, id: number, status: string) =>
    request<ObsErrorIssue>('PATCH', `/projects/${enc(project)}/observability/errors/${id}`, { status }),
  obsSlos: (project: string) =>
    request<ObsSlo[]>('GET', `/projects/${enc(project)}/observability/slos`),
  createObsSlo: (
    project: string,
    body: { name: string; service: string; sliType: string; targetPct: number; windowDays?: number },
  ) => request<ObsSlo>('POST', `/projects/${enc(project)}/observability/slos`, body),
  recordObsSloEvents: (project: string, id: number, goodEvents: number, totalEvents: number) =>
    request<ObsSlo>('POST', `/projects/${enc(project)}/observability/slos/${id}/record`, { goodEvents, totalEvents }),
  obsAlertRules: (project: string) =>
    request<ObsAlertRule[]>('GET', `/projects/${enc(project)}/observability/alert-rules`),
  createObsAlertRule: (
    project: string,
    body: { name: string; service?: string; metricName: string; comparator: string; threshold: number; severity?: string; autoOpenIncident?: boolean },
  ) => request<ObsAlertRule>('POST', `/projects/${enc(project)}/observability/alert-rules`, body),
  obsAlerts: (project: string) =>
    request<ObsAlert[]>('GET', `/projects/${enc(project)}/observability/alerts`),
  evaluateObsAlerts: (project: string) =>
    request<{ firedAlerts: ObsAlert[]; openedIncidents: ObsIncident[] }>('POST', `/projects/${enc(project)}/observability/alerts/evaluate`, {}),
  obsIncidents: (project: string) =>
    request<ObsIncident[]>('GET', `/projects/${enc(project)}/observability/incidents`),
  createObsIncident: (
    project: string,
    body: { title: string; service?: string; severity?: string; summary?: string },
  ) => request<ObsIncident>('POST', `/projects/${enc(project)}/observability/incidents`, body),
  updateObsIncident: (project: string, id: number, status: string, summary?: string) =>
    request<ObsIncident>('PATCH', `/projects/${enc(project)}/observability/incidents/${id}`, { status, summary }),
  portalAnalytics: (project: string) =>
    request<PortalAnalytics>('GET', `/projects/${enc(project)}/portal/analytics`),
  portalCatalog: (project: string, q?: string) =>
    request<CatalogEntity[]>('GET', `/projects/${enc(project)}/portal/catalog${q ? `?q=${enc(q)}` : ''}`),
  createCatalogEntity: (
    project: string,
    body: { slug: string; name: string; kind: string; ownerTeam?: string; tier?: string; description?: string; endpointUrl?: string; docsMarkdown?: string },
  ) => request<CatalogEntity>('POST', `/projects/${enc(project)}/portal/catalog`, body),
  addCatalogDependency: (project: string, sourceId: number, targetEntityId: number, relation: string) =>
    request<unknown>('POST', `/projects/${enc(project)}/portal/catalog/${sourceId}/dependencies`, { targetEntityId, relation }),
  evaluateScorecard: (project: string, entityId: number) =>
    request<ScorecardEval>('POST', `/projects/${enc(project)}/portal/catalog/${entityId}/scorecard`, {}),
  portalTemplates: (project: string) =>
    request<PortalTemplate[]>('GET', `/projects/${enc(project)}/portal/templates`),
  createPortalTemplate: (
    project: string,
    body: { slug: string; name: string; category: string; description?: string; isGoldenPath?: boolean; blueprint?: Record<string, unknown> },
  ) => request<PortalTemplate>('POST', `/projects/${enc(project)}/portal/templates`, body),
  executePortalTemplate: (project: string, id: number, params: Record<string, unknown>) =>
    request<{ workflow: PortalWorkflowRun; entity?: CatalogEntity }>('POST', `/projects/${enc(project)}/portal/templates/${id}/execute`, { params, registerEntity: true }),
  portalWorkflows: (project: string) =>
    request<PortalWorkflowRun[]>('GET', `/projects/${enc(project)}/portal/workflows`),
  portalOnboarding: (project: string) =>
    request<OnboardingTask[]>('GET', `/projects/${enc(project)}/portal/onboarding`),
  createOnboardingTask: (project: string, title: string, category?: string) =>
    request<OnboardingTask>('POST', `/projects/${enc(project)}/portal/onboarding`, { title, category }),
  toggleOnboardingTask: (project: string, id: number, completed: boolean) =>
    request<OnboardingTask>('PATCH', `/projects/${enc(project)}/portal/onboarding/${id}`, { completed }),
  costDashboard: (project: string) =>
    request<CostDashboard>('GET', `/projects/${enc(project)}/cost/dashboard`),
  costRecords: (project: string) =>
    request<CostRecord[]>('GET', `/projects/${enc(project)}/cost/records`),
  ingestCostRecord: (
    project: string,
    body: { provider: string; serviceName: string; team?: string; amountUsd: number; cpuPct?: number; memoryPct?: number; resourceId?: string; periodDate?: string },
  ) => request<CostRecord>('POST', `/projects/${enc(project)}/cost/records`, body),
  aiUsageCosts: (project: string) =>
    request<AiUsageCost[]>('GET', `/projects/${enc(project)}/cost/ai`),
  recordAiCost: (
    project: string,
    body: { provider: string; model: string; featureName?: string; team?: string; promptTokens: number; completionTokens: number; gpuHours?: number },
  ) => request<AiUsageCost>('POST', `/projects/${enc(project)}/cost/ai`, body),
  costBudgets: (project: string) =>
    request<CostBudget[]>('GET', `/projects/${enc(project)}/cost/budgets`),
  createCostBudget: (
    project: string,
    body: { name: string; scopeKind: string; scopeValue?: string; monthlyLimitUsd: number; alertAtPct?: number },
  ) => request<CostBudget>('POST', `/projects/${enc(project)}/cost/budgets`, body),
  evaluateCostBudgets: (project: string, dayOfMonth?: number) =>
    request<{ alerts: CostBudgetAlert[]; budgets: CostBudget[] }>('POST', `/projects/${enc(project)}/cost/budgets/evaluate`, { dayOfMonth: dayOfMonth ?? 15 }),
  costAnomalies: (project: string) =>
    request<CostAnomaly[]>('GET', `/projects/${enc(project)}/cost/anomalies`),
  costRecommendations: (project: string) =>
    request<CostRecommendation[]>('GET', `/projects/${enc(project)}/cost/recommendations`),
  applyCostRecommendation: (project: string, id: number, action?: string) =>
    request<CostRecommendation>('POST', `/projects/${enc(project)}/cost/recommendations/${id}/apply`, { action: action ?? '' }),
  insightsDashboard: (project: string, windowDays = 30) =>
    request<InsightsDashboard>('GET', `/projects/${enc(project)}/insights/dashboard?windowDays=${windowDays}`),
  insightReports: (project: string) =>
    request<InsightReport[]>('GET', `/projects/${enc(project)}/insights/reports`),
  createInsightReport: (project: string, title: string, windowDays = 30) =>
    request<InsightReport>('POST', `/projects/${enc(project)}/insights/reports`, { title, windowDays }),
  createInsightKpi: (project: string, body: { name: string; metricKey: string; targetValue: number; comparator?: string }) =>
    request<unknown>('POST', `/projects/${enc(project)}/insights/kpis`, body),
  releases: (project: string) =>
    request<ReleaseRecord[]>('GET', `/projects/${enc(project)}/releases`),
  createRelease: (
    project: string,
    body: {
      version: string
      title: string
      previousVersion?: string
      commitMessages?: string[]
      artifacts?: { kind: string; name: string; digest?: string }[]
      environments?: string[]
      requiresApproval?: boolean
      changeTicketProvider?: string
      changeTicketRef?: string
    },
  ) => request<ReleaseRecord>('POST', `/projects/${enc(project)}/releases`, body),
  approveRelease: (project: string, id: number, decision: string, comment?: string) =>
    request<ReleaseRecord>('POST', `/projects/${enc(project)}/releases/${id}/approve`, { decision, comment: comment ?? '' }),
  promoteRelease: (project: string, id: number, environment: string, bypassFreeze = false) =>
    request<ReleaseRecord>('POST', `/projects/${enc(project)}/releases/${id}/promote`, { environment, bypassFreeze }),
  rollbackRelease: (project: string, id: number, reason?: string) =>
    request<ReleaseRecord>('POST', `/projects/${enc(project)}/releases/${id}/rollback`, { reason: reason ?? '' }),
  releaseCalendar: (project: string) =>
    request<ReleaseCalendarWindow[]>('GET', `/projects/${enc(project)}/releases/calendar`),
  platformIntegrations: (project: string) =>
    request<PlatformIntegration[]>('GET', `/projects/${enc(project)}/integrations`),
  createPlatformIntegration: (
    project: string,
    body: { slug: string; name: string; provider: string; category?: string; baseUrl?: string; tokenOrSecret?: string },
  ) => request<PlatformIntegration>('POST', `/projects/${enc(project)}/integrations`, body),
  checkPlatformIntegrationHealth: (project: string, id: number) =>
    request<PlatformIntegration>('POST', `/projects/${enc(project)}/integrations/${id}/health`, {}),
  dispatchPlatformIntegration: (
    project: string,
    id: number,
    body: { actionKind: string; params: Record<string, unknown> },
  ) => request<IntegrationDelivery>('POST', `/projects/${enc(project)}/integrations/${id}/dispatch`, body),
  platformIntegrationDeliveries: (project: string) =>
    request<IntegrationDelivery[]>('GET', `/projects/${enc(project)}/integrations/deliveries`),
  appsecPosture: (project: string) =>
    request<AppSecPosture>('GET', `/projects/${enc(project)}/appsec/posture`),
  dastScans: (project: string) =>
    request<DastScanRecord[]>('GET', `/projects/${enc(project)}/appsec/dast`),
  runDastScan: (project: string, targetUrl: string, profile = 'standard') =>
    request<DastScanRecord>('POST', `/projects/${enc(project)}/appsec/dast`, { targetUrl, profile }),
  apiPostureEndpoints: (project: string) =>
    request<ApiPostureEndpoint[]>('GET', `/projects/${enc(project)}/appsec/api-endpoints`),
  inspectRuntimePayload: (project: string, kind: 'rasp' | 'ai_prompt', payload: string) =>
    request<{ detected: boolean; threatType: string; severity: string; action: string; ruleMatched: string; sanitizedText: string }>('POST', `/projects/${enc(project)}/appsec/inspect`, { kind, payload }),
  runtimeThreats: (project: string) =>
    request<RuntimeThreatEvent[]>('GET', `/projects/${enc(project)}/appsec/threats`),
  aiMarketplace: () =>
    request<{ slug: string; name: string; roleKind: string; description: string; scopes: string[] }[]>('GET', '/ai/marketplace'),
  aiPolicy: (project: string) =>
    request<AiAgentPolicy>('GET', `/projects/${enc(project)}/ai/policy`),
  aiAgents: (project: string) =>
    request<AiAgentDef[]>('GET', `/projects/${enc(project)}/ai/agents`),
  installAiAgent: (
    project: string,
    body: { slug: string; name: string; roleKind: string; source?: string; description?: string; allowedScopes?: string[]; requiresApproval?: boolean },
  ) => request<AiAgentDef>('POST', `/projects/${enc(project)}/ai/agents`, body),
  runAiAgent: (
    project: string,
    body: { agentSlug: string; prompt: string; action?: string; targetEnv?: string },
  ) => request<AiAgentRun>('POST', `/projects/${enc(project)}/ai/run`, body),
  aiAgentRuns: (project: string) =>
    request<AiAgentRun[]>('GET', `/projects/${enc(project)}/ai/runs`),
  approveAiAgentRun: (project: string, id: number, approved: boolean) =>
    request<AiAgentRun>('POST', `/projects/${enc(project)}/ai/runs/${id}/approve`, { approved }),
  sdlcGraph: (project: string) =>
    request<{ openCriticalHighVulns: number; openIncidents: number; staleFlags: number; potentialSavingsUsd: number; graphNodesCount: number; graphNodes: { key: string; kind: string; label: string }[]; graphEdges: { from: string; to: string; relation: string }[] }>('GET', `/projects/${enc(project)}/ai/graph`),
  scaleOverview: () => request<ScaleOverview>('GET', '/admin/scale/overview'),
  electHaLeader: (nodeId?: string) => request<unknown>('POST', '/admin/scale/nodes/elect', { nodeId }),
  evaluateAutoscaling: () => request<unknown[]>('POST', '/admin/scale/autoscaling/evaluate', {}),
  failoverRegion: (code: string, notes = 'DR drill') =>
    request<unknown>('POST', `/admin/scale/regions/${enc(code)}/failover`, { notes }),
  generateEnterpriseCompliance: (framework = 'soc2') =>
    request<EnterpriseComplianceReport>('POST', '/admin/scale/compliance', { framework }),
  autoscalerOverview: () => request<AutoscalerOverview>('GET', '/admin/runners/autoscaler'),
  upsertAutoscalerPolicy: (body: {
    name: string
    labels: string[]
    executor: string
    minRunners: number
    maxRunners: number
    targetJobsPerRunner?: number
    cooldownSeconds?: number
    scaleDownIdleSeconds?: number
    imageOrTemplate?: string
    webhookUrl?: string
    enabled?: boolean
  }) => request<RunnerAutoscalePolicy>('POST', '/admin/runners/autoscaler/policies', body),
  deleteAutoscalerPolicy: (id: number) =>
    request<void>('DELETE', `/admin/runners/autoscaler/policies/${id}`),
  tickAutoscaler: () =>
    request<AutoscalerTickReport>('POST', '/admin/runners/autoscaler/tick', {}),
  projectLayerCaches: (project: string) =>
    request<{ entries: DockerLayerCacheEntry[]; totalBytes: number; totalHits: number }>(
      'GET',
      `/projects/${enc(project)}/layer-cache`,
    ),
  deleteProjectLayerCache: (project: string, id: number) =>
    request<void>('DELETE', `/projects/${enc(project)}/layer-cache/${id}`),
  pruneProjectLayerCaches: (project: string) =>
    request<{ deleted: number }>('POST', `/projects/${enc(project)}/layer-cache/prune`, {}),
  listLfsLocks: (project: string, repo: string) =>
    request<{ locks: LfsLockRecord[] }>('GET', `${repoPath(project, repo)}/lfs/locks`),
  createLfsLock: (project: string, repo: string, path: string, refName = '') =>
    request<{ lock: LfsLockRecord }>('POST', `${repoPath(project, repo)}/lfs/locks`, { path, refName }),
  unlockLfsLock: (project: string, repo: string, id: number, force = false) =>
    request<{ lock: LfsLockRecord }>('DELETE', `${repoPath(project, repo)}/lfs/locks/${id}?force=${force}`),
}

export type PackageFormat = 'helm' | 'npm' | 'pypi' | 'maven' | 'nuget' | 'go' | 'generic'

export interface PackageSummary {
  id: number
  projectId: number
  format: PackageFormat
  name: string
  normalizedName: string
  description: string
  metadata: Record<string, unknown>
  createdAt: number
  updatedAt: number
  versionsCount: number
  latestVersion: string | null
}

export interface PackageFile {
  id: number
  versionId: number
  filename: string
  sizeBytes: number
  sha256: string
  sha1: string
  createdAt: number
}

export interface PackageVersionDetail {
  id: number
  packageId: number
  version: string
  metadata: Record<string, unknown>
  readme: string
  publishedBy: number | null
  createdAt: number
  files: PackageFile[]
}

export interface PackageDetail extends Omit<PackageSummary, 'versionsCount' | 'latestVersion'> {
  versions: PackageVersionDetail[]
}

export interface HelmDependency {
  name: string
  version: string
  repository: string
}

export interface HelmLintResult {
  valid: boolean
  chartName: string
  version: string
  description: string
  errors: string[]
  warnings: string[]
  dependencies: HelmDependency[]
}

export interface HelmPackageResult {
  lint: HelmLintResult
  filename: string
  sha256: string
  sizeBytes: number
  published: boolean
  resolvedDependencies: {
    name: string
    constraint: string
    resolvedVersion: string | null
    repository: string
    satisfied: boolean
  }[]
  archiveBase64: string
}

export interface ContainerRegistryIntegration {
  id: number
  projectId: number | null
  slug: string
  name: string
  provider: 'dockerhub' | 'ghcr' | 'ecr' | 'acr' | 'gar' | 'custom'
  url: string
  username: string
  hasCredentials: boolean
  status: string
  statusMessage: string
  lastCheckedAt: number | null
  createdAt: number
  updatedAt: number
}

export interface ContainerRegistryInput {
  slug?: string
  name: string
  provider: string
  url: string
  username?: string
  password?: string
}

// -------------------------------------------------------------------------------------------------
// Registry operations

export type ArtifactFormatFilter = 'all' | 'oci' | PackageFormat

export interface ArtifactRetentionPolicy {
  id: number
  projectId: number
  name: string
  format: ArtifactFormatFilter
  namePattern: string
  keepLast: number
  maxAgeDays: number
  protectRegex: string
  enabled: boolean
  lastRunAt: number | null
  lastDeletedCount: number
  createdAt: number
}

export interface RetentionPolicyInput {
  name: string
  format: ArtifactFormatFilter
  namePattern: string
  keepLast: number
  maxAgeDays: number
  protectRegex: string
  enabled?: boolean
}

export interface RetentionSweepResult {
  dryRun: boolean
  policiesEvaluated: number
  deletedCount: number
  freedBytes: number
  candidates: {
    policyName: string
    format: string
    artifactName: string
    versionOrTag: string
    sizeBytes: number
    deleted: boolean
  }[]
}

export interface UpstreamProxy {
  id: number
  name: string
  format: PackageFormat
  upstreamUrl: string
  priority: number
  cacheTtlSeconds: number
  username: string
  hasCredentials: boolean
  enabled: boolean
  cacheHits: number
  upstreamFetches: number
  lastFetchAt: number | null
}

export interface UpstreamProxyInput {
  name: string
  format: PackageFormat
  upstreamUrl: string
  priority: number
  cacheTtlSeconds: number
  username?: string
  password?: string
}

export interface ReplicationRule {
  id: number
  name: string
  region: string
  formatFilter: string
  namePattern: string
  targetUrl: string
  targetProject: string
  username: string
  hasCredentials: boolean
  enabled: boolean
  lastSyncedAt: number | null
  lastStatus: string
  lastMessage: string
}

export interface ReplicationRuleInput {
  name: string
  region: string
  formatFilter: string
  namePattern: string
  targetUrl: string
  targetProject: string
  username?: string
  password?: string
}

export interface ReplicationRun {
  id: number
  ruleId: number
  region: string
  format: string
  artifactName: string
  versionOrTag: string
  status: 'succeeded' | 'failed' | 'skipped'
  detail: string
  createdAt: number
}

export interface ReplicationSummary {
  rulesExecuted: number
  succeeded: number
  failed: number
  runs: ReplicationRun[]
}

export interface ArtifactPromotion {
  id: number
  artifactKind: 'package' | 'image'
  artifactName: string
  versionOrTag: string
  fromStage: string
  toStage: string
  retaggedTo: string
  targetProjectId: number | null
  notes: string
  createdAt: number
}

export interface PromoteArtifactInput {
  artifactKind: 'package' | 'image'
  packageId?: number
  artifactName?: string
  versionOrTag: string
  toStage: string
  retagTo?: string
  targetProjectSlug?: string
  notes?: string
}

export interface ArtifactMetadata {
  id: number
  artifactKind: 'package' | 'image'
  artifactName: string
  versionOrTag: string
  labels: Record<string, string>
  annotations: Record<string, string>
  updatedAt: number
}

export interface ArtifactMetadataInput {
  artifactKind: 'package' | 'image'
  artifactName: string
  versionOrTag: string
  labels: Record<string, string>
  annotations: Record<string, string>
}

export interface ArtifactAuditEvent {
  id: number
  actorUsername: string
  action: string
  format: string
  artifactName: string
  versionOrTag: string
  digest: string
  region: string
  details: Record<string, unknown>
  createdAt: number
}

export interface ScannerIntegration {
  id: number
  projectId: number | null
  slug: string
  name: string
  tool: 'builtin' | 'semgrep' | 'trivy' | 'grype' | 'gitleaks' | 'checkov' | 'kubescape' | 'sarif-webhook'
  category: string
  endpointUrl: string
  username: string
  hasCredentials: boolean
  enabled: boolean
  status: string
  statusMessage: string
  lastCheckedAt: number | null
}

export interface ScannerIntegrationInput {
  name: string
  tool: string
  category: string
  endpointUrl?: string
  username?: string
  token?: string
}

export interface SecurityPolicy {
  id: number
  name: string
  enabled: boolean
  maxCritical: number
  maxHigh: number
  maxMedium: number
  blockSecrets: boolean
  deniedLicenses: string[]
  enforceOnPr: boolean
  enforceOnCd: boolean
}

export interface SecurityPolicyInput {
  name: string
  maxCritical: number
  maxHigh: number
  maxMedium: number
  blockSecrets: boolean
  deniedLicenses: string[]
  enforceOnPr: boolean
  enforceOnCd: boolean
}

export interface SecurityGateEvaluation {
  passed: boolean
  openCritical: number
  openHigh: number
  openMedium: number
  openSecrets: number
  violations: { policyId: number; policyName: string; reason: string }[]
}

export interface SecurityScanRun {
  id: number
  repoId: number | null
  commitSha: string
  branch: string
  imageRef: string
  scanners: string[]
  triggerSource: string
  status: 'passed' | 'blocked' | 'failed'
  totalFindings: number
  newFindings: number
  deduplicatedCount: number
  criticalCount: number
  highCount: number
  mediumCount: number
  lowCount: number
  riskScore: number
  policyPassed: boolean
  startedAt: number
}

export interface RunSecurityScanInput {
  repoId?: number
  gitRef?: string
  branch?: string
  imageRef?: string
  scanners?: string[]
}

export interface SecurityFinding {
  id: number
  category: 'sast' | 'sca' | 'container' | 'iac' | 'kubernetes' | 'secret' | 'license'
  scanner: string
  ruleId: string
  cweOrCve: string
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  priorityScore: number
  priorityTier: 'P0' | 'P1' | 'P2' | 'P3'
  filePath: string
  startLine: number
  snippet: string
  componentName: string
  componentVersion: string
  licenseId: string
  fixedVersion: string
  remediationSummary: string
  remediationPatch: string
  status: 'open' | 'in_progress' | 'resolved' | 'suppressed' | 'false_positive'
  resolutionNote: string
  firstSeenAt: number
  lastSeenAt: number
}

export interface SecurityRemediationResult {
  finding: SecurityFinding
  remediationSteps: string[]
  patch: string
}

export interface SecurityDashboard {
  totalOpen: number
  totalResolved: number
  totalSuppressed: number
  overallRiskScore: number
  mttrHours: number
  gatePassing: boolean
  bySeverity: Record<string, number>
  byCategory: Record<string, number>
  byPriorityTier: Record<string, number>
  topRiskyFiles: { filePath: string; openCount: number; riskWeight: number }[]
  recentScans: SecurityScanRun[]
  activePolicies: number
}

export interface SecurityAuditEvent {
  id: number
  actorUsername: string
  action: string
  targetType: string
  targetId: string
  details: Record<string, unknown>
  createdAt: number
}

export interface SecurityComplianceReport {
  id: number
  framework: 'soc2' | 'iso27001' | 'owasp-top10' | 'nist-800-53' | 'pci-dss'
  overallStatus: 'compliant' | 'partial' | 'non_compliant'
  passRate: number
  controlsPassed: number
  controlsTotal: number
  report: {
    controls?: {
      controlId: string
      title: string
      status: string
      openFindingsCount: number
      evidence: string
    }[]
  }
  createdAt: number
}

export interface IacModule {
  id: number
  namespace: string
  name: string
  provider: string
  engine: string
  description: string
  updatedAt: number
}

export interface IacTemplate {
  id: number
  projectId: number | null
  slug: string
  name: string
  engine: string
  cloudProvider: string
  definitionHcl: string
}

export interface IacWorkspace {
  id: number
  slug: string
  name: string
  engine: string
  cloudProviders: string[]
  status: string
  lockId: string
  lockedBy: string
  currentStateSerial: number
  requiresApproval: boolean
  autoApply: boolean
}

export interface IacRun {
  id: number
  workspaceId: number
  operation: string
  engine: string
  status: string
  addCount: number
  changeCount: number
  destroyCount: number
  monthlyCostBefore: number
  monthlyCostAfter: number
  monthlyCostDelta: number
  policyPassed: boolean
  logText: string
}

export interface IacResourceRecord {
  id: number
  workspaceId: number
  address: string
  resourceType: string
  cloudProvider: string
  region: string
  status: string
  estimatedMonthlyCost: number
}

export interface IacPolicy {
  id: number
  name: string
  maxMonthlyCostUsd: number
  maxMonthlyDeltaUsd: number
  blockDestroy: boolean
  forbidPublicIngress: boolean
  requireEncryption: boolean
}

export interface DbSchemaSnapshot {
  tables: Record<string, { name: string; colType: string; notnull: boolean; pk: boolean }[]>
  indexes: string[]
}

export interface DbEnvironment {
  id: number
  slug: string
  name: string
  dialect: 'sqlite' | 'postgres' | 'mysql' | 'sqlserver'
  requiresApproval: boolean
  autoRollback: boolean
  currentVersion: string
  status: string
}

export interface SqlValidationReport {
  status: 'valid' | 'warnings' | 'blocked'
  statementCount: number
  hasRollback: boolean
  hasDestructive: boolean
  issues: { severity: string; rule: string; message: string }[]
}

export interface DbSchemaVersion {
  id: number
  version: string
  name: string
  upSql: string
  downSql: string
  testSql: string
  checksumSha256: string
  validationStatus: string
  createdAt: number
}

export interface DbPipeline {
  id: number
  name: string
  stages: number[]
  requireTests: boolean
  stopOnDrift: boolean
}

export interface DbDeployment {
  id: number
  dbEnvId: number
  version: string
  direction: string
  status: string
  rowsAffected: number
  durationMs: number
  errorMessage: string
  startedAt: number
}

export interface DbAuditEvent {
  id: number
  actorUsername: string
  action: string
  targetVersion: string
  createdAt: number
}

export interface FlagSegment {
  id: number
  key: string
  name: string
  rules: { attribute: string; op: string; values: string[] }[]
  included: string[]
  excluded: string[]
}

export interface FeatureFlag {
  id: number
  key: string
  name: string
  kind: string
  defaultVariation: string
  lifecycleStatus: 'active' | 'paused' | 'archived' | 'stale'
  evaluationsCount: number
  createdAt: number
}

export interface FlagEnvConfig {
  id: number
  environment: string
  enabled: boolean
  offVariation: string
  fallthrough: Record<string, unknown>
  progressive: Record<string, unknown>
  version: number
}

export interface FlagChangeRequest {
  id: number
  flagId: number
  environment: string
  title: string
  status: string
}

export interface FlagSdkKey {
  id: number
  environment: string
  name: string
  keyPrefix: string
}

export interface FeatureFlagDetail {
  flag: FeatureFlag
  environments: FlagEnvConfig[]
  snapshots: { id: number; environment: string; version: number; note: string; createdAt: number }[]
}

export interface FlagEvalResult {
  flagKey: string
  variation: string
  value: unknown
  reason: string
  bucket: number
}

export interface Experiment {
  id: number
  flagId: number
  environment: string
  key: string
  name: string
  hypothesis: string
  primaryMetric: string
  status: string
  winnerVariation: string
}

export interface ExperimentComparison {
  control: { variation: string; exposures: number; conversions: number; conversionRatePct: number }
  treatment: { variation: string; exposures: number; conversions: number; conversionRatePct: number }
  relativeUpliftPct: number
  zScore: number
  pValue: number
  statisticallySignificant: boolean
  recommendedWinner: string | null
}

export interface TestingDashboardSummary {
  activeEnvironments: number
  totalSuites: number
  totalRuns: number
  passRatePct: number
  latestLineCoveragePct: number | null
  latestCoverageGatePassed: boolean | null
  openFailureClusters: number
  flakyTestsCount: number
  quarantinedCount: number
}

export interface TestEnvironment {
  id: number
  name: string
  kind: string
  baseUrl: string
  branch: string
  commitSha: string
  status: string
  ttlMinutes: number
  expiresAt: number
  createdAt: number
}

export interface TestSuite {
  id: number
  name: string
  kind: 'api' | 'ui' | 'browser' | 'e2e'
  description: string
  config: Record<string, unknown>
  timeoutMs: number
  retries: number
  enabled: boolean
  updatedAt: number
}

export interface TestSuiteRun {
  id: number
  suiteId: number
  testEnvId: number | null
  branch: string
  commitSha: string
  browser: string
  viewport: string
  status: string
  totalCases: number
  passedCases: number
  failedCases: number
  skippedCases: number
  durationMs: number
  summary: Record<string, unknown>
  trace: Record<string, unknown>[]
  startedAt: number
}

export interface TestCaseExecution {
  id: number
  caseName: string
  kind: string
  status: string
  attempt: number
  durationMs: number
  errorMessage: string
  failureSignature: string
  failureCategory: string
}

export interface CoverageReport {
  id: number
  branch: string
  commitSha: string
  format: string
  linesTotal: number
  linesCovered: number
  linePct: number
  branchPct: number
  functionPct: number
  minThresholdPct: number
  gatePassed: boolean
  deltaLinePct: number
  files: { path: string; linesTotal: number; linesCovered: number; linePct: number }[]
  createdAt: number
}

export interface FlakyTestEntry {
  testKey: string
  source: string
  totalRuns: number
  passes: number
  failures: number
  flipCount: number
  flakeRate: number
  lastStatus: string
  quarantined: boolean
  quarantineReason: string
}

export interface TestFailureCluster {
  id: number
  signature: string
  category: string
  sampleMessage: string
  testName: string
  suiteKind: string
  occurrenceCount: number
  firstCommitSha: string
  lastCommitSha: string
  status: 'open' | 'investigating' | 'known_issue' | 'resolved'
  remediationHint: string
  issueRef: string
  lastSeenAt: number
}

export interface ChaosBlastPolicy {
  projectId: number
  maxBlastRadiusPct: number
  maxAffectedTargets: number
  blockProductionWithoutApproval: boolean
  requireSteadyStateHypothesis: boolean
  updatedAt: number
}

export interface ChaosExperiment {
  id: number
  name: string
  description: string
  targetKind: 'kubernetes' | 'infrastructure' | 'network' | 'compute' | 'service'
  faultType: string
  environmentName: string
  blastRadiusPct: number
  maxAffectedTargets: number
  abortOnBreach: boolean
  scheduleCron: string
  nextRunAt: number | null
  enabled: boolean
  updatedAt: number
}

export interface ChaosExperimentRun {
  id: number
  experimentId: number
  triggerKind: string
  status: 'running' | 'completed' | 'rolled_back' | 'failed'
  preSteadyStateOk: boolean
  duringSteadyStateOk: boolean
  postSteadyStateOk: boolean
  rollbackTriggered: boolean
  rollbackReason: string
  affectedTargets: number
  resilienceScore: number
  metrics: Record<string, unknown>[]
  events: Record<string, unknown>[]
  startedAt: number
  finishedAt: number | null
}

export interface ChaosGameDay {
  id: number
  name: string
  description: string
  experimentIds: number[]
  status: string
}

export interface ChaosResilienceReport {
  totalExperiments: number
  scheduledExperiments: number
  totalRuns: number
  completedRuns: number
  rolledBackRuns: number
  averageResilienceScore: number
  resilienceGrade: string
  steadyStatePassRatePct: number
  byTargetKind: Record<string, number>
  gamedaysCount: number
}

export interface ReliabilityDashboard {
  totalLogs: number
  errorLogs: number
  totalMetrics: number
  tracesCount: number
  openErrors: number
  regressedErrors: number
  totalSlos: number
  slosCompliant: number
  firingAlerts: number
  openIncidents: number
  resolvedIncidents: number
  avgMttrMs: number
  failureRatePct: number
  pipelineFailureRatePct: number
  integrationsCount: number
}

export interface ObsIntegration {
  id: number
  name: string
  kind: string
  category: string
  endpointUrl: string
  status: string
  statusMessage: string
}

export interface ObsLogEntry {
  id: number
  service: string
  environment: string
  level: string
  message: string
  traceId: string
  timestampMs: number
}

export interface ObsMetricPoint {
  id: number
  kind: string
  service: string
  metricName: string
  value: number
  unit: string
  timestampMs: number
}

export interface ObsTraceSummary {
  traceId: string
  spanCount: number
  maxDurationMs: number
  errorSpans: number
  startedAt: number
}

export interface ObsErrorIssue {
  id: number
  fingerprint: string
  service: string
  errorType: string
  sampleMessage: string
  status: string
  occurrences: number
  regressionCount: number
  lastSeenAt: number
}

export interface ObsSlo {
  id: number
  name: string
  service: string
  sliType: string
  targetPct: number
  goodEvents: number
  totalEvents: number
  currentSliPct: number
  errorBudgetRemainingPct: number
  burnRate: number
  slaCompliant: boolean
}

export interface ObsAlertRule {
  id: number
  name: string
  service: string
  metricName: string
  comparator: string
  threshold: number
  severity: string
  autoOpenIncident: boolean
}

export interface ObsAlert {
  id: number
  ruleId: number
  status: string
  metricValue: number
  message: string
  notified: boolean
  firedAt: number
}

export interface ObsIncident {
  id: number
  title: string
  service: string
  severity: string
  status: string
  summary: string
  rootCause: Record<string, unknown>
  correlatedRefs: Record<string, unknown>[]
  triggeredAt: number
  resolvedAt: number | null
  mttrMs: number | null
}

export interface PortalAnalytics {
  totalEntities: number
  tier1Entities: number
  dependenciesCount: number
  goldenPathTemplates: number
  selfServiceRuns: number
  avgWorkflowDurationMs: number
  avgScorecardPct: number
  standardsCompliancePct: number
  onboardingCompleted: number
  onboardingTotal: number
}

export interface CatalogEntity {
  id: number
  slug: string
  name: string
  kind: string
  description: string
  ownerTeam: string
  lifecycle: string
  tier: string
  endpointUrl: string
  docsMarkdown: string
  healthStatus: string
  updatedAt: number
}

export interface PortalTemplate {
  id: number
  slug: string
  name: string
  category: string
  description: string
  isGoldenPath: boolean
}

export interface PortalWorkflowRun {
  id: number
  templateId: number
  entityId: number | null
  kind: string
  status: string
  output: Record<string, unknown>
  durationMs: number
}

export interface ScorecardEval {
  id: number
  entityId: number
  scorePct: number
  level: string
  standardsPassed: boolean
  results: { rule: string; category: string; passed: boolean; required: boolean; weight: number }[]
}

export interface OnboardingTask {
  id: number
  title: string
  category: string
  description: string
  completed: boolean
}

export interface CostDashboard {
  totalCloudSpendUsd: number
  totalAiSpendUsd: number
  combinedSpendUsd: number
  forecastedMonthUsd: number
  potentialSavingsUsd: number
  openAnomalies: number
  activeBudgetAlerts: number
  byProvider: Record<string, number>
  byTeam: Record<string, number>
  byAiModel: Record<string, number>
  chargebackRows: { team: string; spendUsd: number; sharePct: number }[]
}

export interface CostRecord {
  id: number
  provider: string
  serviceName: string
  team: string
  amountUsd: number
  cpuPct: number
  memoryPct: number
  resourceId: string
  periodDate: string
}

export interface AiUsageCost {
  id: number
  provider: string
  model: string
  featureName: string
  team: string
  promptTokens: number
  completionTokens: number
  costUsd: number
}

export interface CostBudget {
  id: number
  name: string
  scopeKind: string
  monthlyLimitUsd: number
  currentSpendUsd: number
  forecastUsd: number
  status: string
}

export interface CostBudgetAlert {
  id: number
  message: string
  severity: string
}

export interface CostAnomaly {
  id: number
  provider: string
  serviceName: string
  expectedUsd: number
  actualUsd: number
  deviationPct: number
}

export interface CostRecommendation {
  id: number
  resourceId: string
  provider: string
  kind: string
  summary: string
  estimatedSaveUsd: number
  status: string
}

export interface InsightsDashboard {
  dora: {
    deploymentsTotal: number
    deploymentFrequencyPerDay: number
    leadTimeForChangesHours: number
    changeFailureRatePct: number
    mttrHours: number
    doraTier: string
    windowDays: number
  }
  builds: {
    totalRuns: number
    successfulRuns: number
    pipelineSuccessPct: number
    p50DurationMs: number
    p95DurationMs: number
  }
  productivity: {
    mergedPrs: number
    avgPrCycleHours: number
    teamActivity: Record<string, number>
  }
  bottlenecks: { area: string; target: string; severity: string; detail: string; recommendation: string }[]
  kpis: { id: number; name: string; metricKey: string; targetValue: number; actualValue: number; met: boolean }[]
}

export interface InsightReport {
  id: number
  title: string
  windowDays: number
  markdown: string
  createdAt: number
}

export interface ReleaseRecord {
  id: number
  version: string
  title: string
  status: string
  currentStage: string
  releaseNotes: string
  impactScore: number
  impactReport: { riskLevel?: string }
  changeTicketProvider: string
  changeTicketRef: string
  environments: string[]
  requiresApproval: boolean
  createdAt: number
}

export interface ReleaseCalendarWindow {
  id: number
  name: string
  kind: string
  environment: string
  startsAt: number
  endsAt: number
  reason: string
}

export interface PlatformIntegration {
  id: number
  slug: string
  name: string
  provider: string
  category: string
  baseUrl: string
  hasSecret: boolean
  healthStatus: string
  healthMessage: string
}

export interface IntegrationDelivery {
  id: number
  integrationId: number
  actionKind: string
  targetUrl: string
  statusCode: number
  success: boolean
  durationMs: number
  createdAt: number
}

export interface AppSecPosture {
  dastScans: number
  avgApiPostureScore: number
  blockedThreats: number
  promptInjectionsBlocked: number
  aiFirewallPoliciesActive: number
  aiPostureScore: number
}

export interface DastScanRecord {
  id: number
  targetUrl: string
  profile: string
  findingsCount: number
  criticalCount: number
  highCount: number
}

export interface ApiPostureEndpoint {
  id: number
  method: string
  pathPattern: string
  postureScore: number
  riskLevel: string
  issues: string[]
}

export interface RuntimeThreatEvent {
  id: number
  sensorKind: string
  threatType: string
  severity: string
  action: string
  ruleMatched: string
  excerpt: string
  detectedAt: number
}

export interface AiAgentPolicy {
  projectId: number
  allowAutoDeploy: boolean
  allowAutoRollback: boolean
  allowCodePatches: boolean
  requireHumanApprovalForProd: boolean
  maxActionsPerRun: number
  allowedScopes: string[]
}

export interface AiAgentDef {
  id: number
  slug: string
  name: string
  roleKind: string
  source: string
  description: string
  allowedScopes: string[]
  requiresApproval: boolean
}

export interface AiAgentRun {
  id: number
  agentSlug: string
  taskKind: string
  prompt: string
  targetEnv: string
  status: string
  outputMarkdown: string
  createdAt: number
}

export interface ScaleOverview {
  nodes: { id: number; nodeId: string; region: string; role: string; status: string; activeTasks: number; capacity: number }[]
  policies: { id: number; name: string; targetPool: string; currentReplicas: number; desiredReplicas: number }[]
  regions: { id: number; regionCode: string; displayName: string; role: string; replicationLagMs: number; status: string }[]
  complianceReports: EnterpriseComplianceReport[]
}

export interface EnterpriseComplianceReport {
  id: number
  framework: string
  overallStatus: string
  scorePct: number
  controls: { id: string; title: string; passed: boolean; evidence: string }[]
  createdAt: number
}

export interface RunnerAutoscalePolicy {
  id: number
  name: string
  labels: string[]
  executor: string
  minRunners: number
  maxRunners: number
  targetJobsPerRunner: number
  cooldownSeconds: number
  scaleDownIdleSeconds: number
  imageOrTemplate: string
  webhookUrl: string
  enabled: boolean
  desiredRunners: number
  lastScaledAt: number | null
  createdAt: number
}

export interface ManagedRunnerRecord {
  id: number
  policyId: number
  runnerId: number
  name: string
  executor: string
  labels: string[]
  status: string
  launchedAt: number
  lastJobAt: number | null
}

export interface RunnerAutoscaleEvent {
  id: number
  policyId: number
  action: string
  reason: string
  queueDepth: number
  previousDesired: number
  newDesired: number
  runnerName: string
  createdAt: number
}

export interface AutoscalerOverview {
  policies: RunnerAutoscalePolicy[]
  managedRunners: ManagedRunnerRecord[]
  events: RunnerAutoscaleEvent[]
  queuedJobs: number
  supportedExecutors: string[]
}

export interface AutoscalerTickReport {
  evaluatedPolicies: number
  provisioned: { managed: ManagedRunnerRecord; token: string }[]
  terminated: string[]
  decisions: unknown[]
}

export interface DockerLayerCacheEntry {
  id: number
  projectId: number
  scopeKey: string
  layerDigest: string
  mediaType: string
  sizeBytes: number
  hitCount: number
  sourceRunnerId: number | null
  createdAt: number
  lastHitAt: number
  expiresAt: number
}

export interface LfsLockRecord {
  id: string
  path: string
  locked_at: string
  owner: { name: string }
}
