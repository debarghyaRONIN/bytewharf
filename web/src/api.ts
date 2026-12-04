// Typed client for the Bytewharf API.

export type Role = 'reader' | 'writer' | 'admin'

export interface User {
  id: number
  username: string
  email: string
  isAdmin: boolean
  createdAt: number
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

export const WEBHOOK_EVENTS = ['push', 'pull_request', 'pull_request_review', 'pull_request_comment', 'pipeline'] as const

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

export interface SecretMeta {
  name: string
  createdAt: number
  updatedAt: number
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
  createdAt: number
  updatedAt: number
}

export interface WorkspaceList {
  enabled: boolean
  idleMinutes: number
  workspaces: Workspace[]
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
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
  if (!res.ok) throw new ApiError(res.status, data.error ?? res.statusText)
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
  login: (login: string, password: string) => request<User>('POST', '/auth/login', { login, password }),
  logout: () => request<void>('POST', '/auth/logout'),
  me: () => request<User>('GET', '/user'),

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
  setSecret: (project: string, name: string, value: string) =>
    request<void>('PUT', `/projects/${enc(project)}/secrets/${enc(name)}`, { value }),
  deleteSecret: (project: string, name: string) => request<void>('DELETE', `/projects/${enc(project)}/secrets/${enc(name)}`),

  images: (project: string) =>
    request<{ registry: string; images: ImageSummary[] }>('GET', `/projects/${enc(project)}/images`),
  imageTags: (project: string, name: string) =>
    request<ImageTag[]>('GET', `/projects/${enc(project)}/images/tags${query({ name })}`),
  deleteImageTag: (project: string, name: string, tag: string) =>
    request<void>('DELETE', `/projects/${enc(project)}/images/tags/${enc(tag)}${query({ name })}`),
  deleteImage: (project: string, name: string) =>
    request<void>('DELETE', `/projects/${enc(project)}/images${query({ name })}`),

  workspaces: (all = false) => request<WorkspaceList>('GET', `/workspaces${all ? '?all=true' : ''}`),
  createWorkspace: (project: string, repo: string, branch: string) =>
    request<Workspace>('POST', '/workspaces', { project, repo, branch }),
  startWorkspace: (id: number) => request<Workspace>('POST', `/workspaces/${id}/start`),
  stopWorkspace: (id: number) => request<Workspace>('POST', `/workspaces/${id}/stop`),
  deleteWorkspace: (id: number) => request<void>('DELETE', `/workspaces/${id}`),
  openWorkspace: (id: number) => request<{ url: string }>('POST', `/workspaces/${id}/open`),

  runners: () => request<Runner[]>('GET', '/admin/runners'),
  createRunner: (name: string) => request<{ runner: Runner; token: string }>('POST', '/admin/runners', { name }),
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
}
