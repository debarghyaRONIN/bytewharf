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
  empty: boolean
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
}

export interface ApiToken {
  id: number
  name: string
  createdAt: number
  lastUsedAt: number | null
}

export type PrState = 'open' | 'closed' | 'merged'
export type MergeMethod = 'merge' | 'squash' | 'fast-forward'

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
  createRepo: (project: string, r: { slug: string; description: string; defaultBranch: string }) =>
    request<Repo>('POST', `/projects/${enc(project)}/repos`, r),
  repo: (project: string, repo: string) => request<Repo>('GET', repoPath(project, repo)),
  deleteRepo: (project: string, repo: string) => request<void>('DELETE', repoPath(project, repo)),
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
  mergePull: (project: string, repo: string, n: number, method: MergeMethod, message: string) =>
    request<PullRequest>('POST', `${pullPath(project, repo, n)}/merge`, { method, message }),
  closePull: (project: string, repo: string, n: number) => request<PullRequest>('POST', `${pullPath(project, repo, n)}/close`),
  reopenPull: (project: string, repo: string, n: number) => request<PullRequest>('POST', `${pullPath(project, repo, n)}/reopen`),
}
