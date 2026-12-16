import { Alert, Anchor, Badge, Breadcrumbs, Button, Card, Code, Group, Loader, Select, Stack, Tabs, Text, TextInput, Title } from '@mantine/core'
import { IconArrowsExchange, IconCode, IconDatabaseExport, IconFile, IconFolder, IconFolderSymlink, IconGitCommit, IconGitPullRequest, IconLock, IconRocket, IconSettings, IconShieldLock, IconStack2, IconUsers } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'

import { api, type Repo } from '../api'
import { AccessBindings } from '../components/AccessBindings'
import { RepoBackupsPanel } from '../components/OperationsPanel'
import { PageState } from '../components/PageState'
import { SignatureBadge } from '../components/SignatureBadge'
import { RepoAutomation } from './Automation'
import { BranchRules } from './BranchRules'
import { LfsLocksPanel } from '../components/LfsLocksPanel'
import { CloneUrl, Remotes } from './Remotes'
import { PipelineEditor, RepoTests } from './Builds'
import { RunDetail, RunList } from './Pipelines'
import { NewPull, PullDetail, PullList } from './Pulls'
import { WorkspaceButton } from './Workspaces'

// Repository URLs: /<project>/<repo>[/tree/<path> | /blob/<path> | /commits], with ?ref=<branch>.
export function RepoPage() {
  const { project = '', repo: repoSlug = '', '*': rest = '' } = useParams()
  const [params] = useSearchParams()
  const repo = useQuery({
    queryKey: ['repo', project, repoSlug],
    queryFn: () => api.repo(project, repoSlug),
    // Follow an import until it finishes.
    refetchInterval: (q) => (q.state.data?.importStatus === 'importing' ? 2000 : false),
  })

  const [view, ...pathParts] = rest.split('/')
  const path = pathParts.join('/')

  return (
    <PageState query={repo}>
      {(r) => {
        const ref = params.get('ref') || r.defaultBranch
        return (
          <Stack>
            <Breadcrumbs>
              <Anchor component={Link} to="/">
                Projects
              </Anchor>
              <Anchor component={Link} to={`/${project}`}>
                {project}
              </Anchor>
              <Text>{r.slug}</Text>
            </Breadcrumbs>
            <Group justify="space-between" align="flex-start">
              <div>
                <Group gap="xs">
                  <Title order={2}>{r.slug}</Title>
                  {r.mirrorOf && (
                    <Badge variant="light" color="blue" title={r.mirrorOf}>
                      Mirror
                    </Badge>
                  )}
                </Group>
                {r.description && <Text c="dimmed">{r.description}</Text>}
                {r.mirrorOf && (
                  <Text size="sm" c="dimmed">
                    Read-only mirror of {r.mirrorOf}
                  </Text>
                )}
              </div>
              <WorkspaceButton repo={r} branch={ref} />
            </Group>
            {r.importStatus === 'importing' ? (
              <Alert icon={<Loader size="sm" />} title="Importing">
                Copying branches and tags from the source repository. This page updates when it is done.
              </Alert>
            ) : r.importStatus === 'failed' ? (
              <Alert color="red" title="The import failed">
                {r.importError}
                <Text size="sm" mt="xs" mb="sm">
                  Delete this repository and import it again.
                </Text>
                <DeleteRepo repo={r} />
              </Alert>
            ) : (
              <RepoBody repo={r} view={view || 'tree'} path={path} gitRef={ref} />
            )}
          </Stack>
        )
      }}
    </PageState>
  )
}

function EmptyRepo({ repo }: { repo: Repo }) {
  return (
    <Card withBorder p="lg">
      <Stack>
        <Text fw={600}>This repository is empty</Text>
        <Text size="sm" c="dimmed">
          Push an existing repository to it. Git asks for your username and a password or access token (create one under
          Access tokens).
        </Text>
        <CloneUrl repo={repo} />
        <Code block>
          {`git remote add bytewharf ${repo.cloneUrl}\ngit push bytewharf ${repo.defaultBranch}`}
        </Code>
      </Stack>
    </Card>
  )
}

function RepoBody({ repo, view, path, gitRef }: { repo: Repo; view: string; path: string; gitRef: string }) {
  const navigate = useNavigate()
  const base = `/${repo.project}/${repo.slug}`
  const project = useQuery({ queryKey: ['project', repo.project], queryFn: () => api.project(repo.project) })
  const canManageAccess = project.data?.permissions.includes('project.manage') ?? false
  const canManageRepos = project.data?.permissions.includes('repos.manage') ?? false
  const branches = useQuery({ queryKey: ['branches', repo.project, repo.slug], queryFn: () => api.branches(repo.project, repo.slug) })
  const withRef = (to: string) => (gitRef === repo.defaultBranch ? to : `${to}?ref=${encodeURIComponent(gitRef)}`)

  const isPulls = view === 'pulls'
  const isPipelines = view === 'pipelines'
  const isRules = view === 'rules'
  const isMirrors = view === 'mirrors'
  const isAutomation = view === 'automation'
  const isBackups = view === 'backups'
  const isAccess = view === 'access'
  const isSettings = view === 'settings'
  const isLocks = view === 'locks'
  const tab =
    isPulls || isPipelines || isRules || isMirrors || isAutomation || isBackups || isAccess || isSettings || isLocks
      ? view
      : view === 'commits'
        ? 'commits'
        : 'code'
  const goTab = (v: string | null) =>
    navigate(
      v === 'pulls' ||
        v === 'pipelines' ||
        v === 'rules' ||
        v === 'mirrors' ||
        v === 'automation' ||
        v === 'backups' ||
        v === 'access' ||
        v === 'settings' ||
        v === 'locks'
        ? `${base}/${v}`
        : withRef(v === 'commits' ? `${base}/commits` : base),
    )

  return (
    <Stack>
      <Tabs value={tab} onChange={goTab}>
        <Tabs.List>
          <Tabs.Tab value="code" leftSection={<IconCode size={16} />}>
            Code
          </Tabs.Tab>
          <Tabs.Tab value="commits" leftSection={<IconGitCommit size={16} />}>
            Commits
          </Tabs.Tab>
          <Tabs.Tab value="pulls" leftSection={<IconGitPullRequest size={16} />}>
            Pull requests
          </Tabs.Tab>
          <Tabs.Tab value="pipelines" leftSection={<IconRocket size={16} />}>
            Pipelines
          </Tabs.Tab>
          <Tabs.Tab value="rules" leftSection={<IconShieldLock size={16} />}>
            Branch rules
          </Tabs.Tab>
          <Tabs.Tab value="mirrors" leftSection={<IconArrowsExchange size={16} />}>
            Mirrors
          </Tabs.Tab>
          <Tabs.Tab value="automation" leftSection={<IconStack2 size={16} />}>
            Automation
          </Tabs.Tab>
          {canManageRepos && (
            <Tabs.Tab value="backups" leftSection={<IconDatabaseExport size={16} />}>
              Backups
            </Tabs.Tab>
          )}
          {canManageAccess && (
            <Tabs.Tab value="access" leftSection={<IconUsers size={16} />}>
              Access
            </Tabs.Tab>
          )}
          <Tabs.Tab value="locks" leftSection={<IconLock size={16} />}>
            File locks
          </Tabs.Tab>
          {canManageRepos && (
            <Tabs.Tab value="settings" leftSection={<IconSettings size={16} />}>
              Settings
            </Tabs.Tab>
          )}
        </Tabs.List>
      </Tabs>
      {!isPulls && !isPipelines && !isRules && !isMirrors && !isAutomation && !isBackups && !isAccess && !isSettings && !isLocks && !repo.empty && (
        <Group justify="space-between" align="flex-end">
          <Select
            w={240}
            label="Branch"
            data={(branches.data ?? []).map((b) => b.name)}
            value={gitRef}
            allowDeselect={false}
            searchable
            onChange={(v) =>
              v &&
              navigate(
                `${base}/${view === 'blob' ? 'tree' : view}${view === 'commits' ? '' : '/' + (view === 'blob' ? parentOf(path) : path)}?ref=${encodeURIComponent(v)}`.replace(
                  /\/\?/,
                  '?',
                ),
              )
            }
          />
          <div style={{ width: 420, maxWidth: '100%' }}>
            <CloneUrl repo={repo} />
          </div>
        </Group>
      )}
      {isLocks ? (
        <LfsLocksPanel repo={repo} canForce={canManageAccess} />
      ) : isSettings ? (
        <Card withBorder>
          <Stack>
            <Title order={4}>Delete this repository</Title>
            <Text size="sm" c="dimmed">
              Deletes the repository with its branches, pull requests and pipeline runs. This cannot be undone.
            </Text>
            <DeleteRepo repo={repo} />
          </Stack>
        </Card>
      ) : isAccess ? (
        <RepoAccess repo={repo} canManage={canManageAccess} />
      ) : isBackups ? (
        <RepoBackupsPanel repo={repo} />
      ) : isAutomation ? (
        <RepoAutomation repo={repo} />
      ) : isMirrors ? (
        <Remotes repo={repo} />
      ) : isRules ? (
        <BranchRules repo={repo} />
      ) : isPipelines ? (
        path === '' ? (
          <RunList repo={repo} />
        ) : path === 'edit' ? (
          <PipelineEditor repo={repo} />
        ) : path === 'tests' ? (
          <RepoTests repo={repo} />
        ) : (
          Number.isInteger(Number(path)) ? (
            <RunDetail key={path} repo={repo} number={Number(path)} />
          ) : (
            <Alert color="gray">There is no pipeline run {path}.</Alert>
          )
        )
      ) : isPulls ? (
        path === '' ? (
          <PullList repo={repo} />
        ) : path === 'new' ? (
          <NewPull repo={repo} />
        ) : (
          Number.isInteger(Number(path)) ? (
            <PullDetail key={path} repo={repo} number={Number(path)} />
          ) : (
            <Alert color="gray">There is no pull request {path}.</Alert>
          )
        )
      ) : repo.empty ? (
        <EmptyRepo repo={repo} />
      ) : view === 'commits' ? (
        <CommitList repo={repo} gitRef={gitRef} />
      ) : view === 'blob' ? (
        <FileView repo={repo} gitRef={gitRef} path={path} withRef={withRef} />
      ) : (
        <TreeView repo={repo} gitRef={gitRef} path={path} withRef={withRef} />
      )}
    </Stack>
  )
}

/** A repository path for a URL: each segment encoded, so `#`, `?` and `%` in names survive. */
function encodePath(path: string) {
  return path.split('/').map(encodeURIComponent).join('/')
}

/** Deletes the repository after the user types its name. */
function DeleteRepo({ repo }: { repo: Repo }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [confirm, setConfirm] = useState('')
  const del = useMutation({
    mutationFn: () => api.deleteRepo(repo.project, repo.slug),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['repos', repo.project] })
      navigate(`/${repo.project}`)
    },
  })
  return (
    <Group align="flex-end">
      <TextInput
        label={`Type ${repo.slug} to confirm`}
        value={confirm}
        onChange={(e) => setConfirm(e.currentTarget.value)}
        w={260}
      />
      <Button color="red" disabled={confirm !== repo.slug} loading={del.isPending} onClick={() => del.mutate()}>
        Delete repository
      </Button>
    </Group>
  )
}

function parentOf(path: string) {
  return path.split('/').slice(0, -1).join('/')
}

function PathCrumbs({ repo, path, withRef }: { repo: Repo; path: string; withRef: (to: string) => string }) {
  const parts = path ? path.split('/') : []
  const base = `/${repo.project}/${repo.slug}`
  return (
    <Breadcrumbs separator="/">
      <Anchor component={Link} to={withRef(base)} fw={600}>
        {repo.slug}
      </Anchor>
      {parts.map((part, i) =>
        i === parts.length - 1 ? (
          <Text key={i} fw={600}>
            {part}
          </Text>
        ) : (
          <Anchor key={i} component={Link} to={withRef(`${base}/tree/${encodePath(parts.slice(0, i + 1).join('/'))}`)}>
            {part}
          </Anchor>
        ),
      )}
    </Breadcrumbs>
  )
}

function TreeView({ repo, gitRef, path, withRef }: { repo: Repo; gitRef: string; path: string; withRef: (to: string) => string }) {
  const tree = useQuery({
    queryKey: ['tree', repo.project, repo.slug, gitRef, path],
    queryFn: () => api.tree(repo.project, repo.slug, gitRef, path),
  })
  const readme = tree.data?.find((e) => e.type === 'file' && /^readme(\.md|\.txt)?$/i.test(e.name))
  const base = `/${repo.project}/${repo.slug}`

  return (
    <Stack>
      {path && <PathCrumbs repo={repo} path={path} withRef={withRef} />}
      <PageState query={tree}>
        {(entries) => (
          <Card withBorder p={0}>
            {path && (
              <Link to={withRef(parentOf(path) ? `${base}/tree/${encodePath(parentOf(path))}` : base)} className="file-row">
                <IconFolder size={18} color="var(--mantine-color-dimmed)" />
                <Text size="sm">..</Text>
              </Link>
            )}
            {entries.map((e) => (
              <Link
                key={e.path}
                to={withRef(`${base}/${e.type === 'dir' ? 'tree' : 'blob'}/${encodePath(e.path)}`)}
                className="file-row"
                onClick={(ev) => e.type === 'submodule' && ev.preventDefault()}
              >
                {e.type === 'dir' ? (
                  <IconFolder size={18} color="var(--mantine-color-teal-6)" />
                ) : e.type === 'submodule' ? (
                  <IconFolderSymlink size={18} color="var(--mantine-color-dimmed)" />
                ) : (
                  <IconFile size={18} color="var(--mantine-color-dimmed)" />
                )}
                <Text size="sm" style={{ flex: 1 }}>
                  {e.name}
                </Text>
                {e.type === 'file' && (
                  <Text size="xs" c="dimmed">
                    {formatSize(e.size)}
                  </Text>
                )}
              </Link>
            ))}
          </Card>
        )}
      </PageState>
      {readme && <Readme repo={repo} gitRef={gitRef} path={readme.path} />}
    </Stack>
  )
}

function Readme({ repo, gitRef, path }: { repo: Repo; gitRef: string; path: string }) {
  const file = useQuery({
    queryKey: ['file', repo.project, repo.slug, gitRef, path],
    queryFn: () => api.file(repo.project, repo.slug, gitRef, path),
  })
  if (!file.data || file.data.binary) return null
  return (
    <Card withBorder>
      <Text fw={600} size="sm" mb="sm">
        {path.split('/').pop()}
      </Text>
      <div className="markdown">{file.data.content}</div>
    </Card>
  )
}

function FileView({ repo, gitRef, path, withRef }: { repo: Repo; gitRef: string; path: string; withRef: (to: string) => string }) {
  const file = useQuery({
    queryKey: ['file', repo.project, repo.slug, gitRef, path],
    queryFn: () => api.file(repo.project, repo.slug, gitRef, path),
  })
  return (
    <Stack>
      <PathCrumbs repo={repo} path={path} withRef={withRef} />
      <PageState query={file}>
        {(f) => (
          <Card withBorder p={0}>
            <Group px="md" py="xs" justify="space-between" style={{ borderBottom: '1px solid var(--mantine-color-default-border)' }}>
              <Text size="sm" c="dimmed">
                {f.binary ? 'Binary file' : `${f.content.split('\n').length - (f.content.endsWith('\n') ? 1 : 0)} lines`} ·{' '}
                {formatSize(f.size)}
              </Text>
            </Group>
            {f.binary ? (
              <Text p="md" c="dimmed" size="sm">
                Binary files are not shown.
              </Text>
            ) : (
              <>
                {f.truncated && (
                  <Alert color="yellow" radius={0}>
                    This file is large; only the first 1 MiB is shown.
                  </Alert>
                )}
                <pre className="code-view" style={{ padding: '10px 0' }}>
                  {f.content
                    .replace(/\n$/, '')
                    .split('\n')
                    .map((line, i) => (
                      <span className="line" key={i}>
                        {line || ' '}
                      </span>
                    ))}
                </pre>
              </>
            )}
          </Card>
        )}
      </PageState>
    </Stack>
  )
}

function CommitList({ repo, gitRef }: { repo: Repo; gitRef: string }) {
  const commits = useQuery({
    queryKey: ['commits', repo.project, repo.slug, gitRef],
    queryFn: () => api.commits(repo.project, repo.slug, gitRef),
  })
  return (
    <PageState query={commits}>
      {(list) => (
        <Card withBorder p={0}>
          {list.map((c) => (
            <div key={c.sha} className="file-row" style={{ padding: '12px 16px' }}>
              <div style={{ flex: 1, minWidth: 0 }}>
                <Text fw={500} truncate>
                  {c.title}
                </Text>
                <Text size="xs" c="dimmed">
                  {c.authorName} committed {timeAgo(c.authoredAt)}
                </Text>
              </div>
              <Group gap={6} wrap="nowrap">
                <SignatureBadge verification={c.verification} />
                <Badge variant="outline" color="gray" ff="monospace" tt="none">
                  {c.shortSha}
                </Badge>
              </Group>
            </div>
          ))}
        </Card>
      )}
    </PageState>
  )
}

function RepoAccess({ repo, canManage }: { repo: Repo; canManage: boolean }) {
  const bindings = useQuery({
    queryKey: ['repo-access', repo.project, repo.slug],
    queryFn: () => api.repoAccess(repo.project, repo.slug),
  })
  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Grant roles that apply only to this repository. Project-wide and organization-wide roles also apply.
      </Text>
      <PageState query={bindings}>
        {(list) => (
          <AccessBindings
            queryKey={['repo-access', repo.project, repo.slug]}
            bindings={list}
            canManage={canManage}
            onAdd={(b) => api.addRepoBinding(repo.project, repo.slug, b)}
            onRemove={(id) => api.removeRepoBinding(repo.project, repo.slug, id)}
            emptyText="No repository-specific role bindings."
          />
        )}
      </PageState>
    </Stack>
  )
}

function formatSize(bytes: number) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

export function timeAgo(when: number) {
  const s = Math.round((Date.now() - when) / 1000)
  const units: [number, string][] = [
    [60 * 60 * 24 * 365, 'year'],
    [60 * 60 * 24 * 30, 'month'],
    [60 * 60 * 24, 'day'],
    [60 * 60, 'hour'],
    [60, 'minute'],
  ]
  for (const [size, name] of units) {
    const n = Math.floor(s / size)
    if (n >= 1) return `${n} ${name}${n > 1 ? 's' : ''} ago`
  }
  return 'just now'
}
