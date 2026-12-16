import {
  Alert,
  Anchor,
  Avatar,
  Badge,
  Button,
  Card,
  Checkbox,
  Group,
  Menu,
  SegmentedControl,
  Select,
  Stack,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconAlertTriangle,
  IconCheck,
  IconChevronDown,
  IconGitMerge,
  IconGitPullRequest,
  IconGitPullRequestClosed,
  IconMessage,
  IconStack2,
  IconUsers,
  IconShieldCheck,
  IconShieldLock,
  IconX,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, type CodeOwnership, type MergeMethod, type PrEvent, type PrState, type PullRequest, type PullRequestView, type Repo } from '../api'
import { DiffView } from '../components/DiffView'
import { PageState } from '../components/PageState'
import { SignatureBadge } from '../components/SignatureBadge'
import { RunBadge } from './Pipelines'
import { timeAgo } from './RepoPage'

const stateBadge: Record<PrState, { color: string; label: string; icon: React.ReactNode }> = {
  open: { color: 'teal', label: 'Open', icon: <IconGitPullRequest size={14} /> },
  merged: { color: 'violet', label: 'Merged', icon: <IconGitMerge size={14} /> },
  closed: { color: 'red', label: 'Closed', icon: <IconGitPullRequestClosed size={14} /> },
}

function StateBadge({ state, size = 'md' }: { state: PrState; size?: 'sm' | 'md' | 'lg' }) {
  const s = stateBadge[state]
  return (
    <Badge color={s.color} size={size} leftSection={s.icon} variant="filled">
      {s.label}
    </Badge>
  )
}

// ---------------------------------------------------------------------------------------------

export function PullList({ repo }: { repo: Repo }) {
  const [state, setState] = useState<PrState | 'all'>('open')
  const pulls = useQuery({
    queryKey: ['pulls', repo.project, repo.slug, state],
    queryFn: () => api.pulls(repo.project, repo.slug, state),
  })
  const base = `/${repo.project}/${repo.slug}`

  return (
    <Stack>
      <Group justify="space-between">
        <SegmentedControl
          value={state}
          onChange={(v) => setState(v as PrState | 'all')}
          data={[
            { value: 'open', label: 'Open' },
            { value: 'merged', label: 'Merged' },
            { value: 'closed', label: 'Closed' },
            { value: 'all', label: 'All' },
          ]}
        />
        <Button component={Link} to={`${base}/pulls/new`} leftSection={<IconGitPullRequest size={16} />}>
          New pull request
        </Button>
      </Group>
      <PageState query={pulls}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="xl">
              <Text c="dimmed" ta="center">
                No {state === 'all' ? '' : state + ' '}pull requests.
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              {list.map((pr) => (
                <Link key={pr.number} to={`${base}/pulls/${pr.number}`} className="pr-row">
                  <span style={{ color: `var(--mantine-color-${stateBadge[pr.state].color}-6)`, paddingTop: 2 }}>
                    {stateBadge[pr.state].icon}
                  </span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <Text fw={600} truncate>
                      {pr.title}
                    </Text>
                    <Text size="xs" c="dimmed">
                      #{pr.number} · {pr.sourceBranch} → {pr.targetBranch} · opened {timeAgo(pr.createdAt)} by {pr.author}
                    </Text>
                  </div>
                </Link>
              ))}
            </Card>
          )
        }
      </PageState>
    </Stack>
  )
}

// ---------------------------------------------------------------------------------------------

export function NewPull({ repo }: { repo: Repo }) {
  const branches = useQuery({ queryKey: ['branches', repo.project, repo.slug], queryFn: () => api.branches(repo.project, repo.slug) })
  const names = (branches.data ?? []).map((b) => b.name)
  const [target, setTarget] = useState(repo.defaultBranch)
  const [source, setSource] = useState<string | null>(() => new URLSearchParams(window.location.search).get('source'))
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const navigate = useNavigate()
  const queryClient = useQueryClient()

  const ready = source && target && source !== target
  const cmp = useQuery({
    queryKey: ['compare', repo.project, repo.slug, target, source],
    queryFn: () => api.compare(repo.project, repo.slug, target, source!),
    enabled: !!ready,
  })

  const create = useMutation({
    mutationFn: () => api.createPull(repo.project, repo.slug, { title, body, sourceBranch: source!, targetBranch: target }),
    onSuccess: (pr) => {
      queryClient.invalidateQueries({ queryKey: ['pulls', repo.project, repo.slug] })
      navigate(`/${repo.project}/${repo.slug}/pulls/${pr.number}`)
    },
  })

  return (
    <Stack>
      <Title order={3}>New pull request</Title>
      <Card withBorder>
        <Group align="flex-end">
          <Select label="Merge into" data={names} value={target} onChange={(v) => v && setTarget(v)} allowDeselect={false} searchable w={220} />
          <Text pb={8}>←</Text>
          <Select
            label="From"
            placeholder="Choose a branch"
            data={names.filter((n) => n !== target)}
            value={source}
            onChange={(v) => {
              setSource(v)
              if (v && !title) setTitle(v.replace(/[-_/]+/g, ' ').replace(/^\w/, (c) => c.toUpperCase()))
            }}
            searchable
            w={220}
          />
          {cmp.data &&
            (cmp.data.mergeCheck.upToDate ? (
              <Badge color="gray" variant="light" mb={8}>
                Nothing to merge
              </Badge>
            ) : cmp.data.mergeCheck.clean ? (
              <Badge color="teal" variant="light" leftSection={<IconCheck size={12} />} mb={8}>
                Can merge
              </Badge>
            ) : (
              <Badge color="orange" variant="light" leftSection={<IconAlertTriangle size={12} />} mb={8}>
                Has conflicts
              </Badge>
            ))}
        </Group>
      </Card>

      {ready && cmp.data && !cmp.data.mergeCheck.upToDate && (
        <>
          <Card withBorder>
            <Stack>
              {create.error && <Alert color="red">{create.error.message}</Alert>}
              <TextInput label="Title" value={title} onChange={(e) => setTitle(e.currentTarget.value)} required />
              <Textarea label="Description" value={body} onChange={(e) => setBody(e.currentTarget.value)} autosize minRows={4} />
              <Group justify="flex-end">
                <Button onClick={() => create.mutate()} loading={create.isPending} disabled={!title.trim()}>
                  Open pull request
                </Button>
              </Group>
            </Stack>
          </Card>
          <Text fw={600}>
            {cmp.data.commits.length} commit{cmp.data.commits.length === 1 ? '' : 's'}
          </Text>
          <DiffView files={cmp.data.files} truncated={cmp.data.filesTruncated} />
        </>
      )}
      {cmp.error && <Alert color="red">{cmp.error.message}</Alert>}
    </Stack>
  )
}

// ---------------------------------------------------------------------------------------------

export function PullDetail({ repo, number }: { repo: Repo; number: number }) {
  const pr = useQuery({
    queryKey: ['pull', repo.project, repo.slug, number],
    queryFn: () => api.pull(repo.project, repo.slug, number),
    // Follow a pipeline check until it finishes.
    refetchInterval: (q) => {
      const s = q.state.data?.check?.status
      return s === 'queued' || s === 'running' ? 3000 : false
    },
  })
  const [tab, setTab] = useState<string | null>('conversation')
  const [editing, setEditing] = useState(false)

  return (
    <PageState query={pr}>
      {(p) => (
        <Stack>
          <div>
            {editing ? (
              <EditPull repo={repo} pr={p} onDone={() => setEditing(false)} />
            ) : (
              <Group justify="space-between" align="flex-start" wrap="nowrap">
                <Title order={3}>
                  {p.title}{' '}
                  <Text span c="dimmed" inherit fw={400}>
                    #{p.number}
                  </Text>
                </Title>
                {p.permissions.canEdit && (
                  <Button size="xs" variant="default" onClick={() => setEditing(true)}>
                    Edit
                  </Button>
                )}
              </Group>
            )}
            <Group gap="xs" mt={6}>
              <StateBadge state={p.state} />
              <Text size="sm" c="dimmed">
                <b>{p.author}</b> wants to merge <code>{p.sourceBranch}</code> into <code>{p.targetBranch}</code>
                {p.state === 'merged' && p.mergedBy && (
                  <>
                    {' '}
                    · merged by <b>{p.mergedBy}</b> {p.closedAt && timeAgo(p.closedAt)}
                  </>
                )}
              </Text>
            </Group>
          </div>
          <Tabs value={tab} onChange={setTab} keepMounted={false}>
            <Tabs.List>
              <Tabs.Tab value="conversation" leftSection={<IconMessage size={16} />}>
                Conversation
              </Tabs.Tab>
              <Tabs.Tab value="commits">Commits</Tabs.Tab>
              <Tabs.Tab value="files">Files changed</Tabs.Tab>
            </Tabs.List>
            <Tabs.Panel value="conversation" pt="md">
              <Conversation repo={repo} pr={p} />
            </Tabs.Panel>
            <Tabs.Panel value="commits" pt="md">
              <PullChanges repo={repo} number={number} show="commits" />
            </Tabs.Panel>
            <Tabs.Panel value="files" pt="md">
              <PullChanges repo={repo} number={number} show="files" />
            </Tabs.Panel>
          </Tabs>
        </Stack>
      )}
    </PageState>
  )
}

function EditPull({ repo, pr, onDone }: { repo: Repo; pr: PullRequest; onDone: () => void }) {
  const qc = useQueryClient()
  const [title, setTitle] = useState(pr.title)
  const [body, setBody] = useState(pr.body)
  const save = useMutation({
    mutationFn: () => api.editPull(repo.project, repo.slug, pr.number, title, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['pull', repo.project, repo.slug, pr.number] })
      qc.invalidateQueries({ queryKey: ['pulls', repo.project, repo.slug] })
      onDone()
    },
  })
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <Stack gap="xs">
        <TextInput aria-label="Title" value={title} onChange={(e) => setTitle(e.currentTarget.value)} required />
        <Textarea aria-label="Description" autosize minRows={3} value={body} onChange={(e) => setBody(e.currentTarget.value)} />
        {save.error && <Alert color="red">{save.error.message}</Alert>}
        <Group gap="xs">
          <Button type="submit" size="xs" loading={save.isPending} disabled={!title.trim()}>
            Save
          </Button>
          <Button size="xs" variant="subtle" onClick={onDone}>
            Cancel
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

function PullChanges({ repo, number, show }: { repo: Repo; number: number; show: 'commits' | 'files' }) {
  const diff = useQuery({
    queryKey: ['pullDiff', repo.project, repo.slug, number],
    queryFn: () => api.pullDiff(repo.project, repo.slug, number),
  })
  return (
    <PageState query={diff}>
      {(d) =>
        show === 'files' ? (
          <DiffView files={d.files} truncated={d.filesTruncated} />
        ) : (
          <Card withBorder p={0}>
            {d.commits.map((c) => (
              <div key={c.sha} className="pr-row">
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
        )
      }
    </PageState>
  )
}

const eventText: Record<PrEvent['kind'], { verb: string; color: string; icon: React.ReactNode }> = {
  comment: { verb: 'commented', color: 'gray', icon: <IconMessage size={14} /> },
  approve: { verb: 'approved these changes', color: 'teal', icon: <IconCheck size={14} /> },
  request_changes: { verb: 'requested changes', color: 'orange', icon: <IconX size={14} /> },
  closed: { verb: 'closed this', color: 'red', icon: <IconGitPullRequestClosed size={14} /> },
  reopened: { verb: 'reopened this', color: 'teal', icon: <IconGitPullRequest size={14} /> },
  merged: { verb: 'merged this', color: 'violet', icon: <IconGitMerge size={14} /> },
}

function Conversation({ repo, pr }: { repo: Repo; pr: PullRequestView }) {
  const events = useQuery({
    queryKey: ['pullEvents', repo.project, repo.slug, pr.number],
    queryFn: () => api.pullEvents(repo.project, repo.slug, pr.number),
  })
  const queryClient = useQueryClient()
  const [comment, setComment] = useState('')
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['pull', repo.project, repo.slug, pr.number] })
    queryClient.invalidateQueries({ queryKey: ['pullEvents', repo.project, repo.slug, pr.number] })
    queryClient.invalidateQueries({ queryKey: ['pulls', repo.project, repo.slug] })
  }
  const onError = (err: Error) => notifications.show({ color: 'red', message: err.message })

  const addComment = useMutation({
    mutationFn: () => api.commentPull(repo.project, repo.slug, pr.number, comment),
    onSuccess: () => {
      setComment('')
      refresh()
    },
    onError,
  })
  const review = useMutation({
    mutationFn: (verdict: 'approve' | 'request_changes') => api.reviewPull(repo.project, repo.slug, pr.number, verdict, comment),
    onSuccess: () => {
      setComment('')
      refresh()
    },
    onError,
  })
  const toggle = useMutation({
    mutationFn: () =>
      pr.state === 'open' ? api.closePull(repo.project, repo.slug, pr.number) : api.reopenPull(repo.project, repo.slug, pr.number),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      <EventCard author={pr.author} when={pr.createdAt} verb="opened this pull request" body={pr.body || 'No description.'} />
      <PageState query={events}>
        {(list) => (
          <>
            {list.map((e) =>
              e.kind === 'comment' || e.body ? (
                <EventCard key={e.id} author={e.author} when={e.createdAt} verb={eventText[e.kind].verb} body={e.body} kind={e.kind} />
              ) : (
                <Group key={e.id} gap="xs" pl="md">
                  <Badge circle color={eventText[e.kind].color} size="lg" variant="light">
                    {eventText[e.kind].icon}
                  </Badge>
                  <Text size="sm">
                    <b>{e.author}</b> {eventText[e.kind].verb}
                    {e.kind === 'merged' && e.commitSha && (
                      <>
                        {' '}
                        in <code>{e.commitSha.slice(0, 8)}</code>
                      </>
                    )}{' '}
                    <Text span c="dimmed" inherit>
                      {timeAgo(e.createdAt)}
                    </Text>
                  </Text>
                </Group>
              ),
            )}
          </>
        )}
      </PageState>

      {pr.state === 'open' && <MergeBox repo={repo} pr={pr} onDone={refresh} />}

      {pr.permissions.canComment && (
        <Card withBorder>
          <Stack gap="sm">
            <Textarea
              placeholder={pr.permissions.canReview ? 'Leave a comment or review' : 'Leave a comment'}
              value={comment}
              onChange={(e) => setComment(e.currentTarget.value)}
              autosize
              minRows={3}
            />
            <Group justify="space-between">
              <Group gap="xs">
                {pr.permissions.canClose && (
                  <Button variant="default" onClick={() => toggle.mutate()} loading={toggle.isPending}>
                    {pr.state === 'open' ? 'Close pull request' : 'Reopen pull request'}
                  </Button>
                )}
              </Group>
              <Group gap="xs">
                {pr.permissions.canReview && (
                  <>
                    <Button variant="light" color="orange" onClick={() => review.mutate('request_changes')} loading={review.isPending}>
                      Request changes
                    </Button>
                    <Button variant="light" color="teal" onClick={() => review.mutate('approve')} loading={review.isPending}>
                      Approve
                    </Button>
                  </>
                )}
                <Button onClick={() => addComment.mutate()} loading={addComment.isPending} disabled={!comment.trim()}>
                  Comment
                </Button>
              </Group>
            </Group>
          </Stack>
        </Card>
      )}
    </Stack>
  )
}

function EventCard({ author, when, verb, body, kind }: { author: string; when: number; verb: string; body: string; kind?: PrEvent['kind'] }) {
  const accent = kind && kind !== 'comment' ? `var(--mantine-color-${eventText[kind].color}-5)` : undefined
  return (
    <Card withBorder p={0} style={accent ? { borderLeft: `3px solid ${accent}` } : undefined}>
      <Group px="md" py={8} gap="xs" style={{ borderBottom: '1px solid var(--mantine-color-default-border)' }}>
        <Avatar size={22} radius="xl" color="teal">
          {author.slice(0, 2).toUpperCase()}
        </Avatar>
        <Text size="sm">
          <b>{author}</b> {verb}{' '}
          <Text span c="dimmed" inherit>
            {timeAgo(when)}
          </Text>
        </Text>
      </Group>
      <Text p="md" size="sm" className="markdown">
        {body}
      </Text>
    </Card>
  )
}

const methodLabel: Record<MergeMethod, string> = {
  merge: 'Create a merge commit',
  squash: 'Squash and merge',
  rebase: 'Rebase and merge',
  'fast-forward': 'Fast-forward',
}

function MergeBox({ repo, pr, onDone }: { repo: Repo; pr: PullRequestView; onDone: () => void }) {
  const check = pr.mergeCheck
  const [method, setMethod] = useState<MergeMethod>('merge')
  const [bypass, setBypass] = useState(false)
  const queryClient = useQueryClient()
  const merge = useMutation({
    mutationFn: () => api.mergePull(repo.project, repo.slug, pr.number, method, '', bypass),
    onSuccess: (merged: PullRequest) => {
      notifications.show({ color: 'violet', message: `Merged #${merged.number}` })
      queryClient.invalidateQueries({ queryKey: ['repo', repo.project, repo.slug] })
      onDone()
    },
    onError: (err: Error) => notifications.show({ color: 'red', message: err.message }),
  })
  const enqueue = useMutation({
    mutationFn: () => api.enqueuePull(repo.project, repo.slug, pr.number, method),
    onSuccess: () => {
      notifications.show({ message: `#${pr.number} joined the merge queue` })
      onDone()
    },
    onError: (err: Error) => notifications.show({ color: 'red', message: err.message }),
  })
  const dequeue = useMutation({
    mutationFn: () => api.dequeuePull(repo.project, repo.slug, pr.number),
    onSuccess: onDone,
    onError: (err: Error) => notifications.show({ color: 'red', message: err.message }),
  })

  if (!check) {
    return (
      <Alert color="gray" icon={<IconAlertTriangle size={18} />}>
        A branch of this pull request no longer exists, so it cannot be merged.
      </Alert>
    )
  }
  const protection = pr.protection
  const ruleBlocked = !!protection && protection.blockers.length > 0 && !bypass
  const viaQueue = !!protection?.requireMergeQueue && !bypass
  const queued = pr.queue && pr.queue.status !== 'failed' ? pr.queue : null
  const blocked = check.upToDate || !check.clean || (method === 'fast-forward' && !check.canFastForward) || ruleBlocked

  return (
    <Card withBorder style={{ borderLeft: `3px solid var(--mantine-color-${check.clean ? 'teal' : 'orange'}-6)` }}>
      <Stack gap="sm">
        {pr.check && (
          <Group gap="xs">
            <Text size="sm">Pipeline</Text>
            <RunBadge status={pr.check.status} />
            <Text size="sm">
              <Anchor component={Link} to={`/${repo.project}/${repo.slug}/pipelines/${pr.check.number}`}>
                run #{pr.check.number}
              </Anchor>
            </Text>
          </Group>
        )}
        {pr.changesRequestedBy.length > 0 && (
          <Text size="sm" c="orange">
            <IconX size={14} /> Changes requested by {pr.changesRequestedBy.join(', ')}
          </Text>
        )}
        {pr.approvedBy.length > 0 && (
          <Text size="sm" c="teal">
            <IconCheck size={14} /> Approved by {pr.approvedBy.join(', ')}
          </Text>
        )}
        {protection && (
          <Stack gap={4}>
            <Group gap={6}>
              {protection.blockers.length === 0 ? (
                <IconShieldCheck size={16} color="var(--mantine-color-teal-6)" />
              ) : (
                <IconShieldLock size={16} color="var(--mantine-color-orange-6)" />
              )}
              <Text size="sm" fw={600}>
                {pr.targetBranch} is protected
              </Text>
              <Text size="xs" c="dimmed">
                ({protection.rules.join(', ')})
              </Text>
            </Group>
            {protection.requiredApprovals > 0 && (
              <Text size="sm" c={protection.approvals >= protection.requiredApprovals ? 'teal' : 'orange'}>
                {protection.approvals} of {protection.requiredApprovals} required approvals
              </Text>
            )}
            {protection.blockers.map((b) => (
              <Text key={b} size="sm" c="orange">
                <IconX size={14} /> {b}
              </Text>
            ))}
            {protection.blockers.length > 0 && protection.canBypass && pr.permissions.canMerge && (
              <Checkbox
                size="xs"
                color="orange"
                label="Merge without meeting the branch's rules (project admin)"
                checked={bypass}
                onChange={(e) => setBypass(e.currentTarget.checked)}
              />
            )}
          </Stack>
        )}
        {pr.codeOwners && <CodeOwners owners={pr.codeOwners} />}
        {pr.queue && (
          <Group gap="xs">
            <IconStack2 size={16} />
            <Text size="sm">
              {pr.queue.status === 'testing'
                ? 'Being tested in the merge queue'
                : pr.queue.status === 'waiting'
                  ? 'Waiting in the merge queue'
                  : `Left the merge queue: ${pr.queue.error ?? 'its test failed'}`}
              {pr.queue.runNumber !== null && (
                <>
                  {' '}
                  (
                  <Anchor component={Link} to={`/${repo.project}/${repo.slug}/pipelines/${pr.queue.runNumber}`}>
                    run #{pr.queue.runNumber}
                  </Anchor>
                  )
                </>
              )}
            </Text>
          </Group>
        )}
        {check.upToDate ? (
          <Text fw={600}>{pr.targetBranch} already contains these changes.</Text>
        ) : check.clean ? (
          <Text fw={600}>No conflicts with {pr.targetBranch}.</Text>
        ) : (
          <div>
            <Text fw={600} c="orange">
              This branch has conflicts that must be resolved:
            </Text>
            {check.conflicts.map((f) => (
              <Text key={f} size="sm" ff="monospace">
                {f}
              </Text>
            ))}
          </div>
        )}
        {pr.permissions.canMerge && queued ? (
          <Group>
            <Button variant="default" onClick={() => dequeue.mutate()} loading={dequeue.isPending}>
              Remove from queue
            </Button>
          </Group>
        ) : pr.permissions.canMerge ? (
          <Group gap={0}>
            <Button
              color="violet"
              leftSection={viaQueue ? <IconStack2 size={16} /> : <IconGitMerge size={16} />}
              onClick={() => (viaQueue ? enqueue.mutate() : merge.mutate())}
              loading={merge.isPending || enqueue.isPending}
              disabled={blocked}
              style={{ borderTopRightRadius: 0, borderBottomRightRadius: 0 }}
            >
              {viaQueue ? `Queue: ${methodLabel[method].toLowerCase()}` : methodLabel[method]}
            </Button>
            <Menu position="bottom-end">
              <Menu.Target>
                <Button color="violet" px={8} disabled={merge.isPending} style={{ borderTopLeftRadius: 0, borderBottomLeftRadius: 0, borderLeft: '1px solid rgba(255,255,255,0.3)' }} aria-label="Choose merge method">
                  <IconChevronDown size={16} />
                </Button>
              </Menu.Target>
              <Menu.Dropdown>
                {(Object.keys(methodLabel) as MergeMethod[]).map((m) => (
                  <Menu.Item
                    key={m}
                    onClick={() => setMethod(m)}
                    disabled={m === 'fast-forward' && !check.canFastForward}
                    leftSection={m === method ? <IconCheck size={14} /> : <span style={{ width: 14 }} />}
                  >
                    {methodLabel[m]}
                  </Menu.Item>
                ))}
              </Menu.Dropdown>
            </Menu>
          </Group>
        ) : (
          <Text size="sm" c="dimmed">
            Only writers can merge.
          </Text>
        )}
      </Stack>
    </Card>
  )
}

/** Which owners must approve which changed paths. */
function CodeOwners({ owners }: { owners: CodeOwnership }) {
  if (!owners.file && owners.errors.length === 0) return null
  return (
    <Stack gap={4}>
      <Group gap={6}>
        <IconUsers size={16} />
        <Text size="sm" fw={600}>
          Code owners
        </Text>
        {owners.file && (
          <Text size="xs" c="dimmed" ff="monospace">
            {owners.file}
          </Text>
        )}
      </Group>
      {owners.groups.map((g) => (
        <Text key={g.owners.join(' ')} size="sm" c={g.approvedBy ? 'teal' : 'orange'}>
          {g.approvedBy ? <IconCheck size={14} /> : <IconX size={14} />} {g.owners.map((o) => `@${o}`).join(', ')}
          {' '}
          <Text span size="xs" c="dimmed">
            ({g.paths.length} file{g.paths.length === 1 ? '' : 's'}
            {g.approvedBy ? `, approved by ${g.approvedBy}` : ''})
          </Text>
        </Text>
      ))}
      {owners.errors.map((e) => (
        <Text key={e} size="xs" c="red">
          {e}
        </Text>
      ))}
    </Stack>
  )
}
