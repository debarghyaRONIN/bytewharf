import { Alert, Anchor, Badge, Button, Card, Code, Group, Loader, Menu, ScrollArea, Tabs, Select, Stack, Text, TextInput, Title, UnstyledButton } from '@mantine/core'
import {
  IconAlertTriangle,
  IconBan,
  IconCheck,
  IconChevronDown,
  IconChevronRight,
  IconCircleDashed,
  IconClock,
  IconHandStop,
  IconPencil,
  IconPlayerPlay,
  IconBug,
  IconRefresh,
  IconX,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, ApiError, type JobStatus, type Repo, type Run, type RunJob, type RunRef, type RunStatus, type RunStep, type RunView } from '../api'
import { PageState } from '../components/PageState'
import { RunArtifactsPanel, RunTestsPanel, TestsButton } from './Builds'
import { timeAgo } from './RepoPage'

const STATUS: Record<RunStatus | RunStep['status'], { color: string; label: string }> = {
  queued: { color: 'gray', label: 'Queued' },
  pending: { color: 'gray', label: 'Pending' },
  running: { color: 'blue', label: 'Running' },
  success: { color: 'green', label: 'Passed' },
  failure: { color: 'red', label: 'Failed' },
  error: { color: 'orange', label: 'Error' },
  cancelled: { color: 'gray', label: 'Cancelled' },
  skipped: { color: 'gray', label: 'Skipped' },
}

function StatusIcon({ status, size = 16 }: { status: RunStatus | RunStep['status']; size?: number }) {
  switch (status) {
    case 'running':
      return <Loader size={size - 2} />
    case 'success':
      return <IconCheck size={size} color="var(--mantine-color-green-6)" />
    case 'failure':
      return <IconX size={size} color="var(--mantine-color-red-6)" />
    case 'error':
      return <IconAlertTriangle size={size} color="var(--mantine-color-orange-6)" />
    case 'cancelled':
      return <IconBan size={size} color="var(--mantine-color-gray-6)" />
    default:
      return <IconCircleDashed size={size} color="var(--mantine-color-gray-5)" />
  }
}

export function RunBadge({ status }: { status: RunStatus }) {
  const s = STATUS[status]
  return (
    <Badge color={s.color} variant="light" leftSection={<StatusIcon status={status} size={12} />}>
      {s.label}
    </Badge>
  )
}

const active = (s: RunStatus) => s === 'queued' || s === 'running'

function duration(from: number | null, to: number | null) {
  if (!from) return ''
  const secs = Math.max(0, Math.round(((to ?? Date.now()) - from) / 1000))
  return secs < 60 ? `${secs}s` : `${Math.floor(secs / 60)}m ${secs % 60}s`
}

function eventLabel(r: Run) {
  switch (r.event) {
    case 'pull_request':
      return `pull request #${r.prNumber}`
    case 'manual':
      return `started by ${r.triggeredBy ?? 'someone'}`
    case 'merge_queue':
      return `merge queue for #${r.prNumber}`
    case 'webhook':
      return 'trigger URL'
    case 'schedule':
      return 'schedule'
    case 'pipeline':
      return 'upstream pipeline'
    default:
      return `push by ${r.triggeredBy ?? 'someone'}`
  }
}

function useCanWrite(project: string) {
  const p = useQuery({ queryKey: ['project', project], queryFn: () => api.project(project) })
  return p.data?.permissions.includes('pipelines.run') ?? false
}

export function RunList({ repo }: { repo: Repo }) {
  const base = `/${repo.project}/${repo.slug}`
  const runs = useQuery({
    queryKey: ['runs', repo.project, repo.slug],
    queryFn: () => api.runs(repo.project, repo.slug),
    refetchInterval: (q) => (q.state.data?.some((r) => active(r.status)) ? 2000 : 10000),
  })
  const canWrite = useCanWrite(repo.project)

  return (
    <Stack>
      <Group justify="space-between">
        <Group gap="xs">
          <Title order={4}>Pipeline runs</Title>
          <TestsButton repo={repo} />
          {canWrite && (
            <Button component={Link} to={`${base}/pipelines/edit`} variant="default" size="xs" leftSection={<IconPencil size={14} />}>
              Edit pipeline
            </Button>
          )}
        </Group>
        {canWrite && <StartRun repo={repo} />}
      </Group>
      <PageState query={runs}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="lg">
              <Stack gap="xs">
                <Text fw={600}>No pipeline runs yet</Text>
                <Text size="sm" c="dimmed">
                  Add a <Code>.bytewharf/pipeline.yaml</Code> file and push. Each step runs a shell script in a container:
                </Text>
                <Code block>{`image: alpine:3\nsteps:\n  - name: test\n    run: |\n      echo "testing $BYTEWHARF_COMMIT"`}</Code>
                <Text size="sm" c="dimmed">
                  Runs need a runner: a site admin registers one under Runners and starts <Code>bytewharf-runner</Code> on a
                  machine with Docker.
                </Text>
              </Stack>
            </Card>
          ) : (
            <Card withBorder p={0}>
              {list.map((r) => (
                <Link key={r.number} to={`${base}/pipelines/${r.number}`} className="pr-row">
                  <Group justify="space-between" wrap="nowrap" style={{ flex: 1 }}>
                    <Group gap="sm" wrap="nowrap">
                      <StatusIcon status={r.status} size={18} />
                      <div>
                        <Text fw={600}>
                          #{r.number} on {r.branch}
                        </Text>
                        <Text size="xs" c="dimmed">
                          <Code>{r.commitSha.slice(0, 10)}</Code> · {eventLabel(r)} · {timeAgo(r.createdAt)}
                        </Text>
                      </div>
                    </Group>
                    <Group gap="sm" wrap="nowrap">
                      <Text size="xs" c="dimmed">
                        {duration(r.startedAt, r.finishedAt)}
                      </Text>
                      <RunBadge status={r.status} />
                    </Group>
                  </Group>
                </Link>
              ))}
            </Card>
          )
        }
      </PageState>
    </Stack>
  )
}

function StartRun({ repo }: { repo: Repo }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [branch, setBranch] = useState(repo.defaultBranch)
  const branches = useQuery({ queryKey: ['branches', repo.project, repo.slug], queryFn: () => api.branches(repo.project, repo.slug) })
  const start = useMutation({
    mutationFn: () => api.startRun(repo.project, repo.slug, branch),
    onSuccess: (run) => {
      qc.invalidateQueries({ queryKey: ['runs', repo.project, repo.slug] })
      navigate(`/${repo.project}/${repo.slug}/pipelines/${run.number}`)
    },
  })
  return (
    <Stack gap={4} align="flex-end">
      <Group gap="xs">
        <Select
          w={200}
          size="xs"
          aria-label="Branch to run"
          data={(branches.data ?? []).map((b) => b.name)}
          value={branch}
          allowDeselect={false}
          searchable
          onChange={(v) => v && setBranch(v)}
        />
        <Button size="xs" leftSection={<IconPlayerPlay size={14} />} loading={start.isPending} onClick={() => start.mutate()}>
          Run pipeline
        </Button>
      </Group>
      {start.error && (
        <Text size="xs" c="red">
          {start.error.message}
        </Text>
      )}
    </Stack>
  )
}

export function RunDetail({ repo, number }: { repo: Repo; number: number }) {
  const base = `/${repo.project}/${repo.slug}`
  const qc = useQueryClient()
  const run = useQuery({
    queryKey: ['run', repo.project, repo.slug, number],
    queryFn: () => api.run(repo.project, repo.slug, number),
    refetchInterval: (q) => (q.state.data && !active(q.state.data.status) ? false : 1500),
  })
  const canWrite = useCanWrite(repo.project)
  const refresh = () => qc.invalidateQueries({ queryKey: ['run', repo.project, repo.slug, number] })
  const cancel = useMutation({ mutationFn: () => api.cancelRun(repo.project, repo.slug, number), onSuccess: refresh })
  const retry = useMutation({ mutationFn: (debug: boolean) => api.retryRun(repo.project, repo.slug, number, debug), onSuccess: refresh })
  const [selected, setSelected] = useState<number | null>(null)
  const [tab, setTab] = useState<string | null>('jobs')

  return (
    <PageState query={run}>
      {(r) => {
        const job = r.jobs.find((j) => j.id === selected) ?? pickJob(r.jobs)
        return (
          <Stack>
            <Group justify="space-between" align="flex-start">
              <div>
                <Group gap="sm">
                  <Title order={3}>Run #{r.number}</Title>
                  <RunBadge status={r.status} />
                </Group>
                <Text size="sm" c="dimmed" mt={4}>
                  <Code>{r.commitSha.slice(0, 10)}</Code> on <b>{r.branch}</b> · {eventLabel(r)} · {timeAgo(r.createdAt)}
                  {r.startedAt && ` · ${duration(r.startedAt, r.finishedAt)}`}
                </Text>
                {r.prNumber && (
                  <Text size="sm" mt={4}>
                    <Anchor component={Link} to={`${base}/pulls/${r.prNumber}`}>
                      View pull request #{r.prNumber}
                    </Anchor>
                  </Text>
                )}
                {r.upstream && (
                  <Text size="sm" mt={4}>
                    Started by <RunLink run={r.upstream} />
                  </Text>
                )}
              </div>
              {canWrite && (
                <Group gap="xs">
                  {active(r.status) && (
                    <Button
                      variant="default"
                      color="red"
                      leftSection={<IconBan size={16} />}
                      loading={cancel.isPending}
                      disabled={r.cancelRequested}
                      onClick={() => cancel.mutate()}
                    >
                      {r.cancelRequested ? 'Cancelling…' : 'Cancel run'}
                    </Button>
                  )}
                  {!active(r.status) && r.status !== 'success' && r.jobs.length > 0 && (
                    <Group gap={0}>
                      <Button
                        variant="default"
                        leftSection={<IconRefresh size={16} />}
                        loading={retry.isPending}
                        onClick={() => retry.mutate(false)}
                        style={{ borderTopRightRadius: 0, borderBottomRightRadius: 0 }}
                      >
                        Retry failed jobs
                      </Button>
                      <Menu position="bottom-end">
                        <Menu.Target>
                          <Button variant="default" px={8} aria-label="More retry options" style={{ borderTopLeftRadius: 0, borderBottomLeftRadius: 0, borderLeft: 0 }}>
                            <IconChevronDown size={14} />
                          </Button>
                        </Menu.Target>
                        <Menu.Dropdown>
                          <Menu.Item leftSection={<IconBug size={16} />} onClick={() => retry.mutate(true)}>
                            Retry with debug output
                          </Menu.Item>
                        </Menu.Dropdown>
                      </Menu>
                    </Group>
                  )}
                </Group>
              )}
            </Group>
            {(cancel.error || retry.error) && <Alert color="red">{(cancel.error ?? retry.error)?.message}</Alert>}
            {r.error && (
              <Alert color="orange" icon={<IconAlertTriangle />} title="The run could not complete">
                <Text size="sm" style={{ whiteSpace: 'pre-wrap' }}>
                  {r.error}
                </Text>
              </Alert>
            )}
            <Tabs value={tab} onChange={setTab}>
              <Tabs.List>
                <Tabs.Tab value="jobs">Jobs</Tabs.Tab>
                <Tabs.Tab value="tests">Tests</Tabs.Tab>
                <Tabs.Tab value="artifacts">Artifacts</Tabs.Tab>
              </Tabs.List>
            </Tabs>
            {tab === 'tests' ? (
              <RunTestsPanel repo={repo} run={r.number} />
            ) : tab === 'artifacts' ? (
              <RunArtifactsPanel repo={repo} run={r.number} />
            ) : (
              <>
                {r.jobs.length > 1 && <JobGraph jobs={r.jobs} selected={job?.id ?? null} onSelect={setSelected} />}
                {job && <JobPanel repo={repo} run={r} job={job} onChange={refresh} />}
              </>
            )}
          </Stack>
        )
      }}
    </PageState>
  )
}

/** The job to show first: one that needs attention, else the first. */
function pickJob(jobs: RunJob[]) {
  return (
    jobs.find((j) => j.status === 'waiting' && j.approval?.canApprove) ??
    jobs.find((j) => j.status === 'failure' || j.status === 'error') ??
    jobs.find((j) => j.status === 'running') ??
    jobs[0]
  )
}

function RunLink({ run }: { run: RunRef }) {
  return (
    <Anchor component={Link} to={`/${run.repo}/pipelines/${run.number}`}>
      {run.repo} #{run.number}
    </Anchor>
  )
}

/** Jobs in columns: each column holds the jobs whose needs are all in earlier columns. */
export function JobGraph({ jobs, selected, onSelect }: { jobs: RunJob[]; selected: number | null; onSelect: (id: number) => void }) {
  const depth = new Map<string, number>()
  const groupNeeds = new Map(jobs.map((j) => [j.group, j.needs]))
  const depthOf = (g: string, seen: Set<string> = new Set()): number => {
    if (depth.has(g)) return depth.get(g)!
    if (seen.has(g)) return 0
    seen.add(g)
    const d = Math.max(-1, ...(groupNeeds.get(g) ?? []).map((n) => depthOf(n, seen))) + 1
    depth.set(g, d)
    return d
  }
  const columns: RunJob[][] = []
  for (const j of jobs) {
    const d = depthOf(j.group)
    ;(columns[d] ??= []).push(j)
  }
  return (
    <ScrollArea type="auto">
      <Group align="flex-start" wrap="nowrap" gap="lg" pb="xs">
        {columns.map((col, i) => (
          <Stack key={i} gap={6} miw={190}>
            <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
              {i === 0 ? 'Start' : `Stage ${i + 1}`}
            </Text>
            {col.map((j) => (
              <UnstyledButton
                key={j.id}
                onClick={() => onSelect(j.id)}
                className="job-node"
                data-selected={j.id === selected || undefined}
                aria-label={`Job ${j.name}`}
              >
                <Group gap={8} wrap="nowrap">
                  <JobIcon job={j} />
                  <div style={{ minWidth: 0 }}>
                    <Text size="sm" fw={600} truncate>
                      {j.name}
                    </Text>
                    <Text size="xs" c="dimmed" truncate>
                      {JOB_LABEL[j.status]}
                      {j.attempt > 1 && ` · attempt ${j.attempt}`}
                      {j.startedAt && j.kind === 'steps' && ` · ${duration(j.startedAt, j.finishedAt)}`}
                    </Text>
                  </div>
                </Group>
              </UnstyledButton>
            ))}
          </Stack>
        ))}
      </Group>
    </ScrollArea>
  )
}

const JOB_LABEL: Record<JobStatus, string> = {
  pending: 'Waiting for needs',
  queued: 'Queued',
  running: 'Running',
  waiting: 'Waiting',
  success: 'Passed',
  failure: 'Failed',
  cancelled: 'Cancelled',
  skipped: 'Skipped',
  error: 'Error',
}

function JobIcon({ job }: { job: RunJob }) {
  if (job.status === 'waiting') {
    return job.kind === 'approval' ? (
      <IconHandStop size={16} color="var(--mantine-color-yellow-7)" />
    ) : (
      <Loader size={14} color="violet" />
    )
  }
  if (job.status === 'queued') return <IconClock size={16} color="var(--mantine-color-gray-6)" />
  if (job.status === 'pending') return <IconCircleDashed size={16} color="var(--mantine-color-gray-5)" />
  return <StatusIcon status={job.status as RunStep['status']} />
}

function JobPanel({ repo, run, job, onChange }: { repo: Repo; run: RunView; job: RunJob; onChange: () => void }) {
  const [comment, setComment] = useState('')
  const decide = useMutation({
    mutationFn: (approve: boolean) => api.approveJob(repo.project, repo.slug, run.number, job.id, approve, comment),
    onSuccess: () => {
      setComment('')
      onChange()
    },
  })
  const facts = [
    job.needs.length > 0 && `needs ${job.needs.join(', ')}`,
    job.if && `if ${job.if}`,
    job.retries > 0 && `retries up to ${job.retries}×`,
    job.runsOn.length > 0 && `runs on ${job.runsOn.join(', ')}`,
    job.runner && `runner ${job.runner}`,
  ].filter(Boolean)
  return (
    <Stack gap="xs">
      <Group gap="sm">
        <JobIcon job={job} />
        <Title order={4}>{job.name}</Title>
        <Badge variant="light" color="gray">
          {JOB_LABEL[job.status]}
        </Badge>
        {job.attempt > 1 && <Badge variant="outline">attempt {job.attempt}</Badge>}
        {job.debug && (
          <Badge variant="light" color="grape" leftSection={<IconBug size={12} />}>
            debug
          </Badge>
        )}
      </Group>
      {facts.length > 0 && (
        <Text size="xs" c="dimmed">
          {facts.join(' · ')}
        </Text>
      )}
      {job.error && (
        <Text size="sm" c="red">
          {job.error}
        </Text>
      )}
      {job.approval && (
        <Card withBorder>
          <Stack gap="xs">
            <Text fw={600}>{job.approval.message || 'This job needs approval to continue.'}</Text>
            <Text size="sm" c="dimmed">
              {job.approval.minApprovals} approval{job.approval.minApprovals === 1 ? '' : 's'} needed
              {job.approval.approvers.length > 0 ? ` from ${job.approval.approvers.join(', ')}` : ' from project writers'}.
            </Text>
            {job.approval.approvals.map((a) => (
              <Text key={a.username} size="sm" c={a.approved ? 'teal' : 'red'}>
                {a.approved ? <IconCheck size={14} /> : <IconX size={14} />} {a.username} {a.approved ? 'approved' : 'rejected'}{' '}
                {timeAgo(a.createdAt)}
                {a.comment && `: ${a.comment}`}
              </Text>
            ))}
            {job.approval.canApprove && (
              <Group align="flex-end">
                <TextInput
                  placeholder="Comment (optional)"
                  value={comment}
                  onChange={(e) => setComment(e.currentTarget.value)}
                  style={{ flex: 1 }}
                />
                <Button color="teal" loading={decide.isPending && decide.variables} onClick={() => decide.mutate(true)}>
                  Approve
                </Button>
                <Button color="red" variant="light" loading={decide.isPending && !decide.variables} onClick={() => decide.mutate(false)}>
                  Reject
                </Button>
              </Group>
            )}
            {decide.error && (
              <Text size="sm" c="red">
                {decide.error.message}
              </Text>
            )}
          </Stack>
        </Card>
      )}
      {job.downstream && (
        <Text size="sm">
          Started <RunLink run={job.downstream} /> <RunBadge status={job.downstream.status} />
        </Text>
      )}
      {job.kind === 'steps' && job.status === 'queued' && (
        <Text size="sm" c="dimmed">
          Waiting for a runner to pick this up.
        </Text>
      )}
      <Stack gap="xs">
        {job.steps.map((s) => (
          <StepPanel key={`${s.idx}-${job.attempt}`} repo={repo} run={run.number} step={s} />
        ))}
      </Stack>
    </Stack>
  )
}

function StepPanel({ repo, run, step }: { repo: Repo; run: number; step: RunStep }) {
  const [open, setOpen] = useState(step.status === 'running' || step.status === 'failure')
  // Open a step automatically when it starts or fails, but leave the reader's choice alone after.
  const last = useRef(step.status)
  useEffect(() => {
    if (last.current !== step.status && (step.status === 'running' || step.status === 'failure')) setOpen(true)
    last.current = step.status
  }, [step.status])
  const hasLog = step.status !== 'pending' && step.status !== 'skipped'

  return (
    <Card withBorder p={0}>
      <UnstyledButton
        onClick={() => setOpen((o) => !o)}
        disabled={!hasLog}
        style={{ display: 'block', width: '100%', padding: '10px 14px' }}
      >
        <Group justify="space-between" wrap="nowrap">
          <Group gap="sm" wrap="nowrap">
            {hasLog ? open ? <IconChevronDown size={16} /> : <IconChevronRight size={16} /> : <span style={{ width: 16 }} />}
            <StatusIcon status={step.status} />
            <Text fw={600}>{step.name}</Text>
            <Text size="xs" c="dimmed" ff="monospace">
              {step.image}
            </Text>
          </Group>
          <Group gap="sm" wrap="nowrap">
            {step.exitCode !== null && step.exitCode !== 0 && (
              <Text size="xs" c="red">
                exit {step.exitCode}
              </Text>
            )}
            <Text size="xs" c="dimmed">
              {step.status === 'skipped' ? 'skipped' : duration(step.startedAt, step.finishedAt)}
            </Text>
          </Group>
        </Group>
      </UnstyledButton>
      {open && hasLog && <StepLog repo={repo} run={run} idx={step.idx} />}
    </Card>
  )
}

/** Follows a step's log, fetching new output until the step finishes. */
function StepLog({ repo, run, idx }: { repo: Repo; run: number; idx: number }) {
  const [text, setText] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [done, setDone] = useState(false)
  const box = useRef<HTMLPreElement>(null)

  useEffect(() => {
    let offset = 0
    let stopped = false
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      try {
        // Read everything available before waiting again.
        for (;;) {
          const chunk = await api.stepLog(repo.project, repo.slug, run, idx, offset)
          if (stopped) return
          if (chunk.content) {
            const el = box.current
            const atBottom = !el || el.scrollHeight - el.scrollTop - el.clientHeight < 40
            setText((t) => t + chunk.content)
            if (atBottom) requestAnimationFrame(() => el && (el.scrollTop = el.scrollHeight))
          }
          const moved = chunk.nextOffset !== offset
          offset = chunk.nextOffset
          if (!moved) {
            if (chunk.complete) {
              setDone(true)
              return
            }
            break
          }
        }
        timer = setTimeout(poll, 1000)
      } catch (e) {
        if (!stopped) setError(e instanceof ApiError ? e.message : String(e))
      }
    }
    poll()
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [repo.project, repo.slug, run, idx])

  return (
    <pre ref={box} className="step-log">
      {text}
      {!done && !error && <span className="step-log-cursor">▍</span>}
      {done && !text && <span className="step-log-note">(no output)</span>}
      {error && <span className="step-log-note">Could not load the log: {error}</span>}
    </pre>
  )
}
