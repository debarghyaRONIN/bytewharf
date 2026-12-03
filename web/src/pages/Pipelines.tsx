import { Alert, Anchor, Badge, Button, Card, Code, Group, Loader, Select, Stack, Text, Title, UnstyledButton } from '@mantine/core'
import {
  IconAlertTriangle,
  IconBan,
  IconCheck,
  IconChevronDown,
  IconChevronRight,
  IconCircleDashed,
  IconPlayerPlay,
  IconX,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, ApiError, type Repo, type Run, type RunStatus, type RunStep } from '../api'
import { PageState } from '../components/PageState'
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
  if (r.event === 'pull_request') return `pull request #${r.prNumber}`
  return r.event === 'manual' ? `started by ${r.triggeredBy ?? 'someone'}` : `push by ${r.triggeredBy ?? 'someone'}`
}

function useCanWrite(project: string) {
  const p = useQuery({ queryKey: ['project', project], queryFn: () => api.project(project) })
  return p.data?.role === 'writer' || p.data?.role === 'admin'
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
        <Title order={4}>Pipeline runs</Title>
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
  const cancel = useMutation({
    mutationFn: () => api.cancelRun(repo.project, repo.slug, number),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['run', repo.project, repo.slug, number] }),
  })

  return (
    <PageState query={run}>
      {(r) => (
        <Stack>
          <Group justify="space-between" align="flex-start">
            <div>
              <Group gap="sm">
                <Title order={3}>
                  Run #{r.number}
                </Title>
                <RunBadge status={r.status} />
              </Group>
              <Text size="sm" c="dimmed" mt={4}>
                <Code>{r.commitSha.slice(0, 10)}</Code> on <b>{r.branch}</b> · {eventLabel(r)} · {timeAgo(r.createdAt)}
                {r.runner && ` · runner ${r.runner}`}
                {r.startedAt && ` · ${duration(r.startedAt, r.finishedAt)}`}
              </Text>
              {r.prNumber && (
                <Text size="sm" mt={4}>
                  <Anchor component={Link} to={`${base}/pulls/${r.prNumber}`}>
                    View pull request #{r.prNumber}
                  </Anchor>
                </Text>
              )}
            </div>
            {canWrite && active(r.status) && (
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
          </Group>
          {cancel.error && <Alert color="red">{cancel.error.message}</Alert>}
          {r.error && (
            <Alert color="orange" icon={<IconAlertTriangle />} title="The run could not complete">
              <Text size="sm" style={{ whiteSpace: 'pre-wrap' }}>
                {r.error}
              </Text>
            </Alert>
          )}
          {r.status === 'queued' && (
            <Text size="sm" c="dimmed">
              Waiting for a runner to pick this up.
            </Text>
          )}
          <Stack gap="xs">
            {r.steps.map((s) => (
              <StepPanel key={s.idx} repo={repo} run={number} step={s} />
            ))}
          </Stack>
        </Stack>
      )}
    </PageState>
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
