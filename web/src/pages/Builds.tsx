import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Indicator,
  Menu,
  Modal,
  ScrollArea,
  SegmentedControl,
  Stack,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { IconBell, IconDownload, IconFlask, IconPlus, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, ApiError, type PipelinePreview, type Repo, type RunJob, type TestCase } from '../api'
import { PageState } from '../components/PageState'
import { JobGraph } from './Pipelines'
import { timeAgo } from './RepoPage'

export function bytes(n: number) {
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`
}

export function ms(n: number) {
  if (n < 1000) return `${n} ms`
  const s = n / 1000
  return s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`
}

const TEST_COLOR: Record<string, string> = { passed: 'teal', failed: 'red', error: 'orange', skipped: 'gray' }

// ---------------------------------------------------------------------------------------------
// A run's tests and artifacts

export function RunTestsPanel({ repo, run }: { repo: Repo; run: number }) {
  const tests = useQuery({ queryKey: ['run-tests', repo.project, repo.slug, run], queryFn: () => api.runTests(repo.project, repo.slug, run) })
  const [filter, setFilter] = useState('problems')
  const [history, setHistory] = useState<TestCase | null>(null)
  return (
    <PageState query={tests}>
      {({ summary, tests: list }) =>
        summary.total === 0 ? (
          <Card withBorder p="lg">
            <Text fw={600}>No test results</Text>
            <Text size="sm" c="dimmed">
              Jobs report tests by listing JUnit XML files or directories:{' '}
              <Code>{'reports: {junit: [target/test-results]}'}</Code>
            </Text>
          </Card>
        ) : (
          <Stack>
            <Group gap="lg">
              <Stat label="Tests" value={summary.total} />
              <Stat label="Passed" value={summary.passed} color="teal" />
              <Stat label="Failed" value={summary.failed} color={summary.failed ? 'red' : undefined} />
              <Stat label="Skipped" value={summary.skipped} />
              <Stat label="Flaky" value={summary.flaky} color={summary.flaky ? 'yellow' : undefined} />
              <Stat label="Time" value={ms(summary.durationMs)} />
            </Group>
            <SegmentedControl
              w={300}
              value={filter}
              onChange={setFilter}
              data={[
                { value: 'problems', label: 'Failed & flaky' },
                { value: 'all', label: 'All tests' },
              ]}
            />
            <TestTable
              tests={list.filter((t) => filter === 'all' || t.flaky || t.status === 'failed' || t.status === 'error')}
              onPick={setHistory}
            />
            <TestHistory repo={repo} test={history} onClose={() => setHistory(null)} />
          </Stack>
        )
      }
    </PageState>
  )
}

function Stat({ label, value, color }: { label: string; value: number | string; color?: string }) {
  return (
    <div>
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Text fw={700} size="xl" c={color}>
        {value}
      </Text>
    </div>
  )
}

function TestTable({ tests, onPick }: { tests: TestCase[]; onPick: (t: TestCase) => void }) {
  if (tests.length === 0) {
    return (
      <Text size="sm" c="dimmed">
        Nothing failed.
      </Text>
    )
  }
  return (
    <Card withBorder p={0}>
      <Table verticalSpacing="xs" horizontalSpacing="md" highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Test</Table.Th>
            <Table.Th>Job</Table.Th>
            <Table.Th>Result</Table.Th>
            <Table.Th>Time</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {tests.map((t) => (
            <Table.Tr key={`${t.job}/${t.classname}/${t.name}`} style={{ cursor: 'pointer' }} onClick={() => onPick(t)}>
              <Table.Td>
                <Text size="sm" fw={500}>
                  {t.name}
                </Text>
                <Text size="xs" c="dimmed">
                  {t.classname}
                </Text>
                {t.message && (
                  <Text size="xs" c="red" ff="monospace" lineClamp={3} style={{ whiteSpace: 'pre-wrap' }}>
                    {t.message}
                  </Text>
                )}
              </Table.Td>
              <Table.Td>
                <Text size="sm">{t.job}</Text>
              </Table.Td>
              <Table.Td>
                <Group gap={4}>
                  <Badge color={TEST_COLOR[t.status]} variant="light">
                    {t.status}
                  </Badge>
                  {t.flaky && (
                    <Tooltip label={`Failed first, passed on attempt ${t.attempts}`}>
                      <Badge color="yellow" variant="light">
                        flaky
                      </Badge>
                    </Tooltip>
                  )}
                </Group>
              </Table.Td>
              <Table.Td>
                <Text size="sm">{ms(t.durationMs)}</Text>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Card>
  )
}

function TestHistory({ repo, test, onClose }: { repo: Repo; test: { classname: string; name: string } | null; onClose: () => void }) {
  const history = useQuery({
    queryKey: ['test-history', repo.project, repo.slug, test?.classname, test?.name],
    queryFn: () => api.testHistory(repo.project, repo.slug, test!.classname, test!.name),
    enabled: !!test,
  })
  return (
    <Modal opened={!!test} onClose={onClose} title={test ? `${test.classname} › ${test.name}` : ''} size="xl">
      <PageState query={history}>
        {(runs) => (
          <Stack>
            <Group gap={3}>
              {[...runs].reverse().map((r, i) => (
                <Tooltip key={i} label={`#${r.runNumber} ${r.branch}: ${r.status}`}>
                  <div className="test-tick" data-status={r.status} />
                </Tooltip>
              ))}
            </Group>
            <Table verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Run</Table.Th>
                  <Table.Th>Branch</Table.Th>
                  <Table.Th>Result</Table.Th>
                  <Table.Th>Time</Table.Th>
                  <Table.Th>When</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {runs.map((r, i) => (
                  <Table.Tr key={i}>
                    <Table.Td>
                      <Anchor component={Link} to={`/${repo.project}/${repo.slug}/pipelines/${r.runNumber}`} onClick={onClose}>
                        #{r.runNumber}
                      </Anchor>
                      {r.attempt > 1 && (
                        <Text span size="xs" c="dimmed">
                          {' '}
                          attempt {r.attempt}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      {r.branch} <Code>{r.commitSha.slice(0, 8)}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Badge color={TEST_COLOR[r.status]} variant="light">
                        {r.status}
                      </Badge>
                    </Table.Td>
                    <Table.Td>{ms(r.durationMs)}</Table.Td>
                    <Table.Td>{timeAgo(r.createdAt)}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Stack>
        )}
      </PageState>
    </Modal>
  )
}

export function RunArtifactsPanel({ repo, run }: { repo: Repo; run: number }) {
  const list = useQuery({ queryKey: ['artifacts', repo.project, repo.slug, run], queryFn: () => api.runArtifacts(repo.project, repo.slug, run) })
  return (
    <PageState query={list}>
      {(files) =>
        files.length === 0 ? (
          <Card withBorder p="lg">
            <Text fw={600}>No artifacts</Text>
            <Text size="sm" c="dimmed">
              Jobs keep files with <Code>{'artifacts: {paths: [dist], expire_in_days: 30}'}</Code>. Jobs that need them get
              them in their workspace.
            </Text>
          </Card>
        ) : (
          <Card withBorder p={0}>
            <Table verticalSpacing="sm" horizontalSpacing="md">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Path</Table.Th>
                  <Table.Th>Job</Table.Th>
                  <Table.Th>Size</Table.Th>
                  <Table.Th>Expires</Table.Th>
                  <Table.Th w={60} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {files.map((f) => (
                  <Table.Tr key={f.id}>
                    <Table.Td ff="monospace">{f.path}</Table.Td>
                    <Table.Td>{f.job}</Table.Td>
                    <Table.Td>{bytes(f.size)}</Table.Td>
                    <Table.Td>{f.expiresAt ? new Date(f.expiresAt).toLocaleDateString() : 'Never'}</Table.Td>
                    <Table.Td>
                      {f.available && (
                        <ActionIcon
                          component="a"
                          href={api.artifactUrl(repo.project, repo.slug, run, f.id)}
                          variant="subtle"
                          aria-label={`Download ${f.path}`}
                        >
                          <IconDownload size={16} />
                        </ActionIcon>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
        )
      }
    </PageState>
  )
}

// ---------------------------------------------------------------------------------------------
// Repository-wide tests and caches

export function RepoTests({ repo }: { repo: Repo }) {
  const list = useQuery({ queryKey: ['repo-tests', repo.project, repo.slug], queryFn: () => api.repoTests(repo.project, repo.slug) })
  const [q, setQ] = useState('')
  const [picked, setPicked] = useState<{ classname: string; name: string } | null>(null)
  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={4}>Test history</Title>
          <Text size="sm" c="dimmed">
            Tests from the last 30 runs that reported any. Flaky tests both passed and failed on the same commit.
          </Text>
        </div>
        <Button component={Link} to={`/${repo.project}/${repo.slug}/pipelines`} variant="default">
          Back to runs
        </Button>
      </Group>
      <TextInput placeholder="Filter tests" value={q} onChange={(e) => setQ(e.currentTarget.value)} w={320} />
      <PageState query={list}>
        {(tests) => {
          const shown = tests.filter((t) => `${t.classname} ${t.name}`.toLowerCase().includes(q.toLowerCase()))
          return shown.length === 0 ? (
            <Text size="sm" c="dimmed">
              No test results yet.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="xs" horizontalSpacing="md" highlightOnHover>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Test</Table.Th>
                    <Table.Th>Runs</Table.Th>
                    <Table.Th>Failures</Table.Th>
                    <Table.Th>Flaky</Table.Th>
                    <Table.Th>Average</Table.Th>
                    <Table.Th>Last</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {shown.map((t) => (
                    <Table.Tr key={`${t.classname}/${t.name}`} style={{ cursor: 'pointer' }} onClick={() => setPicked(t)}>
                      <Table.Td>
                        <Text size="sm" fw={500}>
                          {t.name}
                        </Text>
                        <Text size="xs" c="dimmed">
                          {t.classname}
                        </Text>
                      </Table.Td>
                      <Table.Td>{t.runs}</Table.Td>
                      <Table.Td c={t.failures ? 'red' : undefined}>
                        {t.failures} ({Math.round((100 * t.failures) / Math.max(1, t.runs))}%)
                      </Table.Td>
                      <Table.Td>{t.flakyCommits > 0 ? <Badge color="yellow">{t.flakyCommits}</Badge> : '—'}</Table.Td>
                      <Table.Td>{ms(t.avgDurationMs)}</Table.Td>
                      <Table.Td>
                        <Badge color={TEST_COLOR[t.lastStatus]} variant="light">
                          {t.lastStatus}
                        </Badge>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )
        }}
      </PageState>
      <TestHistory repo={repo} test={picked} onClose={() => setPicked(null)} />
    </Stack>
  )
}

export function Caches({ repo, canEdit }: { repo: Repo; canEdit: boolean }) {
  const qc = useQueryClient()
  const key = ['caches', repo.project, repo.slug]
  const list = useQuery({ queryKey: key, queryFn: () => api.caches(repo.project, repo.slug) })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteCache(repo.project, repo.slug, id),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  })
  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Jobs save directories under a key with <Code>{"cache: {key: \"deps-${{ hashFiles('Cargo.lock') }}\", paths: [.cargo]}"}</Code>{' '}
        and restore them in later runs. Caches unused for 14 days are removed, as are the least recently used beyond 10 GiB.
      </Text>
      <PageState query={list}>
        {(caches) =>
          caches.length === 0 ? (
            <Text size="sm" c="dimmed">
              No caches.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Key</Table.Th>
                    <Table.Th>Branch</Table.Th>
                    <Table.Th>Size</Table.Th>
                    <Table.Th>Saved</Table.Th>
                    <Table.Th>Last used</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {caches.map((c) => (
                    <Table.Tr key={c.id}>
                      <Table.Td ff="monospace">
                        {c.key} {!c.complete && <Badge variant="light">saving</Badge>}
                      </Table.Td>
                      <Table.Td>
                        <Badge variant="outline" tt="none">
                          {c.branch}
                        </Badge>
                      </Table.Td>
                      <Table.Td>{bytes(c.size)}</Table.Td>
                      <Table.Td>{timeAgo(c.createdAt)}</Table.Td>
                      <Table.Td>{timeAgo(c.lastUsedAt)}</Table.Td>
                      <Table.Td>
                        {canEdit && (
                          <ActionIcon variant="subtle" color="red" aria-label={`Delete cache ${c.key}`} onClick={() => window.confirm('Delete this cache?') && remove.mutate(c.id)}>
                            <IconTrash size={16} />
                          </ActionIcon>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )
        }
      </PageState>
    </Stack>
  )
}

// ---------------------------------------------------------------------------------------------
// Notifications

export function NotificationsBell() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const list = useQuery({ queryKey: ['notifications'], queryFn: api.notifications, refetchInterval: 30000 })
  const read = useMutation({
    mutationFn: (id?: number) => api.readNotifications(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['notifications'] }),
  })
  const unread = list.data?.unread ?? 0
  return (
    <Menu position="bottom-end" width={360}>
      <Menu.Target>
        <Indicator label={unread} size={16} disabled={unread === 0} color="red" offset={4}>
          <ActionIcon variant="subtle" color="gray" aria-label={`Notifications (${unread} unread)`}>
            <IconBell size={18} />
          </ActionIcon>
        </Indicator>
      </Menu.Target>
      <Menu.Dropdown>
        <Group justify="space-between" px="sm" py={6}>
          <Text fw={600} size="sm">
            Notifications
          </Text>
          {unread > 0 && (
            <Anchor size="xs" component="button" onClick={() => read.mutate(undefined)}>
              Mark all read
            </Anchor>
          )}
        </Group>
        <ScrollArea.Autosize mah={420}>
          {(list.data?.items ?? []).length === 0 && (
            <Text size="sm" c="dimmed" px="sm" py="xs">
              Nothing yet. You hear here when your runs fail or wait for your approval.
            </Text>
          )}
          {(list.data?.items ?? []).map((n) => (
            <Menu.Item
              key={n.id}
              onClick={() => {
                if (!n.readAt) read.mutate(n.id)
                navigate(n.link)
              }}
              leftSection={<span className="notif-dot" data-unread={!n.readAt || undefined} data-kind={n.kind} />}
            >
              <Text size="sm" fw={n.readAt ? 400 : 600}>
                {n.title}
              </Text>
              {n.body && (
                <Text size="xs" c="dimmed" lineClamp={2}>
                  {n.body}
                </Text>
              )}
              <Text size="xs" c="dimmed">
                {timeAgo(n.createdAt)}
              </Text>
            </Menu.Item>
          ))}
        </ScrollArea.Autosize>
      </Menu.Dropdown>
    </Menu>
  )
}

// ---------------------------------------------------------------------------------------------
// Pipeline editor

const STARTER = `image: alpine:3
jobs:
  build:
    steps:
      - name: build
        run: echo "building $BYTEWHARF_COMMIT"
    artifacts: {paths: [dist]}
  test:
    needs: [build]
    parallel: 2
    steps:
      - name: test
        run: echo "shard $BYTEWHARF_NODE_INDEX of $BYTEWHARF_NODE_TOTAL"
`

function previewJobs(p: PipelinePreview): RunJob[] {
  return p.jobs.map((j, i) => ({
    id: i,
    idx: i,
    name: j.name,
    group: j.group,
    kind: j.kind,
    status: 'pending',
    error: '',
    attempt: 1,
    runner: null,
    createdAt: 0,
    queuedAt: null,
    startedAt: null,
    finishedAt: null,
    needs: j.needs,
    if: j.if,
    matrix: {},
    retries: 0,
    runsOn: j.runsOn,
    debug: false,
    approval: null,
    downstream: null,
    steps: [],
  }))
}

/** Appends a job to a pipeline file's `jobs:` mapping, as text, keeping the rest as written. */
function addJobText(source: string, job: { name: string; image: string; needs: string[]; script: string }) {
  const lines = [`  ${job.name}:`]
  if (job.image) lines.push(`    image: ${job.image}`)
  if (job.needs.length) lines.push(`    needs: [${job.needs.join(', ')}]`)
  lines.push('    steps:', `      - name: ${job.name}`, '        run: |')
  for (const l of (job.script || 'echo hello').split('\n')) lines.push(`          ${l}`)
  const body = source.replace(/\s*$/, '')
  return /^jobs:\s*$/m.test(body) ? `${body}\n${lines.join('\n')}\n` : `${body}\njobs:\n${lines.join('\n')}\n`
}

export function PipelineEditor({ repo }: { repo: Repo }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const path = '.bytewharf/pipeline.yaml'
  const branches = useQuery({ queryKey: ['branches', repo.project, repo.slug], queryFn: () => api.branches(repo.project, repo.slug) })
  const head = branches.data?.find((b) => b.name === repo.defaultBranch)?.commit
  const existing = useQuery({
    queryKey: ['file', repo.project, repo.slug, repo.defaultBranch, path],
    queryFn: async () => {
      try {
        return (await api.file(repo.project, repo.slug, repo.defaultBranch, path)).content
      } catch (e) {
        if (e instanceof ApiError && e.status === 404) return null
        throw e
      }
    },
    enabled: !!branches.data,
  })
  const [source, setSource] = useState<string | null>(null)
  useEffect(() => {
    if (source === null && existing.isSuccess) setSource(existing.data ?? STARTER)
  }, [existing.isSuccess, existing.data, source])
  const text = source ?? ''

  // Validate as the text changes, a moment after typing stops.
  const [debounced, setDebounced] = useState(text)
  useEffect(() => {
    const t = setTimeout(() => setDebounced(text), 400)
    return () => clearTimeout(t)
  }, [text])
  const preview = useQuery({
    queryKey: ['validate', repo.project, repo.slug, debounced],
    queryFn: () => api.validatePipeline(repo.project, repo.slug, debounced),
    enabled: debounced.trim() !== '',
    placeholderData: (prev) => prev,
  })
  const jobs = useMemo(() => (preview.data ? previewJobs(preview.data) : []), [preview.data])
  const groups = [...new Set(jobs.map((j) => j.group))]

  const [adding, setAdding] = useState(false)
  const [draft, setDraft] = useState({ name: '', image: '', needs: [] as string[], script: '' })
  const [message, setMessage] = useState('Update the pipeline')
  const [toBranch, setToBranch] = useState(false)
  const [newBranch, setNewBranch] = useState('pipeline-edit')
  const save = useMutation({
    mutationFn: () =>
      api.commitFile(repo.project, repo.slug, {
        branch: repo.defaultBranch,
        path,
        content: text,
        message,
        baseSha: toBranch ? undefined : head,
        newBranch: toBranch ? newBranch : undefined,
      }),
    onSuccess: async (r) => {
      // The commit changed branches, files and history: drop what was cached of them, so the
      // next screen (and reopening the editor) sees the new state.
      for (const key of ['branches', 'file', 'tree', 'commits', 'pipeline-config']) {
        await qc.invalidateQueries({ queryKey: [key, repo.project, repo.slug] })
      }
      navigate(
        r.branch === repo.defaultBranch
          ? `/${repo.project}/${repo.slug}/pipelines`
          : `/${repo.project}/${repo.slug}/pulls/new?source=${encodeURIComponent(r.branch)}`,
      )
    },
  })

  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={4}>Pipeline editor</Title>
          <Text size="sm" c="dimmed">
            <Code>{path}</Code> on {repo.defaultBranch}. The graph updates as you type.
          </Text>
        </div>
        <Button variant="default" leftSection={<IconPlus size={16} />} onClick={() => setAdding(true)}>
          Add job
        </Button>
      </Group>
      <div className="editor-split">
        <Textarea
          aria-label="Pipeline file"
          value={text}
          onChange={(e) => setSource(e.currentTarget.value)}
          autosize
          minRows={22}
          maxRows={40}
          spellCheck={false}
          styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)', fontSize: 13 } }}
        />
        <Stack gap="xs">
          {preview.data?.error ? (
            <Alert color="red" title="The pipeline has a problem">
              <Text size="sm" style={{ whiteSpace: 'pre-wrap' }}>
                {preview.data.error}
              </Text>
            </Alert>
          ) : (
            <Text size="sm" c="dimmed">
              {jobs.length} job{jobs.length === 1 ? '' : 's'}
              {preview.data?.branches.length ? ` · runs on pushes to ${preview.data.branches.join(', ')}` : ''}
            </Text>
          )}
          {jobs.length > 0 && <JobGraph jobs={jobs} selected={null} onSelect={() => {}} />}
        </Stack>
      </div>
      <Card withBorder>
        <Stack gap="sm">
          <TextInput label="Commit message" value={message} onChange={(e) => setMessage(e.currentTarget.value)} />
          <Checkbox
            label="Commit to a new branch and open a pull request"
            checked={toBranch}
            onChange={(e) => setToBranch(e.currentTarget.checked)}
          />
          {toBranch && <TextInput label="New branch" value={newBranch} onChange={(e) => setNewBranch(e.currentTarget.value)} w={300} />}
          <Group>
            <Button onClick={() => save.mutate()} loading={save.isPending} disabled={!!preview.data?.error || !text.trim()}>
              Commit pipeline
            </Button>
          </Group>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
        </Stack>
      </Card>
      <Modal opened={adding} onClose={() => setAdding(false)} title="Add a job">
        <Stack>
          <TextInput label="Name" required value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.currentTarget.value })} />
          <TextInput
            label="Image"
            placeholder="leave empty for the file's image"
            value={draft.image}
            onChange={(e) => setDraft({ ...draft, image: e.currentTarget.value })}
          />
          <Stack gap={4}>
            <Text size="sm" fw={500}>
              Runs after
            </Text>
            <Group gap="xs">
              {groups.map((g) => (
                <Checkbox
                  key={g}
                  label={g}
                  checked={draft.needs.includes(g)}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      needs: e.currentTarget.checked ? [...draft.needs, g] : draft.needs.filter((n) => n !== g),
                    })
                  }
                />
              ))}
            </Group>
          </Stack>
          <Textarea
            label="Commands"
            autosize
            minRows={3}
            value={draft.script}
            onChange={(e) => setDraft({ ...draft, script: e.currentTarget.value })}
            styles={{ input: { fontFamily: 'var(--mantine-font-family-monospace)' } }}
          />
          <Button
            disabled={!draft.name.trim()}
            onClick={() => {
              setSource(addJobText(text, { ...draft, name: draft.name.trim() }))
              setDraft({ name: '', image: '', needs: [], script: '' })
              setAdding(false)
            }}
          >
            Add to the file
          </Button>
        </Stack>
      </Modal>
    </Stack>
  )
}

export function TestsButton({ repo }: { repo: Repo }) {
  return (
    <Button component={Link} to={`/${repo.project}/${repo.slug}/pipelines/tests`} variant="default" size="xs" leftSection={<IconFlask size={14} />}>
      Test history
    </Button>
  )
}
