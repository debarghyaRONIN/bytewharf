import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Modal,
  NumberInput,
  PasswordInput,
  SegmentedControl,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconHistory, IconRefresh, IconShieldLock, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api, type SecretMeta, type SecretPolicy } from '../api'
import { ConnectorsPanel } from '../components/ConnectorsPanel'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { timeAgo } from './RepoPage'

const splitCsv = (s: string) =>
  s
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean)

/** Project secrets: versioned, rotated, policy-guarded, or backed by external secret connectors. */
export function SecretsPanel({ project }: { project: string }) {
  const qc = useQueryClient()
  const secrets = useQuery({ queryKey: ['secrets', project], queryFn: () => api.secrets(project) })
  const connectors = useQuery({ queryKey: ['connectors', project], queryFn: () => api.projectConnectors(project) })

  const [name, setName] = useState('')
  const [source, setSource] = useState<'local' | 'external'>('local')
  const [value, setValue] = useState('')
  const [note, setNote] = useState('')
  const [connector, setConnector] = useState<string | null>(null)
  const [externalRef, setExternalRef] = useState('')
  const [rotateDays, setRotateDays] = useState<number>(0)
  const [showPolicy, setShowPolicy] = useState(false)
  const [repos, setRepos] = useState('')
  const [branches, setBranches] = useState('')
  const [events, setEvents] = useState('')
  const [allowPullRequests, setAllowPullRequests] = useState(true)

  const [versionsOf, setVersionsOf] = useState<string | null>(null)
  const [rotateTarget, setRotateTarget] = useState<SecretMeta | null>(null)
  const [policyTarget, setPolicyTarget] = useState<SecretMeta | null>(null)

  const refresh = () => qc.invalidateQueries({ queryKey: ['secrets', project] })

  const save = useMutation({
    mutationFn: () => {
      const policy: SecretPolicy = {
        repos: splitCsv(repos),
        branches: splitCsv(branches),
        events: splitCsv(events),
        allowPullRequests,
      }
      return api.setSecret(project, name.trim(), {
        ...(source === 'local'
          ? { value, note, connector: '', externalRef: '' }
          : { connector: connector ?? '', externalRef: externalRef.trim() }),
        rotateEveryDays: rotateDays > 0 ? rotateDays : null,
        policy,
      })
    },
    onSuccess: () => {
      setName('')
      setValue('')
      setNote('')
      setExternalRef('')
      setRotateDays(0)
      setRepos('')
      setBranches('')
      setEvents('')
      setAllowPullRequests(true)
      refresh()
    },
  })

  const remove = useMutation({ mutationFn: (n: string) => api.deleteSecret(project, n), onSuccess: refresh })

  const connectorOptions = (connectors.data ?? []).map((c) => ({
    value: c.slug,
    label: `${c.name} (${c.kind})`,
  }))

  const policySummary = (p: SecretPolicy) => {
    const parts: string[] = []
    if (!p.allowPullRequests) parts.push('no PRs')
    if (p.repos.length) parts.push(`repos: ${p.repos.join(', ')}`)
    if (p.branches.length) parts.push(`branches: ${p.branches.join(', ')}`)
    if (p.events.length) parts.push(`events: ${p.events.join(', ')}`)
    return parts.length ? parts.join(' · ') : 'All repos & branches'
  }

  return (
    <Stack gap="xl">
      <Stack>
        <Text size="sm" c="dimmed">
          Secrets are encrypted on the server (or fetched from an external connector at runtime) and never shown again. A
          pipeline step receives one as an environment variable only if it lists it, e.g.{' '}
          <Code>secrets: [DEPLOY_TOKEN]</Code>, and its value is masked in logs.
        </Text>
        <Card withBorder>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              save.mutate()
            }}
          >
            <Stack>
              <Group align="flex-end" wrap="wrap">
                <TextInput
                  label="Name"
                  placeholder="DEPLOY_TOKEN"
                  value={name}
                  onChange={(e) => setName(e.currentTarget.value.toUpperCase())}
                  required
                  w={200}
                />
                <div>
                  <Text size="xs" fw={500} mb={4}>
                    Source
                  </Text>
                  <SegmentedControl
                    value={source}
                    onChange={(v) => setSource(v as 'local' | 'external')}
                    data={[
                      { value: 'local', label: 'Encrypted value' },
                      { value: 'external', label: 'External connector' },
                    ]}
                  />
                </div>
                {source === 'local' ? (
                  <>
                    <PasswordInput
                      label="Value"
                      value={value}
                      onChange={(e) => setValue(e.currentTarget.value)}
                      required
                      style={{ flex: 1, minWidth: 200 }}
                      autoComplete="off"
                    />
                    <TextInput
                      label="Version note (optional)"
                      placeholder="Initial key"
                      value={note}
                      onChange={(e) => setNote(e.currentTarget.value)}
                      w={180}
                    />
                  </>
                ) : (
                  <>
                    <Select
                      label="Connector"
                      placeholder="Select connector"
                      data={connectorOptions}
                      value={connector}
                      onChange={setConnector}
                      required
                      w={220}
                    />
                    <TextInput
                      label="External reference"
                      placeholder="app/prod#api_key"
                      value={externalRef}
                      onChange={(e) => setExternalRef(e.currentTarget.value)}
                      required
                      style={{ flex: 1, minWidth: 200 }}
                    />
                  </>
                )}
              </Group>

              <Group justify="space-between" align="flex-end" wrap="wrap">
                <Group align="flex-end">
                  <NumberInput
                    label="Rotation schedule (days, 0 = none)"
                    min={0}
                    max={3650}
                    value={rotateDays}
                    onChange={(v) => setRotateDays(Number(v) || 0)}
                    w={230}
                  />
                  <Button size="xs" variant="subtle" onClick={() => setShowPolicy((p) => !p)}>
                    {showPolicy ? 'Hide access policy' : 'Configure access policy'}
                  </Button>
                </Group>
                <Button type="submit" loading={save.isPending}>
                  Save secret
                </Button>
              </Group>

              {showPolicy && (
                <Card withBorder bg="var(--mantine-color-default-hover)">
                  <Stack gap="sm">
                    <Group grow align="flex-start">
                      <TextInput
                        label="Allowed repositories (comma-separated globs)"
                        placeholder="api, web-*"
                        value={repos}
                        onChange={(e) => setRepos(e.currentTarget.value)}
                      />
                      <TextInput
                        label="Allowed branches (comma-separated globs)"
                        placeholder="main, release/*"
                        value={branches}
                        onChange={(e) => setBranches(e.currentTarget.value)}
                      />
                      <TextInput
                        label="Allowed events (comma-separated)"
                        placeholder="push, manual, schedule"
                        value={events}
                        onChange={(e) => setEvents(e.currentTarget.value)}
                      />
                    </Group>
                    <Checkbox
                      label="Allow pull_request pipelines to read this secret"
                      checked={allowPullRequests}
                      onChange={(e) => setAllowPullRequests(e.currentTarget.checked)}
                    />
                  </Stack>
                </Card>
              )}
            </Stack>
          </form>
          {save.error && (
            <Alert color="red" mt="md">
              {save.error.message}
            </Alert>
          )}
        </Card>

        <PageState query={secrets}>
          {(list) =>
            list.length === 0 ? (
              <Text size="sm" c="dimmed">
                No secrets yet.
              </Text>
            ) : (
              <Card withBorder p={0}>
                <Table verticalSpacing="sm" horizontalSpacing="md">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Name</Table.Th>
                      <Table.Th>Source / Version</Table.Th>
                      <Table.Th>Rotation</Table.Th>
                      <Table.Th>Access policy</Table.Th>
                      <Table.Th>Updated</Table.Th>
                      <Table.Th w={150} />
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {list.map((s) => (
                      <Table.Tr key={s.name}>
                        <Table.Td>
                          <Code>{s.name}</Code>
                        </Table.Td>
                        <Table.Td>
                          {s.connector ? (
                            <Stack gap={2}>
                              <Badge variant="light" color="blue" size="sm">
                                {s.connector}
                              </Badge>
                              <Text size="xs" ff="monospace" c="dimmed">
                                {s.externalRef}
                              </Text>
                            </Stack>
                          ) : (
                            <Badge variant="light" color="gray" size="sm">
                              v{s.currentVersion} ({s.versionCount} total)
                            </Badge>
                          )}
                        </Table.Td>
                        <Table.Td>
                          {s.rotationDue ? (
                            <Badge color="orange" variant="light" size="sm">
                              Rotation due
                            </Badge>
                          ) : s.rotateEveryDays ? (
                            <Text size="xs">Every {s.rotateEveryDays}d</Text>
                          ) : (
                            <Text size="xs" c="dimmed">
                              Manual
                            </Text>
                          )}
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs" c="dimmed">
                            {policySummary(s.policy)}
                          </Text>
                        </Table.Td>
                        <Table.Td>
                          <Text size="xs">{timeAgo(s.updatedAt)}</Text>
                        </Table.Td>
                        <Table.Td>
                          <Group gap={4} justify="flex-end" wrap="nowrap">
                            {!s.connector && (
                              <Tooltip label="Versions & rollback">
                                <ActionIcon
                                  variant="subtle"
                                  onClick={() => setVersionsOf(s.name)}
                                  aria-label={`Versions of ${s.name}`}
                                >
                                  <IconHistory size={16} />
                                </ActionIcon>
                              </Tooltip>
                            )}
                            <Tooltip label="Rotate secret">
                              <ActionIcon
                                variant="subtle"
                                color="teal"
                                onClick={() => setRotateTarget(s)}
                                aria-label={`Rotate ${s.name}`}
                              >
                                <IconRefresh size={16} />
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label="Edit policy & rotation">
                              <ActionIcon
                                variant="subtle"
                                onClick={() => setPolicyTarget(s)}
                                aria-label={`Policy for ${s.name}`}
                              >
                                <IconShieldLock size={16} />
                              </ActionIcon>
                            </Tooltip>
                            <ActionIcon
                              variant="subtle"
                              color="red"
                              aria-label={`Delete ${s.name}`}
                              onClick={() => window.confirm(`Delete secret ${s.name}?`) && remove.mutate(s.name)}
                            >
                              <IconTrash size={16} />
                            </ActionIcon>
                          </Group>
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

      <ConnectorsPanel project={project} />

      <Modal opened={versionsOf !== null} onClose={() => setVersionsOf(null)} title={`Versions of ${versionsOf}`} size="md">
        {versionsOf && <SecretVersionsModal project={project} name={versionsOf} />}
      </Modal>
      <Modal opened={rotateTarget !== null} onClose={() => setRotateTarget(null)} title={`Rotate ${rotateTarget?.name}`} size="md">
        {rotateTarget && <RotateSecretModal project={project} secret={rotateTarget} onDone={() => setRotateTarget(null)} />}
      </Modal>
      <Modal opened={policyTarget !== null} onClose={() => setPolicyTarget(null)} title={`Policy & schedule for ${policyTarget?.name}`} size="md">
        {policyTarget && <EditPolicyModal project={project} secret={policyTarget} onDone={() => setPolicyTarget(null)} />}
      </Modal>
    </Stack>
  )
}

function SecretVersionsModal({ project, name }: { project: string; name: string }) {
  const qc = useQueryClient()
  const versions = useQuery({
    queryKey: ['secret-versions', project, name],
    queryFn: () => api.secretVersions(project, name),
  })
  const rollback = useMutation({
    mutationFn: (version: number) => api.rollbackSecret(project, name, version),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['secret-versions', project, name] })
      qc.invalidateQueries({ queryKey: ['secrets', project] })
      notifications.show({ color: 'teal', message: `Rolled back ${name}` })
    },
  })

  return (
    <PageState query={versions}>
      {(list) => (
        <Table verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Version</Table.Th>
              <Table.Th>Note</Table.Th>
              <Table.Th>By</Table.Th>
              <Table.Th>Created</Table.Th>
              <Table.Th w={90} />
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {list.map((v) => (
              <Table.Tr key={v.version}>
                <Table.Td>
                  <Group gap="xs">
                    <Text fw={600}>v{v.version}</Text>
                    {v.active && (
                      <Badge size="xs" color="teal" variant="light">
                        active
                      </Badge>
                    )}
                  </Group>
                </Table.Td>
                <Table.Td>{v.note || '—'}</Table.Td>
                <Table.Td>{v.createdBy || '—'}</Table.Td>
                <Table.Td>{timeAgo(v.createdAt)}</Table.Td>
                <Table.Td>
                  {!v.active && (
                    <Button size="xs" variant="light" loading={rollback.isPending && rollback.variables === v.version} onClick={() => window.confirm('Roll this secret back to the selected version?') && rollback.mutate(v.version)}>
                      Activate
                    </Button>
                  )}
                </Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </PageState>
  )
}

function RotateSecretModal({ project, secret, onDone }: { project: string; secret: SecretMeta; onDone: () => void }) {
  const qc = useQueryClient()
  const [mode, setMode] = useState<'value' | 'generate'>('value')
  const [value, setValue] = useState('')
  const [note, setNote] = useState('')

  const rotate = useMutation({
    mutationFn: () =>
      secret.connector
        ? api.rotateSecret(project, secret.name, {})
        : api.rotateSecret(project, secret.name, mode === 'generate' ? { generate: true, note } : { value, note }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['secrets', project] })
      qc.invalidateQueries({ queryKey: ['secret-versions', project, secret.name] })
      notifications.show({ color: 'teal', message: `Rotated ${secret.name}` })
      onDone()
    },
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        rotate.mutate()
      }}
    >
      <Stack>
        {rotate.error && <Alert color="red">{rotate.error.message}</Alert>}
        {secret.connector ? (
          <Text size="sm">
            Verify and sync <Code>{secret.name}</Code> from external connector <Code>{secret.connector}</Code> (
            <Code>{secret.externalRef}</Code>), resetting its rotation timer.
          </Text>
        ) : (
          <>
            <SegmentedControl
              value={mode}
              onChange={(v) => setMode(v as 'value' | 'generate')}
              data={[
                { value: 'value', label: 'Provide new value' },
                { value: 'generate', label: 'Generate random token' },
              ]}
            />
            {mode === 'value' && (
              <PasswordInput
                label="New secret value"
                value={value}
                onChange={(e) => setValue(e.currentTarget.value)}
                required
                autoComplete="off"
              />
            )}
            <TextInput label="Note (optional)" placeholder="Quarterly rotation" value={note} onChange={(e) => setNote(e.currentTarget.value)} />
          </>
        )}
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={onDone}>
            Cancel
          </Button>
          <Button type="submit" loading={rotate.isPending}>
            {secret.connector ? 'Sync & mark rotated' : 'Rotate secret'}
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

function EditPolicyModal({ project, secret, onDone }: { project: string; secret: SecretMeta; onDone: () => void }) {
  const qc = useQueryClient()
  const [rotateDays, setRotateDays] = useState(secret.rotateEveryDays ?? 0)
  const [repos, setRepos] = useState(secret.policy.repos.join(', '))
  const [branches, setBranches] = useState(secret.policy.branches.join(', '))
  const [events, setEvents] = useState(secret.policy.events.join(', '))
  const [allowPullRequests, setAllowPullRequests] = useState(secret.policy.allowPullRequests)

  const save = useMutation({
    mutationFn: () =>
      api.setSecret(project, secret.name, {
        rotateEveryDays: rotateDays > 0 ? rotateDays : null,
        policy: {
          repos: splitCsv(repos),
          branches: splitCsv(branches),
          events: splitCsv(events),
          allowPullRequests,
        },
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['secrets', project] })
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
      <Stack>
        {save.error && <Alert color="red">{save.error.message}</Alert>}
        <NumberInput
          label="Rotation schedule (days, 0 = none)"
          min={0}
          max={3650}
          value={rotateDays}
          onChange={(v) => setRotateDays(Number(v) || 0)}
        />
        <TextInput label="Allowed repositories (comma-separated globs)" value={repos} onChange={(e) => setRepos(e.currentTarget.value)} />
        <TextInput label="Allowed branches (comma-separated globs)" value={branches} onChange={(e) => setBranches(e.currentTarget.value)} />
        <TextInput label="Allowed events (comma-separated)" value={events} onChange={(e) => setEvents(e.currentTarget.value)} />
        <Checkbox
          label="Allow pull_request pipelines to read this secret"
          checked={allowPullRequests}
          onChange={(e) => setAllowPullRequests(e.currentTarget.checked)}
        />
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={onDone}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            Save policy
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

/** Runners, for site admins. */
export function RunnersPanel() {
  const qc = useQueryClient()
  const runners = useQuery({ queryKey: ['runners'], queryFn: api.runners, refetchInterval: 15000 })
  const autoscaler = useQuery({ queryKey: ['runner-autoscaler'], queryFn: api.autoscalerOverview, refetchInterval: 15000 })
  const [name, setName] = useState('')
  const [executor, setExecutor] = useState<string>('docker')
  const [isolated, setIsolated] = useState(false)
  const [token, setToken] = useState<{ value: string; executor: string; isolated: boolean } | null>(null)
  const [policyName, setPolicyName] = useState('')
  const [policyExecutor, setPolicyExecutor] = useState('docker')
  const [policyLabels, setPolicyLabels] = useState('linux,x64')
  const [policyMax, setPolicyMax] = useState(4)
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['runners'] })
    qc.invalidateQueries({ queryKey: ['runner-autoscaler'] })
  }
  const create = useMutation({
    mutationFn: () => api.createRunner(name.trim(), executor, isolated && executor !== 'shell'),
    onSuccess: (r) => {
      setToken({ value: r.token, executor: r.runner.executor, isolated: r.runner.isolated })
      setName('')
      setIsolated(false)
      refresh()
    },
  })
  const savePolicy = useMutation({
    mutationFn: () =>
      api.upsertAutoscalerPolicy({
        name: policyName.trim(),
        labels: splitCsv(policyLabels),
        executor: policyExecutor,
        minRunners: 0,
        maxRunners: policyMax,
      }),
    onSuccess: () => {
      setPolicyName('')
      refresh()
    },
  })
  const delPolicy = useMutation({ mutationFn: api.deleteAutoscalerPolicy, onSuccess: refresh })
  const tick = useMutation({
    mutationFn: api.tickAutoscaler,
    onSuccess: (res) => {
      notifications.show({
        color: 'teal',
        message: `Autoscaler evaluated ${res.evaluatedPolicies} policies (+${res.provisioned.length} / -${res.terminated.length})`,
      })
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: api.deleteRunner, onSuccess: refresh })
  const pause = useMutation({ mutationFn: (r: { id: number; paused: boolean }) => api.pauseRunner(r.id, r.paused), onSuccess: refresh })
  const markIsolated = useMutation({
    mutationFn: (r: { id: number; isolated: boolean }) => api.setRunnerIsolated(r.id, r.isolated),
    onSuccess: refresh,
  })
  const queue = useQuery({ queryKey: ['runner-queue'], queryFn: api.runnerQueue, refetchInterval: 10000 })
  const origin = window.location.origin

  return (
    <Stack>
      <Title order={2}>Runners</Title>
      <Text c="dimmed">
        Runners run pipeline steps in containers (Docker or Podman) or directly on their host (shell). Register one here, then start{' '}
        <Code style={{ whiteSpace: 'nowrap' }}>bytewharf-runner</Code> on it with the token.
      </Text>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput
              label="Runner name"
              placeholder="build-1"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              required
              style={{ flex: 1 }}
            />
            <Select
              label="Executor"
              value={executor}
              onChange={(v) => setExecutor(v ?? 'docker')}
              data={['docker', 'podman', 'shell']}
              w={160}
            />
            <Checkbox
              label="Isolated machine"
              description="Sandboxed (gVisor), safe for untrusted code"
              checked={isolated && executor !== 'shell'}
              disabled={executor === 'shell'}
              onChange={(e) => setIsolated(e.currentTarget.checked)}
              mb={4}
            />
            <Button type="submit" loading={create.isPending}>
              Register runner
            </Button>
          </Group>
        </form>
        {create.error && (
          <Alert color="red" mt="md">
            {create.error.message}
          </Alert>
        )}
        {token && (
          <Alert color="teal" mt="md" title="Copy the runner token now" withCloseButton onClose={() => setToken(null)}>
            <Stack gap="xs">
              <Text size="sm">It won't be shown again. Start the runner with:</Text>
              <CopyField value={token.value} />
              {token.isolated ? (
                <>
                  <Text size="sm">
                    On a dedicated Linux machine, as root, run the setup script from <Code>deploy/runner</Code>. It installs Docker and
                    gVisor, firewalls jobs away from private networks and starts the runner:
                  </Text>
                  <Code block>{`BYTEWHARF_URL=${origin} \\\nBYTEWHARF_RUNNER_TOKEN=${token.value} \\\nsh setup-isolated-runner.sh`}</Code>
                </>
              ) : (
                <Code block>{`BYTEWHARF_URL=${origin} \\\nBYTEWHARF_RUNNER_TOKEN=${token.value} \\\nBYTEWHARF_RUNNER_EXECUTOR=${token.executor} \\\nBYTEWHARF_RUNNER_LABELS=linux,x64 \\\nbytewharf-runner`}</Code>
              )}
            </Stack>
          </Alert>
        )}
      </Card>
      {queue.data && (
        <Card withBorder>
          <Group gap="xl">
            <QueueStat label="Queued jobs" value={queue.data.queued} />
            <QueueStat label="Running" value={queue.data.runningJobs} />
            <QueueStat label="Online runners" value={queue.data.runnersOnline} />
            <QueueStat label="Free slots" value={Math.max(0, queue.data.capacity - queue.data.runningJobs)} />
            {queue.data.oldestQueuedAt && <QueueStat label="Longest wait" value={timeAgo(queue.data.oldestQueuedAt).replace(' ago', '')} />}
          </Group>
          {queue.data.byLabels
            .filter((g) => g.runners === 0)
            .map((g) => (
              <Alert key={g.labels.join(',')} color="orange" mt="sm">
                {g.queued} queued job{g.queued === 1 ? '' : 's'} need a runner with{' '}
                {g.labels.length ? `labels ${g.labels.join(', ')}` : 'no particular labels'}, and none is online.
              </Alert>
            ))}
          <Text size="xs" c="dimmed" mt="sm">
            Autoscalers can read this report at <Code>GET /api/v1/runner/queue</Code> with a runner token and start runners with{' '}
            <Code>BYTEWHARF_RUNNER_EPHEMERAL=1</Code>, which exit after one job.
          </Text>
        </Card>
      )}
      <PageState query={runners}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No runners registered. Pipelines stay queued until one is.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Labels</Table.Th>
                    <Table.Th>Running</Table.Th>
                    <Table.Th>Last contact</Table.Th>
                    <Table.Th>Active</Table.Th>
                    <Table.Th>Isolated</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((r) => (
                    <Table.Tr key={r.id}>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <span className="runner-dot" data-online={r.online || undefined} />
                          <Text size="sm" fw={500}>
                            {r.name}
                          </Text>
                        </Group>
                        <Text size="xs" c="dimmed">
                          {r.online ? 'online' : 'offline'} · <Badge size="xs" variant="outline">{r.executor || 'docker'}</Badge>
                          {r.isolated && (
                            <>
                              {' '}
                              <Badge size="xs" color="teal" variant="light">
                                isolated
                              </Badge>
                            </>
                          )}
                          {r.version && ` · v${r.version}`} · {r.capacity} slot{r.capacity === 1 ? '' : 's'}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4}>
                          {r.labels.length === 0 ? (
                            <Text size="xs" c="dimmed">
                              none
                            </Text>
                          ) : (
                            r.labels.map((l) => (
                              <Badge key={l} variant="light" size="sm">
                                {l}
                              </Badge>
                            ))
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        {r.jobs.length === 0 ? (
                          <Text size="xs" c="dimmed">
                            idle
                          </Text>
                        ) : (
                          r.jobs.map((j, i) => (
                            <Text key={i} size="xs">
                              {j.repo} #{j.runNumber} {j.job}
                            </Text>
                          ))
                        )}
                      </Table.Td>
                      <Table.Td>{r.lastSeenAt ? timeAgo(r.lastSeenAt) : 'Never'}</Table.Td>
                      <Table.Td>
                        <Switch
                          checked={!r.paused}
                          onChange={(e) => pause.mutate({ id: r.id, paused: !e.currentTarget.checked })}
                          aria-label={`${r.paused ? 'Resume' : 'Pause'} ${r.name}`}
                        />
                      </Table.Td>
                      <Table.Td>
                        <Switch
                          checked={r.isolated}
                          disabled={r.executor === 'shell' || r.executor === 'native'}
                          onChange={(e) => {
                            const on = e.currentTarget.checked
                            if (
                              !on ||
                              window.confirm(
                                `Mark ${r.name} as isolated? Do this only for a machine set up with setup-isolated-runner.sh: it will run untrusted projects' pipelines.`,
                              )
                            ) {
                              markIsolated.mutate({ id: r.id, isolated: on })
                            }
                          }}
                          aria-label={`${r.name} is isolated`}
                        />
                      </Table.Td>
                      <Table.Td>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label={`Remove ${r.name}`}
                          onClick={() => window.confirm(`Remove runner ${r.name}? Its token stops working.`) && remove.mutate(r.id)}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )
        }
      </PageState>

      <Card withBorder>
        <Stack gap="md">
          <Group justify="space-between">
            <div>
              <Title order={4}>Built-in Runner Autoscaler</Title>
              <Text size="xs" c="dimmed">
                Automatically provisions and reclaims ephemeral runners from queued CI job demand per label set &amp; executor.
              </Text>
            </div>
            <Button size="xs" variant="light" loading={tick.isPending} onClick={() => tick.mutate()}>
              Run autoscaler tick
            </Button>
          </Group>

          <form
            onSubmit={(e) => {
              e.preventDefault()
              savePolicy.mutate()
            }}
          >
            <Group align="flex-end" wrap="wrap">
              <TextInput
                label="Policy name"
                placeholder="linux-pool"
                value={policyName}
                onChange={(e) => setPolicyName(e.currentTarget.value)}
                required
                w={160}
              />
              <Select
                label="Executor"
                value={policyExecutor}
                onChange={(v) => setPolicyExecutor(v ?? 'docker')}
                data={['docker', 'podman', 'shell']}
                w={140}
              />
              <TextInput
                label="Labels"
                value={policyLabels}
                onChange={(e) => setPolicyLabels(e.currentTarget.value)}
                w={160}
              />
              <NumberInput
                label="Max runners"
                min={1}
                max={500}
                value={policyMax}
                onChange={(v) => setPolicyMax(Number(v) || 1)}
                w={110}
              />
              <Button type="submit" size="sm" loading={savePolicy.isPending}>
                Save policy
              </Button>
            </Group>
          </form>

          {autoscaler.data && autoscaler.data.policies.length > 0 && (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Policy</Table.Th>
                  <Table.Th>Executor</Table.Th>
                  <Table.Th>Labels</Table.Th>
                  <Table.Th>Desired / Max</Table.Th>
                  <Table.Th w={50} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {autoscaler.data.policies.map((p) => (
                  <Table.Tr key={p.id}>
                    <Table.Td><Text size="sm" fw={500}>{p.name}</Text></Table.Td>
                    <Table.Td><Badge size="sm">{p.executor}</Badge></Table.Td>
                    <Table.Td>{p.labels.join(', ') || 'any'}</Table.Td>
                    <Table.Td>{p.desiredRunners} / {p.maxRunners}</Table.Td>
                    <Table.Td>
                      <ActionIcon variant="subtle" color="red" onClick={() => delPolicy.mutate(p.id)}>
                        <IconTrash size={14} />
                      </ActionIcon>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </Stack>
      </Card>
    </Stack>
  )
}

function QueueStat({ label, value }: { label: string; value: number | string }) {
  return (
    <div>
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Text fw={700} size="lg">
        {value}
      </Text>
    </div>
  )
}
