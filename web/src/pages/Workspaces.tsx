import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Loader,
  Modal,
  Select,
  Stack,
  Switch,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconActivity,
  IconCamera,
  IconExternalLink,
  IconPlayerPlay,
  IconPlayerStop,
  IconSettings,
  IconTerminal2,
  IconTrash,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, type Repo, type Workspace, type WorkspaceSnapshot, type WorkspaceStatus } from '../api'
import { useCurrentUser } from '../App'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { formatEnvLines, parseEnvLines, parsePortsCsv } from '../components/WorkspaceTemplatesPanel'
import { bytes } from './Builds'
import { timeAgo } from './RepoPage'

const statusColor: Record<WorkspaceStatus, string> = {
  starting: 'blue',
  running: 'teal',
  stopping: 'yellow',
  stopped: 'gray',
  failed: 'red',
}

const busy = (w: Workspace) => w.status === 'starting' || w.status === 'stopping'

/**
 * Opens the workspace in a new tab. The tab is opened before the request, so pop-up blockers
 * allow it, and loses its reference to this page, so the workspace cannot navigate it.
 */
async function openWorkspace(id: number) {
  const tab = window.open('about:blank', '_blank')
  try {
    const { url } = await api.openWorkspace(id)
    if (tab) {
      tab.opener = null
      tab.location.href = url
    } else {
      window.location.href = url
    }
  } catch (err) {
    tab?.close()
    throw err
  }
}

export function WorkspacesPage() {
  const me = useCurrentUser().data
  const [all, setAll] = useState(false)
  const list = useQuery({
    queryKey: ['workspaces', all],
    queryFn: () => api.workspaces(all),
    refetchInterval: (q) => (q.state.data?.workspaces.some(busy) ? 1500 : 15000),
  })
  const snapshots = useQuery({
    queryKey: ['workspace-snapshots', all],
    queryFn: () => api.workspaceSnapshots(all),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={2}>Workspaces</Title>
          <Text c="dimmed">Work on a repository in VS Code in the browser or over SSH.</Text>
        </div>
        {me?.isAdmin && <Switch label="Everyone's" checked={all} onChange={(e) => setAll(e.currentTarget.checked)} />}
      </Group>

      <Tabs defaultValue="workspaces" keepMounted={false}>
        <Tabs.List>
          <Tabs.Tab value="workspaces" leftSection={<IconTerminal2 size={16} />}>
            Workspaces
          </Tabs.Tab>
          <Tabs.Tab value="snapshots" leftSection={<IconCamera size={16} />}>
            Snapshots
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="workspaces" pt="md">
          <PageState query={list}>
            {({ enabled, idleMinutes, workspaces }) => (
              <Stack>
                {!enabled && (
                  <Alert color="yellow" title="Workspaces are turned off">
                    The server needs <Code>BYTEWHARF_WORKSPACE_URL</Code> set to run workspaces.
                  </Alert>
                )}
                {workspaces.length === 0 ? (
                  <Card withBorder p="lg">
                    <Text fw={600}>No workspaces yet</Text>
                    <Text size="sm" c="dimmed">
                      Open a repository and choose <b>Workspace</b> to start one on the branch you are viewing.
                    </Text>
                  </Card>
                ) : (
                  <>
                    <Text size="sm" c="dimmed">
                      Files and settings in a workspace are kept while it is stopped. A workspace that no browser or SSH
                      client uses for {idleMinutes} minutes is stopped.
                    </Text>
                    {workspaces.map((w) => (
                      <WorkspaceRow key={w.id} ws={w} mine={w.userId === me?.id} />
                    ))}
                  </>
                )}
              </Stack>
            )}
          </PageState>
        </Tabs.Panel>

        <Tabs.Panel value="snapshots" pt="md">
          <SnapshotsList query={snapshots} />
        </Tabs.Panel>
      </Tabs>
    </Stack>
  )
}

function WorkspaceRow({ ws, mine }: { ws: Workspace; mine: boolean }) {
  const qc = useQueryClient()
  const [showMetrics, setShowMetrics] = useState(false)
  const [configuring, setConfiguring] = useState(false)
  const [snapshotting, setSnapshotting] = useState(false)

  const refresh = () => qc.invalidateQueries({ queryKey: ['workspaces'] })
  const start = useMutation({ mutationFn: () => api.startWorkspace(ws.id), onSettled: refresh })
  const stop = useMutation({ mutationFn: () => api.stopWorkspace(ws.id), onSettled: refresh })
  const remove = useMutation({ mutationFn: () => api.deleteWorkspace(ws.id), onSettled: refresh })
  const open = useMutation({ mutationFn: () => openWorkspace(ws.id) })
  const error = start.error ?? stop.error ?? remove.error ?? open.error

  return (
    <Card withBorder>
      <Stack gap="sm">
        <Group justify="space-between" wrap="nowrap" align="flex-start">
          <Stack gap={4}>
            <Group gap="xs">
              <IconTerminal2 size={18} color="var(--mantine-color-teal-6)" />
              <Anchor component={Link} to={`/${ws.project}/${ws.repo}`} fw={600}>
                {ws.project}/{ws.repo}
              </Anchor>
              <Code>{ws.branch}</Code>
              <Badge color={statusColor[ws.status]} variant="light" leftSection={busy(ws) ? <Loader size={10} /> : null}>
                {ws.status}
              </Badge>
              {ws.templateName && (
                <Badge variant="light" color="blue">
                  {ws.templateName}
                </Badge>
              )}
              {ws.secretNames.length > 0 && (
                <Badge variant="light" color="gray">
                  {ws.secretNames.length} secret{ws.secretNames.length === 1 ? '' : 's'}
                </Badge>
              )}
            </Group>
            <Text size="xs" c="dimmed">
              {!mine && `${ws.username} · `}created {timeAgo(ws.createdAt)} · changed {timeAgo(ws.updatedAt)}
            </Text>
            {ws.forwardedPorts.length > 0 && (
              <Group gap="xs">
                <Text size="xs" c="dimmed">
                  Ports:
                </Text>
                {ws.forwardedPorts.map((p) =>
                  p.url ? (
                    <Anchor key={p.port} href={p.url} target="_blank" size="xs" ff="monospace">
                      :{p.port}
                    </Anchor>
                  ) : (
                    <Code key={p.port}>:{p.port}</Code>
                  ),
                )}
              </Group>
            )}
            {ws.status === 'running' && ws.sshCommand && (
              <Group gap="xs">
                <Text size="xs" c="dimmed">
                  SSH:
                </Text>
                <div style={{ minWidth: 280 }}>
                  <CopyField value={ws.sshCommand} />
                </div>
              </Group>
            )}
            {ws.status === 'failed' && ws.error && (
              <Text size="xs" c="red" ff="monospace" style={{ whiteSpace: 'pre-wrap' }}>
                {ws.error}
              </Text>
            )}
            {error && (
              <Text size="xs" c="red">
                {error.message}
              </Text>
            )}
          </Stack>
          <Group gap="xs" wrap="nowrap">
            {mine && ws.status === 'running' && (
              <Button size="xs" leftSection={<IconExternalLink size={14} />} loading={open.isPending} onClick={() => open.mutate()}>
                Open
              </Button>
            )}
            {mine && (ws.status === 'stopped' || ws.status === 'failed') && (
              <Button size="xs" variant="light" leftSection={<IconPlayerPlay size={14} />} loading={start.isPending} onClick={() => start.mutate()}>
                Start
              </Button>
            )}
            {ws.status === 'running' && (
              <Button size="xs" variant="default" leftSection={<IconPlayerStop size={14} />} loading={stop.isPending} onClick={() => stop.mutate()}>
                Stop
              </Button>
            )}
            {ws.status === 'running' && (
              <Tooltip label="Monitoring metrics">
                <ActionIcon variant="subtle" onClick={() => setShowMetrics((m) => !m)} aria-label="Metrics">
                  <IconActivity size={16} />
                </ActionIcon>
              </Tooltip>
            )}
            {mine && (
              <>
                <Tooltip label="Environment, secrets & ports">
                  <ActionIcon variant="subtle" onClick={() => setConfiguring(true)} aria-label="Configure workspace">
                    <IconSettings size={16} />
                  </ActionIcon>
                </Tooltip>
                <Tooltip label="Save snapshot">
                  <ActionIcon variant="subtle" onClick={() => setSnapshotting(true)} aria-label="Snapshot workspace">
                    <IconCamera size={16} />
                  </ActionIcon>
                </Tooltip>
              </>
            )}
            <Tooltip label="Delete workspace">
              <Button
                size="xs"
                variant="subtle"
                color="red"
                aria-label="Delete workspace"
                loading={remove.isPending}
                onClick={() =>
                  window.confirm(`Delete this workspace? Its files, including unpushed work, are deleted too.`) &&
                  remove.mutate()
                }
              >
                <IconTrash size={14} />
              </Button>
            </Tooltip>
          </Group>
        </Group>

        {showMetrics && ws.status === 'running' && <MetricsPanel id={ws.id} />}
      </Stack>

      <Modal opened={configuring} onClose={() => setConfiguring(false)} title="Environment, secrets & ports" size="md">
        <ConfigModal ws={ws} onDone={() => setConfiguring(false)} />
      </Modal>
      <Modal opened={snapshotting} onClose={() => setSnapshotting(false)} title="Save workspace snapshot" size="md">
        <SnapshotModal ws={ws} onDone={() => setSnapshotting(false)} />
      </Modal>
    </Card>
  )
}

function MetricsPanel({ id }: { id: number }) {
  const metrics = useQuery({
    queryKey: ['workspace-metrics', id],
    queryFn: () => api.workspaceMetrics(id),
    refetchInterval: 5000,
  })
  return (
    <PageState query={metrics}>
      {(m) =>
        m.stats ? (
          <Card withBorder bg="var(--mantine-color-default-hover)" p="sm">
            <Group gap="xl">
              <Metric label="CPU" value={m.stats.cpuPercent} />
              <Metric label="Memory" value={`${m.stats.memUsage} (${m.stats.memPercent})`} />
              <Metric label="Net I/O" value={m.stats.netIo} />
              <Metric label="Block I/O" value={m.stats.blockIo} />
              <Metric label="PIDs" value={m.stats.pids} />
              {m.uptimeSeconds !== null && <Metric label="Uptime" value={`${m.uptimeSeconds}s`} />}
            </Group>
          </Card>
        ) : (
          <Text size="xs" c="dimmed">
            Container stats unavailable.
          </Text>
        )
      }
    </PageState>
  )
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Text size="sm" fw={600} ff="monospace">
        {value}
      </Text>
    </div>
  )
}

function ConfigModal({ ws, onDone }: { ws: Workspace; onDone: () => void }) {
  const qc = useQueryClient()
  const [env, setEnv] = useState(formatEnvLines(ws.env))
  const [secrets, setSecrets] = useState(ws.secretNames.join(', '))
  const [ports, setPorts] = useState(ws.ports.join(', '))

  const save = useMutation({
    mutationFn: () =>
      api.updateWorkspaceConfig(ws.id, {
        env: parseEnvLines(env),
        secretNames: secrets
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        ports: parsePortsCsv(ports),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['workspaces'] })
      notifications.show({
        color: 'teal',
        message: 'Workspace settings saved (restart workspace to apply to container)',
      })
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
        <Textarea
          label="Environment variables (KEY=VALUE per line)"
          value={env}
          onChange={(e) => setEnv(e.currentTarget.value)}
          autosize
          minRows={3}
        />
        <TextInput
          label="Project secrets to inject (comma-separated)"
          placeholder="API_KEY, NPM_TOKEN"
          value={secrets}
          onChange={(e) => setSecrets(e.currentTarget.value)}
        />
        <TextInput
          label="Forwarded container ports (comma-separated)"
          placeholder="3000, 5173"
          value={ports}
          onChange={(e) => setPorts(e.currentTarget.value)}
        />
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={onDone}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            Save
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

function SnapshotModal({ ws, onDone }: { ws: Workspace; onDone: () => void }) {
  const qc = useQueryClient()
  const [name, setName] = useState(`${ws.repo}-${ws.branch}`)
  const [description, setDescription] = useState('')

  const save = useMutation({
    mutationFn: () => api.createWorkspaceSnapshot(ws.id, { name, description }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['workspace-snapshots'] })
      notifications.show({ color: 'teal', message: 'Workspace snapshot saved' })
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
        <TextInput label="Snapshot name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
        <Textarea label="Description (optional)" value={description} onChange={(e) => setDescription(e.currentTarget.value)} autosize minRows={2} />
        <Group justify="flex-end">
          <Button variant="subtle" color="gray" onClick={onDone}>
            Cancel
          </Button>
          <Button type="submit" loading={save.isPending}>
            Save snapshot
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

function SnapshotsList({ query }: { query: ReturnType<typeof useQuery<WorkspaceSnapshot[]>> }) {
  const qc = useQueryClient()
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['workspace-snapshots'] })
    qc.invalidateQueries({ queryKey: ['workspaces'] })
  }
  const restore = useMutation({
    mutationFn: (s: WorkspaceSnapshot) =>
      api.createWorkspace(s.project, s.repo, '', { snapshotId: s.id }),
    onSuccess: () => {
      refresh()
      notifications.show({ color: 'teal', message: 'Workspace created from snapshot' })
    },
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })
  const remove = useMutation({
    mutationFn: api.deleteWorkspaceSnapshot,
    onSuccess: refresh,
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <PageState query={query}>
      {(list) =>
        list.length === 0 ? (
          <Card withBorder p="lg">
            <Text size="sm" c="dimmed">
              No snapshots saved yet. Click the camera icon on any workspace to capture its container and files.
            </Text>
          </Card>
        ) : (
          <Stack>
            {list.map((s) => (
              <Card key={s.id} withBorder>
                <Group justify="space-between" wrap="nowrap">
                  <Stack gap={4}>
                    <Group gap="xs">
                      <Text fw={600}>{s.name}</Text>
                      <Badge variant="light" color="gray">
                        {s.project}/{s.repo}
                      </Badge>
                      <Text size="xs" c="dimmed">
                        {bytes(s.sizeBytes)}
                      </Text>
                    </Group>
                    {s.description && (
                      <Text size="xs" c="dimmed">
                        {s.description}
                      </Text>
                    )}
                    <Text size="xs" c="dimmed">
                      Saved by {s.username} · {timeAgo(s.createdAt)}
                    </Text>
                  </Stack>
                  <Group gap="xs">
                    <Button size="xs" variant="light" loading={restore.isPending && restore.variables === s} onClick={() => window.confirm('Restore this snapshot into the workspace? Unsaved changes are lost.') && restore.mutate(s)}>
                      Launch workspace
                    </Button>
                    <ActionIcon
                      variant="subtle"
                      color="red"
                      onClick={() => window.confirm(`Delete snapshot ${s.name}?`) && remove.mutate(s.id)}
                      aria-label={`Delete ${s.name}`}
                    >
                      <IconTrash size={16} />
                    </ActionIcon>
                  </Group>
                </Group>
              </Card>
            ))}
          </Stack>
        )
      }
    </PageState>
  )
}

/** Starts a workspace for the repository at `branch`, with optional template/env/secrets/ports. */
export function WorkspaceButton({ repo, branch }: { repo: Repo; branch: string }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [opened, setOpened] = useState(false)
  const templates = useQuery({
    queryKey: ['workspace-templates', repo.project],
    queryFn: () => api.projectWorkspaceTemplates(repo.project),
    enabled: opened,
  })
  const [template, setTemplate] = useState<string | null>(null)
  const [env, setEnv] = useState('')
  const [secrets, setSecrets] = useState('')
  const [ports, setPorts] = useState('')

  const create = useMutation({
    mutationFn: async () => {
      const { workspaces } = await api.workspaces()
      const existing = workspaces.find((w) => w.repoId === repo.id && w.branch === branch)
      if (!existing) await api.createWorkspace(repo.project, repo.slug, branch)
      else if (existing.status === 'stopped' || existing.status === 'failed') await api.startWorkspace(existing.id)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['workspaces'] })
      navigate('/workspaces')
    },
  })

  const createCustom = useMutation({
    mutationFn: () =>
      api.createWorkspace(repo.project, repo.slug, branch, {
        template: template ?? undefined,
        env: parseEnvLines(env),
        secretNames: secrets
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        ports: parsePortsCsv(ports),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['workspaces'] })
      setOpened(false)
      navigate('/workspaces')
    },
  })

  return (
    <Stack gap={4} align="flex-end">
      <Group gap="xs">
        <Button
          variant="light"
          leftSection={<IconTerminal2 size={16} />}
          loading={create.isPending}
          onClick={() => create.mutate()}
        >
          Workspace
        </Button>
        <Tooltip label="New workspace with template, env, secrets, or ports">
          <ActionIcon variant="light" size="lg" onClick={() => setOpened(true)} aria-label="Custom workspace">
            <IconSettings size={16} />
          </ActionIcon>
        </Tooltip>
      </Group>
      {create.error && (
        <Text size="xs" c="red">
          {create.error.message}
        </Text>
      )}
      <Modal opened={opened} onClose={() => setOpened(false)} title={`New workspace for ${repo.slug} (${branch})`} size="md">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            createCustom.mutate()
          }}
        >
          <Stack>
            {createCustom.error && <Alert color="red">{createCustom.error.message}</Alert>}
            <Select
              label="Template (optional)"
              placeholder="Default server image"
              clearable
              data={(templates.data ?? []).map((t) => ({ value: t.slug, label: `${t.name} (${t.scope})` }))}
              value={template}
              onChange={setTemplate}
            />
            <Textarea
              label="Environment variables (KEY=VALUE per line)"
              value={env}
              onChange={(e) => setEnv(e.currentTarget.value)}
              autosize
              minRows={2}
            />
            <TextInput
              label="Project secrets to inject (comma-separated)"
              placeholder="API_KEY"
              value={secrets}
              onChange={(e) => setSecrets(e.currentTarget.value)}
            />
            <TextInput
              label="Forwarded ports (comma-separated)"
              placeholder="3000, 5173"
              value={ports}
              onChange={(e) => setPorts(e.currentTarget.value)}
            />
            <Group justify="flex-end">
              <Button variant="subtle" color="gray" onClick={() => setOpened(false)}>
                Cancel
              </Button>
              <Button type="submit" loading={createCustom.isPending}>
                Create workspace
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
