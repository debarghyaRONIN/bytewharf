import {
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  NumberInput,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconActivity,
  IconCheck,
  IconDatabaseExport,
  IconDownload,
  IconGauge,
  IconRefresh,
  IconRestore,
  IconServerCog,
  IconTrash,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import {
  api,
  type BackupRecord,
  type ProjectUsageView,
  type Repo,
  type RetentionPolicy,
} from '../api'
import { CopyField } from './CopyField'
import { PageState } from './PageState'
import { ImageCachePanel } from './ImageCachePanel'

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let i = 0
  let v = bytes
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`
}

function formatLimit(used: number, max: number, bytes = false): string {
  const u = bytes ? formatBytes(used) : String(used)
  if (!max || max <= 0) return `${u} / ∞`
  const m = bytes ? formatBytes(max) : String(max)
  return `${u} / ${m}`
}

export function AdminOperationsPanel() {
  return (
    <Tabs defaultValue="health" keepMounted={false}>
      <Tabs.List>
        <Tabs.Tab value="health" leftSection={<IconActivity size={16} />}>
          System &amp; Upgrades
        </Tabs.Tab>
        <Tabs.Tab value="backups" leftSection={<IconDatabaseExport size={16} />}>
          Backups &amp; Restore
        </Tabs.Tab>
        <Tabs.Tab value="quotas" leftSection={<IconGauge size={16} />}>
          Usage &amp; Quotas
        </Tabs.Tab>
        <Tabs.Tab value="retention" leftSection={<IconRefresh size={16} />}>
          Retention Policies
        </Tabs.Tab>
        <Tabs.Tab value="deploy" leftSection={<IconServerCog size={16} />}>
          Deploy &amp; Agents
        </Tabs.Tab>
      </Tabs.List>

      <Tabs.Panel value="health" pt="md">
        <SystemHealthSection />
      </Tabs.Panel>
      <Tabs.Panel value="backups" pt="md">
        <FullBackupsSection />
      </Tabs.Panel>
      <Tabs.Panel value="quotas" pt="md">
        <UsageQuotasSection />
      </Tabs.Panel>
      <Tabs.Panel value="retention" pt="md">
        <OrgRetentionSection />
      </Tabs.Panel>
      <Tabs.Panel value="deploy" pt="md">
        <DeploymentSection />
      </Tabs.Panel>
    </Tabs>
  )
}

function SystemHealthSection() {
  const qc = useQueryClient()
  const sys = useQuery({ queryKey: ['admin-system'], queryFn: api.adminSystem, refetchInterval: 15000 })

  const toggleMaint = useMutation({
    mutationFn: (enabled: boolean) => api.setMaintenance(enabled),
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: ['admin-system'] })
      qc.setQueryData(['org-settings'], s)
      notifications.show({
        color: s.maintenanceMode ? 'yellow' : 'teal',
        message: s.maintenanceMode ? 'Maintenance mode enabled' : 'Maintenance mode disabled',
      })
    },
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  const vacuum = useMutation({
    mutationFn: api.vacuumDb,
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['admin-system'] })
      notifications.show({
        color: r.integrityOk ? 'teal' : 'red',
        message: `WAL checkpoint complete (${formatBytes(r.dbSizeBytes)}), integrity: ${r.integrityOk ? 'OK' : 'FAILED'}`,
      })
    },
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <PageState query={sys}>
      {(s) => (
        <Stack>
          <Group justify="space-between" align="center">
            <Group>
              <Badge
                size="lg"
                color={s.status === 'ok' ? 'teal' : s.status === 'maintenance' ? 'yellow' : 'red'}
              >
                {s.status.toUpperCase()}
              </Badge>
              <Text fw={600}>
                Bytewharf v{s.version} · Schema {s.db.schemaVersion} · Instance {s.instanceId}
              </Text>
            </Group>
            <Group>
              <Switch
                label="Maintenance mode"
                checked={s.maintenanceMode}
                disabled={toggleMaint.isPending}
                onChange={(e) => toggleMaint.mutate(e.currentTarget.checked)}
              />
              <Button variant="light" onClick={() => vacuum.mutate()} loading={vacuum.isPending}>
                Checkpoint WAL
              </Button>
            </Group>
          </Group>

          <SimpleGrid cols={{ base: 1, sm: 3 }}>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Database &amp; Audit
              </Text>
              <Text fw={600} mt={4}>
                {s.db.integrityOk ? 'Integrity OK' : 'Integrity Issue'} ({formatBytes(s.dbSizeBytes)})
              </Text>
              <Text size="sm" c="dimmed">
                WAL: {s.db.walMode ? 'enabled' : 'off'} · FK: {s.db.foreignKeys ? 'on' : 'off'}
              </Text>
              <Text size="sm" c="dimmed">
                Audit chain: {s.auditEvents} events ({s.auditIntact ? 'verified' : 'broken'})
              </Text>
            </Card>

            <Card withBorder>
              <Text size="xs" c="dimmed">
                Tools &amp; Runtimes
              </Text>
              <Text fw={600} mt={4}>
                {s.gitVersion}
              </Text>
              <Text size="sm" c="dimmed">
                Docker: {s.dockerVersion ?? 'unavailable'} · SSH: {s.sshEnabled ? 'enabled' : 'disabled'}
              </Text>
              <Text size="sm" c="dimmed">
                Uptime: {s.uptimeSeconds}s · SSO: {s.db.enabledSsoProviders} enabled
              </Text>
            </Card>

            <Card withBorder>
              <Text size="xs" c="dimmed">
                Runners &amp; Webhooks
              </Text>
              <Text fw={600} mt={4}>
                {s.db.onlineRunners} / {s.db.totalRunners} runners online
              </Text>
              <Text size="sm" c="dimmed">
                Paused: {s.db.pausedRunners} · Webhooks: {s.db.activeWebhooks} active
              </Text>
              <Text size="sm" c="dimmed">
                Pending deliveries: {s.db.pendingDeliveries} · Failed 24h: {s.db.failedDeliveries24h}
              </Text>
            </Card>
          </SimpleGrid>

          <Card withBorder>
            <Title order={5} mb="xs">
              Disk Usage Breakdown ({s.storage.dataDir})
            </Title>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Database</Table.Th>
                  <Table.Th>Git repos</Table.Th>
                  <Table.Th>Git LFS</Table.Th>
                  <Table.Th>Registry</Table.Th>
                  <Table.Th>Artifacts/Caches</Table.Th>
                  <Table.Th>Snapshots</Table.Th>
                  <Table.Th>Backups</Table.Th>
                  <Table.Th>Total</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                <Table.Tr>
                  <Table.Td>{formatBytes(s.dbSizeBytes)}</Table.Td>
                  <Table.Td>{formatBytes(s.storage.gitBytes)}</Table.Td>
                  <Table.Td>{formatBytes(s.storage.lfsBytes)}</Table.Td>
                  <Table.Td>{formatBytes(s.storage.registryBytes)}</Table.Td>
                  <Table.Td>{formatBytes(s.storage.buildFilesBytes)}</Table.Td>
                  <Table.Td>{formatBytes(s.storage.snapshotsBytes)}</Table.Td>
                  <Table.Td>{formatBytes(s.storage.backupsBytes)}</Table.Td>
                  <Table.Td fw={600}>{formatBytes(s.storage.totalBytes)}</Table.Td>
                </Table.Tr>
              </Table.Tbody>
            </Table>
          </Card>

          <Card withBorder>
            <Title order={5} mb="xs">
              Upgrade Management ({s.upgrade.updateChannel})
            </Title>
            <Text size="sm" c="dimmed" mb="xs">
              Current release v{s.upgrade.currentVersion}, schema {s.upgrade.currentSchema}. Full backups stored:{' '}
              {s.upgrade.backupCount}.
            </Text>
            <Stack gap={4}>
              {s.upgrade.checklist.map((step, i) => (
                <Text size="sm" key={i}>
                  {i + 1}. {step}
                </Text>
              ))}
            </Stack>
          </Card>
        </Stack>
      )}
    </PageState>
  )
}

function FullBackupsSection() {
  const qc = useQueryClient()
  const backups = useQuery({ queryKey: ['admin-backups'], queryFn: api.adminBackups })
  const [notes, setNotes] = useState('')

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['admin-backups'] })
    qc.invalidateQueries({ queryKey: ['admin-system'] })
  }
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => api.createBackup(notes),
    onSuccess: () => {
      setNotes('')
      refresh()
      notifications.show({ color: 'teal', message: 'Full platform backup created' })
    },
    onError,
  })

  const verify = useMutation({
    mutationFn: (id: number) => api.verifyBackup(id),
    onSuccess: (v) =>
      notifications.show({
        color: v.ok ? 'teal' : 'red',
        message: v.ok
          ? `Backup verified (${v.archiveEntries} files, SHA-256 & SQLite integrity OK)`
          : `Verification failed (sha256=${v.sha256Match}, db=${v.databaseIntegrityOk})`,
      }),
    onError,
  })

  const restore = useMutation({
    mutationFn: (id: number) => api.restoreBackup(id),
    onSuccess: (r) => {
      qc.invalidateQueries()
      notifications.show({
        color: 'teal',
        message: `Platform restored (${r.filesRestored} files, schema ${r.schemaVersion})`,
      })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => api.deleteBackup(id),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput
              flex={1}
              label="Notes (optional)"
              placeholder="Pre-upgrade snapshot"
              value={notes}
              onChange={(e) => setNotes(e.currentTarget.value)}
            />
            <Button type="submit" leftSection={<IconDatabaseExport size={16} />} loading={create.isPending}>
              Create full backup
            </Button>
          </Group>
        </form>
      </Card>

      <PageState query={backups}>
        {(list) =>
          list.length === 0 ? (
            <Alert color="gray">No platform backups yet. Create one before upgrading or changing data policies.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>File</Table.Th>
                  <Table.Th>Schema</Table.Th>
                  <Table.Th>Size</Table.Th>
                  <Table.Th>SHA-256</Table.Th>
                  <Table.Th>Notes</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((b: BackupRecord) => (
                  <Table.Tr key={b.id}>
                    <Table.Td>
                      <Code>{b.filename}</Code>
                    </Table.Td>
                    <Table.Td>{b.schemaVersion}</Table.Td>
                    <Table.Td>{formatBytes(b.sizeBytes)}</Table.Td>
                    <Table.Td>
                      <Code>{b.sha256.slice(0, 12)}…</Code>
                    </Table.Td>
                    <Table.Td>{b.notes || '—'}</Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconCheck size={14} />}
                          onClick={() => verify.mutate(b.id)}
                          loading={verify.isPending}
                        >
                          Verify
                        </Button>
                        <Button
                          size="xs"
                          variant="light"
                          component="a"
                          href={api.backupDownloadUrl(b.id)}
                          leftSection={<IconDownload size={14} />}
                        >
                          Download
                        </Button>
                        <Button
                          size="xs"
                          variant="light"
                          color="orange"
                          leftSection={<IconRestore size={14} />}
                          onClick={() => window.confirm('Restore the whole platform from this backup? Everything changed since it was taken is lost.') && restore.mutate(b.id)}
                          loading={restore.isPending && restore.variables === b.id}
                        >
                          Restore
                        </Button>
                        <Button
                          size="xs"
                          variant="subtle"
                          color="red"
                          onClick={() => window.confirm('Delete this backup?') && del.mutate(b.id)}
                        >
                          <IconTrash size={14} />
                        </Button>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )
        }
      </PageState>
    </Stack>
  )
}

function UsageQuotasSection() {
  const qc = useQueryClient()
  const usage = useQuery({ queryKey: ['admin-usage'], queryFn: api.adminUsage })
  const [editing, setEditing] = useState<ProjectUsageView | null>(null)

  return (
    <PageState query={usage}>
      {(u) => (
        <Stack>
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Projects / Repos
              </Text>
              <Text fw={700} size="lg">
                {u.totals.projects} / {u.totals.repos}
              </Text>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Active Runs
              </Text>
              <Text fw={700} size="lg">
                {u.totals.activeRuns}
              </Text>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Workspaces
              </Text>
              <Text fw={700} size="lg">
                {u.totals.workspaces}
              </Text>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Total Project Storage
              </Text>
              <Text fw={700} size="lg">
                {formatBytes(u.totals.totalStorageBytes)}
              </Text>
            </Card>
          </SimpleGrid>

          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Project</Table.Th>
                <Table.Th>Repos</Table.Th>
                <Table.Th>Active Runs</Table.Th>
                <Table.Th>Workspaces</Table.Th>
                <Table.Th>Storage</Table.Th>
                <Table.Th>Job Isolation Defaults</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {u.projects.map((p) => (
                <Table.Tr key={p.projectId}>
                  <Table.Td fw={600}>{p.projectSlug}</Table.Td>
                  <Table.Td>{formatLimit(p.reposCount, p.quota.maxRepos)}</Table.Td>
                  <Table.Td>{formatLimit(p.activeRunsCount, p.quota.maxConcurrentRuns)}</Table.Td>
                  <Table.Td>{formatLimit(p.workspacesCount, p.quota.maxWorkspaces)}</Table.Td>
                  <Table.Td>{formatLimit(p.totalStorageBytes, p.quota.maxStorageBytes, true)}</Table.Td>
                  <Table.Td>
                    {p.quota.defaultJobCpus || '—'} CPUs / {p.quota.defaultJobMemory || '—'}
                  </Table.Td>
                  <Table.Td>
                    <Button size="xs" variant="light" onClick={() => setEditing(p)}>
                      Set quota
                    </Button>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>

          <Modal
            opened={editing !== null}
            onClose={() => setEditing(null)}
            title={editing ? `Quotas & Isolation: ${editing.projectSlug}` : ''}
          >
            {editing && (
              <QuotaForm
                project={editing}
                onSaved={() => {
                  setEditing(null)
                  qc.invalidateQueries({ queryKey: ['admin-usage'] })
                }}
              />
            )}
          </Modal>
        </Stack>
      )}
    </PageState>
  )
}

function QuotaForm({ project, onSaved }: { project: ProjectUsageView; onSaved: () => void }) {
  const [maxRepos, setMaxRepos] = useState(project.quota.maxRepos)
  const [maxStorageMb, setMaxStorageMb] = useState(
    project.quota.maxStorageBytes > 0 ? Math.round(project.quota.maxStorageBytes / (1024 * 1024)) : 0,
  )
  const [maxConcurrentRuns, setMaxConcurrentRuns] = useState(project.quota.maxConcurrentRuns)
  const [maxWorkspaces, setMaxWorkspaces] = useState(project.quota.maxWorkspaces)
  const [defaultJobCpus, setDefaultJobCpus] = useState(project.quota.defaultJobCpus)
  const [defaultJobMemory, setDefaultJobMemory] = useState(project.quota.defaultJobMemory)

  const save = useMutation({
    mutationFn: () =>
      api.updateProjectQuota(project.projectSlug, {
        maxRepos,
        maxStorageBytes: maxStorageMb * 1024 * 1024,
        maxConcurrentRuns,
        maxWorkspaces,
        defaultJobCpus,
        defaultJobMemory,
      }),
    onSuccess: () => {
      notifications.show({ color: 'teal', message: 'Project quota updated' })
      onSaved()
    },
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <Stack>
        <Text size="xs" c="dimmed">
          Set any numeric limit to 0 to fall back to the organization default (or unlimited).
        </Text>
        <NumberInput label="Max repositories" min={0} value={maxRepos} onChange={(v) => setMaxRepos(Number(v) || 0)} />
        <NumberInput
          label="Max total storage (MiB)"
          min={0}
          value={maxStorageMb}
          onChange={(v) => setMaxStorageMb(Number(v) || 0)}
        />
        <NumberInput
          label="Max concurrent pipeline runs"
          min={0}
          value={maxConcurrentRuns}
          onChange={(v) => setMaxConcurrentRuns(Number(v) || 0)}
        />
        <NumberInput
          label="Max workspaces"
          min={0}
          value={maxWorkspaces}
          onChange={(v) => setMaxWorkspaces(Number(v) || 0)}
        />
        <TextInput
          label="Default job/workspace CPUs (e.g. 2)"
          value={defaultJobCpus}
          onChange={(e) => setDefaultJobCpus(e.currentTarget.value)}
        />
        <TextInput
          label="Default job/workspace memory (e.g. 2g)"
          value={defaultJobMemory}
          onChange={(e) => setDefaultJobMemory(e.currentTarget.value)}
        />
        <Group justify="flex-end">
          <Button type="submit" loading={save.isPending}>
            Save quota
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

function OrgRetentionSection() {
  const qc = useQueryClient()
  const retention = useQuery({ queryKey: ['org-retention'], queryFn: api.orgRetention })
  const sweep = useMutation({
    mutationFn: api.runRetention,
    onSuccess: (r) => {
      notifications.show({
        color: 'teal',
        message: `Sweep complete: ${r.deletedRuns} runs, ${r.deletedArtifacts} artifacts, ${r.deletedCaches} caches, ${r.deletedDeliveries} webhook deliveries, ${r.deletedBackups} backups removed.`,
      })
      qc.invalidateQueries({ queryKey: ['admin-usage'] })
      qc.invalidateQueries({ queryKey: ['admin-backups'] })
    },
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <PageState query={retention}>
      {(pol) => (
        <Stack>
          <RetentionForm
            initial={pol}
            showBackupKeep
            onSave={(vals) => api.updateOrgRetention(vals)}
            onSaved={() => {
              qc.invalidateQueries({ queryKey: ['org-retention'] })
              notifications.show({ color: 'teal', message: 'Organization retention policy saved' })
            }}
          />
          <Group>
            <Button variant="light" leftSection={<IconRefresh size={16} />} onClick={() => window.confirm('Run the retention sweep now? Data past its retention period is deleted for good.') && sweep.mutate()} loading={sweep.isPending}>
              Run retention sweep now
            </Button>
          </Group>
        </Stack>
      )}
    </PageState>
  )
}

function RetentionForm({
  initial,
  showBackupKeep,
  onSave,
  onSaved,
}: {
  initial: RetentionPolicy
  showBackupKeep?: boolean
  onSave: (vals: Omit<RetentionPolicy, 'projectId' | 'updatedAt'>) => Promise<RetentionPolicy>
  onSaved: () => void
}) {
  const [runs, setRuns] = useState(initial.pipelineRunDays)
  const [artifacts, setArtifacts] = useState(initial.artifactDays)
  const [caches, setCaches] = useState(initial.cacheDays)
  const [deliveries, setDeliveries] = useState(initial.webhookDeliveryDays)
  const [backups, setBackups] = useState(initial.backupKeepCount)

  const save = useMutation({
    mutationFn: () =>
      onSave({
        pipelineRunDays: runs,
        artifactDays: artifacts,
        cacheDays: caches,
        webhookDeliveryDays: deliveries,
        backupKeepCount: backups,
      }),
    onSuccess: onSaved,
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate()
  }

  return (
    <Card withBorder maw={620}>
      <form onSubmit={submit}>
        <Stack>
          <Text size="sm" c="dimmed">
            0 keeps data indefinitely. Audit logs remain immutable and verifiable regardless of retention settings.
          </Text>
          <NumberInput
            label="Delete finished pipeline runs older than (days)"
            min={0}
            value={runs}
            onChange={(v) => setRuns(Number(v) || 0)}
          />
          <NumberInput
            label="Expire build artifacts older than (days)"
            min={0}
            value={artifacts}
            onChange={(v) => setArtifacts(Number(v) || 0)}
          />
          <NumberInput
            label="Evict unused caches older than (days)"
            min={0}
            value={caches}
            onChange={(v) => setCaches(Number(v) || 0)}
          />
          <NumberInput
            label="Delete webhook deliveries older than (days)"
            min={0}
            value={deliveries}
            onChange={(v) => setDeliveries(Number(v) || 0)}
          />
          {showBackupKeep && (
            <NumberInput
              label="Full platform backups to retain (0 = keep all)"
              min={0}
              value={backups}
              onChange={(v) => setBackups(Number(v) || 0)}
            />
          )}
          <Group justify="flex-end">
            <Button type="submit" loading={save.isPending}>
              Save policy
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}

function DeploymentSection() {
  const deploy = useQuery({ queryKey: ['admin-deployment'], queryFn: api.adminDeployment })
  return (
    <PageState query={deploy}>
      {(d) => (
        <Tabs defaultValue="compose" variant="outline">
          <Tabs.List>
            <Tabs.Tab value="compose">Docker Compose</Tabs.Tab>
            <Tabs.Tab value="k8s">Kubernetes</Tabs.Tab>
            <Tabs.Tab value="systemd">Systemd (On-Prem)</Tabs.Tab>
            <Tabs.Tab value="private">Private Cloud Env</Tabs.Tab>
            <Tabs.Tab value="runner">Remote Runner</Tabs.Tab>
          </Tabs.List>
          <Tabs.Panel value="compose" pt="md">
            <CopyField value={d.dockerCompose} />
            <Code block mt="xs">
              {d.dockerCompose}
            </Code>
          </Tabs.Panel>
          <Tabs.Panel value="k8s" pt="md">
            <CopyField value={d.kubernetes} />
            <Code block mt="xs">
              {d.kubernetes}
            </Code>
          </Tabs.Panel>
          <Tabs.Panel value="systemd" pt="md">
            <CopyField value={d.systemd} />
            <Code block mt="xs">
              {d.systemd}
            </Code>
          </Tabs.Panel>
          <Tabs.Panel value="private" pt="md">
            <CopyField value={d.privateCloudEnv} />
            <Code block mt="xs">
              {d.privateCloudEnv}
            </Code>
          </Tabs.Panel>
          <Tabs.Panel value="runner" pt="md">
            <CopyField value={d.remoteRunner} />
            <Code block mt="xs">
              {d.remoteRunner}
            </Code>
          </Tabs.Panel>
        </Tabs>
      )}
    </PageState>
  )
}

export function ProjectOperationsPanel({
  projectSlug,
  canManage,
}: {
  projectSlug: string
  canManage: boolean
}) {
  const qc = useQueryClient()
  const usage = useQuery({
    queryKey: ['project-usage', projectSlug],
    queryFn: () => api.projectUsage(projectSlug),
  })

  return (
    <PageState query={usage}>
      {(u) => (
        <Stack>
          <SimpleGrid cols={{ base: 2, sm: 4 }}>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Repositories
              </Text>
              <Text fw={700} size="lg">
                {formatLimit(u.reposCount, u.quota.maxRepos)}
              </Text>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Active Runs
              </Text>
              <Text fw={700} size="lg">
                {formatLimit(u.activeRunsCount, u.quota.maxConcurrentRuns)}
              </Text>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Workspaces
              </Text>
              <Text fw={700} size="lg">
                {formatLimit(u.workspacesCount, u.quota.maxWorkspaces)}
              </Text>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Storage Used
              </Text>
              <Text fw={700} size="lg">
                {formatLimit(u.totalStorageBytes, u.quota.maxStorageBytes, true)}
              </Text>
            </Card>
          </SimpleGrid>

          <Card withBorder>
            <Title order={5} mb="xs">
              Storage Breakdown
            </Title>
            <Table>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Git</Table.Th>
                  <Table.Th>LFS</Table.Th>
                  <Table.Th>Registry</Table.Th>
                  <Table.Th>Artifacts &amp; Caches</Table.Th>
                  <Table.Th>Snapshots</Table.Th>
                  <Table.Th>Isolation Defaults</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                <Table.Tr>
                  <Table.Td>{formatBytes(u.gitBytes)}</Table.Td>
                  <Table.Td>{formatBytes(u.lfsBytes)}</Table.Td>
                  <Table.Td>{formatBytes(u.registryBytes)}</Table.Td>
                  <Table.Td>{formatBytes(u.buildFilesBytes)}</Table.Td>
                  <Table.Td>{formatBytes(u.snapshotBytes)}</Table.Td>
                  <Table.Td>
                    {u.quota.defaultJobCpus || '—'} CPUs / {u.quota.defaultJobMemory || '—'}
                  </Table.Td>
                </Table.Tr>
              </Table.Tbody>
            </Table>
          </Card>

          {canManage && (
            <>
              <Title order={5}>Data Retention Policy</Title>
              <RetentionForm
                initial={u.retention}
                onSave={(vals) => api.updateProjectRetention(projectSlug, vals)}
                onSaved={() => {
                  qc.invalidateQueries({ queryKey: ['project-usage', projectSlug] })
                  notifications.show({ color: 'teal', message: 'Project retention policy updated' })
                }}
              />
            </>
          )}
          <ImageCachePanel projectSlug={projectSlug} canManage={canManage} />
        </Stack>
      )}
    </PageState>
  )
}

export function RepoBackupsPanel({ repo }: { repo: Repo }) {
  const qc = useQueryClient()
  const backups = useQuery({
    queryKey: ['repo-backups', repo.project, repo.slug],
    queryFn: () => api.repoBackups(repo.project, repo.slug),
  })
  const [notes, setNotes] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['repo-backups', repo.project, repo.slug] })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => api.createRepoBackup(repo.project, repo.slug, notes),
    onSuccess: () => {
      setNotes('')
      refresh()
      notifications.show({ color: 'teal', message: 'Repository backup created' })
    },
    onError,
  })

  const restore = useMutation({
    mutationFn: (id: number) => api.restoreRepoBackup(repo.project, repo.slug, id),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['repo', repo.project, repo.slug] })
      qc.invalidateQueries({ queryKey: ['branches', repo.project, repo.slug] })
      notifications.show({
        color: 'teal',
        message: `Repository restored (${r.filesRestored} archive entries)`,
      })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => api.deleteRepoBackup(repo.project, repo.slug, id),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput
              flex={1}
              label="Notes (optional)"
              placeholder="Release milestone bundle"
              value={notes}
              onChange={(e) => setNotes(e.currentTarget.value)}
            />
            <Button type="submit" leftSection={<IconDatabaseExport size={16} />} loading={create.isPending}>
              Backup repository
            </Button>
          </Group>
        </form>
      </Card>
      <PageState query={backups}>
        {(list) =>
          list.length === 0 ? (
            <Alert color="gray">No backups for this repository yet.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Archive</Table.Th>
                  <Table.Th>Size</Table.Th>
                  <Table.Th>SHA-256</Table.Th>
                  <Table.Th>Notes</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((b) => (
                  <Table.Tr key={b.id}>
                    <Table.Td>
                      <Code>{b.filename}</Code>
                    </Table.Td>
                    <Table.Td>{formatBytes(b.sizeBytes)}</Table.Td>
                    <Table.Td>
                      <Code>{b.sha256.slice(0, 12)}…</Code>
                    </Table.Td>
                    <Table.Td>{b.notes || '—'}</Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button
                          size="xs"
                          variant="light"
                          component="a"
                          href={api.repoBackupDownloadUrl(repo.project, repo.slug, b.id)}
                          leftSection={<IconDownload size={14} />}
                        >
                          Download
                        </Button>
                        <Button
                          size="xs"
                          variant="light"
                          color="orange"
                          leftSection={<IconRestore size={14} />}
                          onClick={() => window.confirm('Restore this repository from the backup? Commits pushed since it was taken are lost.') && restore.mutate(b.id)}
                          loading={restore.isPending && restore.variables === b.id}
                        >
                          Restore
                        </Button>
                        <Button size="xs" variant="subtle" color="red" onClick={() => window.confirm('Delete this repository backup?') && del.mutate(b.id)}>
                          <IconTrash size={14} />
                        </Button>
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )
        }
      </PageState>
    </Stack>
  )
}
