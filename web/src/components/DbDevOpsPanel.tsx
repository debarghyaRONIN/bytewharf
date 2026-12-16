import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  MultiSelect,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconCheck,
  IconDatabase,
  IconFlask,
  IconHistory,
  IconPlayerPlay,
  IconPlus,
  IconRefresh,
  IconTrash,
  IconX,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import {
  api,
  type DbDeployment,
  type DbEnvironment,
  type DbPipeline,
  type DbSchemaVersion,
} from '../api'
import { timeAgo } from '../pages/RepoPage'
import { PageState } from './PageState'

type DbSection = 'environments' | 'versions' | 'pipelines' | 'deployments' | 'audit'

export function DbDevOpsPanel({
  projectSlug,
  canPush,
  canApprove,
}: {
  projectSlug: string
  canPush: boolean
  canApprove: boolean
}) {
  const [section, setSection] = useState<DbSection>('environments')
  return (
    <Stack gap="md">
      <SegmentedControl
        size="xs"
        value={section}
        onChange={(v) => setSection(v as DbSection)}
        data={[
          { label: 'DB Environments', value: 'environments' },
          { label: 'Schema Versions & Migrations', value: 'versions' },
          { label: 'Release Pipelines', value: 'pipelines' },
          { label: 'Change History', value: 'deployments' },
          { label: 'Audit Log', value: 'audit' },
        ]}
      />
      {section === 'environments' && <EnvsSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'versions' && <VersionsSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'pipelines' && <PipelinesSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'deployments' && (
        <DeploymentsSection projectSlug={projectSlug} canApprove={canApprove} />
      )}
      {section === 'audit' && <DbAuditSection projectSlug={projectSlug} />}
    </Stack>
  )
}

function EnvsSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const envs = useQuery({ queryKey: ['db-envs', projectSlug], queryFn: () => api.dbEnvironments(projectSlug) })
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [dialect, setDialect] = useState('sqlite')
  const [requiresApproval, setRequiresApproval] = useState(false)
  const [inspectId, setInspectId] = useState<number | null>(null)
  const schema = useQuery({
    queryKey: ['db-schema', projectSlug, inspectId],
    queryFn: () => api.dbSchema(projectSlug, inspectId!),
    enabled: inspectId !== null,
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['db-envs', projectSlug] })
    if (inspectId !== null) qc.invalidateQueries({ queryKey: ['db-schema', projectSlug, inspectId] })
  }

  const create = useMutation({
    mutationFn: () =>
      api.createDbEnvironment(projectSlug, {
        name,
        dialect,
        requiresApproval,
        autoRollback: true,
      }),
    onSuccess: () => {
      setName('')
      setCreating(false)
      refresh()
    },
  })

  const drift = useMutation({
    mutationFn: (id: number) => api.checkDbDrift(projectSlug, id),
    onSuccess: (r) => {
      refresh()
      notifications.show({
        color: r.drifted ? 'orange' : 'teal',
        message: r.drifted ? `Detected ${r.diffs.length} schema drift issue(s)` : 'Schema matches snapshot',
      })
    },
  })

  const rollback = useMutation({
    mutationFn: (id: number) => api.rollbackDbEnv(projectSlug, id),
    onSuccess: refresh,
  })

  const remove = useMutation({
    mutationFn: (id: number) => api.deleteDbEnvironment(projectSlug, id),
    onSuccess: refresh,
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <div>
          <Title order={4}>Database Environments</Title>
          <Text size="sm" c="dimmed">
            Managed SQLite / Postgres / MySQL schema targets with drift detection and rollback.
          </Text>
        </div>
        {canPush && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setCreating((v) => !v)}>
            {creating ? 'Cancel' : 'New DB Environment'}
          </Button>
        )}
      </Group>

      {creating && (
        <Card withBorder>
          <Group grow align="flex-end">
            <TextInput label="Name" placeholder="prod-postgres" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <Select label="Dialect" value={dialect} data={['sqlite', 'postgres', 'mysql', 'sqlserver']} onChange={(v) => v && setDialect(v)} />
            <Switch label="Require approval" checked={requiresApproval} onChange={(e) => setRequiresApproval(e.currentTarget.checked)} />
            <Button loading={create.isPending} onClick={() => create.mutate()}>
              Create
            </Button>
          </Group>
        </Card>
      )}

      <PageState query={envs}>
        {(list) => (
          <SimpleGrid cols={{ base: 1, md: 2 }}>
            {list.map((e: DbEnvironment) => (
              <Card key={e.id} withBorder>
                <Group justify="space-between" mb="xs">
                  <Group gap="xs">
                    <IconDatabase size={16} />
                    <Text fw={600}>{e.name}</Text>
                    <Badge size="xs">{e.dialect}</Badge>
                    <Badge size="xs" color={e.status === 'drifted' ? 'orange' : 'teal'}>
                      {e.status}
                    </Badge>
                  </Group>
                  <Code>{e.currentVersion || 'uninitialized'}</Code>
                </Group>
                <Group gap={6}>
                  <Button size="compact-xs" variant="light" onClick={() => setInspectId(e.id)}>
                    Inspect Schema
                  </Button>
                  <Button size="compact-xs" variant="light" color="orange" leftSection={<IconRefresh size={12} />} onClick={() => drift.mutate(e.id)}>
                    Check Drift
                  </Button>
                  {canPush && e.currentVersion && (
                    <Button size="compact-xs" variant="outline" leftSection={<IconHistory size={12} />} onClick={() => rollback.mutate(e.id)}>
                      Rollback
                    </Button>
                  )}
                  {canPush && (
                    <ActionIcon size="sm" color="red" variant="subtle" onClick={() => remove.mutate(e.id)}>
                      <IconTrash size={14} />
                    </ActionIcon>
                  )}
                </Group>
              </Card>
            ))}
          </SimpleGrid>
        )}
      </PageState>

      {inspectId !== null && schema.data && (
        <Card withBorder>
          <Group justify="space-between" mb="xs">
            <Title order={5}>Live Schema Snapshot</Title>
            <Button size="xs" variant="subtle" onClick={() => setInspectId(null)}>
              Close
            </Button>
          </Group>
          {Object.keys(schema.data.tables).length === 0 ? (
            <Text size="sm" c="dimmed">
              No tables yet.
            </Text>
          ) : (
            Object.entries(schema.data.tables).map(([tname, cols]) => (
              <div key={tname} style={{ marginBottom: 8 }}>
                <Code>{tname}</Code>
                <Text size="xs" c="dimmed">
                  {cols.map((c) => `${c.name}: ${c.colType}${c.pk ? ' PK' : ''}`).join(', ')}
                </Text>
              </div>
            ))
          )}
        </Card>
      )}
    </Stack>
  )
}

function VersionsSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const versions = useQuery({ queryKey: ['db-versions', projectSlug], queryFn: () => api.dbVersions(projectSlug) })
  const envs = useQuery({ queryKey: ['db-envs', projectSlug], queryFn: () => api.dbEnvironments(projectSlug) })
  const [creating, setCreating] = useState(false)
  const [version, setVersion] = useState('v1.0.0')
  const [name, setName] = useState('create_orders_table')
  const [upSql, setUpSql] = useState('CREATE TABLE orders (id INTEGER PRIMARY KEY, total REAL NOT NULL);')
  const [downSql, setDownSql] = useState('DROP TABLE orders;')
  const [testSql, setTestSql] = useState("SELECT COUNT(*) = 0 FROM sqlite_master WHERE type='table' AND name='orders' IS NULL;")
  const [targetEnvId, setTargetEnvId] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () =>
      api.createDbVersion(projectSlug, {
        version,
        name,
        upSql,
        downSql,
        testSql,
        allowDestructive: false,
      }),
    onSuccess: () => {
      setCreating(false)
      qc.invalidateQueries({ queryKey: ['db-versions', projectSlug] })
    },
  })

  const testMig = useMutation({
    mutationFn: (vid: number) => api.testDbVersion(projectSlug, vid),
    onSuccess: (r) => {
      notifications.show({
        color: r.passed ? 'teal' : 'red',
        message: r.passed ? 'Sandbox migration & rollback test passed!' : r.error,
      })
    },
  })

  const deploy = useMutation({
    mutationFn: (vid: number) =>
      api.deployDbMigration(projectSlug, { dbEnvId: Number(targetEnvId), schemaVersionId: vid }),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ['db-envs', projectSlug] })
      qc.invalidateQueries({ queryKey: ['db-deployments', projectSlug] })
      notifications.show({
        color: d.status === 'succeeded' ? 'teal' : 'yellow',
        message: `Deployment #${d.id}: ${d.status}`,
      })
    },
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <Title order={4}>Versioned Schema Migrations</Title>
        <Group gap="xs">
          <Select
            size="xs"
            placeholder="Deploy target env"
            value={targetEnvId}
            data={(envs.data ?? []).map((e) => ({ value: String(e.id), label: e.name }))}
            onChange={setTargetEnvId}
          />
          {canPush && (
            <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setCreating((v) => !v)}>
              {creating ? 'Cancel' : 'Add Migration'}
            </Button>
          )}
        </Group>
      </Group>

      {creating && (
        <Card withBorder>
          <Stack>
            {create.error && <Alert color="red">{create.error.message}</Alert>}
            <Group grow>
              <TextInput label="Version" value={version} onChange={(e) => setVersion(e.currentTarget.value)} />
              <TextInput label="Migration Name" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            </Group>
            <Textarea label="Up SQL" minRows={3} autosize styles={{ input: { fontFamily: 'monospace' } }} value={upSql} onChange={(e) => setUpSql(e.currentTarget.value)} />
            <Textarea label="Down SQL (Rollback)" minRows={2} autosize styles={{ input: { fontFamily: 'monospace' } }} value={downSql} onChange={(e) => setDownSql(e.currentTarget.value)} />
            <Textarea label="Test SQL Assertion" minRows={2} autosize styles={{ input: { fontFamily: 'monospace' } }} value={testSql} onChange={(e) => setTestSql(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button loading={create.isPending} onClick={() => create.mutate()}>
                Save Schema Version
              </Button>
            </Group>
          </Stack>
        </Card>
      )}

      <PageState query={versions}>
        {(list) => (
          <Card withBorder p={0}>
            <Table verticalSpacing="xs" horizontalSpacing="md">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Version</Table.Th>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Validation</Table.Th>
                  <Table.Th>Checksum</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((v: DbSchemaVersion) => (
                  <Table.Tr key={v.id}>
                    <Table.Td>
                      <Code>{v.version}</Code>
                    </Table.Td>
                    <Table.Td>{v.name}</Table.Td>
                    <Table.Td>
                      <Badge size="xs" color={v.validationStatus === 'valid' ? 'teal' : v.validationStatus === 'warnings' ? 'yellow' : 'red'}>
                        {v.validationStatus}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Code>{v.checksumSha256.slice(0, 12)}</Code>
                    </Table.Td>
                    <Table.Td align="right">
                      <Group gap={6} justify="flex-end">
                        <Button size="compact-xs" variant="light" leftSection={<IconFlask size={12} />} onClick={() => testMig.mutate(v.id)}>
                          Test Sandbox
                        </Button>
                        {canPush && targetEnvId && (
                          <Button size="compact-xs" color="teal" leftSection={<IconPlayerPlay size={12} />} onClick={() => deploy.mutate(v.id)}>
                            Deploy
                          </Button>
                        )}
                      </Group>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
        )}
      </PageState>
    </Stack>
  )
}

function PipelinesSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const pipes = useQuery({ queryKey: ['db-pipelines', projectSlug], queryFn: () => api.dbPipelines(projectSlug) })
  const envs = useQuery({ queryKey: ['db-envs', projectSlug], queryFn: () => api.dbEnvironments(projectSlug) })
  const vers = useQuery({ queryKey: ['db-versions', projectSlug], queryFn: () => api.dbVersions(projectSlug) })
  const [name, setName] = useState('dev-to-prod')
  const [stages, setStages] = useState<string[]>([])
  const [verId, setVerId] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () =>
      api.createDbPipeline(projectSlug, {
        name,
        stages: stages.map(Number),
        requireTests: true,
        stopOnDrift: true,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['db-pipelines', projectSlug] }),
  })

  const run = useMutation({
    mutationFn: (pid: number) => api.orchestrateDbRelease(projectSlug, pid, Number(verId)),
    onSuccess: (deps) => {
      qc.invalidateQueries({ queryKey: ['db-deployments', projectSlug] })
      qc.invalidateQueries({ queryKey: ['db-envs', projectSlug] })
      notifications.show({ color: 'teal', message: `Orchestrated ${deps.length} stage(s)` })
    },
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Card withBorder>
          <Group grow align="flex-end">
            <TextInput label="Pipeline Name" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <MultiSelect
              label="Ordered DB Stage Environments"
              value={stages}
              data={(envs.data ?? []).map((e) => ({ value: String(e.id), label: e.name }))}
              onChange={setStages}
            />
            <Button loading={create.isPending} onClick={() => create.mutate()}>
              Create Pipeline
            </Button>
          </Group>
        </Card>
      )}
      <Group>
        <Select
          size="xs"
          placeholder="Select version to orchestrate"
          value={verId}
          data={(vers.data ?? []).map((v) => ({ value: String(v.id), label: `${v.version} (${v.name})` }))}
          onChange={setVerId}
        />
      </Group>
      <PageState query={pipes}>
        {(list) => (
          <Stack gap="xs">
            {list.map((p: DbPipeline) => (
              <Card key={p.id} withBorder>
                <Group justify="space-between">
                  <div>
                    <Text fw={600}>{p.name}</Text>
                    <Text size="xs" c="dimmed">
                      {p.stages.length} stage(s) · Require tests: {p.requireTests ? 'yes' : 'no'}
                    </Text>
                  </div>
                  {canPush && verId && (
                    <Button size="xs" leftSection={<IconPlayerPlay size={14} />} onClick={() => run.mutate(p.id)}>
                      Orchestrate Release
                    </Button>
                  )}
                </Group>
              </Card>
            ))}
          </Stack>
        )}
      </PageState>
    </Stack>
  )
}

function DeploymentsSection({ projectSlug, canApprove }: { projectSlug: string; canApprove: boolean }) {
  const qc = useQueryClient()
  const deps = useQuery({ queryKey: ['db-deployments', projectSlug], queryFn: () => api.dbDeployments(projectSlug) })
  const approve = useMutation({
    mutationFn: (id: number) => api.approveDbDeployment(projectSlug, id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['db-deployments', projectSlug] }),
  })
  const reject = useMutation({
    mutationFn: (id: number) => api.rejectDbDeployment(projectSlug, id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['db-deployments', projectSlug] }),
  })

  return (
    <PageState query={deps}>
      {(list) => (
        <Card withBorder p={0}>
          <Table verticalSpacing="xs" horizontalSpacing="md">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>ID</Table.Th>
                <Table.Th>Version</Table.Th>
                <Table.Th>Direction</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Time</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((d: DbDeployment) => (
                <Table.Tr key={d.id}>
                  <Table.Td>
                    <Code>#{d.id}</Code>
                  </Table.Td>
                  <Table.Td>{d.version}</Table.Td>
                  <Table.Td>{d.direction}</Table.Td>
                  <Table.Td>
                    <Badge size="xs" color={d.status === 'succeeded' || d.status === 'rolled_back' ? 'teal' : d.status === 'pending_approval' ? 'yellow' : 'red'}>
                      {d.status}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{timeAgo(d.startedAt)}</Table.Td>
                  <Table.Td align="right">
                    {canApprove && d.status === 'pending_approval' && (
                      <Group gap={4} justify="flex-end">
                        <ActionIcon size="sm" color="teal" onClick={() => approve.mutate(d.id)}>
                          <IconCheck size={14} />
                        </ActionIcon>
                        <ActionIcon size="sm" color="red" onClick={() => reject.mutate(d.id)}>
                          <IconX size={14} />
                        </ActionIcon>
                      </Group>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </PageState>
  )
}

function DbAuditSection({ projectSlug }: { projectSlug: string }) {
  const audit = useQuery({ queryKey: ['db-audit', projectSlug], queryFn: () => api.dbAudit(projectSlug) })
  return (
    <PageState query={audit}>
      {(list) => (
        <Card withBorder p={0}>
          <Table verticalSpacing="xs" horizontalSpacing="md">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Actor</Table.Th>
                <Table.Th>Action</Table.Th>
                <Table.Th>Version</Table.Th>
                <Table.Th>Time</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((ev) => (
                <Table.Tr key={ev.id}>
                  <Table.Td>{ev.actorUsername}</Table.Td>
                  <Table.Td>
                    <Badge size="xs" variant="light">
                      {ev.action}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Code>{ev.targetVersion || '—'}</Code>
                  </Table.Td>
                  <Table.Td>{timeAgo(ev.createdAt)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </PageState>
  )
}
