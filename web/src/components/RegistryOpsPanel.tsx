import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  NumberInput,
  PasswordInput,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconPlayerPlay, IconRefresh, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import {
  api,
  type ArtifactFormatFilter,
  type PackageFormat,
  type RetentionSweepResult,
} from '../api'
import { formatBytes } from '../pages/Images'
import { timeAgo } from '../pages/RepoPage'
import { PageState } from './PageState'

const PACKAGE_FORMATS: { label: string; value: PackageFormat }[] = [
  { label: 'Generic', value: 'generic' },
  { label: 'Maven', value: 'maven' },
  { label: 'Helm', value: 'helm' },
  { label: 'npm', value: 'npm' },
  { label: 'PyPI', value: 'pypi' },
  { label: 'NuGet', value: 'nuget' },
  { label: 'Go', value: 'go' },
]

const ALL_FORMATS: { label: string; value: ArtifactFormatFilter }[] = [
  { label: 'All formats', value: 'all' },
  { label: 'Container images', value: 'oci' },
  ...PACKAGE_FORMATS,
]

type Section = 'retention' | 'proxies' | 'replication' | 'promotion' | 'metadata' | 'audit'

/** Lifecycle of a project's artifacts: what is kept, where it comes from, where it goes. */
export function RegistryOpsPanel({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const [section, setSection] = useState<Section>('retention')
  return (
    <Stack>
      <SegmentedControl
        value={section}
        onChange={(v) => setSection(v as Section)}
        data={[
          { label: 'Retention', value: 'retention' },
          { label: 'Upstream proxies', value: 'proxies' },
          { label: 'Replication', value: 'replication' },
          { label: 'Promotion', value: 'promotion' },
          { label: 'Labels', value: 'metadata' },
          { label: 'Audit trail', value: 'audit' },
        ]}
      />
      {section === 'retention' && <Retention project={projectSlug} canPush={canPush} />}
      {section === 'proxies' && <Proxies project={projectSlug} canPush={canPush} />}
      {section === 'replication' && <Replication project={projectSlug} canPush={canPush} />}
      {section === 'promotion' && <Promotion project={projectSlug} canPush={canPush} />}
      {section === 'metadata' && <Metadata project={projectSlug} canPush={canPush} />}
      {section === 'audit' && <Audit project={projectSlug} />}
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Retention

function Retention({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const policies = useQuery({ queryKey: ['retention-policies', project], queryFn: () => api.retentionPolicies(project) })
  const [name, setName] = useState('')
  const [format, setFormat] = useState<ArtifactFormatFilter>('all')
  const [pattern, setPattern] = useState('*')
  const [keepLast, setKeepLast] = useState<number>(10)
  const [maxAge, setMaxAge] = useState<number>(0)
  const [protect, setProtect] = useState('')
  const [result, setResult] = useState<RetentionSweepResult | null>(null)

  const create = useMutation({
    mutationFn: () =>
      api.createRetentionPolicy(project, {
        name,
        format,
        namePattern: pattern,
        keepLast,
        maxAgeDays: maxAge,
        protectRegex: protect,
      }),
    onSuccess: () => {
      setName('')
      qc.invalidateQueries({ queryKey: ['retention-policies', project] })
    },
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteRetentionPolicy(project, id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['retention-policies', project] }),
  })
  const run = useMutation({
    mutationFn: (dryRun: boolean) => api.runRetentionPolicies(project, dryRun),
    onSuccess: (r) => {
      setResult(r)
      qc.invalidateQueries({ queryKey: ['retention-policies', project] })
      qc.invalidateQueries({ queryKey: ['packages', project] })
      if (!r.dryRun) {
        notifications.show({ color: 'teal', message: `Deleted ${r.deletedCount} artifacts, freed ${formatBytes(r.freedBytes)}` })
      }
    },
  })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    create.mutate()
  }

  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Policies delete old versions and image tags: beyond the newest few, or older than a number of days. Versions matching
        the protect pattern are always kept. Policies run every hour; preview first to see what would go.
      </Text>
      <PageState query={policies} empty="No retention policies yet.">
        {(list) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Applies to</Table.Th>
                <Table.Th>Keeps</Table.Th>
                <Table.Th>Protected</Table.Th>
                <Table.Th>Last run</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((p) => (
                <Table.Tr key={p.id}>
                  <Table.Td fw={600}>{p.name}</Table.Td>
                  <Table.Td>
                    <Badge variant="light">{p.format}</Badge> <Code>{p.namePattern}</Code>
                  </Table.Td>
                  <Table.Td>
                    {p.keepLast > 0 ? `newest ${p.keepLast}` : 'any number'}
                    {p.maxAgeDays > 0 ? `, up to ${p.maxAgeDays} days old` : ''}
                  </Table.Td>
                  <Table.Td>{p.protectRegex ? <Code>{p.protectRegex}</Code> : '—'}</Table.Td>
                  <Table.Td>
                    {p.lastRunAt ? `${timeAgo(p.lastRunAt)}, ${p.lastDeletedCount} deleted` : 'never'}
                  </Table.Td>
                  <Table.Td>
                    {canPush && (
                      <ActionIcon
                        variant="subtle"
                        color="red"
                        aria-label={`Delete ${p.name}`}
                        loading={remove.isPending && remove.variables === p.id}
                        onClick={() => window.confirm(`Delete the policy ${p.name}?`) && remove.mutate(p.id)}
                      >
                        <IconTrash size={16} />
                      </ActionIcon>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
      <Group>
        <Button variant="light" leftSection={<IconPlayerPlay size={16} />} loading={run.isPending && run.variables === true} onClick={() => run.mutate(true)}>
          Preview
        </Button>
        {canPush && (
          <Button
            color="red"
            variant="light"
            loading={run.isPending && run.variables === false}
            onClick={() => window.confirm('Delete every artifact the policies select? This cannot be undone.') && run.mutate(false)}
          >
            Apply now
          </Button>
        )}
      </Group>
      {result && (
        <Alert color={result.dryRun ? 'blue' : 'teal'} title={result.dryRun ? 'Preview' : 'Applied'}>
          <Text size="sm">
            {result.policiesEvaluated} policies, {result.deletedCount} artifacts {result.dryRun ? 'would be' : 'were'} deleted (
            {formatBytes(result.freedBytes)}).
          </Text>
          {result.candidates.length > 0 && (
            <Table mt="xs">
              <Table.Tbody>
                {result.candidates.slice(0, 50).map((c, i) => (
                  <Table.Tr key={i}>
                    <Table.Td>{c.policyName}</Table.Td>
                    <Table.Td>
                      <Badge variant="light">{c.format}</Badge>
                    </Table.Td>
                    <Table.Td>
                      {c.artifactName} <Code>{c.versionOrTag}</Code>
                    </Table.Td>
                    <Table.Td>{formatBytes(c.sizeBytes)}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </Alert>
      )}
      {canPush && (
        <Card withBorder component="form" onSubmit={submit}>
          <Stack>
            <Title order={5}>New policy</Title>
            <Group grow>
              <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
              <Select label="Format" data={ALL_FORMATS} value={format} onChange={(v) => v && setFormat(v as ArtifactFormatFilter)} allowDeselect={false} />
              <TextInput label="Artifact names" description="* matches anything, e.g. nightly-*" value={pattern} onChange={(e) => setPattern(e.currentTarget.value)} />
            </Group>
            <Group grow>
              <NumberInput label="Keep the newest" description="0 keeps any number" min={0} value={keepLast} onChange={(v) => setKeepLast(Number(v) || 0)} />
              <NumberInput label="Delete after (days)" description="0 never expires" min={0} value={maxAge} onChange={(v) => setMaxAge(Number(v) || 0)} />
              <TextInput label="Always keep versions matching" description="A regular expression, e.g. ^v\d+\.\d+\.\d+$" value={protect} onChange={(e) => setProtect(e.currentTarget.value)} />
            </Group>
            {create.error && <Alert color="red">{create.error.message}</Alert>}
            <Group justify="flex-end">
              <Button type="submit" loading={create.isPending}>
                Add policy
              </Button>
            </Group>
          </Stack>
        </Card>
      )}
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Upstream proxies

function Proxies({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const proxies = useQuery({ queryKey: ['upstream-proxies', project], queryFn: () => api.upstreamProxies(project) })
  const [name, setName] = useState('')
  const [format, setFormat] = useState<PackageFormat>('maven')
  const [url, setUrl] = useState('')
  const [priority, setPriority] = useState<number>(100)
  const [ttl, setTtl] = useState<number>(3600)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['upstream-proxies', project] })

  const create = useMutation({
    mutationFn: () =>
      api.createUpstreamProxy(project, { name, format, upstreamUrl: url, priority, cacheTtlSeconds: ttl, username, password }),
    onSuccess: () => {
      setName('')
      setUrl('')
      setPassword('')
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: (id: number) => api.deleteUpstreamProxy(project, id), onSuccess: refresh })
  const purge = useMutation({
    mutationFn: (id: number) => api.purgeUpstreamProxy(project, id),
    onSuccess: (r) => {
      notifications.show({ color: 'teal', message: `Removed ${r.deletedVersions} cached versions` })
      refresh()
      qc.invalidateQueries({ queryKey: ['packages', project] })
    },
  })

  return (
    <Stack>
      <Text size="sm" c="dimmed">
        When a package file is not in this project, Bytewharf fetches it from the upstreams for its format, in priority order,
        and keeps a copy. Names you publish here are never fetched from upstreams.
      </Text>
      <PageState query={proxies} empty="No upstream proxies yet.">
        {(list) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Upstream</Table.Th>
                <Table.Th>Cache</Table.Th>
                <Table.Th>Hits / fetches</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((p) => (
                <Table.Tr key={p.id}>
                  <Table.Td>
                    <Text fw={600}>{p.name}</Text>
                    <Badge variant="light" size="sm">
                      {p.format}
                    </Badge>{' '}
                    {p.hasCredentials && (
                      <Badge variant="outline" size="sm">
                        signed in as {p.username || 'token'}
                      </Badge>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Code>{p.upstreamUrl}</Code>
                    <Text size="xs" c="dimmed">
                      priority {p.priority}
                    </Text>
                  </Table.Td>
                  <Table.Td>{p.cacheTtlSeconds > 0 ? `${p.cacheTtlSeconds}s` : 'forever'}</Table.Td>
                  <Table.Td>
                    {p.cacheHits} / {p.upstreamFetches}
                    {p.lastFetchAt && (
                      <Text size="xs" c="dimmed">
                        fetched {timeAgo(p.lastFetchAt)}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    {canPush && (
                      <Group gap={4} justify="flex-end">
                        <Button
                          size="xs"
                          variant="subtle"
                          leftSection={<IconRefresh size={14} />}
                          loading={purge.isPending && purge.variables === p.id}
                          onClick={() => window.confirm(`Remove every copy cached from ${p.name}?`) && purge.mutate(p.id)}
                        >
                          Purge cache
                        </Button>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label={`Delete ${p.name}`}
                          loading={remove.isPending && remove.variables === p.id}
                          onClick={() => window.confirm(`Delete the upstream proxy ${p.name}?`) && remove.mutate(p.id)}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Group>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
      {canPush && (
        <Card
          withBorder
          component="form"
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Stack>
            <Title order={5}>New upstream proxy</Title>
            <Group grow>
              <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
              <Select label="Format" data={PACKAGE_FORMATS} value={format} onChange={(v) => v && setFormat(v as PackageFormat)} allowDeselect={false} />
              <TextInput
                label="Upstream URL"
                placeholder="https://repo.maven.apache.org/maven2"
                value={url}
                onChange={(e) => setUrl(e.currentTarget.value)}
                required
              />
            </Group>
            <Group grow>
              <NumberInput label="Priority" description="Lower is tried first" value={priority} onChange={(v) => setPriority(Number(v) || 0)} />
              <NumberInput label="Refresh after (seconds)" description="0 keeps copies forever" min={0} value={ttl} onChange={(v) => setTtl(Number(v) || 0)} />
              <TextInput label="Username" description="For private upstreams" value={username} onChange={(e) => setUsername(e.currentTarget.value)} />
              <PasswordInput label="Password or token" value={password} onChange={(e) => setPassword(e.currentTarget.value)} />
            </Group>
            {create.error && <Alert color="red">{create.error.message}</Alert>}
            <Group justify="flex-end">
              <Button type="submit" loading={create.isPending}>
                Add upstream
              </Button>
            </Group>
          </Stack>
        </Card>
      )}
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Replication

function Replication({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const rules = useQuery({ queryKey: ['replication-rules', project], queryFn: () => api.replicationRules(project) })
  const runs = useQuery({ queryKey: ['replication-runs', project], queryFn: () => api.replicationRuns(project) })
  const [name, setName] = useState('')
  const [region, setRegion] = useState('')
  const [formatFilter, setFormatFilter] = useState('all')
  const [pattern, setPattern] = useState('*')
  const [targetUrl, setTargetUrl] = useState('')
  const [targetProject, setTargetProject] = useState('')
  const [token, setToken] = useState('')
  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['replication-rules', project] })
    qc.invalidateQueries({ queryKey: ['replication-runs', project] })
  }
  const create = useMutation({
    mutationFn: () =>
      api.createReplicationRule(project, {
        name,
        region,
        formatFilter,
        namePattern: pattern,
        targetUrl,
        targetProject,
        password: token,
      }),
    onSuccess: () => {
      setName('')
      setToken('')
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: (id: number) => api.deleteReplicationRule(project, id), onSuccess: refresh })
  const report = (r: { succeeded: number; failed: number }) =>
    notifications.show({
      color: r.failed > 0 ? 'orange' : 'teal',
      message: `${r.succeeded} files replicated, ${r.failed} failed`,
    })
  const runOne = useMutation({
    mutationFn: (id: number) => api.runReplicationRule(project, id),
    onSuccess: (r) => {
      report(r)
      refresh()
    },
  })
  const syncAll = useMutation({
    mutationFn: () => api.syncReplications(project),
    onSuccess: (r) => {
      report(r)
      refresh()
    },
  })

  return (
    <Stack>
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          Copies package files to a project on another Bytewharf server, for example one per region.
        </Text>
        {canPush && (
          <Button variant="light" leftSection={<IconRefresh size={16} />} loading={syncAll.isPending} onClick={() => syncAll.mutate()}>
            Sync all regions
          </Button>
        )}
      </Group>
      <PageState query={rules} empty="No replication rules yet.">
        {(list) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Rule</Table.Th>
                <Table.Th>Target</Table.Th>
                <Table.Th>Last sync</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((r) => (
                <Table.Tr key={r.id}>
                  <Table.Td>
                    <Text fw={600}>{r.name}</Text>
                    <Badge variant="light" size="sm">
                      {r.region}
                    </Badge>{' '}
                    <Text span size="xs" c="dimmed">
                      {r.formatFilter} · {r.namePattern}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Code>{r.targetUrl}</Code> → <Code>{r.targetProject}</Code>
                  </Table.Td>
                  <Table.Td>
                    <Badge color={r.lastStatus === 'succeeded' ? 'teal' : r.lastStatus === 'idle' ? 'gray' : r.lastStatus === 'partial' ? 'orange' : 'red'}>
                      {r.lastStatus}
                    </Badge>
                    <Text size="xs" c="dimmed">
                      {r.lastSyncedAt ? `${timeAgo(r.lastSyncedAt)}: ${r.lastMessage}` : 'never'}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {canPush && (
                      <Group gap={4} justify="flex-end">
                        <Button size="xs" variant="subtle" loading={runOne.isPending && runOne.variables === r.id} onClick={() => runOne.mutate(r.id)}>
                          Sync
                        </Button>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label={`Delete ${r.name}`}
                          loading={remove.isPending && remove.variables === r.id}
                          onClick={() => window.confirm(`Delete the replication rule ${r.name}?`) && remove.mutate(r.id)}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Group>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
      {(runs.data?.length ?? 0) > 0 && (
        <Card withBorder>
          <Title order={5} mb="xs">
            Recent transfers
          </Title>
          <Table>
            <Table.Tbody>
              {runs.data!.slice(0, 20).map((r) => (
                <Table.Tr key={r.id}>
                  <Table.Td>
                    <Badge color={r.status === 'succeeded' ? 'teal' : 'red'} variant="light">
                      {r.status}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{r.region}</Table.Td>
                  <Table.Td>
                    {r.artifactName} <Code>{r.versionOrTag}</Code>
                  </Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {r.detail}
                    </Text>
                  </Table.Td>
                  <Table.Td>{timeAgo(r.createdAt)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
      {canPush && (
        <Card
          withBorder
          component="form"
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Stack>
            <Title order={5}>New replication rule</Title>
            <Group grow>
              <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
              <TextInput label="Region" placeholder="eu-west-1" value={region} onChange={(e) => setRegion(e.currentTarget.value)} required />
              <Select
                label="Formats"
                data={[{ label: 'All', value: 'all' }, ...PACKAGE_FORMATS]}
                value={formatFilter}
                onChange={(v) => v && setFormatFilter(v)}
                allowDeselect={false}
              />
              <TextInput label="Package names" value={pattern} onChange={(e) => setPattern(e.currentTarget.value)} />
            </Group>
            <Group grow>
              <TextInput label="Target server" placeholder="https://eu.bytewharf.example.com" value={targetUrl} onChange={(e) => setTargetUrl(e.currentTarget.value)} required />
              <TextInput label="Target project" value={targetProject} onChange={(e) => setTargetProject(e.currentTarget.value)} required />
              <PasswordInput label="API token there" description="Needs registry push access" value={token} onChange={(e) => setToken(e.currentTarget.value)} />
            </Group>
            {create.error && <Alert color="red">{create.error.message}</Alert>}
            <Group justify="flex-end">
              <Button type="submit" loading={create.isPending}>
                Add rule
              </Button>
            </Group>
          </Stack>
        </Card>
      )}
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Promotion

function Promotion({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const promotions = useQuery({ queryKey: ['promotions', project], queryFn: () => api.artifactPromotions(project) })
  const packages = useQuery({ queryKey: ['packages', project, 'all'], queryFn: () => api.packages(project) })
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.projects })
  const [kind, setKind] = useState<'package' | 'image'>('package')
  const [packageId, setPackageId] = useState<string | null>(null)
  const [imageName, setImageName] = useState('')
  const [version, setVersion] = useState('')
  const [toStage, setToStage] = useState('staging')
  const [retag, setRetag] = useState('')
  const [target, setTarget] = useState<string | null>(null)
  const [notes, setNotes] = useState('')
  const detail = useQuery({
    queryKey: ['package', project, packageId],
    queryFn: () => api.packageDetail(project, Number(packageId)),
    enabled: kind === 'package' && packageId !== null,
  })
  const promote = useMutation({
    mutationFn: () =>
      api.promoteArtifact(project, {
        artifactKind: kind,
        packageId: kind === 'package' ? Number(packageId) : undefined,
        artifactName: kind === 'image' ? imageName : undefined,
        versionOrTag: version,
        toStage,
        retagTo: kind === 'image' ? retag : undefined,
        targetProjectSlug: target ?? undefined,
        notes,
      }),
    onSuccess: (p) => {
      notifications.show({ color: 'teal', message: `${p.artifactName} ${p.versionOrTag} promoted to ${p.toStage}` })
      setNotes('')
      qc.invalidateQueries({ queryKey: ['promotions', project] })
      qc.invalidateQueries({ queryKey: ['registry-audit', project] })
    },
  })

  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Moves a version from one stage to the next (development → staging → production), optionally copying it into another
        project. Promoting an image tags the same digest with the stage name, or a tag you choose.
      </Text>
      {canPush && (
        <Card
          withBorder
          component="form"
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            promote.mutate()
          }}
        >
          <Stack>
            <SegmentedControl
              value={kind}
              onChange={(v) => setKind(v as 'package' | 'image')}
              data={[
                { label: 'Package', value: 'package' },
                { label: 'Container image', value: 'image' },
              ]}
            />
            <Group grow>
              {kind === 'package' ? (
                <>
                  <Select
                    label="Package"
                    data={(packages.data ?? []).map((p) => ({ value: String(p.id), label: `${p.name} (${p.format})` }))}
                    value={packageId}
                    onChange={(v) => {
                      setPackageId(v)
                      setVersion('')
                    }}
                    searchable
                    required
                  />
                  <Select
                    label="Version"
                    data={(detail.data?.versions ?? []).map((v) => v.version)}
                    value={version || null}
                    onChange={(v) => setVersion(v ?? '')}
                    searchable
                    required
                  />
                </>
              ) : (
                <>
                  <TextInput label="Image" placeholder="api" value={imageName} onChange={(e) => setImageName(e.currentTarget.value)} required />
                  <TextInput label="Tag" placeholder="1.4.0" value={version} onChange={(e) => setVersion(e.currentTarget.value)} required />
                  <TextInput label="New tag" description="Defaults to the stage name" value={retag} onChange={(e) => setRetag(e.currentTarget.value)} />
                </>
              )}
            </Group>
            <Group grow>
              <Select
                label="To stage"
                data={['development', 'staging', 'production']}
                value={toStage}
                onChange={(v) => v && setToStage(v)}
                allowDeselect={false}
              />
              <Select
                label="Copy into project"
                description="Optional; needs push access there"
                data={(projects.data ?? []).filter((p) => p.slug !== project).map((p) => p.slug)}
                value={target}
                onChange={setTarget}
                clearable
              />
            </Group>
            <Textarea label="Notes" autosize minRows={1} value={notes} onChange={(e) => setNotes(e.currentTarget.value)} />
            {promote.error && <Alert color="red">{promote.error.message}</Alert>}
            <Group justify="flex-end">
              <Button type="submit" loading={promote.isPending}>
                Promote
              </Button>
            </Group>
          </Stack>
        </Card>
      )}
      <PageState query={promotions} empty="Nothing promoted yet.">
        {(list) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Artifact</Table.Th>
                <Table.Th>Stages</Table.Th>
                <Table.Th>Notes</Table.Th>
                <Table.Th>When</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((p) => (
                <Table.Tr key={p.id}>
                  <Table.Td>
                    {p.artifactName} <Code>{p.versionOrTag}</Code>
                    {p.retaggedTo && (
                      <Text size="xs" c="dimmed">
                        tagged {p.retaggedTo}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="light" color="gray">
                      {p.fromStage}
                    </Badge>{' '}
                    →{' '}
                    <Badge variant="light" color="teal">
                      {p.toStage}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{p.notes}</Table.Td>
                  <Table.Td>{timeAgo(p.createdAt)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Labels and annotations

/** `key=value` lines to an object, skipping blank and malformed lines. */
function parsePairs(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const i = line.indexOf('=')
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim()
  }
  return out
}

function Metadata({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const [filter, setFilter] = useState('')
  const entries = useQuery({
    queryKey: ['artifact-metadata', project, filter],
    queryFn: () => api.artifactMetadata(project, filter || undefined),
  })
  const [kind, setKind] = useState<'package' | 'image'>('package')
  const [name, setName] = useState('')
  const [version, setVersion] = useState('')
  const [labels, setLabels] = useState('')
  const [annotations, setAnnotations] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['artifact-metadata', project] })
  const save = useMutation({
    mutationFn: () =>
      api.saveArtifactMetadata(project, {
        artifactKind: kind,
        artifactName: name,
        versionOrTag: version,
        labels: parsePairs(labels),
        annotations: parsePairs(annotations),
      }),
    onSuccess: refresh,
  })
  const remove = useMutation({ mutationFn: (id: number) => api.deleteArtifactMetadata(project, id), onSuccess: refresh })

  return (
    <Stack>
      <TextInput placeholder="Filter by artifact name" value={filter} onChange={(e) => setFilter(e.currentTarget.value)} w={320} />
      <PageState query={entries} empty="No labels yet.">
        {(list) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Artifact</Table.Th>
                <Table.Th>Labels</Table.Th>
                <Table.Th>Annotations</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((m) => (
                <Table.Tr key={m.id}>
                  <Table.Td>
                    <Badge variant="outline" size="sm">
                      {m.artifactKind}
                    </Badge>{' '}
                    {m.artifactName} <Code>{m.versionOrTag}</Code>
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4}>
                      {Object.entries(m.labels).map(([k, v]) => (
                        <Badge key={k} variant="light">
                          {k}={v}
                        </Badge>
                      ))}
                    </Group>
                  </Table.Td>
                  <Table.Td>
                    {Object.entries(m.annotations).map(([k, v]) => (
                      <Text key={k} size="xs">
                        <b>{k}</b>: {v}
                      </Text>
                    ))}
                  </Table.Td>
                  <Table.Td>
                    {canPush && (
                      <ActionIcon
                        variant="subtle"
                        color="red"
                        aria-label="Remove labels"
                        loading={remove.isPending && remove.variables === m.id}
                        onClick={() => window.confirm('Remove these labels and annotations?') && remove.mutate(m.id)}
                      >
                        <IconTrash size={16} />
                      </ActionIcon>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
      {canPush && (
        <Card
          withBorder
          component="form"
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            save.mutate()
          }}
        >
          <Stack>
            <Title order={5}>Label an artifact</Title>
            <Group grow>
              <Select
                label="Kind"
                data={[
                  { label: 'Package', value: 'package' },
                  { label: 'Container image', value: 'image' },
                ]}
                value={kind}
                onChange={(v) => v && setKind(v as 'package' | 'image')}
                allowDeselect={false}
              />
              <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
              <TextInput label="Version or tag" value={version} onChange={(e) => setVersion(e.currentTarget.value)} required />
            </Group>
            <Group grow align="flex-start">
              <Textarea label="Labels" description="One key=value per line" autosize minRows={2} value={labels} onChange={(e) => setLabels(e.currentTarget.value)} />
              <Textarea
                label="Annotations"
                description="One key=value per line"
                autosize
                minRows={2}
                value={annotations}
                onChange={(e) => setAnnotations(e.currentTarget.value)}
              />
            </Group>
            {save.error && <Alert color="red">{save.error.message}</Alert>}
            <Group justify="flex-end">
              <Button type="submit" loading={save.isPending}>
                Save
              </Button>
            </Group>
          </Stack>
        </Card>
      )}
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Audit trail

const ACTIONS = ['cached', 'deleted', 'promoted', 'replicated', 'replica_received', 'purged', 'metadata_updated']

function Audit({ project }: { project: string }) {
  const [format, setFormat] = useState<string | null>(null)
  const [action, setAction] = useState<string | null>(null)
  const events = useQuery({
    queryKey: ['registry-audit', project, format, action],
    queryFn: () => api.artifactAudit(project, { format: format ?? undefined, action: action ?? undefined }),
  })
  return (
    <Stack>
      <Group>
        <Select
          placeholder="Any format"
          data={[{ label: 'Container images', value: 'oci' }, ...PACKAGE_FORMATS]}
          value={format}
          onChange={setFormat}
          clearable
        />
        <Select placeholder="Any action" data={ACTIONS} value={action} onChange={setAction} clearable />
      </Group>
      <PageState query={events} empty="No artifact events match.">
        {(list) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>When</Table.Th>
                <Table.Th>Who</Table.Th>
                <Table.Th>Action</Table.Th>
                <Table.Th>Artifact</Table.Th>
                <Table.Th>Details</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((e) => (
                <Table.Tr key={e.id}>
                  <Table.Td>{timeAgo(e.createdAt)}</Table.Td>
                  <Table.Td>{e.actorUsername}</Table.Td>
                  <Table.Td>
                    <Badge variant="light">{e.action.replace('_', ' ')}</Badge>
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="outline" size="sm">
                      {e.format}
                    </Badge>{' '}
                    {e.artifactName} {e.versionOrTag && <Code>{e.versionOrTag}</Code>}
                    {e.region && (
                      <Text size="xs" c="dimmed">
                        {e.region}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Code block style={{ maxWidth: 360, whiteSpace: 'pre-wrap' }}>
                      {JSON.stringify(e.details)}
                    </Code>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
    </Stack>
  )
}
