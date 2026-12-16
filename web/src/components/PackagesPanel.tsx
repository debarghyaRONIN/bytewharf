import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  PasswordInput,
  SegmentedControl,
  Select,
  Stack,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconBox,
  IconCheck,
  IconDownload,
  IconPlugConnected,
  IconPlus,
  IconRefresh,
  IconTrash,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import {
  api,
  type ContainerRegistryIntegration,
  type HelmLintResult,
  type PackageFormat,
  type PackageSummary,
} from '../api'
import { formatBytes } from '../pages/Images'
import { timeAgo } from '../pages/RepoPage'
import { PageState } from './PageState'

const FORMAT_LABELS: { label: string; value: 'all' | PackageFormat }[] = [
  { label: 'All', value: 'all' },
  { label: 'Helm', value: 'helm' },
  { label: 'npm', value: 'npm' },
  { label: 'PyPI', value: 'pypi' },
  { label: 'Maven', value: 'maven' },
  { label: 'NuGet', value: 'nuget' },
  { label: 'Go', value: 'go' },
  { label: 'Generic', value: 'generic' },
]

const SAMPLE_CHART_YAML = `apiVersion: v2
name: web-service
version: 0.1.0
appVersion: "1.0.0"
description: Example Bytewharf service chart
maintainers:
  - name: platform
`

const SAMPLE_VALUES_YAML = `replicaCount: 2
image:
  repository: ghcr.io/example/web
  tag: latest
`

const SAMPLE_TEMPLATE = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
`

export function ProjectPackagesPanel({
  projectSlug,
  canPush,
}: {
  projectSlug: string
  canPush: boolean
}) {
  const qc = useQueryClient()
  const [format, setFormat] = useState<'all' | PackageFormat>('all')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [helmModalOpen, setHelmModalOpen] = useState(false)

  const packages = useQuery({
    queryKey: ['packages', projectSlug, format],
    queryFn: () => api.packages(projectSlug, format === 'all' ? undefined : format),
  })
  const detail = useQuery({
    queryKey: ['package-detail', projectSlug, selectedId],
    queryFn: () => api.packageDetail(projectSlug, selectedId!),
    enabled: selectedId !== null,
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['packages', projectSlug] })
    if (selectedId !== null) {
      qc.invalidateQueries({ queryKey: ['package-detail', projectSlug, selectedId] })
    }
  }

  const removePkg = useMutation({
    mutationFn: (id: number) => api.deletePackage(projectSlug, id),
    onSuccess: (_d, id) => {
      if (selectedId === id) setSelectedId(null)
      refresh()
      notifications.show({ color: 'teal', message: 'Package deleted' })
    },
  })

  const removeVer = useMutation({
    mutationFn: ({ id, ver }: { id: number; ver: string }) =>
      api.deletePackageVersion(projectSlug, id, ver),
    onSuccess: refresh,
  })

  const base = window.location.origin
  const pkgRoot = `${base}/pkg/${projectSlug}`

  return (
    <Stack gap="md">
      <Group justify="space-between" align="center" wrap="wrap">
        <div>
          <Title order={4}>Package &amp; Helm Registries</Title>
          <Text size="sm" c="dimmed">
            Native endpoints for Helm, npm, PyPI, Maven, NuGet v3, Go modules, and generic artifacts.
          </Text>
        </div>
        {canPush && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setHelmModalOpen(true)}>
            Lint / Package Helm Chart
          </Button>
        )}
      </Group>

      <SegmentedControl
        size="xs"
        data={FORMAT_LABELS}
        value={format}
        onChange={(v) => setFormat(v as 'all' | PackageFormat)}
      />

      <Card withBorder p="sm">
        <Text size="xs" fw={600} mb={4}>
          Registry Endpoints
        </Text>
        <Code block>
          {[
            `Helm repo:  ${pkgRoot}/helm   (index: ${pkgRoot}/helm/index.yaml)`,
            `npm:        ${pkgRoot}/npm/`,
            `PyPI index: ${pkgRoot}/pypi/simple/   (upload: ${pkgRoot}/pypi/)`,
            `Maven:      ${pkgRoot}/maven/`,
            `NuGet v3:   ${pkgRoot}/nuget/v3/index.json`,
            `GOPROXY:    ${pkgRoot}/go`,
            `Generic:    ${pkgRoot}/generic/<name>/<version>/<file>`,
          ].join('\n')}
        </Code>
      </Card>

      <PageState query={packages}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="lg">
              <Text size="sm" c="dimmed">
                No packages published for this filter yet.
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Package</Table.Th>
                    <Table.Th>Format</Table.Th>
                    <Table.Th>Latest</Table.Th>
                    <Table.Th>Versions</Table.Th>
                    <Table.Th>Updated</Table.Th>
                    <Table.Th />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((p: PackageSummary) => (
                    <Table.Tr key={p.id}>
                      <Table.Td>
                        <Button
                          variant="subtle"
                          size="xs"
                          px={4}
                          leftSection={<IconBox size={14} />}
                          onClick={() => setSelectedId(p.id)}
                        >
                          {p.name}
                        </Button>
                        {p.description && (
                          <Text size="xs" c="dimmed" pl={6}>
                            {p.description}
                          </Text>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Badge size="sm" variant="light">
                          {p.format}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Code>{p.latestVersion ?? '—'}</Code>
                      </Table.Td>
                      <Table.Td>{p.versionsCount}</Table.Td>
                      <Table.Td>{timeAgo(p.updatedAt)}</Table.Td>
                      <Table.Td align="right">
                        {canPush && (
                          <ActionIcon
                            color="red"
                            variant="subtle"
                            aria-label="Delete package"
                            onClick={() => window.confirm('Delete this package and all its versions?') && removePkg.mutate(p.id)}
                          >
                            <IconTrash size={15} />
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

      {selectedId !== null && detail.data && (
        <Card withBorder>
          <Group justify="space-between" mb="sm">
            <Group gap="xs">
              <Title order={5}>{detail.data.name}</Title>
              <Badge size="sm">{detail.data.format}</Badge>
            </Group>
            <Button size="xs" variant="subtle" onClick={() => setSelectedId(null)}>
              Close
            </Button>
          </Group>
          <Stack gap="sm">
            {detail.data.versions.map((v) => (
              <Card key={v.id} withBorder p="sm">
                <Group justify="space-between" mb="xs">
                  <Group gap="xs">
                    <Badge variant="outline">{v.version}</Badge>
                    <Text size="xs" c="dimmed">
                      published {timeAgo(v.createdAt)}
                    </Text>
                  </Group>
                  {canPush && (
                    <ActionIcon
                      size="sm"
                      color="red"
                      variant="subtle"
                      aria-label="Delete version"
                      onClick={() => window.confirm('Delete this package version?') && removeVer.mutate({ id: detail.data!.id, ver: v.version })}
                    >
                      <IconTrash size={14} />
                    </ActionIcon>
                  )}
                </Group>
                <Table verticalSpacing={4}>
                  <Table.Tbody>
                    {v.files.map((f) => (
                      <Table.Tr key={f.id}>
                        <Table.Td>
                          <Code>{f.filename}</Code>
                        </Table.Td>
                        <Table.Td>{formatBytes(f.sizeBytes)}</Table.Td>
                        <Table.Td>
                          <Tooltip label={f.sha256}>
                            <Code>{f.sha256.slice(0, 12)}...</Code>
                          </Tooltip>
                        </Table.Td>
                        <Table.Td align="right">
                          <ActionIcon
                            component="a"
                            href={`/api/v1/projects/${encodeURIComponent(projectSlug)}/packages/${detail.data!.id}/versions/${v.id}/files/${encodeURIComponent(f.filename)}`}
                            variant="subtle"
                            size="sm"
                            aria-label="Download file"
                          >
                            <IconDownload size={14} />
                          </ActionIcon>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Card>
            ))}
          </Stack>
        </Card>
      )}

      <HelmChartModal
        open={helmModalOpen}
        onClose={() => setHelmModalOpen(false)}
        projectSlug={projectSlug}
        onPublished={() => {
          setHelmModalOpen(false)
          refresh()
        }}
      />
    </Stack>
  )
}

function HelmChartModal({
  open,
  onClose,
  projectSlug,
  onPublished,
}: {
  open: boolean
  onClose: () => void
  projectSlug: string
  onPublished: () => void
}) {
  const [chartYaml, setChartYaml] = useState(SAMPLE_CHART_YAML)
  const [valuesYaml, setValuesYaml] = useState(SAMPLE_VALUES_YAML)
  const [templateBody, setTemplateBody] = useState(SAMPLE_TEMPLATE)
  const [lintResult, setLintResult] = useState<HelmLintResult | null>(null)

  const lint = useMutation({
    mutationFn: () =>
      api.helmLint(projectSlug, {
        chartYaml,
        valuesYaml,
        templates: [{ path: 'deployment.yaml', content: templateBody }],
      }),
    onSuccess: (r) => setLintResult(r),
  })

  const pack = useMutation({
    mutationFn: () =>
      api.helmPackage(projectSlug, {
        chartYaml,
        valuesYaml,
        templates: [{ path: 'deployment.yaml', content: templateBody }],
        publish: true,
        checkDependencies: true,
      }),
    onSuccess: (r) => {
      notifications.show({
        color: 'teal',
        message: `Published Helm chart ${r.filename} (${r.sizeBytes} bytes)`,
      })
      onPublished()
    },
  })

  return (
    <Modal opened={open} onClose={onClose} title="Lint & Publish Helm Chart" size="lg">
      <Stack>
        {pack.error && <Alert color="red">{pack.error.message}</Alert>}
        <Textarea
          label="Chart.yaml"
          minRows={5}
          autosize
          styles={{ input: { fontFamily: 'monospace' } }}
          value={chartYaml}
          onChange={(e) => setChartYaml(e.currentTarget.value)}
        />
        <Textarea
          label="values.yaml"
          minRows={3}
          autosize
          styles={{ input: { fontFamily: 'monospace' } }}
          value={valuesYaml}
          onChange={(e) => setValuesYaml(e.currentTarget.value)}
        />
        <Textarea
          label="templates/deployment.yaml"
          minRows={4}
          autosize
          styles={{ input: { fontFamily: 'monospace' } }}
          value={templateBody}
          onChange={(e) => setTemplateBody(e.currentTarget.value)}
        />
        {lintResult && (
          <Alert color={lintResult.valid ? 'teal' : 'red'}>
            <Text size="sm" fw={600}>
              {lintResult.valid
                ? `Valid Helm chart (${lintResult.chartName} ${lintResult.version})`
                : 'Lint errors found'}
            </Text>
            {lintResult.errors.map((e, i) => (
              <Text key={i} size="xs">
                Error: {e}
              </Text>
            ))}
            {lintResult.warnings.map((w, i) => (
              <Text key={i} size="xs" c="dimmed">
                Warning: {w}
              </Text>
            ))}
          </Alert>
        )}
        <Group justify="flex-end">
          <Button variant="light" loading={lint.isPending} onClick={() => lint.mutate()}>
            Lint Chart
          </Button>
          <Button
            leftSection={<IconCheck size={14} />}
            loading={pack.isPending}
            onClick={() => pack.mutate()}
          >
            Package &amp; Publish
          </Button>
        </Group>
      </Stack>
    </Modal>
  )
}

export function ContainerRegistriesPanel({
  projectSlug,
  canManage,
}: {
  projectSlug?: string
  canManage: boolean
}) {
  const qc = useQueryClient()
  const key = ['container-registries', projectSlug ?? 'org']
  const listQuery = useQuery({
    queryKey: key,
    queryFn: () =>
      projectSlug ? api.projectContainerRegistries(projectSlug) : api.adminContainerRegistries(),
  })
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [provider, setProvider] = useState<string>('ghcr')
  const [url, setUrl] = useState('https://ghcr.io')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')

  const refresh = () => qc.invalidateQueries({ queryKey: key })

  const create = useMutation({
    mutationFn: () => {
      const body = { name, provider, url, username, password }
      return projectSlug
        ? api.createProjectContainerRegistry(projectSlug, body)
        : api.adminCreateContainerRegistry(body)
    },
    onSuccess: () => {
      setName('')
      setUsername('')
      setPassword('')
      setAdding(false)
      refresh()
      notifications.show({ color: 'teal', message: 'External container registry saved' })
    },
  })

  const check = useMutation({
    mutationFn: (id: number) =>
      projectSlug
        ? api.testProjectContainerRegistry(projectSlug, id)
        : api.adminTestContainerRegistry(id),
    onSuccess: refresh,
  })

  const remove = useMutation({
    mutationFn: (id: number) =>
      projectSlug
        ? api.deleteProjectContainerRegistry(projectSlug, id)
        : api.adminDeleteContainerRegistry(id),
    onSuccess: refresh,
  })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    create.mutate()
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <div>
          <Title order={4}>External Container Registry Integrations</Title>
          <Text size="sm" c="dimmed">
            Connect Docker Hub, GHCR, AWS ECR, Azure ACR, GCP Artifact Registry, or custom OCI registries.
          </Text>
        </div>
        {canManage && (
          <Button
            size="xs"
            leftSection={<IconPlugConnected size={14} />}
            onClick={() => setAdding((v) => !v)}
          >
            {adding ? 'Cancel' : 'Add registry'}
          </Button>
        )}
      </Group>

      {adding && (
        <Card withBorder>
          <form onSubmit={submit}>
            <Stack>
              {create.error && <Alert color="red">{create.error.message}</Alert>}
              <Group grow>
                <TextInput
                  label="Name"
                  placeholder="Production GHCR"
                  value={name}
                  onChange={(e) => setName(e.currentTarget.value)}
                  required
                />
                <Select
                  label="Provider"
                  value={provider}
                  allowDeselect={false}
                  data={[
                    { value: 'dockerhub', label: 'Docker Hub' },
                    { value: 'ghcr', label: 'GitHub Container Registry (GHCR)' },
                    { value: 'ecr', label: 'Amazon ECR' },
                    { value: 'acr', label: 'Azure Container Registry' },
                    { value: 'gar', label: 'Google Artifact Registry' },
                    { value: 'custom', label: 'Custom OCI v2' },
                  ]}
                  onChange={(v) => v && setProvider(v)}
                />
              </Group>
              <TextInput
                label="Registry URL"
                value={url}
                onChange={(e) => setUrl(e.currentTarget.value)}
                required
              />
              <Group grow>
                <TextInput
                  label="Username"
                  value={username}
                  onChange={(e) => setUsername(e.currentTarget.value)}
                />
                <PasswordInput
                  label="Token / Password"
                  value={password}
                  onChange={(e) => setPassword(e.currentTarget.value)}
                />
              </Group>
              <Group justify="flex-end">
                <Button type="submit" loading={create.isPending}>
                  Save integration
                </Button>
              </Group>
            </Stack>
          </form>
        </Card>
      )}

      <PageState query={listQuery}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="md">
              <Text size="sm" c="dimmed">
                No external container registries configured.
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="xs" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Provider</Table.Th>
                    <Table.Th>URL</Table.Th>
                    <Table.Th>Health</Table.Th>
                    <Table.Th />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((r: ContainerRegistryIntegration) => (
                    <Table.Tr key={r.id}>
                      <Table.Td>
                        <Group gap="xs">
                          <Text size="sm" fw={600}>
                            {r.name}
                          </Text>
                          {r.projectId === null && projectSlug && (
                            <Badge size="xs" variant="light">
                              Org
                            </Badge>
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="outline">
                          {r.provider}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Code>{r.url}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Tooltip label={r.statusMessage || 'Not tested yet'}>
                          <Badge
                            size="sm"
                            color={
                              r.status === 'healthy'
                                ? 'teal'
                                : r.status === 'unreachable'
                                  ? 'red'
                                  : 'gray'
                            }
                          >
                            {r.status}
                          </Badge>
                        </Tooltip>
                      </Table.Td>
                      <Table.Td align="right">
                        <Group gap={4} justify="flex-end">
                          {canManage && (
                            <ActionIcon
                              size="sm"
                              variant="subtle"
                              loading={check.isPending}
                              aria-label="Test registry connection"
                              onClick={() => check.mutate(r.id)}
                            >
                              <IconRefresh size={14} />
                            </ActionIcon>
                          )}
                          {canManage && (!projectSlug || r.projectId !== null) && (
                            <ActionIcon
                              size="sm"
                              color="red"
                              variant="subtle"
                              aria-label="Delete registry integration"
                              onClick={() => window.confirm('Remove this registry integration?') && remove.mutate(r.id)}
                            >
                              <IconTrash size={14} />
                            </ActionIcon>
                          )}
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
  )
}
