import {
  Alert,
  Badge,
  Button,
  Code,
  Group,
  Modal,
  MultiSelect,
  PasswordInput,
  Select,
  Stack,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconBox,
  IconCheck,
  IconFileCode,
  IconGitBranch,
  IconPlayerPlay,
  IconPlugConnected,
  IconPlus,
  IconRestore,
  IconRocket,
  IconServer,
  IconTrash,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api, type DeploymentTarget, type HelmReleaseDetail, type TargetKind } from '../api'
import { CrdManagementSection, GitopsAppsSection } from './GitopsPanel'
import { PageState } from './PageState'

const targetStatusColor: Record<string, string> = {
  healthy: 'teal',
  unreachable: 'red',
  unknown: 'gray',
}

export function ProjectTargetsPanel({
  projectSlug,
  canManage,
  canDeploy,
}: {
  projectSlug: string
  canManage: boolean
  canDeploy: boolean
}) {
  return (
    <Tabs defaultValue="targets" keepMounted={false}>
      <Tabs.List>
        <Tabs.Tab value="targets" leftSection={<IconServer size={16} />}>
          Clusters &amp; Targets
        </Tabs.Tab>
        <Tabs.Tab value="helm" leftSection={<IconBox size={16} />}>
          Helm Releases
        </Tabs.Tab>
        <Tabs.Tab value="manifests" leftSection={<IconFileCode size={16} />}>
          Kubernetes Manifests
        </Tabs.Tab>
        <Tabs.Tab value="gitops" leftSection={<IconGitBranch size={16} />}>
          GitOps Apps
        </Tabs.Tab>
        <Tabs.Tab value="crds" leftSection={<IconBox size={16} />}>
          CRDs &amp; Custom Resources
        </Tabs.Tab>
      </Tabs.List>
      <Tabs.Panel value="targets" pt="md">
        <DeploymentTargetsPanel projectSlug={projectSlug} canManage={canManage} canDeploy={canDeploy} />
      </Tabs.Panel>
      <Tabs.Panel value="helm" pt="md">
        <HelmReleasesSection projectSlug={projectSlug} canDeploy={canDeploy} />
      </Tabs.Panel>
      <Tabs.Panel value="manifests" pt="md">
        <KubeManifestsSection projectSlug={projectSlug} canManage={canManage} canDeploy={canDeploy} />
      </Tabs.Panel>
      <Tabs.Panel value="gitops" pt="md">
        <GitopsAppsSection projectSlug={projectSlug} canManage={canManage} canDeploy={canDeploy} />
      </Tabs.Panel>
      <Tabs.Panel value="crds" pt="md">
        <CrdManagementSection projectSlug={projectSlug} canManage={canManage} canDeploy={canDeploy} />
      </Tabs.Panel>
    </Tabs>
  )
}

export function DeploymentTargetsPanel({
  projectSlug,
  canManage,
  canDeploy,
}: {
  projectSlug?: string
  canManage: boolean
  canDeploy?: boolean
}) {
  const qc = useQueryClient()
  const key = projectSlug ? ['targets', projectSlug] : ['org-targets']
  const list = useQuery({
    queryKey: key,
    queryFn: () => (projectSlug ? api.projectTargets(projectSlug) : api.orgTargets()),
  })

  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [kind, setKind] = useState<TargetKind>('kubernetes')
  const [endpoint, setEndpoint] = useState('')
  const [namespace, setNamespace] = useState('default')
  const [sshHost, setSshHost] = useState('')
  const [sshUser, setSshUser] = useState('deploy')
  const [deployCmd, setDeployCmd] = useState('echo deployed {{release}}')
  const [provider, setProvider] = useState('aws_ecs')
  const [region, setRegion] = useState('us-east-1')
  const [secret, setSecret] = useState('')
  const [labels, setLabels] = useState('')
  const [multiOpen, setMultiOpen] = useState(false)
  const [multiIds, setMultiIds] = useState<string[]>([])
  const [multiRef, setMultiRef] = useState('main')

  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => {
      const config =
        kind === 'kubernetes'
          ? { apiUrl: endpoint, namespace }
          : kind === 'docker'
            ? { apiUrl: endpoint, image: namespace || 'alpine:3' }
            : kind === 'ssh'
              ? { host: sshHost, port: 22, username: sshUser, deployCommand: deployCmd }
              : { endpoint, provider, region, serviceName: namespace || 'app' }
      const creds = secret
        ? kind === 'ssh'
          ? { password: secret }
          : { token: secret }
        : undefined
      const payload = {
        name,
        kind,
        description: '',
        config,
        labels: labels.split(',').map((s) => s.trim()).filter(Boolean),
        credentials: creds,
      }
      return projectSlug ? api.createProjectTarget(projectSlug, payload) : api.createOrgTarget(payload)
    },
    onSuccess: () => {
      setAdding(false)
      setName('')
      setSecret('')
      refresh()
      notifications.show({ color: 'teal', message: 'Deployment target created' })
    },
    onError,
  })

  const test = useMutation({
    mutationFn: (id: number) =>
      projectSlug ? api.testProjectTarget(projectSlug, id) : api.testOrgTarget(id),
    onSuccess: (t) => {
      refresh()
      notifications.show({
        color: t.status === 'healthy' ? 'teal' : 'red',
        message: `${t.name}: ${t.statusMessage}`,
      })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) =>
      projectSlug ? api.deleteProjectTarget(projectSlug, id) : api.deleteOrgTarget(id),
    onSuccess: refresh,
    onError,
  })

  const multiDeploy = useMutation({
    mutationFn: () =>
      api.multiTargetDeploy(projectSlug!, {
        targetIds: multiIds.map(Number),
        releaseRef: multiRef,
      }),
    onSuccess: (r) => {
      setMultiOpen(false)
      refresh()
      notifications.show({
        color: r.allOk ? 'teal' : 'orange',
        message: `Multi-cluster deploy: ${r.results.filter((x) => x.ok).length}/${r.results.length} succeeded`,
      })
    },
    onError,
  })

  return (
    <Stack>
      <Group justify="flex-end">
        {projectSlug && canDeploy && (list.data ?? []).length > 0 && (
          <Button variant="light" leftSection={<IconRocket size={16} />} onClick={() => setMultiOpen(true)}>
            Multi-cluster deploy
          </Button>
        )}
        {canManage && (
          <Button leftSection={<IconPlus size={16} />} onClick={() => setAdding(true)}>
            Add target
          </Button>
        )}
      </Group>

      <Modal opened={adding} onClose={() => setAdding(false)} title="Add deployment target">
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Stack>
            <TextInput label="Name" placeholder="prod-eks-us-east" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <Select
              label="Target type"
              data={[
                { value: 'kubernetes', label: 'Kubernetes Cluster' },
                { value: 'docker', label: 'Docker Engine' },
                { value: 'ssh', label: 'SSH Host' },
                { value: 'cloud', label: 'Cloud Target (ECS / Cloud Run / Webhook)' },
              ]}
              value={kind}
              onChange={(v) => v && setKind(v as TargetKind)}
            />
            {kind === 'ssh' ? (
              <>
                <TextInput label="SSH host" value={sshHost} onChange={(e) => setSshHost(e.currentTarget.value)} required />
                <TextInput label="SSH username" value={sshUser} onChange={(e) => setSshUser(e.currentTarget.value)} required />
                <TextInput label="Deploy command" value={deployCmd} onChange={(e) => setDeployCmd(e.currentTarget.value)} />
                <PasswordInput label="SSH password / token" value={secret} onChange={(e) => setSecret(e.currentTarget.value)} />
              </>
            ) : (
              <>
                <TextInput
                  label={kind === 'cloud' ? 'Cloud endpoint URL' : 'API URL'}
                  placeholder="https://k8s.example.com"
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.currentTarget.value)}
                  required
                />
                <TextInput
                  label={kind === 'kubernetes' ? 'Default namespace' : kind === 'docker' ? 'Default image' : 'Service name'}
                  value={namespace}
                  onChange={(e) => setNamespace(e.currentTarget.value)}
                />
                {kind === 'cloud' && (
                  <Group grow>
                    <TextInput label="Provider" value={provider} onChange={(e) => setProvider(e.currentTarget.value)} />
                    <TextInput label="Region" value={region} onChange={(e) => setRegion(e.currentTarget.value)} />
                  </Group>
                )}
                <PasswordInput label="Bearer token / API key" value={secret} onChange={(e) => setSecret(e.currentTarget.value)} />
              </>
            )}
            <TextInput label="Labels (comma separated)" placeholder="us-east, production" value={labels} onChange={(e) => setLabels(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button type="submit" loading={create.isPending}>
                Create target
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      {projectSlug && (
        <Modal opened={multiOpen} onClose={() => setMultiOpen(false)} title="Multi-cluster / multi-target deploy">
          <Stack>
            <MultiSelect
              label="Targets"
              data={(list.data ?? []).map((t) => ({ value: String(t.id), label: `${t.name} (${t.kind})` }))}
              value={multiIds}
              onChange={setMultiIds}
            />
            <TextInput label="Release ref / tag" value={multiRef} onChange={(e) => setMultiRef(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button disabled={multiIds.length === 0} loading={multiDeploy.isPending} onClick={() => multiDeploy.mutate()}>
                Deploy to selected targets
              </Button>
            </Group>
          </Stack>
        </Modal>
      )}

      <PageState query={list}>
        {(rows) =>
          rows.length === 0 ? (
            <Alert color="gray">No deployment targets registered yet.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Kind</Table.Th>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th>Details</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((t: DeploymentTarget) => (
                  <Table.Tr key={t.id}>
                    <Table.Td fw={600}>{t.name}</Table.Td>
                    <Table.Td>
                      <Badge variant="outline">{t.kind}</Badge>
                    </Table.Td>
                    <Table.Td>{t.projectId === null ? 'Organization' : 'Project'}</Table.Td>
                    <Table.Td>
                      <Badge color={targetStatusColor[t.status] ?? 'gray'}>{t.status}</Badge>
                    </Table.Td>
                    <Table.Td>{t.statusMessage || '—'}</Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconPlugConnected size={14} />}
                          onClick={() => test.mutate(t.id)}
                          loading={test.isPending}
                        >
                          Test
                        </Button>
                        {canManage && (!projectSlug || t.projectId !== null) && (
                          <Button size="xs" color="red" variant="subtle" onClick={() => window.confirm('Delete this deployment target?') && del.mutate(t.id)}>
                            <IconTrash size={14} />
                          </Button>
                        )}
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

function HelmReleasesSection({ projectSlug, canDeploy }: { projectSlug: string; canDeploy: boolean }) {
  const qc = useQueryClient()
  const targets = useQuery({ queryKey: ['targets', projectSlug], queryFn: () => api.projectTargets(projectSlug) })
  const releases = useQuery({ queryKey: ['helm-releases', projectSlug], queryFn: () => api.helmReleases(projectSlug) })
  const [installing, setInstalling] = useState(false)
  const [selected, setSelected] = useState<HelmReleaseDetail | null>(null)
  const [name, setName] = useState('')
  const [targetId, setTargetId] = useState<string | null>(null)
  const [namespace, setNamespace] = useState('default')
  const [chart, setChart] = useState('oci://charts.example/app')
  const [version, setVersion] = useState('1.0.0')
  const [valuesYaml, setValuesYaml] = useState('replicaCount: 2')
  const [upgradeVer, setUpgradeVer] = useState('')

  const refresh = () => qc.invalidateQueries({ queryKey: ['helm-releases', projectSlug] })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const install = useMutation({
    mutationFn: () =>
      api.installHelmRelease(projectSlug, {
        targetId: Number(targetId),
        name,
        namespace,
        chart,
        version,
        valuesYaml,
        envValues: {},
      }),
    onSuccess: () => {
      setInstalling(false)
      setName('')
      refresh()
      notifications.show({ color: 'teal', message: 'Helm release installed (revision 1)' })
    },
    onError,
  })

  const openDetail = async (id: number) => {
    try {
      setSelected(await api.helmReleaseDetail(projectSlug, id))
      setUpgradeVer('')
    } catch (e) {
      onError(e as Error)
    }
  }

  const upgrade = useMutation({
    mutationFn: () => api.upgradeHelmRelease(projectSlug, selected!.id, { version: upgradeVer || undefined }),
    onSuccess: (d) => {
      setSelected(d)
      refresh()
      notifications.show({ color: 'teal', message: `Upgraded to revision ${d.revision}` })
    },
    onError,
  })

  const rollback = useMutation({
    mutationFn: (id: number) => api.rollbackHelmRelease(projectSlug, id),
    onSuccess: (d) => {
      setSelected(d)
      refresh()
      notifications.show({ color: 'orange', message: `Rolled back (revision ${d.revision})` })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => api.deleteHelmRelease(projectSlug, id),
    onSuccess: refresh,
    onError,
  })

  const k8sTargets = (targets.data ?? []).filter((t) => t.kind === 'kubernetes')

  return (
    <Stack>
      {canDeploy && (
        <Group justify="flex-end">
          <Button
            leftSection={<IconPlus size={16} />}
            disabled={k8sTargets.length === 0}
            onClick={() => {
              setTargetId(k8sTargets[0] ? String(k8sTargets[0].id) : null)
              setInstalling(true)
            }}
          >
            Install Helm release
          </Button>
        </Group>
      )}

      <Modal opened={installing} onClose={() => setInstalling(false)} title="Install Helm release">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            install.mutate()
          }}
        >
          <Stack>
            <Select
              label="Kubernetes cluster"
              data={k8sTargets.map((t) => ({ value: String(t.id), label: t.name }))}
              value={targetId}
              onChange={setTargetId}
              required
            />
            <TextInput label="Release name" placeholder="api-release" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <Group grow>
              <TextInput label="Namespace" value={namespace} onChange={(e) => setNamespace(e.currentTarget.value)} />
              <TextInput label="Version" value={version} onChange={(e) => setVersion(e.currentTarget.value)} />
            </Group>
            <TextInput label="Chart" value={chart} onChange={(e) => setChart(e.currentTarget.value)} required />
            <Textarea label="Base values.yaml" autosize minRows={3} value={valuesYaml} onChange={(e) => setValuesYaml(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button type="submit" loading={install.isPending}>
                Install release
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <Modal
        opened={selected !== null}
        onClose={() => setSelected(null)}
        title={selected ? `Helm release: ${selected.name} (rev ${selected.revision})` : ''}
        size="lg"
      >
        {selected && (
          <Stack>
            {canDeploy && (
              <Group align="flex-end">
                <TextInput
                  label="Upgrade chart version"
                  placeholder="e.g. 1.1.0"
                  value={upgradeVer}
                  onChange={(e) => setUpgradeVer(e.currentTarget.value)}
                />
                <Button onClick={() => upgrade.mutate()} loading={upgrade.isPending}>
                  Upgrade
                </Button>
                <Button
                  color="orange"
                  variant="light"
                  leftSection={<IconRestore size={14} />}
                  onClick={() => window.confirm('Roll back this Helm release to the previous revision?') && rollback.mutate(selected.id)}
                  loading={rollback.isPending && rollback.variables === selected.id}
                >
                  Rollback
                </Button>
              </Group>
            )}
            <Text fw={600} size="sm">
              Merged values.yaml
            </Text>
            <Code block>{selected.mergedValuesYaml || '# empty'}</Code>
            <Text fw={600} size="sm">
              Revision history
            </Text>
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Rev</Table.Th>
                  <Table.Th>Action</Table.Th>
                  <Table.Th>Version</Table.Th>
                  <Table.Th>Status</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {selected.revisions.map((r) => (
                  <Table.Tr key={r.id}>
                    <Table.Td>{r.revision}</Table.Td>
                    <Table.Td>{r.action}</Table.Td>
                    <Table.Td>{r.version || '—'}</Table.Td>
                    <Table.Td>{r.status}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Stack>
        )}
      </Modal>

      <PageState query={releases}>
        {(rows) =>
          rows.length === 0 ? (
            <Alert color="gray">No Helm releases installed yet.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Namespace</Table.Th>
                  <Table.Th>Chart</Table.Th>
                  <Table.Th>Revision</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((r) => (
                  <Table.Tr key={r.id}>
                    <Table.Td fw={600}>{r.name}</Table.Td>
                    <Table.Td>{r.namespace}</Table.Td>
                    <Table.Td>
                      {r.chart} {r.version ? `(${r.version})` : ''}
                    </Table.Td>
                    <Table.Td>v{r.revision}</Table.Td>
                    <Table.Td>
                      <Badge color={r.status === 'failed' ? 'red' : 'teal'}>{r.status}</Badge>
                    </Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button size="xs" variant="light" onClick={() => openDetail(r.id)}>
                          Manage / History
                        </Button>
                        {canDeploy && (
                          <Button size="xs" color="red" variant="subtle" onClick={() => window.confirm('Delete this Helm release record?') && del.mutate(r.id)}>
                            <IconTrash size={14} />
                          </Button>
                        )}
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

function KubeManifestsSection({
  projectSlug,
  canManage,
  canDeploy,
}: {
  projectSlug: string
  canManage: boolean
  canDeploy: boolean
}) {
  const qc = useQueryClient()
  const manifests = useQuery({
    queryKey: ['kube-manifests', projectSlug],
    queryFn: () => api.kubeManifests(projectSlug),
  })
  const targets = useQuery({ queryKey: ['targets', projectSlug], queryFn: () => api.projectTargets(projectSlug) })

  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [namespace, setNamespace] = useState('default')
  const [yaml, setYaml] = useState(
    'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      containers:\n        - name: web\n          image: nginx:1.27',
  )
  const [applyTarget, setApplyTarget] = useState<string | null>(null)

  const refresh = () => qc.invalidateQueries({ queryKey: ['kube-manifests', projectSlug] })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const validate = useMutation({
    mutationFn: () => api.validateKubeManifest(projectSlug, yaml),
    onSuccess: (v) =>
      notifications.show({
        color: v.ok ? 'teal' : 'red',
        message: v.ok
          ? `Valid Kubernetes manifest (${v.resourceCount} resource(s))`
          : v.issues.map((i) => i.message).join('; '),
      }),
    onError,
  })

  const create = useMutation({
    mutationFn: () => api.createKubeManifest(projectSlug, { name, namespace, manifestYaml: yaml }),
    onSuccess: () => {
      setAdding(false)
      setName('')
      refresh()
    },
    onError,
  })

  const apply = useMutation({
    mutationFn: (id: number) => api.applyKubeManifest(projectSlug, id, applyTarget ? [Number(applyTarget)] : []),
    onSuccess: (r) => {
      refresh()
      notifications.show({
        color: r.allOk ? 'teal' : 'red',
        message: r.results.map((x) => `${x.targetName}: ${x.message}`).join('; '),
      })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => api.deleteKubeManifest(projectSlug, id),
    onSuccess: refresh,
    onError,
  })

  const k8sTargets = (targets.data ?? []).filter((t) => t.kind === 'kubernetes')

  return (
    <Stack>
      <Group justify="space-between">
        <Select
          w={240}
          placeholder="Select cluster for apply"
          data={k8sTargets.map((t) => ({ value: String(t.id), label: t.name }))}
          value={applyTarget}
          onChange={setApplyTarget}
        />
        {canManage && (
          <Button leftSection={<IconPlus size={16} />} onClick={() => setAdding(true)}>
            Add manifest
          </Button>
        )}
      </Group>

      <Modal opened={adding} onClose={() => setAdding(false)} title="Add Kubernetes manifest" size="lg">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Stack>
            <Group grow>
              <TextInput label="Name" placeholder="web-deployment" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
              <TextInput label="Default namespace" value={namespace} onChange={(e) => setNamespace(e.currentTarget.value)} />
            </Group>
            <Textarea label="Manifest YAML" autosize minRows={6} value={yaml} onChange={(e) => setYaml(e.currentTarget.value)} />
            <Group justify="space-between">
              <Button variant="light" leftSection={<IconCheck size={14} />} onClick={() => validate.mutate()} loading={validate.isPending}>
                Validate YAML
              </Button>
              <Button type="submit" loading={create.isPending}>
                Save manifest
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <PageState query={manifests}>
        {(rows) =>
          rows.length === 0 ? (
            <Alert color="gray">No Kubernetes manifests saved yet.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Namespace</Table.Th>
                  <Table.Th>Validation</Table.Th>
                  <Table.Th>Last apply</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((m) => (
                  <Table.Tr key={m.id}>
                    <Table.Td fw={600}>{m.name}</Table.Td>
                    <Table.Td>{m.namespace}</Table.Td>
                    <Table.Td>
                      <Badge color={m.validationOk ? 'teal' : 'red'}>
                        {m.validationOk ? 'valid' : `${m.validationErrors.length} error(s)`}
                      </Badge>
                    </Table.Td>
                    <Table.Td>{m.lastAppliedStatus || '—'}</Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        {canDeploy && (
                          <Button
                            size="xs"
                            variant="light"
                            disabled={!applyTarget && !m.targetId}
                            leftSection={<IconPlayerPlay size={14} />}
                            onClick={() => apply.mutate(m.id)}
                          >
                            Apply
                          </Button>
                        )}
                        {canManage && (
                          <Button size="xs" color="red" variant="subtle" onClick={() => window.confirm('Delete this Kubernetes manifest?') && del.mutate(m.id)}>
                            <IconTrash size={14} />
                          </Button>
                        )}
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
