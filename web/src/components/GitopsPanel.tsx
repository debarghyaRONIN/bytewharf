import {
  Alert,
  Badge,
  Button,
  Checkbox,
  Code,
  Group,
  Modal,
  NumberInput,
  Select,
  Stack,
  Table,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconCheck,
  IconGitBranch,
  IconPlus,
  IconRefresh,
  IconRestore,
  IconTrash,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api, type GitopsApp, type GitopsSyncEvent } from '../api'
import { PageState } from './PageState'

const syncColor: Record<string, string> = {
  synced: 'teal',
  out_of_sync: 'orange',
  error: 'red',
  unknown: 'gray',
}

export function GitopsAppsSection({
  projectSlug,
  canManage,
  canDeploy,
}: {
  projectSlug: string
  canManage: boolean
  canDeploy: boolean
}) {
  const qc = useQueryClient()
  const apps = useQuery({ queryKey: ['gitops-apps', projectSlug], queryFn: () => api.gitopsApps(projectSlug) })
  const repos = useQuery({ queryKey: ['repos', projectSlug], queryFn: () => api.repos(projectSlug) })
  const targets = useQuery({ queryKey: ['targets', projectSlug], queryFn: () => api.projectTargets(projectSlug) })

  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [repoId, setRepoId] = useState<string | null>(null)
  const [targetId, setTargetId] = useState<string | null>(null)
  const [branch, setBranch] = useState('main')
  const [path, setPath] = useState('manifests')
  const [namespace, setNamespace] = useState('default')
  const [autoSync, setAutoSync] = useState(true)
  const [selfHeal, setSelfHeal] = useState(true)
  const [interval, setInterval] = useState(60)
  const [inspecting, setInspecting] = useState<(GitopsApp & { events: GitopsSyncEvent[] }) | null>(null)

  const refresh = () => qc.invalidateQueries({ queryKey: ['gitops-apps', projectSlug] })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () =>
      api.createGitopsApp(projectSlug, {
        name,
        repoId: Number(repoId),
        targetId: Number(targetId),
        branch,
        path,
        namespace,
        autoSync,
        selfHeal,
        intervalSeconds: interval,
      }),
    onSuccess: () => {
      setCreating(false)
      setName('')
      refresh()
      notifications.show({ color: 'teal', message: 'GitOps app created' })
    },
    onError,
  })

  const sync = useMutation({
    mutationFn: (id: number) => api.syncGitopsApp(projectSlug, id),
    onSuccess: (r) => {
      refresh()
      notifications.show({
        color: r.app.syncStatus === 'synced' ? 'teal' : 'orange',
        message: `Sync: ${r.event.details}`,
      })
    },
    onError,
  })

  const drift = useMutation({
    mutationFn: (id: number) => api.driftGitopsApp(projectSlug, id),
    onSuccess: (r) => {
      refresh()
      notifications.show({
        color: r.app.syncStatus === 'synced' ? 'teal' : 'orange',
        message: r.event.details,
      })
    },
    onError,
  })

  const remediate = useMutation({
    mutationFn: (id: number) => api.remediateGitopsApp(projectSlug, id),
    onSuccess: (r) => {
      refresh()
      notifications.show({
        color: r.event.status === 'failed' ? 'red' : 'teal',
        message: r.event.details,
      })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => api.deleteGitopsApp(projectSlug, id),
    onSuccess: refresh,
    onError,
  })

  const k8sTargets = (targets.data ?? []).filter((t) => t.kind === 'kubernetes')
  const repoOpts = (repos.data ?? []).map((r) => ({ value: String(r.id), label: r.slug }))

  return (
    <Stack>
      {canManage && (
        <Group justify="flex-end">
          <Button
            leftSection={<IconPlus size={16} />}
            disabled={repoOpts.length === 0 || k8sTargets.length === 0}
            onClick={() => {
              setRepoId(repoOpts[0]?.value ?? null)
              setTargetId(k8sTargets[0] ? String(k8sTargets[0].id) : null)
              setCreating(true)
            }}
          >
            New GitOps app
          </Button>
        </Group>
      )}

      <Modal opened={creating} onClose={() => setCreating(false)} title="New GitOps application">
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Stack>
            <TextInput label="Name" placeholder="web-gitops" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <Select label="Repository" data={repoOpts} value={repoId} onChange={setRepoId} required />
            <Select
              label="Kubernetes target"
              data={k8sTargets.map((t) => ({ value: String(t.id), label: t.name }))}
              value={targetId}
              onChange={setTargetId}
              required
            />
            <Group grow>
              <TextInput label="Branch" value={branch} onChange={(e) => setBranch(e.currentTarget.value)} required />
              <TextInput label="Path in repo" value={path} onChange={(e) => setPath(e.currentTarget.value)} required />
            </Group>
            <Group grow>
              <TextInput label="Namespace" value={namespace} onChange={(e) => setNamespace(e.currentTarget.value)} />
              <NumberInput label="Reconcile interval (sec)" min={0} max={86400} value={interval} onChange={(v) => setInterval(Number(v) || 0)} />
            </Group>
            <Group>
              <Checkbox label="Continuous auto-sync" checked={autoSync} onChange={(e) => setAutoSync(e.currentTarget.checked)} />
              <Checkbox label="Self-heal drift remediation" checked={selfHeal} onChange={(e) => setSelfHeal(e.currentTarget.checked)} />
            </Group>
            <Group justify="flex-end">
              <Button type="submit" loading={create.isPending}>
                Create GitOps app
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <Modal
        opened={inspecting !== null}
        onClose={() => setInspecting(null)}
        title={inspecting ? `GitOps Sync History: ${inspecting.name}` : ''}
        size="lg"
      >
        {inspecting && (
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Action</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Resources</Table.Th>
                <Table.Th>Details</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {inspecting.events.map((ev) => (
                <Table.Tr key={ev.id}>
                  <Table.Td>{ev.action}</Table.Td>
                  <Table.Td>
                    <Badge color={syncColor[ev.status] ?? 'blue'}>{ev.status}</Badge>
                  </Table.Td>
                  <Table.Td>{ev.resourceCount}</Table.Td>
                  <Table.Td>{ev.details}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Modal>

      <PageState query={apps}>
        {(rows) =>
          rows.length === 0 ? (
            <Alert color="gray">No GitOps applications configured yet.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>App</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th>Sync</Table.Th>
                  <Table.Th>Drift</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((a) => (
                  <Table.Tr key={a.id}>
                    <Table.Td fw={600}>{a.name}</Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        <IconGitBranch size={14} />
                        <Code>
                          {a.branch}:{a.path}
                        </Code>
                      </Group>
                    </Table.Td>
                    <Table.Td>
                      <Badge color={syncColor[a.syncStatus] ?? 'gray'}>{a.syncStatus}</Badge>
                    </Table.Td>
                    <Table.Td>{a.driftSummary.length > 0 ? `${a.driftSummary.length} drifted` : 'clean'}</Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button size="xs" variant="light" onClick={() => drift.mutate(a.id)}>
                          Check drift
                        </Button>
                        {canDeploy && (
                          <>
                            <Button size="xs" variant="light" leftSection={<IconRefresh size={14} />} onClick={() => sync.mutate(a.id)}>
                              Sync
                            </Button>
                            {a.syncStatus === 'out_of_sync' && (
                              <Button size="xs" color="orange" leftSection={<IconRestore size={14} />} onClick={() => remediate.mutate(a.id)}>
                                Remediate
                              </Button>
                            )}
                          </>
                        )}
                        <Button
                          size="xs"
                          variant="subtle"
                          onClick={async () => setInspecting(await api.gitopsAppDetail(projectSlug, a.id))}
                        >
                          History
                        </Button>
                        {canManage && (
                          <Button size="xs" color="red" variant="subtle" onClick={() => window.confirm('Delete this GitOps application? Resources already in the cluster stay.') && del.mutate(a.id)}>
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

export function CrdManagementSection({
  projectSlug,
  canManage,
  canDeploy,
}: {
  projectSlug: string
  canManage: boolean
  canDeploy: boolean
}) {
  const qc = useQueryClient()
  const crds = useQuery({ queryKey: ['crds', projectSlug], queryFn: () => api.crds(projectSlug) })
  const insts = useQuery({ queryKey: ['crd-inst', projectSlug], queryFn: () => api.crdInstallations(projectSlug) })
  const crs = useQuery({ queryKey: ['custom-resources', projectSlug], queryFn: () => api.customResources(projectSlug) })
  const targets = useQuery({ queryKey: ['targets', projectSlug], queryFn: () => api.projectTargets(projectSlug) })

  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [version, setVersion] = useState('v1.0.0')
  const [crdYaml, setCrdYaml] = useState('')
  const [deployingCr, setDeployingCr] = useState(false)
  const [crCrdId, setCrCrdId] = useState<string | null>(null)
  const [crTargetId, setCrTargetId] = useState<string | null>(null)
  const [crNs, setCrNs] = useState('default')
  const [crYaml, setCrYaml] = useState('')
  const [installTarget, setInstallTarget] = useState<string | null>(null)
  const [versionsOf, setVersionsOf] = useState<number | null>(null)

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['crds', projectSlug] })
    qc.invalidateQueries({ queryKey: ['crd-inst', projectSlug] })
    qc.invalidateQueries({ queryKey: ['custom-resources', projectSlug] })
  }
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => api.createCrd(projectSlug, { name, description: '', version, crdYaml, publish: true }),
    onSuccess: () => {
      setAdding(false)
      setName('')
      refresh()
      notifications.show({ color: 'teal', message: 'CRD package version saved' })
    },
    onError,
  })

  const install = useMutation({
    mutationFn: (id: number) => api.installCrd(projectSlug, id, Number(installTarget)),
    onSuccess: (i) => {
      refresh()
      notifications.show({ color: 'teal', message: i.lastMessage })
    },
    onError,
  })

  const deployCr = useMutation({
    mutationFn: () =>
      api.deployCustomResource(projectSlug, {
        crdId: Number(crCrdId),
        targetId: Number(crTargetId),
        namespace: crNs,
        crYaml,
      }),
    onSuccess: (r) => {
      setDeployingCr(false)
      refresh()
      notifications.show({ color: 'teal', message: r.lastMessage })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => api.deleteCrd(projectSlug, id),
    onSuccess: refresh,
    onError,
  })

  const k8sTargets = (targets.data ?? []).filter((t) => t.kind === 'kubernetes')

  return (
    <Stack gap="lg">
      <Group justify="space-between">
        <Select
          w={240}
          placeholder="Cluster for CRD install"
          data={k8sTargets.map((t) => ({ value: String(t.id), label: t.name }))}
          value={installTarget}
          onChange={setInstallTarget}
        />
        <Group>
          {canDeploy && (crds.data ?? []).length > 0 && k8sTargets.length > 0 && (
            <Button
              variant="light"
              onClick={() => {
                setCrCrdId(crds.data?.[0] ? String(crds.data[0].id) : null)
                setCrTargetId(k8sTargets[0] ? String(k8sTargets[0].id) : null)
                setDeployingCr(true)
              }}
            >
              Deploy Custom Resource
            </Button>
          )}
          {canManage && (
            <Button leftSection={<IconPlus size={16} />} onClick={() => setAdding(true)}>
              Package CRD
            </Button>
          )}
        </Group>
      </Group>

      <Modal opened={adding} onClose={() => setAdding(false)} title="Package Kubernetes CRD" size="lg">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Stack>
            <Group grow>
              <TextInput label="Package name" placeholder="widgets-crd" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
              <TextInput label="Version" value={version} onChange={(e) => setVersion(e.currentTarget.value)} required />
            </Group>
            <Textarea label="CustomResourceDefinition YAML" autosize minRows={6} value={crdYaml} onChange={(e) => setCrdYaml(e.currentTarget.value)} required />
            <Group justify="flex-end">
              <Button type="submit" loading={create.isPending}>
                Package &amp; publish CRD
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <Modal opened={deployingCr} onClose={() => setDeployingCr(false)} title="Deploy Custom Resource" size="lg">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            deployCr.mutate()
          }}
        >
          <Stack>
            <Select
              label="CRD"
              data={(crds.data ?? []).map((c) => ({ value: String(c.id), label: `${c.kind} (${c.groupName})` }))}
              value={crCrdId}
              onChange={setCrCrdId}
              required
            />
            <Group grow>
              <Select
                label="Cluster"
                data={k8sTargets.map((t) => ({ value: String(t.id), label: t.name }))}
                value={crTargetId}
                onChange={setCrTargetId}
                required
              />
              <TextInput label="Namespace" value={crNs} onChange={(e) => setCrNs(e.currentTarget.value)} />
            </Group>
            <Textarea label="Custom Resource YAML" autosize minRows={5} value={crYaml} onChange={(e) => setCrYaml(e.currentTarget.value)} required />
            <Group justify="flex-end">
              <Button type="submit" loading={deployCr.isPending}>
                Validate &amp; Deploy CR
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <PageState query={crds}>
        {(rows) =>
          rows.length === 0 ? (
            <Alert color="gray">No CRD packages published yet.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>CRD</Table.Th>
                  <Table.Th>Group / Kind</Table.Th>
                  <Table.Th>Version</Table.Th>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((c) => (
                  <Table.Tr key={c.id}>
                    <Table.Td fw={600}>{c.name}</Table.Td>
                    <Table.Td>
                      <Code>
                        {c.groupName}/{c.kind}
                      </Code>
                    </Table.Td>
                    <Table.Td>{c.latestVersion}</Table.Td>
                    <Table.Td>{c.scope}</Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button size="xs" variant="default" onClick={() => setVersionsOf(c.id)}>
                          Versions
                        </Button>
                        {canDeploy && (
                          <Button
                            size="xs"
                            variant="light"
                            disabled={!installTarget}
                            leftSection={<IconCheck size={14} />}
                            onClick={() => install.mutate(c.id)}
                          >
                            Install / Upgrade
                          </Button>
                        )}
                        {canManage && (
                          <Button size="xs" color="red" variant="subtle" onClick={() => window.confirm('Delete this CRD package and its versions?') && del.mutate(c.id)}>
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

      <Modal opened={versionsOf !== null} onClose={() => setVersionsOf(null)} title="CRD versions" size="xl">
        {versionsOf !== null && <CrdVersions projectSlug={projectSlug} crdId={versionsOf} canManage={canManage} />}
      </Modal>

      {(insts.data ?? []).length > 0 && (
        <Stack gap="xs">
          <Text fw={600}>Cluster CRD Installations</Text>
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>CRD</Table.Th>
                <Table.Th>Version</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Details</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(insts.data ?? []).map((i) => (
                <Table.Tr key={i.id}>
                  <Table.Td>{i.crdSlug}</Table.Td>
                  <Table.Td>{i.version}</Table.Td>
                  <Table.Td>
                    <Badge color="teal">{i.status}</Badge>
                  </Table.Td>
                  <Table.Td>{i.lastMessage}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Stack>
      )}

      {(crs.data ?? []).length > 0 && (
        <Stack gap="xs">
          <Text fw={600}>Deployed Custom Resources</Text>
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Namespace</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Message</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(crs.data ?? []).map((cr) => (
                <Table.Tr key={cr.id}>
                  <Table.Td fw={600}>{cr.name}</Table.Td>
                  <Table.Td>{cr.namespace}</Table.Td>
                  <Table.Td>
                    <Badge color={cr.status === 'applied' ? 'teal' : 'red'}>{cr.status}</Badge>
                  </Table.Td>
                  <Table.Td>{cr.lastMessage}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Stack>
      )}
    </Stack>
  )
}

function CrdVersions({ projectSlug, crdId, canManage }: { projectSlug: string; crdId: number; canManage: boolean }) {
  const qc = useQueryClient()
  const detail = useQuery({ queryKey: ['crd', projectSlug, crdId], queryFn: () => api.crdDetail(projectSlug, crdId) })
  const [shown, setShown] = useState<string | null>(null)
  const publish = useMutation({
    mutationFn: (ver: string) => api.publishCrdVersion(projectSlug, crdId, ver),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['crd', projectSlug, crdId] })
      qc.invalidateQueries({ queryKey: ['crds', projectSlug] })
    },
  })
  return (
    <PageState query={detail}>
      {(d) => (
        <Stack>
          <Text size="sm">
            <Code>
              {d.plural}.{d.groupName}
            </Code>{' '}
            · {d.scope} · {d.description || 'no description'}
          </Text>
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Version</Table.Th>
                <Table.Th>Validation</Table.Th>
                <Table.Th>Depends on</Table.Th>
                <Table.Th>State</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {d.versions.map((v) => (
                <Table.Tr key={v.id}>
                  <Table.Td fw={600}>{v.version}</Table.Td>
                  <Table.Td>
                    <Badge color={v.validationOk ? 'teal' : 'red'} variant="light">
                      {v.validationOk ? 'valid' : 'invalid'}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{v.dependencies.map((x) => `${x.crdSlug} ≥ ${x.minVersion}`).join(', ') || '—'}</Table.Td>
                  <Table.Td>{v.published ? <Badge color="teal">published</Badge> : <Badge color="gray">draft</Badge>}</Table.Td>
                  <Table.Td>
                    <Group gap="xs" justify="flex-end">
                      <Button size="xs" variant="subtle" onClick={() => setShown(shown === v.version ? null : v.version)}>
                        {shown === v.version ? 'Hide YAML' : 'YAML'}
                      </Button>
                      {canManage && !v.published && (
                        <Button
                          size="xs"
                          disabled={!v.validationOk}
                          loading={publish.isPending && publish.variables === v.version}
                          onClick={() => publish.mutate(v.version)}
                        >
                          Publish
                        </Button>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
          {shown && (
            <Code block style={{ maxHeight: 360, overflow: 'auto' }}>
              {d.versions.find((v) => v.version === shown)?.crdYaml}
            </Code>
          )}
        </Stack>
      )}
    </PageState>
  )
}
