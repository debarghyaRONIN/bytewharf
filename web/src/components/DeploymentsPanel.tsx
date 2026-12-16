import {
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
  Select,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconArrowForward,
  IconCheck,
  IconPlayerPlay,
  IconPlus,
  IconRestore,
  IconShieldLock,
  IconSnowflake,
  IconTrash,
  IconX,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api, type DeploymentView, type EnvironmentView, type PipelineStage } from '../api'
import { PageState } from './PageState'

const depColor: Record<string, string> = {
  succeeded: 'teal',
  in_progress: 'blue',
  queued: 'cyan',
  pending_approval: 'yellow',
  frozen: 'indigo',
  failed: 'red',
  cancelled: 'gray',
  rolled_back: 'orange',
}

function parseKv(raw: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of raw.split('\n')) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const idx = trimmed.indexOf('=')
    if (idx > 0) {
      out[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim()
    }
  }
  return out
}

export function ProjectCdPanel({
  projectSlug,
  canDeploy,
  canApprove,
  canManage,
}: {
  projectSlug: string
  canDeploy: boolean
  canApprove: boolean
  canManage: boolean
}) {
  return (
    <Tabs defaultValue="deployments" keepMounted={false}>
      <Tabs.List>
        <Tabs.Tab value="deployments" leftSection={<IconPlayerPlay size={16} />}>
          Deployments &amp; History
        </Tabs.Tab>
        <Tabs.Tab value="environments" leftSection={<IconShieldLock size={16} />}>
          Environments &amp; Groups
        </Tabs.Tab>
        <Tabs.Tab value="pipelines" leftSection={<IconArrowForward size={16} />}>
          Promotion Pipelines
        </Tabs.Tab>
        <Tabs.Tab value="freezes" leftSection={<IconSnowflake size={16} />}>
          Freezes &amp; Templates
        </Tabs.Tab>
      </Tabs.List>

      <Tabs.Panel value="deployments" pt="md">
        <DeploymentsHistorySection
          projectSlug={projectSlug}
          canDeploy={canDeploy}
          canApprove={canApprove}
        />
      </Tabs.Panel>
      <Tabs.Panel value="environments" pt="md">
        <EnvironmentsSection projectSlug={projectSlug} canManage={canManage} />
      </Tabs.Panel>
      <Tabs.Panel value="pipelines" pt="md">
        <CdPipelinesSection
          projectSlug={projectSlug}
          canManage={canManage}
          canDeploy={canDeploy}
        />
      </Tabs.Panel>
      <Tabs.Panel value="freezes" pt="md">
        <Stack gap="lg">
          <FreezeWindowsPanel projectSlug={projectSlug} canManage={canManage} />
          <DeploymentTemplatesPanel projectSlug={projectSlug} canManage={canManage} />
        </Stack>
      </Tabs.Panel>
    </Tabs>
  )
}

function DeploymentsHistorySection({
  projectSlug,
  canDeploy,
  canApprove,
}: {
  projectSlug: string
  canDeploy: boolean
  canApprove: boolean
}) {
  const qc = useQueryClient()
  const [filterEnv, setFilterEnv] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const [envSlug, setEnvSlug] = useState('')
  const [releaseRef, setReleaseRef] = useState('main')
  const [summary, setSummary] = useState('')
  const [templateId, setTemplateId] = useState<string | null>(null)

  const envs = useQuery({
    queryKey: ['cd-envs', projectSlug],
    queryFn: () => api.environments(projectSlug),
  })
  const templates = useQuery({
    queryKey: ['cd-templates', projectSlug],
    queryFn: () => api.projectDeploymentTemplates(projectSlug),
  })
  const list = useQuery({
    queryKey: ['cd-deployments', projectSlug, filterEnv],
    queryFn: () => api.deployments(projectSlug, filterEnv || undefined),
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['cd-deployments', projectSlug] })
    qc.invalidateQueries({ queryKey: ['cd-envs', projectSlug] })
  }
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const deploy = useMutation({
    mutationFn: () =>
      api.createDeployment(projectSlug, {
        environment: envSlug,
        releaseRef,
        summary,
        templateId: templateId ? Number(templateId) : null,
      }),
    onSuccess: () => {
      setCreating(false)
      setSummary('')
      refresh()
      notifications.show({ color: 'teal', message: 'Deployment started' })
    },
    onError,
  })

  const approve = useMutation({
    mutationFn: (id: number) => api.approveDeployment(projectSlug, id),
    onSuccess: refresh,
    onError,
  })
  const reject = useMutation({
    mutationFn: (id: number) => api.rejectDeployment(projectSlug, id, 'Rejected in UI'),
    onSuccess: refresh,
    onError,
  })
  const complete = useMutation({
    mutationFn: ({ id, status }: { id: number; status: 'succeeded' | 'failed' }) =>
      api.completeDeployment(projectSlug, id, status),
    onSuccess: refresh,
    onError,
  })
  const promote = useMutation({
    mutationFn: (id: number) => api.promoteDeployment(projectSlug, id),
    onSuccess: () => {
      refresh()
      notifications.show({ color: 'teal', message: 'Promoted to next stage' })
    },
    onError,
  })
  const rollback = useMutation({
    mutationFn: (id: number) => api.rollbackDeployment(projectSlug, id),
    onSuccess: () => {
      refresh()
      notifications.show({ color: 'orange', message: 'Rollback initiated' })
    },
    onError,
  })

  const envOptions = (envs.data ?? []).map((e) => ({
    value: e.slug,
    label: `${e.name} (${e.slug})`,
  }))

  return (
    <Stack>
      <Group justify="space-between">
        <Select
          w={240}
          placeholder="All environments"
          clearable
          data={envOptions}
          value={filterEnv}
          onChange={setFilterEnv}
        />
        {canDeploy && (
          <Button
            leftSection={<IconPlus size={16} />}
            disabled={envOptions.length === 0}
            onClick={() => {
              setEnvSlug(envOptions[0]?.value ?? '')
              setCreating(true)
            }}
          >
            New deployment
          </Button>
        )}
      </Group>

      <Modal opened={creating} onClose={() => setCreating(false)} title="Start deployment">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            deploy.mutate()
          }}
        >
          <Stack>
            <Select
              label="Environment"
              data={envOptions}
              value={envSlug}
              onChange={(v) => v && setEnvSlug(v)}
              required
            />
            <TextInput
              label="Release / branch / tag"
              value={releaseRef}
              onChange={(e) => setReleaseRef(e.currentTarget.value)}
              required
            />
            <Select
              label="Deployment template (optional)"
              clearable
              data={(templates.data ?? []).map((t) => ({
                value: String(t.id),
                label: `${t.name} (${t.strategy})`,
              }))}
              value={templateId}
              onChange={setTemplateId}
            />
            <TextInput
              label="Summary"
              placeholder="Release v1.2.0"
              value={summary}
              onChange={(e) => setSummary(e.currentTarget.value)}
            />
            <Group justify="flex-end">
              <Button type="submit" loading={deploy.isPending}>
                Deploy
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <PageState query={list}>
        {(rows) =>
          rows.length === 0 ? (
            <Alert color="gray">
              No deployments recorded yet. Create an environment first, then trigger a deployment or pipeline.
            </Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>#</Table.Th>
                  <Table.Th>Environment</Table.Th>
                  <Table.Th>Ref</Table.Th>
                  <Table.Th>Strategy</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th>Summary</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {rows.map((d: DeploymentView) => (
                  <Table.Tr key={d.id}>
                    <Table.Td fw={600}>#{d.number}</Table.Td>
                    <Table.Td>
                      <Badge variant="outline">{d.environmentSlug}</Badge>
                    </Table.Td>
                    <Table.Td>
                      <Code>{d.releaseRef || '—'}</Code>
                    </Table.Td>
                    <Table.Td>{d.strategy}</Table.Td>
                    <Table.Td>
                      <Badge color={depColor[d.status] ?? 'gray'}>{d.status}</Badge>
                      {d.status === 'pending_approval' && (
                        <Text size="xs" c="dimmed">
                          {d.approvals.filter((a) => a.decision === 'approved').length}/{d.requiredApprovals}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>{d.summary || '—'}</Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        {d.status === 'pending_approval' && canApprove && (
                          <>
                            <Button
                              size="xs"
                              color="teal"
                              variant="light"
                              leftSection={<IconCheck size={14} />}
                              onClick={() => approve.mutate(d.id)}
                            >
                              Approve
                            </Button>
                            <Button
                              size="xs"
                              color="red"
                              variant="subtle"
                              leftSection={<IconX size={14} />}
                              onClick={() => reject.mutate(d.id)}
                            >
                              Reject
                            </Button>
                          </>
                        )}
                        {(d.status === 'in_progress' || d.status === 'queued') && canDeploy && (
                          <>
                            <Button
                              size="xs"
                              color="teal"
                              variant="light"
                              onClick={() => complete.mutate({ id: d.id, status: 'succeeded' })}
                            >
                              Mark succeeded
                            </Button>
                            <Button
                              size="xs"
                              color="red"
                              variant="subtle"
                              onClick={() => complete.mutate({ id: d.id, status: 'failed' })}
                            >
                              Mark failed
                            </Button>
                          </>
                        )}
                        {d.status === 'succeeded' && d.pipelineId && canDeploy && (
                          <Button
                            size="xs"
                            variant="light"
                            leftSection={<IconArrowForward size={14} />}
                            onClick={() => promote.mutate(d.id)}
                          >
                            Promote
                          </Button>
                        )}
                        {(d.status === 'succeeded' || d.status === 'failed') && canDeploy && (
                          <Button
                            size="xs"
                            color="orange"
                            variant="light"
                            leftSection={<IconRestore size={14} />}
                            onClick={() => rollback.mutate(d.id)}
                          >
                            Rollback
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

function EnvironmentsSection({
  projectSlug,
  canManage,
}: {
  projectSlug: string
  canManage: boolean
}) {
  const qc = useQueryClient()
  const groups = useQuery({
    queryKey: ['cd-groups', projectSlug],
    queryFn: () => api.environmentGroups(projectSlug),
  })
  const envs = useQuery({
    queryKey: ['cd-envs', projectSlug],
    queryFn: () => api.environments(projectSlug),
  })

  const [newGroup, setNewGroup] = useState('')
  const [addingEnv, setAddingEnv] = useState(false)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [tier, setTier] = useState('production')
  const [url, setUrl] = useState('')
  const [groupId, setGroupId] = useState<string | null>(null)
  const [minApprovals, setMinApprovals] = useState(0)
  const [approvers, setApprovers] = useState('')
  const [branches, setBranches] = useState('')
  const [varsRaw, setVarsRaw] = useState('')
  const [secretEnv, setSecretEnv] = useState<EnvironmentView | null>(null)
  const [secName, setSecName] = useState('')
  const [secVal, setSecVal] = useState('')

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['cd-envs', projectSlug] })
    qc.invalidateQueries({ queryKey: ['cd-groups', projectSlug] })
  }
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const addGrp = useMutation({
    mutationFn: () => api.createEnvironmentGroup(projectSlug, { name: newGroup, description: '' }),
    onSuccess: () => {
      setNewGroup('')
      refresh()
    },
    onError,
  })

  const addEnv = useMutation({
    mutationFn: () =>
      api.createEnvironment(projectSlug, {
        slug: slug.trim() || undefined,
        name,
        tier,
        url,
        description: '',
        groupId: groupId ? Number(groupId) : null,
        protectionRules: {
          minApprovals,
          requiredApprovers: approvers.split(',').map((s) => s.trim()).filter(Boolean),
          allowedBranches: branches.split(',').map((s) => s.trim()).filter(Boolean),
        },
        variables: parseKv(varsRaw),
      }),
    onSuccess: () => {
      setAddingEnv(false)
      setName('')
      setSlug('')
      setVarsRaw('')
      refresh()
      notifications.show({ color: 'teal', message: 'Environment created' })
    },
    onError,
  })

  const delEnv = useMutation({
    mutationFn: (id: number) => api.deleteEnvironment(projectSlug, id),
    onSuccess: refresh,
    onError,
  })

  const saveSec = useMutation({
    mutationFn: () => api.setEnvSecret(projectSlug, secretEnv!.id, secName.trim(), secVal),
    onSuccess: () => {
      setSecName('')
      setSecVal('')
      refresh()
      notifications.show({ color: 'teal', message: 'Environment secret saved' })
    },
    onError,
  })

  const delSec = useMutation({
    mutationFn: ({ envId, n }: { envId: number; n: string }) =>
      api.deleteEnvSecret(projectSlug, envId, n),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      {canManage && (
        <Group justify="space-between" align="flex-end">
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (newGroup.trim()) addGrp.mutate()
            }}
          >
            <Group align="flex-end">
              <TextInput
                label="New environment group"
                placeholder="us-east-prod"
                value={newGroup}
                onChange={(e) => setNewGroup(e.currentTarget.value)}
              />
              <Button type="submit" variant="light" loading={addGrp.isPending}>
                Add group
              </Button>
            </Group>
          </form>
          <Button leftSection={<IconPlus size={16} />} onClick={() => setAddingEnv(true)}>
            New environment
          </Button>
        </Group>
      )}

      {(groups.data ?? []).length > 0 && (
        <Group gap="xs">
          <Text size="sm" fw={600}>
            Groups:
          </Text>
          {(groups.data ?? []).map((g) => (
            <Badge key={g.id} variant="light">
              {g.name} ({g.slug})
            </Badge>
          ))}
        </Group>
      )}

      <PageState query={envs}>
        {(list) =>
          list.length === 0 ? (
            <Alert color="gray">No environments configured yet.</Alert>
          ) : (
            <SimpleGrid cols={{ base: 1, sm: 2 }}>
              {list.map((e) => (
                <Card key={e.id} withBorder>
                  <Group justify="space-between" align="flex-start">
                    <div>
                      <Group gap="xs">
                        <Text fw={700}>{e.name}</Text>
                        <Badge size="sm">{e.tier}</Badge>
                        {e.activeFreeze && (
                          <Badge color="indigo" size="sm">
                            Frozen: {e.activeFreeze.name}
                          </Badge>
                        )}
                      </Group>
                      <Text size="xs" c="dimmed">
                        Slug: {e.slug} {e.url ? `· ${e.url}` : ''}
                      </Text>
                    </div>
                    {canManage && (
                      <Group gap="xs">
                        <Button size="xs" variant="light" onClick={() => setSecretEnv(e)}>
                          Secrets ({e.secretNames.length})
                        </Button>
                        <Button size="xs" color="red" variant="subtle" onClick={() => delEnv.mutate(e.id)}>
                          <IconTrash size={14} />
                        </Button>
                      </Group>
                    )}
                  </Group>
                  <Text size="xs" mt="xs">
                    Approvals required: {e.protectionRules.minApprovals}
                    {e.protectionRules.allowedBranches.length > 0 &&
                      ` · Branches: ${e.protectionRules.allowedBranches.join(', ')}`}
                  </Text>
                  {e.latestDeployment && (
                    <Group gap="xs" mt="xs">
                      <Text size="xs" c="dimmed">
                        Latest: #{e.latestDeployment.number} ({e.latestDeployment.releaseRef})
                      </Text>
                      <Badge size="xs" color={depColor[e.latestDeployment.status] ?? 'gray'}>
                        {e.latestDeployment.status}
                      </Badge>
                    </Group>
                  )}
                </Card>
              ))}
            </SimpleGrid>
          )
        }
      </PageState>

      <Modal opened={addingEnv} onClose={() => setAddingEnv(false)} title="Create environment">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            addEnv.mutate()
          }}
        >
          <Stack>
            <TextInput label="Name" placeholder="Production" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <TextInput label="Slug (optional)" placeholder="production" value={slug} onChange={(e) => setSlug(e.currentTarget.value)} />
            <Select
              label="Tier"
              data={['development', 'staging', 'production', 'other']}
              value={tier}
              onChange={(v) => v && setTier(v)}
            />
            <Select
              label="Group (optional)"
              clearable
              data={(groups.data ?? []).map((g) => ({ value: String(g.id), label: g.name }))}
              value={groupId}
              onChange={setGroupId}
            />
            <TextInput label="URL (optional)" placeholder="https://app.example.com" value={url} onChange={(e) => setUrl(e.currentTarget.value)} />
            <NumberInput label="Required approvals" min={0} max={20} value={minApprovals} onChange={(v) => setMinApprovals(Number(v) || 0)} />
            <TextInput label="Required approvers (comma usernames, optional)" value={approvers} onChange={(e) => setApprovers(e.currentTarget.value)} />
            <TextInput label="Allowed branch patterns (comma globs, optional)" placeholder="main, release/*" value={branches} onChange={(e) => setBranches(e.currentTarget.value)} />
            <Textarea label="Environment variables (KEY=VALUE per line)" autosize minRows={2} value={varsRaw} onChange={(e) => setVarsRaw(e.currentTarget.value)} />
            <Group justify="flex-end">
              <Button type="submit" loading={addEnv.isPending}>
                Create environment
              </Button>
            </Group>
          </Stack>
        </form>
      </Modal>

      <Modal
        opened={secretEnv !== null}
        onClose={() => setSecretEnv(null)}
        title={secretEnv ? `Secrets for ${secretEnv.name}` : ''}
      >
        {secretEnv && (
          <Stack>
            <form
              onSubmit={(e) => {
                e.preventDefault()
                saveSec.mutate()
              }}
            >
              <Group align="flex-end">
                <TextInput label="Name" value={secName} onChange={(e) => setSecName(e.currentTarget.value)} required />
                <PasswordInput label="Value" value={secVal} onChange={(e) => setSecVal(e.currentTarget.value)} required />
                <Button type="submit" loading={saveSec.isPending}>
                  Save
                </Button>
              </Group>
            </form>
            {(envs.data?.find((x) => x.id === secretEnv.id)?.secretNames ?? []).map((s) => (
              <Group key={s.name} justify="space-between">
                <Code>{s.name}</Code>
                <Button
                  size="xs"
                  color="red"
                  variant="subtle"
                  onClick={() => delSec.mutate({ envId: secretEnv.id, n: s.name })}
                >
                  <IconTrash size={14} />
                </Button>
              </Group>
            ))}
          </Stack>
        )}
      </Modal>
    </Stack>
  )
}

function CdPipelinesSection({
  projectSlug,
  canManage,
  canDeploy,
}: {
  projectSlug: string
  canManage: boolean
  canDeploy: boolean
}) {
  const qc = useQueryClient()
  const pipes = useQuery({
    queryKey: ['cd-pipelines', projectSlug],
    queryFn: () => api.deploymentPipelines(projectSlug),
  })
  const envs = useQuery({
    queryKey: ['cd-envs', projectSlug],
    queryFn: () => api.environments(projectSlug),
  })
  const [name, setName] = useState('')
  const [stagesText, setStagesText] = useState('dev:auto, staging:auto, production:manual')
  const [releaseRef, setReleaseRef] = useState('main')

  const refresh = () => qc.invalidateQueries({ queryKey: ['cd-pipelines', projectSlug] })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => {
      const stages: PipelineStage[] = stagesText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
        .map((item) => {
          const [envSlug, mode] = item.split(':').map((x) => x.trim())
          return { environmentSlug: envSlug, autoPromote: mode === 'auto' }
        })
      return api.createDeploymentPipeline(projectSlug, { name, description: '', stages })
    },
    onSuccess: () => {
      setName('')
      refresh()
    },
    onError,
  })

  const trigger = useMutation({
    mutationFn: (id: number) => api.triggerDeploymentPipeline(projectSlug, id, releaseRef),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['cd-deployments', projectSlug] })
      notifications.show({ color: 'teal', message: 'Deployment pipeline started' })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => api.deleteDeploymentPipeline(projectSlug, id),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      {canManage && (
        <Card withBorder>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              create.mutate()
            }}
          >
            <Stack>
              <Group grow>
                <TextInput label="Pipeline name" placeholder="Standard Release" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
                <TextInput
                  label="Stages (env:auto|manual, comma separated)"
                  value={stagesText}
                  onChange={(e) => setStagesText(e.currentTarget.value)}
                  required
                />
              </Group>
              <Text size="xs" c="dimmed">
                Available environments: {(envs.data ?? []).map((e) => e.slug).join(', ') || 'none'}
              </Text>
              <Group justify="flex-end">
                <Button type="submit" loading={create.isPending}>
                  Create deployment pipeline
                </Button>
              </Group>
            </Stack>
          </form>
        </Card>
      )}
      <Group>
        <TextInput w={220} label="Release ref to trigger" value={releaseRef} onChange={(e) => setReleaseRef(e.currentTarget.value)} />
      </Group>
      <PageState query={pipes}>
        {(list) =>
          list.length === 0 ? (
            <Alert color="gray">No multi-environment deployment pipelines yet.</Alert>
          ) : (
            <Stack>
              {list.map((p) => (
                <Card key={p.id} withBorder>
                  <Group justify="space-between">
                    <div>
                      <Text fw={700}>{p.name}</Text>
                      <Group gap="xs" mt={4}>
                        {p.stages.map((st, idx) => (
                          <Badge key={idx} variant="light">
                            {st.environmentSlug} ({st.autoPromote ? 'auto' : 'manual'})
                          </Badge>
                        ))}
                      </Group>
                    </div>
                    <Group>
                      {canDeploy && (
                        <Button size="xs" leftSection={<IconPlayerPlay size={14} />} onClick={() => trigger.mutate(p.id)}>
                          Trigger
                        </Button>
                      )}
                      {canManage && (
                        <Button size="xs" color="red" variant="subtle" onClick={() => del.mutate(p.id)}>
                          <IconTrash size={14} />
                        </Button>
                      )}
                    </Group>
                  </Group>
                </Card>
              ))}
            </Stack>
          )
        }
      </PageState>
    </Stack>
  )
}

export function FreezeWindowsPanel({
  projectSlug,
  canManage,
}: {
  projectSlug?: string
  canManage: boolean
}) {
  const qc = useQueryClient()
  const key = projectSlug ? ['cd-freezes', projectSlug] : ['org-freezes']
  const query = useQuery({
    queryKey: key,
    queryFn: () => (projectSlug ? api.projectFreezes(projectSlug) : api.orgFreezes()),
  })
  const [name, setName] = useState('')
  const [pattern, setPattern] = useState('prod*')
  const [hours, setHours] = useState(24)

  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => {
      const now = Date.now()
      const payload = {
        name,
        description: '',
        environmentPattern: pattern,
        startsAt: now - 60_000,
        endsAt: now + hours * 3600_000,
        active: true,
      }
      return projectSlug ? api.createProjectFreeze(projectSlug, payload) : api.createOrgFreeze(payload)
    },
    onSuccess: () => {
      setName('')
      refresh()
      notifications.show({ color: 'indigo', message: 'Freeze window activated' })
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) => (projectSlug ? api.deleteProjectFreeze(projectSlug, id) : api.deleteOrgFreeze(id)),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      <Text fw={700}>Deployment Freeze Windows</Text>
      {canManage && (
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput label="Freeze name" placeholder="Holiday freeze" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <TextInput label="Environment glob" value={pattern} onChange={(e) => setPattern(e.currentTarget.value)} required />
            <NumberInput label="Duration (hours)" min={1} max={720} value={hours} onChange={(v) => setHours(Number(v) || 1)} />
            <Button type="submit" leftSection={<IconSnowflake size={16} />} loading={create.isPending}>
              Activate freeze
            </Button>
          </Group>
        </form>
      )}
      <PageState query={query}>
        {(list) =>
          list.length === 0 ? (
            <Alert color="gray">No deployment freeze windows defined.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Pattern</Table.Th>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((f) => (
                  <Table.Tr key={f.id}>
                    <Table.Td fw={600}>{f.name}</Table.Td>
                    <Table.Td>
                      <Code>{f.environmentPattern}</Code>
                    </Table.Td>
                    <Table.Td>{f.projectId === null ? 'Organization' : 'Project'}</Table.Td>
                    <Table.Td>
                      <Badge color={f.active ? 'indigo' : 'gray'}>{f.active ? 'active' : 'inactive'}</Badge>
                    </Table.Td>
                    <Table.Td>
                      {canManage && (!projectSlug || f.projectId !== null) && (
                        <Button size="xs" color="red" variant="subtle" onClick={() => del.mutate(f.id)}>
                          <IconTrash size={14} />
                        </Button>
                      )}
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

export function DeploymentTemplatesPanel({
  projectSlug,
  canManage,
}: {
  projectSlug?: string
  canManage: boolean
}) {
  const qc = useQueryClient()
  const key = projectSlug ? ['cd-templates', projectSlug] : ['org-cd-templates']
  const query = useQuery({
    queryKey: key,
    queryFn: () => (projectSlug ? api.projectDeploymentTemplates(projectSlug) : api.orgDeploymentTemplates()),
  })
  const [name, setName] = useState('')
  const [strategy, setStrategy] = useState('basic')
  const [minApprovals, setMinApprovals] = useState(0)
  const [script, setScript] = useState('echo Deploying release')

  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => {
      const payload = {
        name,
        description: '',
        strategy,
        stepsScript: script,
        variables: {},
        minApprovals,
      }
      return projectSlug
        ? api.createProjectDeploymentTemplate(projectSlug, payload)
        : api.createOrgDeploymentTemplate(payload)
    },
    onSuccess: () => {
      setName('')
      refresh()
    },
    onError,
  })

  const del = useMutation({
    mutationFn: (id: number) =>
      projectSlug ? api.deleteProjectDeploymentTemplate(projectSlug, id) : api.deleteOrgDeploymentTemplate(id),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      <Text fw={700}>Deployment Templates</Text>
      {canManage && (
        <Card withBorder>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              create.mutate()
            }}
          >
            <Stack>
              <Group grow>
                <TextInput label="Template name" placeholder="Standard Web Deploy" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
                <Select label="Strategy" data={['basic', 'rolling', 'multi_env']} value={strategy} onChange={(v) => v && setStrategy(v)} />
                <NumberInput label="Min approvals" min={0} max={20} value={minApprovals} onChange={(v) => setMinApprovals(Number(v) || 0)} />
              </Group>
              <Textarea label="Deploy script" autosize minRows={2} value={script} onChange={(e) => setScript(e.currentTarget.value)} />
              <Group justify="flex-end">
                <Checkbox label="Template ready" checked readOnly />
                <Button type="submit" loading={create.isPending}>
                  Create template
                </Button>
              </Group>
            </Stack>
          </form>
        </Card>
      )}
      <PageState query={query}>
        {(list) =>
          list.length === 0 ? (
            <Alert color="gray">No deployment templates yet.</Alert>
          ) : (
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Name</Table.Th>
                  <Table.Th>Strategy</Table.Th>
                  <Table.Th>Approvals</Table.Th>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((t) => (
                  <Table.Tr key={t.id}>
                    <Table.Td fw={600}>
                      {t.name} ({t.slug})
                    </Table.Td>
                    <Table.Td>{t.strategy}</Table.Td>
                    <Table.Td>{t.minApprovals}</Table.Td>
                    <Table.Td>{t.projectId === null ? 'Organization' : 'Project'}</Table.Td>
                    <Table.Td>
                      {canManage && (!projectSlug || t.projectId !== null) && (
                        <Button size="xs" color="red" variant="subtle" onClick={() => del.mutate(t.id)}>
                          <IconTrash size={14} />
                        </Button>
                      )}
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
