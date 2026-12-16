import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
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
  IconCloud,
  IconHistory,
  IconLock,
  IconLockOpen,
  IconPlayerPlay,
  IconPlus,
  IconRefresh,
  IconTrash,
  IconWand,
  IconX,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import {
  api,
  type IacModule,
  type IacPolicy,
  type IacResourceRecord,
  type IacRun,
  type IacTemplate,
  type IacWorkspace,
} from '../api'
import { timeAgo } from '../pages/RepoPage'
import { PageState } from './PageState'

type IacSection = 'workspaces' | 'modules' | 'templates' | 'resources' | 'policies'

const SAMPLE_TF = `resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
  region     = "us-east-1"
}

resource "aws_instance" "web" {
  instance_type = "t3.medium"
  count         = 2
  encrypted     = true
  region        = "us-east-1"
}`

export function IacPanel({
  projectSlug,
  canPush,
  canApprove,
}: {
  projectSlug: string
  canPush: boolean
  canApprove: boolean
}) {
  const [section, setSection] = useState<IacSection>('workspaces')
  return (
    <Stack gap="md">
      <SegmentedControl
        size="xs"
        value={section}
        onChange={(v) => setSection(v as IacSection)}
        data={[
          { label: 'Workspaces & Runs', value: 'workspaces' },
          { label: 'Module Registry', value: 'modules' },
          { label: 'Templates', value: 'templates' },
          { label: 'Multi-Cloud Resources', value: 'resources' },
          { label: 'Policies & Budgets', value: 'policies' },
        ]}
      />
      {section === 'workspaces' && (
        <WorkspacesSection projectSlug={projectSlug} canPush={canPush} canApprove={canApprove} />
      )}
      {section === 'modules' && <ModulesSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'templates' && (
        <IacTemplatesPanel projectSlug={projectSlug} canManage={canPush} />
      )}
      {section === 'resources' && <ResourcesSection projectSlug={projectSlug} />}
      {section === 'policies' && <PoliciesSection projectSlug={projectSlug} canPush={canPush} />}
    </Stack>
  )
}

function WorkspacesSection({
  projectSlug,
  canPush,
  canApprove,
}: {
  projectSlug: string
  canPush: boolean
  canApprove: boolean
}) {
  const qc = useQueryClient()
  const workspaces = useQuery({
    queryKey: ['iac-workspaces', projectSlug],
    queryFn: () => api.iacWorkspaces(projectSlug),
  })
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const detail = useQuery({
    queryKey: ['iac-workspace-detail', projectSlug, selectedId],
    queryFn: () => api.iacWorkspaceDetail(projectSlug, selectedId!),
    enabled: selectedId !== null,
  })
  const [creating, setCreating] = useState(false)
  const [name, setName] = useState('')
  const [engine, setEngine] = useState('terraform')
  const [clouds, setClouds] = useState<string[]>(['aws'])
  const [inlineHcl, setInlineHcl] = useState(SAMPLE_TF)
  const [requiresApproval, setRequiresApproval] = useState(true)

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['iac-workspaces', projectSlug] })
    if (selectedId !== null) {
      qc.invalidateQueries({ queryKey: ['iac-workspace-detail', projectSlug, selectedId] })
    }
    qc.invalidateQueries({ queryKey: ['iac-resources', projectSlug] })
  }

  const create = useMutation({
    mutationFn: () =>
      api.createIacWorkspace(projectSlug, {
        name,
        engine,
        cloudProviders: clouds,
        inlineHcl,
        requiresApproval,
        autoApply: !requiresApproval,
      }),
    onSuccess: (ws) => {
      setName('')
      setCreating(false)
      setSelectedId(ws.id)
      refresh()
    },
  })

  const runAction = useMutation({
    mutationFn: ({ id, apply, destroy }: { id: number; apply: boolean; destroy: boolean }) =>
      api.runIacPlanOrApply(projectSlug, id, { apply, destroy }),
    onSuccess: (r) => {
      refresh()
      notifications.show({
        color: r.policyPassed ? 'teal' : 'red',
        message: `${r.operation} run #${r.id}: ${r.status} (+${r.addCount} ~${r.changeCount} -${r.destroyCount}, $${r.monthlyCostAfter.toFixed(2)}/mo)`,
      })
    },
  })

  const approve = useMutation({
    mutationFn: (runId: number) => api.approveIacRun(projectSlug, runId),
    onSuccess: refresh,
  })
  const reject = useMutation({
    mutationFn: (runId: number) => api.rejectIacRun(projectSlug, runId),
    onSuccess: refresh,
  })
  const drift = useMutation({
    mutationFn: (id: number) => api.checkIacDrift(projectSlug, id),
    onSuccess: (res) => {
      refresh()
      notifications.show({
        color: res.drifted ? 'orange' : 'teal',
        message: res.drifted ? `Detected ${res.items.length} drifted resource(s)` : 'No drift detected',
      })
    },
  })
  const remediate = useMutation({
    mutationFn: (id: number) => api.remediateIacDrift(projectSlug, id),
    onSuccess: refresh,
  })
  const rollback = useMutation({
    mutationFn: ({ id, serial }: { id: number; serial: number }) =>
      api.rollbackIacWorkspace(projectSlug, id, serial),
    onSuccess: refresh,
  })
  const toggleLock = useMutation({
    mutationFn: ({ id, lock }: { id: number; lock: boolean }) =>
      lock ? api.lockIacWorkspace(projectSlug, id) : api.unlockIacWorkspace(projectSlug, id),
    onSuccess: refresh,
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <div>
          <Title order={4}>Infrastructure Workspaces</Title>
          <Text size="sm" c="dimmed">
            Terraform, OpenTofu, Terragrunt, AWS CDK &amp; Ansible execution with remote HTTP state &amp; approvals.
          </Text>
        </div>
        {canPush && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setCreating((v) => !v)}>
            {creating ? 'Cancel' : 'New Workspace'}
          </Button>
        )}
      </Group>

      {creating && (
        <Card withBorder>
          <Stack>
            {create.error && <Alert color="red">{create.error.message}</Alert>}
            <Group grow>
              <TextInput
                label="Workspace Name"
                placeholder="prod-network-aws"
                value={name}
                onChange={(e) => setName(e.currentTarget.value)}
                required
              />
              <Select
                label="IaC Engine"
                value={engine}
                data={['terraform', 'opentofu', 'terragrunt', 'cdk', 'ansible']}
                onChange={(v) => v && setEngine(v)}
              />
              <MultiSelect
                label="Cloud Providers"
                value={clouds}
                data={['aws', 'gcp', 'azure', 'kubernetes', 'custom']}
                onChange={setClouds}
              />
            </Group>
            <Textarea
              label="Infrastructure Definition (HCL / CDK / Ansible YAML)"
              minRows={5}
              autosize
              styles={{ input: { fontFamily: 'monospace' } }}
              value={inlineHcl}
              onChange={(e) => setInlineHcl(e.currentTarget.value)}
            />
            <Group justify="space-between">
              <Switch
                label="Require approval before apply"
                checked={requiresApproval}
                onChange={(e) => setRequiresApproval(e.currentTarget.checked)}
              />
              <Button loading={create.isPending} onClick={() => create.mutate()}>
                Create Workspace
              </Button>
            </Group>
          </Stack>
        </Card>
      )}

      <PageState query={workspaces}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="md">
              <Text size="sm" c="dimmed">
                No IaC workspaces created yet.
              </Text>
            </Card>
          ) : (
            <SimpleGrid cols={{ base: 1, md: 2 }}>
              {list.map((w: IacWorkspace) => (
                <Card key={w.id} withBorder>
                  <Group justify="space-between" mb="xs">
                    <Group gap="xs">
                      <Button variant="subtle" size="xs" px={4} onClick={() => setSelectedId(w.id)}>
                        {w.name}
                      </Button>
                      <Badge size="xs" variant="light">
                        {w.engine}
                      </Badge>
                      <Badge
                        size="xs"
                        color={w.status === 'drifted' || w.status === 'failed' ? 'red' : w.status === 'applied' ? 'teal' : 'blue'}
                      >
                        {w.status}
                      </Badge>
                    </Group>
                    <Code>serial #{w.currentStateSerial}</Code>
                  </Group>
                  <Group gap={4} mb="xs">
                    {w.cloudProviders.map((c) => (
                      <Badge key={c} size="xs" variant="outline">
                        {c}
                      </Badge>
                    ))}
                  </Group>
                  {canPush && (
                    <Group gap={6} wrap="wrap">
                      <Button
                        size="compact-xs"
                        variant="light"
                        leftSection={<IconPlayerPlay size={12} />}
                        onClick={() => runAction.mutate({ id: w.id, apply: false, destroy: false })}
                      >
                        Plan
                      </Button>
                      <Button
                        size="compact-xs"
                        color="teal"
                        onClick={() => runAction.mutate({ id: w.id, apply: true, destroy: false })}
                      >
                        Apply
                      </Button>
                      <Button
                        size="compact-xs"
                        variant="light"
                        color="orange"
                        leftSection={<IconRefresh size={12} />}
                        onClick={() => drift.mutate(w.id)}
                      >
                        Drift
                      </Button>
                      {w.status === 'drifted' && (
                        <Button
                          size="compact-xs"
                          color="orange"
                          leftSection={<IconWand size={12} />}
                          onClick={() => remediate.mutate(w.id)}
                        >
                          Remediate
                        </Button>
                      )}
                      <ActionIcon
                        size="sm"
                        variant="subtle"
                        onClick={() => toggleLock.mutate({ id: w.id, lock: !w.lockId })}
                      >
                        {w.lockId ? <IconLockOpen size={14} /> : <IconLock size={14} />}
                      </ActionIcon>
                    </Group>
                  )}
                </Card>
              ))}
            </SimpleGrid>
          )
        }
      </PageState>

      {selectedId !== null && detail.data && (
        <Card withBorder>
          <Group justify="space-between" mb="sm">
            <Title order={5}>Workspace: {detail.data.workspace.name}</Title>
            <Button size="xs" variant="subtle" onClick={() => setSelectedId(null)}>
              Close
            </Button>
          </Group>
          <Text size="xs" c="dimmed" mb="xs">
            Terraform HTTP State endpoint:{' '}
            <Code>{`${window.location.origin}/pkg/${projectSlug}/tfstate/${detail.data.workspace.slug}`}</Code>
          </Text>
          <Title order={6} mt="sm" mb={4}>
            Run History &amp; Cost Estimates
          </Title>
          <Table verticalSpacing={4}>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Run</Table.Th>
                <Table.Th>Diff</Table.Th>
                <Table.Th>Monthly Cost</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {detail.data.runs.map((r: IacRun) => (
                <Table.Tr key={r.id}>
                  <Table.Td>
                    <Code>#{r.id}</Code> {r.operation} ({r.engine})
                  </Table.Td>
                  <Table.Td>
                    +{r.addCount} ~{r.changeCount} -{r.destroyCount}
                  </Table.Td>
                  <Table.Td>
                    ${r.monthlyCostAfter.toFixed(2)}/mo ({r.monthlyCostDelta >= 0 ? '+' : ''}
                    {r.monthlyCostDelta.toFixed(2)})
                  </Table.Td>
                  <Table.Td>
                    <Badge
                      size="xs"
                      color={
                        r.status === 'applied' || r.status === 'rolled_back'
                          ? 'teal'
                          : r.status === 'policy_blocked' || r.status === 'rejected'
                            ? 'red'
                            : 'yellow'
                      }
                    >
                      {r.status}
                    </Badge>
                  </Table.Td>
                  <Table.Td align="right">
                    {canApprove && r.status === 'awaiting_approval' && (
                      <Group gap={4} justify="flex-end">
                        <ActionIcon size="sm" color="teal" onClick={() => approve.mutate(r.id)}>
                          <IconCheck size={14} />
                        </ActionIcon>
                        <ActionIcon size="sm" color="red" onClick={() => reject.mutate(r.id)}>
                          <IconX size={14} />
                        </ActionIcon>
                      </Group>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>

          {detail.data.states.length > 0 && (
            <>
              <Title order={6} mt="md" mb={4}>
                State Versions &amp; Rollback
              </Title>
              <Group gap="xs" wrap="wrap">
                {detail.data.states.map((s) => (
                  <Button
                    key={s.id}
                    size="compact-xs"
                    variant="outline"
                    leftSection={<IconHistory size={12} />}
                    onClick={() => rollback.mutate({ id: detail.data!.workspace.id, serial: s.serial })}
                  >
                    Restore serial #{s.serial} ({s.resourcesCount} res)
                  </Button>
                ))}
              </Group>
            </>
          )}
        </Card>
      )}
    </Stack>
  )
}

function ModulesSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const modules = useQuery({
    queryKey: ['iac-modules', projectSlug],
    queryFn: () => api.iacModules(projectSlug),
  })
  const [open, setOpen] = useState(false)
  const [namespace, setNamespace] = useState('acme')
  const [name, setName] = useState('vpc')
  const [provider, setProvider] = useState('aws')
  const [version, setVersion] = useState('1.0.0')
  const [hcl, setHcl] = useState(SAMPLE_TF)

  const publish = useMutation({
    mutationFn: () =>
      api.publishIacModule(projectSlug, {
        namespace,
        name,
        provider,
        engine: 'terraform',
        version,
        definitionHcl: hcl,
      }),
    onSuccess: () => {
      setOpen(false)
      qc.invalidateQueries({ queryKey: ['iac-modules', projectSlug] })
      notifications.show({ color: 'teal', message: `Published ${namespace}/${name}/${provider} v${version}` })
    },
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <Title order={4}>Private IaC Module Registry</Title>
        {canPush && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setOpen(true)}>
            Publish Module Version
          </Button>
        )}
      </Group>
      <PageState query={modules}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="md">
              <Text size="sm" c="dimmed">
                No IaC modules published yet.
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="xs" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Module</Table.Th>
                    <Table.Th>Provider</Table.Th>
                    <Table.Th>Engine</Table.Th>
                    <Table.Th>Updated</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((m: IacModule) => (
                    <Table.Tr key={m.id}>
                      <Table.Td>
                        <Code>
                          {m.namespace}/{m.name}
                        </Code>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs">{m.provider}</Badge>
                      </Table.Td>
                      <Table.Td>{m.engine}</Table.Td>
                      <Table.Td>{timeAgo(m.updatedAt)}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )
        }
      </PageState>
      <Modal opened={open} onClose={() => setOpen(false)} title="Publish IaC Module" size="lg">
        <Stack>
          <Group grow>
            <TextInput label="Namespace" value={namespace} onChange={(e) => setNamespace(e.currentTarget.value)} />
            <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <TextInput label="Provider" value={provider} onChange={(e) => setProvider(e.currentTarget.value)} />
            <TextInput label="Version" value={version} onChange={(e) => setVersion(e.currentTarget.value)} />
          </Group>
          <Textarea
            label="Module HCL"
            minRows={5}
            autosize
            styles={{ input: { fontFamily: 'monospace' } }}
            value={hcl}
            onChange={(e) => setHcl(e.currentTarget.value)}
          />
          <Group justify="flex-end">
            <Button loading={publish.isPending} onClick={() => publish.mutate()}>
              Publish
            </Button>
          </Group>
        </Stack>
      </Modal>
    </Stack>
  )
}

export function IacTemplatesPanel({
  projectSlug,
  canManage,
}: {
  projectSlug?: string
  canManage: boolean
}) {
  const qc = useQueryClient()
  const key = ['iac-templates', projectSlug ?? 'org']
  const listQuery = useQuery({
    queryKey: key,
    queryFn: () => (projectSlug ? api.projectIacTemplates(projectSlug) : api.adminIacTemplates()),
  })
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [engine, setEngine] = useState('opentofu')
  const [cloud, setCloud] = useState('multi-cloud')
  const [hcl, setHcl] = useState(SAMPLE_TF)

  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const create = useMutation({
    mutationFn: () => {
      const body = { name, engine, cloudProvider: cloud, definitionHcl: hcl }
      return projectSlug ? api.createProjectIacTemplate(projectSlug, body) : api.adminCreateIacTemplate(body)
    },
    onSuccess: () => {
      setName('')
      setOpen(false)
      refresh()
    },
  })

  const remove = useMutation({
    mutationFn: (id: number) =>
      projectSlug ? api.deleteProjectIacTemplate(projectSlug, id) : api.adminDeleteIacTemplate(id),
    onSuccess: refresh,
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <Title order={4}>Infrastructure Templates</Title>
        {canManage && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setOpen((v) => !v)}>
            {open ? 'Cancel' : 'New Template'}
          </Button>
        )}
      </Group>
      {open && (
        <Card withBorder>
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault()
              create.mutate()
            }}
          >
            <Stack>
              <Group grow>
                <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
                <Select label="Engine" value={engine} data={['terraform', 'opentofu', 'terragrunt', 'cdk', 'ansible']} onChange={(v) => v && setEngine(v)} />
                <Select label="Cloud" value={cloud} data={['aws', 'gcp', 'azure', 'kubernetes', 'multi-cloud']} onChange={(v) => v && setCloud(v)} />
              </Group>
              <Textarea label="Definition" minRows={4} autosize value={hcl} onChange={(e) => setHcl(e.currentTarget.value)} />
              <Group justify="flex-end">
                <Button type="submit" loading={create.isPending}>
                  Save Template
                </Button>
              </Group>
            </Stack>
          </form>
        </Card>
      )}
      <PageState query={listQuery}>
        {(list) => (
          <Stack gap="xs">
            {list.map((t: IacTemplate) => (
              <Card key={t.id} withBorder>
                <Group justify="space-between">
                  <Group gap="xs">
                    <Text fw={600}>{t.name}</Text>
                    <Badge size="xs">{t.engine}</Badge>
                    <Badge size="xs" variant="outline">
                      {t.cloudProvider}
                    </Badge>
                  </Group>
                  {canManage && (!projectSlug || t.projectId !== null) && (
                    <ActionIcon size="sm" color="red" variant="subtle" onClick={() => remove.mutate(t.id)}>
                      <IconTrash size={14} />
                    </ActionIcon>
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

function ResourcesSection({ projectSlug }: { projectSlug: string }) {
  const summary = useQuery({
    queryKey: ['iac-resources', projectSlug],
    queryFn: () => api.projectIacResources(projectSlug),
  })
  return (
    <PageState query={summary}>
      {(s) => (
        <Stack gap="md">
          <SimpleGrid cols={{ base: 1, md: 3 }}>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Tracked Multi-Cloud Resources
              </Text>
              <Title order={2}>{s.totalResources}</Title>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Estimated Monthly Run Rate
              </Text>
              <Title order={2}>${s.totalMonthlyCostUsd.toFixed(2)}/mo</Title>
            </Card>
            <Card withBorder>
              <Text size="xs" c="dimmed">
                Drifted Resources
              </Text>
              <Title order={2} c={s.driftedResources > 0 ? 'orange' : 'teal'}>
                {s.driftedResources}
              </Title>
            </Card>
          </SimpleGrid>
          <Card withBorder p={0}>
            <Table verticalSpacing="xs" horizontalSpacing="md">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Address</Table.Th>
                  <Table.Th>Cloud</Table.Th>
                  <Table.Th>Region</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th>Est. Cost</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {s.resources.map((r: IacResourceRecord) => (
                  <Table.Tr key={r.id}>
                    <Table.Td>
                      <Code>{r.address}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" leftSection={<IconCloud size={11} />}>
                        {r.cloudProvider}
                      </Badge>
                    </Table.Td>
                    <Table.Td>{r.region}</Table.Td>
                    <Table.Td>
                      <Badge size="xs" color={r.status === 'drifted' ? 'orange' : 'teal'}>
                        {r.status}
                      </Badge>
                    </Table.Td>
                    <Table.Td>${r.estimatedMonthlyCost.toFixed(2)}/mo</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
        </Stack>
      )}
    </PageState>
  )
}

function PoliciesSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const policies = useQuery({
    queryKey: ['iac-policies', projectSlug],
    queryFn: () => api.iacPolicies(projectSlug),
  })
  const [name, setName] = useState('FinOps & Ingress Guardrail')
  const [maxCost, setMaxCost] = useState(500)
  const [blockDestroy, setBlockDestroy] = useState(true)

  const create = useMutation({
    mutationFn: () =>
      api.createIacPolicy(projectSlug, {
        name,
        maxMonthlyCostUsd: maxCost,
        maxMonthlyDeltaUsd: maxCost,
        blockDestroy,
        forbidPublicIngress: true,
        requireEncryption: true,
        allowedClouds: ['aws', 'gcp', 'azure', 'kubernetes'],
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['iac-policies', projectSlug] }),
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Card withBorder>
          <Group grow align="flex-end">
            <TextInput label="Policy Name" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <NumberInput label="Monthly Budget Cap ($)" min={0} value={maxCost} onChange={(v) => setMaxCost(Number(v) || 0)} />
            <Switch label="Block Destroys" checked={blockDestroy} onChange={(e) => setBlockDestroy(e.currentTarget.checked)} />
            <Button loading={create.isPending} onClick={() => create.mutate()}>
              Save Guardrail
            </Button>
          </Group>
        </Card>
      )}
      <PageState query={policies}>
        {(list) => (
          <Stack gap="xs">
            {list.map((p: IacPolicy) => (
              <Card key={p.id} withBorder>
                <Group justify="space-between">
                  <div>
                    <Text fw={600}>{p.name}</Text>
                    <Text size="xs" c="dimmed">
                      Budget cap: ${p.maxMonthlyCostUsd}/mo · Block destroy: {p.blockDestroy ? 'yes' : 'no'} ·
                      Forbid 0.0.0.0/0: {p.forbidPublicIngress ? 'yes' : 'no'}
                    </Text>
                  </div>
                </Group>
              </Card>
            ))}
          </Stack>
        )}
      </PageState>
    </Stack>
  )
}
