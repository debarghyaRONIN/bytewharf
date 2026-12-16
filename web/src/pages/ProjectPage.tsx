import {
  Alert,
  Anchor,
  Badge,
  Breadcrumbs,
  Button,
  Card,
  Checkbox,
  Group,
  Modal,
  Select,
  Stack,
  Switch,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconBook2, IconBox, IconFileSearch, IconGauge, IconGitBranch, IconKey, IconPlus, IconRocket, IconSettings, IconShieldCheck, IconTerminal2, IconUsers, IconWebhook, IconArchive } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import { api, type ProjectSettingsView, type ProjectWithRole, type RemoteInput } from '../api'
import { AccessBindings } from '../components/AccessBindings'
import { AuditLogPanel } from '../components/AuditLogPanel'
import { ProjectCdPanel } from '../components/DeploymentsPanel'
import { ProjectOperationsPanel } from '../components/OperationsPanel'
import { PageState } from '../components/PageState'
import { ProjectPackagesPanel } from '../components/PackagesPanel'
import { RegistryOpsPanel } from '../components/RegistryOpsPanel'
import { IacPanel } from '../components/IacPanel'
import { DbDevOpsPanel } from '../components/DbDevOpsPanel'
import { FeatureFlagsPanel } from '../components/FeatureFlagsPanel'
import { ChaosPanel } from '../components/ChaosPanel'
import { ObservabilityPanel } from '../components/ObservabilityPanel'
import { PortalPanel } from '../components/PortalPanel'
import { CostPanel } from '../components/CostPanel'
import { InsightsPanel } from '../components/InsightsPanel'
import { ReleasesPanel } from '../components/ReleasesPanel'
import { IntegrationsPanel } from '../components/IntegrationsPanel'
import { AppSecPanel } from '../components/AppSecPanel'
import { AiAssistantPanel } from '../components/AiAssistantPanel'
import { TestingPanel } from '../components/TestingPanel'
import { SecurityPanel } from '../components/SecurityPanel'
import { SupplyChainPanel } from '../components/SupplyChainPanel'
import { ProjectTargetsPanel } from '../components/TargetsPanel'
import { WorkspaceTemplatesPanel } from '../components/WorkspaceTemplatesPanel'
import { WebhooksPanel } from './Automation'
import { SecretsPanel } from './CiSettings'
import { ImagesPanel } from './Images'
import { RemoteFields } from './Remotes'

export function ProjectPage() {
  const { project: slug = '' } = useParams()
  const project = useQuery({ queryKey: ['project', slug], queryFn: () => api.project(slug) })

  return (
    <PageState query={project}>
      {(p) => {
        const has = (perm: string) => p.permissions.includes(perm)
        return (
          <Stack>
            <Breadcrumbs>
              <Anchor component={Link} to="/">
                Projects
              </Anchor>
              <Text>{p.slug}</Text>
            </Breadcrumbs>
            <Group justify="space-between" align="flex-start">
              <div>
                <Title order={2}>{p.name}</Title>
                {p.description && <Text c="dimmed">{p.description}</Text>}
              </div>
              <Badge variant="light" size="lg">
                {p.limited ? 'Repository access' : `Your role: ${p.role}`}
              </Badge>
            </Group>
            <Tabs defaultValue="repos" keepMounted={false}>
              <Tabs.List>
                <Tabs.Tab value="repos" leftSection={<IconBook2 size={16} />}>
                  Repositories
                </Tabs.Tab>
                {!p.limited && (
                  <Tabs.Tab value="deployments" leftSection={<IconRocket size={16} />}>
                    Deployments
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="targets" leftSection={<IconBox size={16} />}>
                    Targets &amp; Helm
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="images" leftSection={<IconBox size={16} />}>
                    Images
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="packages" leftSection={<IconBox size={16} />}>
                    Packages
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="registry-ops" leftSection={<IconArchive size={16} />}>
                    Registry operations
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="supply-chain" leftSection={<IconShieldCheck size={16} />}>
                    Supply chain
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="security" leftSection={<IconShieldCheck size={16} />}>
                    Security
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="iac" leftSection={<IconTerminal2 size={16} />}>
                    Infrastructure
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="databases" leftSection={<IconBox size={16} />}>
                    Databases
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="flags" leftSection={<IconGitBranch size={16} />}>
                    Feature Flags
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="testing" leftSection={<IconShieldCheck size={16} />}>
                    Testing &amp; QA
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="chaos" leftSection={<IconGauge size={16} />}>
                    Chaos
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="observability" leftSection={<IconGauge size={16} />}>
                    Observability
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="portal" leftSection={<IconBook2 size={16} />}>
                    Portal
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="cost" leftSection={<IconGauge size={16} />}>
                    Cost
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="insights" leftSection={<IconGauge size={16} />}>
                    Insights
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="releases" leftSection={<IconRocket size={16} />}>
                    Releases
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="integrations" leftSection={<IconWebhook size={16} />}>
                    Integrations
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="appsec" leftSection={<IconShieldCheck size={16} />}>
                    App &amp; AI Sec
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="ai" leftSection={<IconRocket size={16} />}>
                    AI &amp; Agents
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="members" leftSection={<IconUsers size={16} />}>
                    Access
                  </Tabs.Tab>
                )}
                {has('secrets.manage') && (
                  <Tabs.Tab value="secrets" leftSection={<IconKey size={16} />}>
                    Secrets
                  </Tabs.Tab>
                )}
                {has('webhooks.manage') && (
                  <Tabs.Tab value="webhooks" leftSection={<IconWebhook size={16} />}>
                    Webhooks
                  </Tabs.Tab>
                )}
                {has('audit.read') && (
                  <Tabs.Tab value="audit" leftSection={<IconFileSearch size={16} />}>
                    Audit log
                  </Tabs.Tab>
                )}
                {has('project.manage') && (
                  <Tabs.Tab value="templates" leftSection={<IconTerminal2 size={16} />}>
                    Workspace templates
                  </Tabs.Tab>
                )}
                {!p.limited && (
                  <Tabs.Tab value="usage" leftSection={<IconGauge size={16} />}>
                    Usage &amp; Quotas
                  </Tabs.Tab>
                )}
                {has('project.manage') && (
                  <Tabs.Tab value="settings" leftSection={<IconSettings size={16} />}>
                    Settings
                  </Tabs.Tab>
                )}
              </Tabs.List>
              <Tabs.Panel value="repos" pt="md">
                <RepoList project={p} />
              </Tabs.Panel>
              {!p.limited && (
                <Tabs.Panel value="deployments" pt="md">
                  <ProjectCdPanel
                    projectSlug={p.slug}
                    canDeploy={has('pipelines.run')}
                    canApprove={has('pipelines.approve')}
                    canManage={has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="targets" pt="md">
                  <ProjectTargetsPanel
                    projectSlug={p.slug}
                    canManage={has('project.manage')}
                    canDeploy={has('pipelines.run')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="images" pt="md">
                  <ImagesPanel project={p} />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="packages" pt="md">
                  <ProjectPackagesPanel
                    projectSlug={p.slug}
                    canPush={has('registry.push') || has('code.write')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="registry-ops" pt="md">
                  <RegistryOpsPanel projectSlug={p.slug} canPush={has('registry.push')} />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="supply-chain" pt="md">
                  <SupplyChainPanel
                    projectSlug={p.slug}
                    canPush={has('registry.push') || has('code.write')}
                    canManage={has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="security" pt="md">
                  <SecurityPanel
                    projectSlug={p.slug}
                    canPush={has('registry.push') || has('code.write')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="iac" pt="md">
                  <IacPanel
                    projectSlug={p.slug}
                    canPush={has('registry.push') || has('code.write')}
                    canApprove={has('pipelines.approve') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="databases" pt="md">
                  <DbDevOpsPanel
                    projectSlug={p.slug}
                    canPush={has('registry.push') || has('code.write')}
                    canApprove={has('pipelines.approve') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="flags" pt="md">
                  <FeatureFlagsPanel
                    projectSlug={p.slug}
                    canPush={has('registry.push') || has('code.write')}
                    canApprove={has('pipelines.approve') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="testing" pt="md">
                  <TestingPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="chaos" pt="md">
                  <ChaosPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                    canManage={has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="observability" pt="md">
                  <ObservabilityPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                    canManage={has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="portal" pt="md">
                  <PortalPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="cost" pt="md">
                  <CostPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                    canManage={has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="insights" pt="md">
                  <InsightsPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="releases" pt="md">
                  <ReleasesPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                    canApprove={has('pipelines.approve') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="integrations" pt="md">
                  <IntegrationsPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                    canManage={has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="appsec" pt="md">
                  <AppSecPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="ai" pt="md">
                  <AiAssistantPanel
                    projectSlug={p.slug}
                    canWrite={has('pipelines.run') || has('code.write') || has('project.manage')}
                    canApprove={has('pipelines.approve') || has('project.manage')}
                    canManage={has('project.manage')}
                  />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="members" pt="md">
                  <ProjectAccessPanel project={p} />
                </Tabs.Panel>
              )}
              {has('secrets.manage') && (
                <Tabs.Panel value="secrets" pt="md">
                  <SecretsPanel project={p.slug} />
                </Tabs.Panel>
              )}
              {has('webhooks.manage') && (
                <Tabs.Panel value="webhooks" pt="md">
                  <WebhooksPanel project={p} />
                </Tabs.Panel>
              )}
              {has('audit.read') && (
                <Tabs.Panel value="audit" pt="md">
                  <AuditLogPanel project={p.slug} />
                </Tabs.Panel>
              )}
              {has('project.manage') && (
                <Tabs.Panel value="templates" pt="md">
                  <WorkspaceTemplatesPanel project={p.slug} />
                </Tabs.Panel>
              )}
              {!p.limited && (
                <Tabs.Panel value="usage" pt="md">
                  <ProjectOperationsPanel projectSlug={p.slug} canManage={has('project.manage')} />
                </Tabs.Panel>
              )}
              {has('project.manage') && (
                <Tabs.Panel value="settings" pt="md">
                  <ProjectSettingsPanel project={p} />
                </Tabs.Panel>
              )}
            </Tabs>
          </Stack>
        )
      }}
    </PageState>
  )
}

function RepoList({ project }: { project: ProjectWithRole }) {
  const repos = useQuery({ queryKey: ['repos', project.slug], queryFn: () => api.repos(project.slug) })
  const [opened, { open, close }] = useDisclosure(false)
  const canCreate = project.permissions.includes('repos.manage')

  return (
    <Stack>
      {canCreate && (
        <Group justify="flex-end">
          <Button leftSection={<IconPlus size={16} />} onClick={open}>
            New repository
          </Button>
        </Group>
      )}
      <PageState query={repos}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="xl">
              <Text c="dimmed" ta="center">
                No repositories yet.{canCreate ? ' Create one to push code to.' : ''}
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              {list.map((r) => (
                <Link key={r.id} to={`/${project.slug}/${r.slug}`} className="file-row" style={{ padding: '14px 18px' }}>
                  <IconBook2 size={18} color="var(--mantine-color-teal-7)" />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <Text fw={600}>{r.slug}</Text>
                    {r.description && (
                      <Text size="sm" c="dimmed" truncate>
                        {r.description}
                      </Text>
                    )}
                  </div>
                  {r.empty ? (
                    <Badge variant="light" color="gray">
                      Empty
                    </Badge>
                  ) : (
                    <Group gap={4} c="dimmed">
                      <IconGitBranch size={14} />
                      <Text size="sm">{r.defaultBranch}</Text>
                    </Group>
                  )}
                </Link>
              ))}
            </Card>
          )
        }
      </PageState>
      <Modal opened={opened} onClose={close} title="New repository">
        <CreateRepoForm project={project.slug} onDone={close} />
      </Modal>
    </Stack>
  )
}

function CreateRepoForm({ project, onDone }: { project: string; onDone: () => void }) {
  const [slug, setSlug] = useState('')
  const [description, setDescription] = useState('')
  const [defaultBranch, setDefaultBranch] = useState('')
  const [importing, setImporting] = useState(false)
  const [source, setSource] = useState<RemoteInput>({ url: '', mirror: false, intervalMinutes: 60 })
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const create = useMutation({
    mutationFn: () => api.createRepo(project, { slug, description, defaultBranch, import: importing ? source : undefined }),
    onSuccess: (r) => {
      queryClient.invalidateQueries({ queryKey: ['repos', project] })
      onDone()
      navigate(`/${project}/${r.slug}`)
    },
  })

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    create.mutate()
  }

  return (
    <form onSubmit={onSubmit}>
      <Stack>
        {create.error && <Alert color="red">{create.error.message}</Alert>}
        <TextInput label="Name" value={slug} onChange={(e) => setSlug(e.currentTarget.value.toLowerCase())} required data-autofocus />
        <Textarea label="Description" value={description} onChange={(e) => setDescription(e.currentTarget.value)} autosize minRows={2} />
        <Checkbox
          label="Import from another server"
          checked={importing}
          onChange={(e) => setImporting(e.currentTarget.checked)}
        />
        {importing ? (
          <>
            <RemoteFields value={source} onChange={setSource} />
            <Checkbox
              label="Keep it as a read-only mirror"
              description="Fetch changes from the source every hour; pushes here are refused."
              checked={!!source.mirror}
              onChange={(e) => setSource({ ...source, mirror: e.currentTarget.checked })}
            />
          </>
        ) : (
          <TextInput
            label="Default branch"
            placeholder="Project default"
            value={defaultBranch}
            onChange={(e) => setDefaultBranch(e.currentTarget.value)}
          />
        )}
        <Group justify="flex-end">
          <Button type="submit" loading={create.isPending}>
            {importing ? 'Import repository' : 'Create repository'}
          </Button>
        </Group>
      </Stack>
    </form>
  )
}

function ProjectAccessPanel({ project }: { project: ProjectWithRole }) {
  const access = useQuery({ queryKey: ['project-access', project.slug], queryFn: () => api.projectAccess(project.slug) })
  const canManage = project.permissions.includes('project.manage')

  return (
    <PageState query={access}>
      {(view) => (
        <AccessBindings
          queryKey={['project-access', project.slug]}
          bindings={view.bindings}
          inherited={view.inherited}
          canManage={canManage}
          onAdd={(b) => api.addProjectBinding(project.slug, b)}
          onRemove={(id) => api.removeProjectBinding(project.slug, id)}
        />
      )}
    </PageState>
  )
}

function ProjectSettingsPanel({ project }: { project: ProjectWithRole }) {
  const settings = useQuery({ queryKey: ['project-settings', project.slug], queryFn: () => api.projectSettings(project.slug) })
  return (
    <PageState query={settings}>
      {(view) => <ProjectSettingsForm project={project} view={view} />}
    </PageState>
  )
}

function ProjectSettingsForm({ project, view }: { project: ProjectWithRole; view: ProjectSettingsView }) {
  const qc = useQueryClient()
  const [name, setName] = useState(project.name)
  const [description, setDescription] = useState(project.description)
  const [isPublic, setIsPublic] = useState(project.isPublic)
  const [defaultBranch, setDefaultBranch] = useState(view.overrides.defaultBranch ?? '')
  const [workspaces, setWorkspaces] = useState(
    view.overrides.workspacesEnabled === undefined || view.overrides.workspacesEnabled === null
      ? 'inherit'
      : view.overrides.workspacesEnabled
        ? 'on'
        : 'off',
  )
  const [requireTwoFactor, setRequireTwoFactor] = useState(Boolean(view.overrides.requireTwoFactor))

  const save = useMutation({
    mutationFn: async () => {
      await api.editProject(project.slug, { name, description, isPublic })
      await api.updateProjectSettings(project.slug, {
        defaultBranch: defaultBranch.trim() || null,
        workspacesEnabled: workspaces === 'inherit' ? null : workspaces === 'on',
        requireTwoFactor: requireTwoFactor ? true : null,
      })
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['project', project.slug] })
      qc.invalidateQueries({ queryKey: ['project-settings', project.slug] })
      notifications.show({ color: 'teal', message: 'Project settings saved' })
    },
  })

  return (
    <Card withBorder maw={640}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <Stack>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
          <Textarea label="Description" value={description} onChange={(e) => setDescription(e.currentTarget.value)} autosize minRows={2} />
          <Switch
            label="Public project"
            description="Anyone, signed in or not, can read this project's code"
            checked={isPublic}
            disabled={!project.isPublic && !view.effective.allowPublicProjects}
            onChange={(e) => setIsPublic(e.currentTarget.checked)}
          />
          <TextInput
            label="Default branch override"
            placeholder={`Organization default (${view.effective.defaultBranch})`}
            value={defaultBranch}
            onChange={(e) => setDefaultBranch(e.currentTarget.value)}
          />
          <Select
            label="Workspaces"
            data={[
              { value: 'inherit', label: `Use organization default` },
              { value: 'on', label: 'Enabled' },
              { value: 'off', label: 'Disabled' },
            ]}
            value={workspaces}
            onChange={(v) => v && setWorkspaces(v)}
            allowDeselect={false}
          />
          <Switch
            label="Require two-factor authentication"
            description="Everyone accessing this project must have two-factor authentication enabled"
            checked={requireTwoFactor}
            onChange={(e) => setRequireTwoFactor(e.currentTarget.checked)}
          />
          <Group justify="flex-end">
            <Button type="submit" loading={save.isPending}>
              Save settings
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}
