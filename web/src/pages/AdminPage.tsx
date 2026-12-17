import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  PasswordInput,
  Select,
  Stack,
  Switch,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconBug,
  IconFileSearch,
  IconFolderCode,
  IconGauge,
  IconKey,
  IconLayersSubtract,
  IconPencil,
  IconPlugConnected,
  IconPlus,
  IconRocket,
  IconServer,
  IconSettings,
  IconShield,
  IconTerminal2,
  IconTrash,
  IconUserPlus,
  IconUsers,
  IconUsersGroup,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent, type ReactNode } from 'react'

import { api, type Group as UserGroup, type OrgSettings, type ResourceGroup, type RoleDef, type SsoKind, type SsoProvider, type User } from '../api'
import { AccessBindings } from '../components/AccessBindings'
import { AuditLogPanel } from '../components/AuditLogPanel'
import { ConnectorsPanel } from '../components/ConnectorsPanel'
import { CopyField } from '../components/CopyField'
import { DeploymentTemplatesPanel, FreezeWindowsPanel } from '../components/DeploymentsPanel'
import { AdminOperationsPanel } from '../components/OperationsPanel'
import { PageState } from '../components/PageState'
import { DeploymentTargetsPanel } from '../components/TargetsPanel'
import { IacTemplatesPanel } from '../components/IacPanel'
import { ContainerRegistriesPanel } from '../components/PackagesPanel'
import { ScannerIntegrationsPanel } from '../components/SecurityPanel'
import { WorkspaceTemplatesPanel } from '../components/WorkspaceTemplatesPanel'
import { RunnersPanel } from './CiSettings'
import { AdvisoriesPanel } from '../components/SupplyChainPanel'
import { ScalePanel } from '../components/ScalePanel'

export function AdminPage() {
  const me = useQuery({ queryKey: ['me'], queryFn: api.me })
  const access = useQuery({ queryKey: ['my-access'], queryFn: api.myAccess })
  const perms = new Set(access.data?.orgPermissions ?? [])
  const has = (p: string) => Boolean(me.data?.isAdmin || perms.has(p))

  const tabs = [
    has('org.users.manage') && { value: 'users', label: 'Users', icon: <IconUsers size={16} /> },
    has('org.groups.manage') && { value: 'groups', label: 'Groups', icon: <IconUsersGroup size={16} /> },
    has('org.access.manage') && { value: 'access', label: 'Roles & Access', icon: <IconShield size={16} /> },
    has('org.settings.manage') && { value: 'sso', label: 'Sign-in providers', icon: <IconKey size={16} /> },
    has('org.settings.manage') && { value: 'connectors', label: 'Secret connectors', icon: <IconPlugConnected size={16} /> },
    has('org.settings.manage') && { value: 'templates', label: 'Workspace templates', icon: <IconTerminal2 size={16} /> },
    has('org.settings.manage') && { value: 'cd', label: 'Delivery governance', icon: <IconRocket size={16} /> },
    has('org.settings.manage') && { value: 'advisories', label: 'Advisories', icon: <IconBug size={16} /> },
    has('org.settings.manage') && { value: 'operations', label: 'Operations', icon: <IconGauge size={16} /> },
    has('org.settings.manage') && { value: 'scale', label: 'Scale & Resilience', icon: <IconServer size={16} /> },
    has('org.settings.manage') && { value: 'settings', label: 'Settings', icon: <IconSettings size={16} /> },
    has('org.audit.read') && { value: 'audit', label: 'Audit log', icon: <IconFileSearch size={16} /> },
    has('org.runners.manage') && { value: 'runners', label: 'Runners', icon: <IconServer size={16} /> },
  ].filter(Boolean) as { value: string; label: string; icon: ReactNode }[]

  return (
    <PageState query={access}>
      {() =>
        tabs.length === 0 ? (
          <Alert color="red">You do not have any organization administration permissions.</Alert>
        ) : (
          <Stack>
            <Title order={2}>Administration</Title>
            <Tabs defaultValue={tabs[0].value} keepMounted={false}>
              <Tabs.List>
                {tabs.map((t) => (
                  <Tabs.Tab key={t.value} value={t.value} leftSection={t.icon}>
                    {t.label}
                  </Tabs.Tab>
                ))}
              </Tabs.List>
              {has('org.users.manage') && (
                <Tabs.Panel value="users" pt="md">
                  <UsersPanel me={me.data!} />
                </Tabs.Panel>
              )}
              {has('org.groups.manage') && (
                <Tabs.Panel value="groups" pt="md">
                  <GroupsPanel />
                </Tabs.Panel>
              )}
              {has('org.access.manage') && (
                <Tabs.Panel value="access" pt="md">
                  <AccessAdminPanel />
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="sso" pt="md">
                  <SsoProvidersPanel />
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="connectors" pt="md">
                  <ConnectorsPanel />
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="templates" pt="md">
                  <WorkspaceTemplatesPanel />
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="cd" pt="md">
                  <Stack gap="lg">
                    <DeploymentTargetsPanel canManage />
                    <ContainerRegistriesPanel canManage />
                    <ScannerIntegrationsPanel canManage />
                    <IacTemplatesPanel canManage />
                    <FreezeWindowsPanel canManage />
                    <DeploymentTemplatesPanel canManage />
                  </Stack>
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="advisories" pt="md">
                  <AdvisoriesPanel />
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="operations" pt="md">
                  <AdminOperationsPanel />
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="scale" pt="md">
                  <ScalePanel />
                </Tabs.Panel>
              )}
              {has('org.settings.manage') && (
                <Tabs.Panel value="settings" pt="md">
                  <OrgSettingsPanel me={me.data!} />
                </Tabs.Panel>
              )}
              {has('org.audit.read') && (
                <Tabs.Panel value="audit" pt="md">
                  <AuditLogPanel />
                </Tabs.Panel>
              )}
              {has('org.runners.manage') && (
                <Tabs.Panel value="runners" pt="md">
                  <RunnersPanel />
                </Tabs.Panel>
              )}
            </Tabs>
          </Stack>
        )
      }
    </PageState>
  )
}

// ---------------------------------------------------------------------------------------------
// Users

function UsersPanel({ me }: { me: User }) {
  const qc = useQueryClient()
  const users = useQuery({ queryKey: ['admin-users'], queryFn: api.adminUsers })
  const [creating, setCreating] = useState(false)
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [inspecting, setInspecting] = useState<string | null>(null)

  const refresh = () => qc.invalidateQueries({ queryKey: ['admin-users'] })
  const onError = (e: Error) => notifications.show({ color: 'red', message: e.message })

  const create = useMutation({
    mutationFn: () => api.adminCreateUser({ username, email, password }),
    onSuccess: () => {
      setUsername('')
      setEmail('')
      setPassword('')
      setCreating(false)
      refresh()
    },
  })

  const update = useMutation({
    mutationFn: (v: { username: string; patch: { isAdmin?: boolean; disabled?: boolean } }) =>
      api.adminUpdateUser(v.username, v.patch),
    onSuccess: refresh,
    onError,
  })

  const reset2fa = useMutation({
    mutationFn: api.adminResetTwoFactor,
    onSuccess: () => {
      refresh()
      notifications.show({ color: 'teal', message: 'Two-factor authentication reset' })
    },
    onError,
  })

  return (
    <Stack>
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          Manage user accounts, site administrator rights, and two-factor resets.
        </Text>
        <Button size="xs" leftSection={<IconUserPlus size={14} />} onClick={() => setCreating((c) => !c)}>
          {creating ? 'Cancel' : 'Create user'}
        </Button>
      </Group>

      {creating && (
        <Card withBorder>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              create.mutate()
            }}
          >
            <Stack>
              {create.error && <Alert color="red">{create.error.message}</Alert>}
              <Group grow align="flex-start">
                <TextInput label="Username" value={username} onChange={(e) => setUsername(e.currentTarget.value.toLowerCase())} required />
                <TextInput label="Email" type="email" value={email} onChange={(e) => setEmail(e.currentTarget.value)} required />
                <PasswordInput label="Password" value={password} onChange={(e) => setPassword(e.currentTarget.value)} required />
              </Group>
              <Group justify="flex-end">
                <Button type="submit" loading={create.isPending}>
                  Create account
                </Button>
              </Group>
            </Stack>
          </form>
        </Card>
      )}

      <PageState query={users}>
        {(list) => (
          <Card withBorder p={0}>
            <Table verticalSpacing="sm" horizontalSpacing="md">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>User</Table.Th>
                  <Table.Th>Source</Table.Th>
                  <Table.Th>2FA</Table.Th>
                  <Table.Th>Site admin</Table.Th>
                  <Table.Th>Disabled</Table.Th>
                  <Table.Th w={140} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((u) => (
                  <Table.Tr key={u.id}>
                    <Table.Td>
                      <Text size="sm" fw={600}>
                        {u.username}
                      </Text>
                      <Text size="xs" c="dimmed">
                        {u.email}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Badge variant="light" color={u.source === 'local' ? 'gray' : 'blue'} size="sm">
                        {u.source}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Badge variant="light" color={u.twoFactor ? 'teal' : 'gray'} size="sm">
                        {u.twoFactor ? 'on' : 'off'}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Switch
                        checked={u.isAdmin}
                        disabled={!me.isAdmin || u.username === me.username}
                        title={u.username === me.username ? 'You cannot change your own admin status' : undefined}
                        onChange={(e) => {
                          const isAdmin = e.currentTarget.checked
                          if (window.confirm(isAdmin ? `Make ${u.username} a site admin?` : `Remove site admin from ${u.username}?`))
                            update.mutate({ username: u.username, patch: { isAdmin } })
                        }}
                        aria-label={`Site admin for ${u.username}`}
                      />
                    </Table.Td>
                    <Table.Td>
                      <Switch
                        color="red"
                        checked={u.disabled}
                        disabled={(u.isAdmin && !me.isAdmin) || u.username === me.username}
                        title={u.username === me.username ? 'You cannot disable your own account' : undefined}
                        onChange={(e) => {
                          const disabled = e.currentTarget.checked
                          if (!disabled || window.confirm(`Disable ${u.username}? They are signed out and their tokens and keys stop working.`))
                            update.mutate({ username: u.username, patch: { disabled } })
                        }}
                        aria-label={`Disable ${u.username}`}
                      />
                    </Table.Td>
                    <Table.Td>
                      <Group gap="xs" justify="flex-end">
                        <Button size="xs" variant="subtle" onClick={() => setInspecting(u.username)}>
                          Access
                        </Button>
                        {u.twoFactor && (
                          <Button
                            size="xs"
                            variant="subtle"
                            color="orange"
                            onClick={() => window.confirm(`Reset two-factor authentication for ${u.username}?`) && reset2fa.mutate(u.username)}
                          >
                            Reset 2FA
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

      <Modal opened={inspecting !== null} onClose={() => setInspecting(null)} title={`Access for ${inspecting}`} size="lg">
        {inspecting && <UserAccessModal username={inspecting} />}
      </Modal>
    </Stack>
  )
}

function UserAccessModal({ username }: { username: string }) {
  const detail = useQuery({ queryKey: ['admin-user-access', username], queryFn: () => api.adminUserAccess(username) })
  return (
    <PageState query={detail}>
      {(d) => (
        <Stack>
          <div>
            <Text size="sm" fw={600} mb={4}>
              Organization permissions
            </Text>
            {d.orgPermissions.length === 0 ? (
              <Text size="sm" c="dimmed">
                None
              </Text>
            ) : (
              <Group gap="xs">
                {d.orgPermissions.map((p) => (
                  <Badge key={p} variant="light">
                    {p}
                  </Badge>
                ))}
              </Group>
            )}
          </div>
          <div>
            <Text size="sm" fw={600} mb={4}>
              Groups
            </Text>
            {d.groups.length === 0 ? (
              <Text size="sm" c="dimmed">
                None
              </Text>
            ) : (
              <Group gap="xs">
                {d.groups.map((g) => (
                  <Badge key={g.id} variant="light" color="teal">
                    {g.name}
                  </Badge>
                ))}
              </Group>
            )}
          </div>
          <div>
            <Text size="sm" fw={600} mb={4}>
              Role bindings
            </Text>
            {d.bindings.length === 0 ? (
              <Text size="sm" c="dimmed">
                None
              </Text>
            ) : (
              <Table verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Scope</Table.Th>
                    <Table.Th>Target</Table.Th>
                    <Table.Th>Role</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {d.bindings.map((b) => (
                    <Table.Tr key={b.id}>
                      <Table.Td>{b.scope.replace('_', ' ')}</Table.Td>
                      <Table.Td>{b.scopeName}</Table.Td>
                      <Table.Td>
                        <Badge variant="light">{b.role}</Badge>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </div>
        </Stack>
      )}
    </PageState>
  )
}

// ---------------------------------------------------------------------------------------------
// Groups

function GroupsPanel() {
  const qc = useQueryClient()
  const groups = useQuery({ queryKey: ['groups'], queryFn: api.groups })
  const [editing, setEditing] = useState<UserGroup | 'new' | null>(null)
  const [membersOf, setMembersOf] = useState<UserGroup | null>(null)

  const refresh = () => qc.invalidateQueries({ queryKey: ['groups'] })
  const remove = useMutation({
    mutationFn: api.deleteGroup,
    onSuccess: refresh,
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          User groups make it easy to grant roles to teams or mirror group claims from a sign-in provider.
        </Text>
        {!editing && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setEditing('new')}>
            New group
          </Button>
        )}
      </Group>

      {editing && <GroupForm initial={editing === 'new' ? undefined : editing} onDone={() => setEditing(null)} />}

      <PageState query={groups}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No groups yet.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Group</Table.Th>
                    <Table.Th>Synced provider</Table.Th>
                    <Table.Th>Members</Table.Th>
                    <Table.Th w={140} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((g) => (
                    <Table.Tr key={g.id}>
                      <Table.Td>
                        <Text size="sm" fw={600}>
                          {g.name}
                        </Text>
                        {g.description && (
                          <Text size="xs" c="dimmed">
                            {g.description}
                          </Text>
                        )}
                      </Table.Td>
                      <Table.Td>{g.provider ? <Badge variant="light">{g.provider}</Badge> : <Text size="xs" c="dimmed">Manual</Text>}</Table.Td>
                      <Table.Td>{g.members}</Table.Td>
                      <Table.Td>
                        <Group gap={4} justify="flex-end">
                          <Button size="xs" variant="subtle" onClick={() => setMembersOf(g)}>
                            Members
                          </Button>
                          <ActionIcon variant="subtle" onClick={() => setEditing(g)} aria-label={`Edit ${g.name}`}>
                            <IconPencil size={16} />
                          </ActionIcon>
                          <ActionIcon
                            variant="subtle"
                            color="red"
                            onClick={() => window.confirm(`Delete group ${g.name}?`) && remove.mutate(g.id)}
                            aria-label={`Delete ${g.name}`}
                          >
                            <IconTrash size={16} />
                          </ActionIcon>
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

      <Modal opened={membersOf !== null} onClose={() => setMembersOf(null)} title={`Members of ${membersOf?.name}`} size="md">
        {membersOf && <GroupMembersModal group={membersOf} />}
      </Modal>
    </Stack>
  )
}

function GroupForm({ initial, onDone }: { initial?: UserGroup; onDone: () => void }) {
  const qc = useQueryClient()
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [provider, setProvider] = useState(initial?.provider ?? '')

  const save = useMutation({
    mutationFn: () => {
      const payload = { name, description, provider: provider.trim() || null }
      return initial ? api.updateGroup(initial.id, payload) : api.createGroup(payload)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['groups'] })
      onDone()
    },
  })

  return (
    <Card withBorder>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <Stack>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <Group grow align="flex-start">
            <TextInput label="Group name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <TextInput
              label="Synced SSO provider ID (optional)"
              placeholder="corp"
              value={provider}
              onChange={(e) => setProvider(e.currentTarget.value)}
            />
          </Group>
          <TextInput label="Description" value={description} onChange={(e) => setDescription(e.currentTarget.value)} />
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={onDone}>
              Cancel
            </Button>
            <Button type="submit" loading={save.isPending}>
              {initial ? 'Save group' : 'Create group'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}

function GroupMembersModal({ group }: { group: UserGroup }) {
  const qc = useQueryClient()
  const members = useQuery({ queryKey: ['group-members', group.id], queryFn: () => api.groupMembers(group.id) })
  const [search, setSearch] = useState('')
  const users = useQuery({ queryKey: ['users-search', search], queryFn: () => api.searchUsers(search) })
  const [selected, setSelected] = useState<string | null>(null)

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['group-members', group.id] })
    qc.invalidateQueries({ queryKey: ['groups'] })
  }
  const add = useMutation({
    mutationFn: () => api.addGroupMember(group.id, selected!),
    onSuccess: () => {
      setSelected(null)
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: (username: string) => api.removeGroupMember(group.id, username),
    onSuccess: refresh,
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <Stack>
      <Group align="flex-end">
        <Select
          label="Add user"
          placeholder="Search username"
          data={(users.data ?? []).map((u) => ({ value: u.username, label: u.username }))}
          value={selected}
          onChange={setSelected}
          onSearchChange={setSearch}
          searchable
          style={{ flex: 1 }}
        />
        <Button disabled={!selected} loading={add.isPending} onClick={() => add.mutate()}>
          Add
        </Button>
      </Group>
      {add.error && <Alert color="red">{add.error.message}</Alert>}
      <PageState query={members}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No members yet.
            </Text>
          ) : (
            <Table verticalSpacing="xs">
              <Table.Tbody>
                {list.map((m) => (
                  <Table.Tr key={m.userId}>
                    <Table.Td>{m.username}</Table.Td>
                    <Table.Td c="dimmed">{m.email}</Table.Td>
                    <Table.Td w={40}>
                      <ActionIcon variant="subtle" color="red" onClick={() => window.confirm('Remove this member from the group?') && remove.mutate(m.username)} aria-label={`Remove ${m.username}`}>
                        <IconTrash size={15} />
                      </ActionIcon>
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

// ---------------------------------------------------------------------------------------------
// Roles, resource groups and organization bindings

function AccessAdminPanel() {
  const orgBindings = useQuery({ queryKey: ['org-bindings'], queryFn: api.orgBindings })
  return (
    <Stack gap="xl">
      <Stack>
        <Title order={4}>Organization role bindings</Title>
        <Text size="sm" c="dimmed">
          Roles granted here apply across the entire organization and every project.
        </Text>
        <PageState query={orgBindings}>
          {(list) => (
            <AccessBindings
              queryKey={['org-bindings']}
              bindings={list}
              canManage={true}
              onAdd={api.addOrgBinding}
              onRemove={api.removeOrgBinding}
            />
          )}
        </PageState>
      </Stack>

      <RolesSection />
      <ResourceGroupsSection />
    </Stack>
  )
}

function RolesSection() {
  const qc = useQueryClient()
  const roles = useQuery({ queryKey: ['roles'], queryFn: api.roles })
  const [editing, setEditing] = useState<RoleDef | 'new' | null>(null)
  const remove = useMutation({
    mutationFn: api.deleteRole,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['roles'] }),
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={4}>Roles</Title>
          <Text size="sm" c="dimmed">
            Combine fine-grained project or organization permissions into custom roles.
          </Text>
        </div>
        {!editing && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setEditing('new')}>
            New custom role
          </Button>
        )}
      </Group>

      {editing && <RoleForm initial={editing === 'new' ? undefined : editing} onDone={() => setEditing(null)} />}

      <PageState query={roles}>
        {(list) => (
          <Card withBorder p={0}>
            <Table verticalSpacing="sm" horizontalSpacing="md">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Role</Table.Th>
                  <Table.Th>Permissions</Table.Th>
                  <Table.Th>Bindings</Table.Th>
                  <Table.Th w={90} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((r) => (
                  <Table.Tr key={r.id}>
                    <Table.Td>
                      <Group gap="xs">
                        <Text size="sm" fw={600}>
                          {r.name}
                        </Text>
                        {r.builtin && (
                          <Badge size="xs" variant="light" color="gray">
                            built-in
                          </Badge>
                        )}
                      </Group>
                      {r.description && (
                        <Text size="xs" c="dimmed">
                          {r.description}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Group gap={4}>
                        {r.permissions.map((p) => (
                          <Badge key={p} size="xs" variant="light">
                            {p}
                          </Badge>
                        ))}
                      </Group>
                    </Table.Td>
                    <Table.Td>{r.bindings}</Table.Td>
                    <Table.Td>
                      {!r.builtin && (
                        <Group gap={4} justify="flex-end">
                          <ActionIcon variant="subtle" onClick={() => setEditing(r)} aria-label={`Edit ${r.name}`}>
                            <IconPencil size={16} />
                          </ActionIcon>
                          <ActionIcon
                            variant="subtle"
                            color="red"
                            onClick={() => window.confirm(`Delete role ${r.name}?`) && remove.mutate(r.id)}
                            aria-label={`Delete ${r.name}`}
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
          </Card>
        )}
      </PageState>
    </Stack>
  )
}

function RoleForm({ initial, onDone }: { initial?: RoleDef; onDone: () => void }) {
  const qc = useQueryClient()
  const catalog = useQuery({ queryKey: ['permissions'], queryFn: api.permissions })
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [permissions, setPermissions] = useState<string[]>(initial?.permissions ?? ['read'])

  const save = useMutation({
    mutationFn: () =>
      initial
        ? api.updateRole(initial.id, { name, description, permissions })
        : api.createRole({ name, description, permissions }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['roles'] })
      onDone()
    },
  })

  const toggle = (key: string, checked: boolean) =>
    setPermissions((prev) => (checked ? [...prev, key] : prev.filter((k) => k !== key)))

  return (
    <Card withBorder>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <Stack>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <Group grow align="flex-start">
            <TextInput label="Role ID" value={name} onChange={(e) => setName(e.currentTarget.value.toLowerCase())} required />
            <TextInput label="Description" value={description} onChange={(e) => setDescription(e.currentTarget.value)} />
          </Group>
          <PageState query={catalog}>
            {(list) => (
              <Stack gap="xs">
                <Text size="sm" fw={500}>
                  Project permissions
                </Text>
                {list
                  .filter((p) => !p.org)
                  .map((p) => (
                    <Checkbox
                      key={p.key}
                      label={`${p.key} — ${p.description}`}
                      checked={permissions.includes(p.key)}
                      onChange={(e) => toggle(p.key, e.currentTarget.checked)}
                    />
                  ))}
                <Text size="sm" fw={500} mt="xs">
                  Organization permissions
                </Text>
                {list
                  .filter((p) => p.org)
                  .map((p) => (
                    <Checkbox
                      key={p.key}
                      label={`${p.key} — ${p.description}`}
                      checked={permissions.includes(p.key)}
                      onChange={(e) => toggle(p.key, e.currentTarget.checked)}
                    />
                  ))}
              </Stack>
            )}
          </PageState>
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={onDone}>
              Cancel
            </Button>
            <Button type="submit" loading={save.isPending}>
              {initial ? 'Save role' : 'Create role'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}

function ResourceGroupsSection() {
  const qc = useQueryClient()
  const rgs = useQuery({ queryKey: ['resource-groups'], queryFn: api.resourceGroups })
  const [editing, setEditing] = useState<ResourceGroup | 'new' | null>(null)
  const [accessOf, setAccessOf] = useState<ResourceGroup | null>(null)
  const remove = useMutation({
    mutationFn: api.deleteResourceGroup,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['resource-groups'] }),
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={4}>Resource groups</Title>
          <Text size="sm" c="dimmed">
            Bundle projects together so one role binding grants access across all of them.
          </Text>
        </div>
        {!editing && (
          <Button size="xs" leftSection={<IconLayersSubtract size={14} />} onClick={() => setEditing('new')}>
            New resource group
          </Button>
        )}
      </Group>

      {editing && <ResourceGroupForm initial={editing === 'new' ? undefined : editing} onDone={() => setEditing(null)} />}

      <PageState query={rgs}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No resource groups yet.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Projects</Table.Th>
                    <Table.Th w={140} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((rg) => (
                    <Table.Tr key={rg.id}>
                      <Table.Td>
                        <Text size="sm" fw={600}>
                          {rg.name}
                        </Text>
                        {rg.description && (
                          <Text size="xs" c="dimmed">
                            {rg.description}
                          </Text>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4}>
                          {rg.projects.length === 0 ? (
                            <Text size="xs" c="dimmed">
                              none
                            </Text>
                          ) : (
                            rg.projects.map((p) => (
                              <Badge key={p} size="xs" variant="light" leftSection={<IconFolderCode size={10} />}>
                                {p}
                              </Badge>
                            ))
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4} justify="flex-end">
                          <Button size="xs" variant="subtle" onClick={() => setAccessOf(rg)}>
                            Access
                          </Button>
                          <ActionIcon variant="subtle" onClick={() => setEditing(rg)} aria-label={`Edit ${rg.name}`}>
                            <IconPencil size={16} />
                          </ActionIcon>
                          <ActionIcon
                            variant="subtle"
                            color="red"
                            onClick={() => window.confirm(`Delete resource group ${rg.name}?`) && remove.mutate(rg.id)}
                            aria-label={`Delete ${rg.name}`}
                          >
                            <IconTrash size={16} />
                          </ActionIcon>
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

      <Modal opened={accessOf !== null} onClose={() => setAccessOf(null)} title={`Access for ${accessOf?.name}`} size="lg">
        {accessOf && <ResourceGroupAccessModal rg={accessOf} />}
      </Modal>
    </Stack>
  )
}

function ResourceGroupForm({ initial, onDone }: { initial?: ResourceGroup; onDone: () => void }) {
  const qc = useQueryClient()
  const allProjects = useQuery({ queryKey: ['projects'], queryFn: api.projects })
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [projects, setProjects] = useState<string[]>(initial?.projects ?? [])

  const save = useMutation({
    mutationFn: () =>
      initial
        ? api.updateResourceGroup(initial.id, { name, description, projects })
        : api.createResourceGroup({ name, description, projects }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['resource-groups'] })
      onDone()
    },
  })

  return (
    <Card withBorder>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <Stack>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <Group grow align="flex-start">
            <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <TextInput label="Description" value={description} onChange={(e) => setDescription(e.currentTarget.value)} />
          </Group>
          <MultiSelect
            label="Projects"
            data={(allProjects.data ?? []).map((p) => ({ value: p.slug, label: `${p.name} (${p.slug})` }))}
            value={projects}
            onChange={setProjects}
            searchable
          />
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={onDone}>
              Cancel
            </Button>
            <Button type="submit" loading={save.isPending}>
              {initial ? 'Save resource group' : 'Create resource group'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}

function ResourceGroupAccessModal({ rg }: { rg: ResourceGroup }) {
  const bindings = useQuery({ queryKey: ['rg-bindings', rg.id], queryFn: () => api.resourceGroupBindings(rg.id) })
  return (
    <PageState query={bindings}>
      {(list) => (
        <AccessBindings
          queryKey={['rg-bindings', rg.id]}
          bindings={list}
          canManage={true}
          onAdd={(b) => api.addResourceGroupBinding(rg.id, b)}
          onRemove={(id) => api.removeResourceGroupBinding(rg.id, id)}
        />
      )}
    </PageState>
  )
}

// ---------------------------------------------------------------------------------------------
// Sign-in providers (OIDC, OAuth 2.0, SAML, LDAP)

function SsoProvidersPanel() {
  const qc = useQueryClient()
  const providers = useQuery({ queryKey: ['sso-providers'], queryFn: api.ssoProviders })
  const [editing, setEditing] = useState<SsoProvider | 'new' | null>(null)
  const remove = useMutation({
    mutationFn: api.deleteSsoProvider,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['sso-providers'] }),
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          Configure OpenID Connect, OAuth 2.0, SAML 2.0 or LDAP directory authentication.
        </Text>
        {!editing && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setEditing('new')}>
            Add provider
          </Button>
        )}
      </Group>

      {editing && <SsoProviderForm initial={editing === 'new' ? undefined : editing} onDone={() => setEditing(null)} />}

      <PageState query={providers}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No sign-in providers configured.
            </Text>
          ) : (
            <Stack>
              {list.map((p) => (
                <Card key={p.id} withBorder>
                  <Stack gap="xs">
                    <Group justify="space-between">
                      <Group gap="xs">
                        <Text fw={600}>{p.name}</Text>
                        <Code>{p.slug}</Code>
                        <Badge variant="light">{p.kind.toUpperCase()}</Badge>
                        {!p.enabled && (
                          <Badge color="gray" variant="light">
                            disabled
                          </Badge>
                        )}
                      </Group>
                      <Group gap={4}>
                        <Tooltip label="Edit">
                          <ActionIcon variant="subtle" onClick={() => setEditing(p)} aria-label={`Edit ${p.name}`}>
                            <IconPencil size={16} />
                          </ActionIcon>
                        </Tooltip>
                        <Tooltip label="Delete">
                          <ActionIcon
                            variant="subtle"
                            color="red"
                            onClick={() => window.confirm(`Delete provider ${p.name}?`) && remove.mutate(p.id)}
                            aria-label={`Delete ${p.name}`}
                          >
                            <IconTrash size={16} />
                          </ActionIcon>
                        </Tooltip>
                      </Group>
                    </Group>
                    {(p.kind === 'oidc' || p.kind === 'oauth2') && (
                      <div>
                        <Text size="xs" c="dimmed" mb={2}>
                          Redirect / Callback URL
                        </Text>
                        <CopyField value={p.redirectUri} />
                      </div>
                    )}
                    {p.kind === 'saml' && (
                      <Group grow align="flex-start">
                        <div>
                          <Text size="xs" c="dimmed" mb={2}>
                            ACS URL
                          </Text>
                          <CopyField value={p.acsUrl} />
                        </div>
                        <div>
                          <Text size="xs" c="dimmed" mb={2}>
                            SP Entity ID / Metadata
                          </Text>
                          <CopyField value={p.spEntityId} />
                        </div>
                      </Group>
                    )}
                  </Stack>
                </Card>
              ))}
            </Stack>
          )
        }
      </PageState>
    </Stack>
  )
}

function SsoProviderForm({ initial, onDone }: { initial?: SsoProvider; onDone: () => void }) {
  const qc = useQueryClient()
  const cfg = (initial?.config ?? {}) as Record<string, unknown>
  const str = (k: string, def = '') => (typeof cfg[k] === 'string' ? (cfg[k] as string) : def)
  const bool = (k: string, def = false) => (typeof cfg[k] === 'boolean' ? (cfg[k] as boolean) : def)
  const strList = (k: string) => (Array.isArray(cfg[k]) ? (cfg[k] as string[]).join(', ') : '')

  const [kind, setKind] = useState<SsoKind>(initial?.kind ?? 'oidc')
  const [slug, setSlug] = useState(initial?.slug ?? '')
  const [name, setName] = useState(initial?.name ?? '')
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  const [secret, setSecret] = useState('')
  const [changeSecret, setChangeSecret] = useState(!initial)

  // OIDC / OAuth2
  const [issuer, setIssuer] = useState(str('issuer'))
  const [clientId, setClientId] = useState(str('clientId'))
  const [scopes, setScopes] = useState(strList('scopes'))
  const [authUrl, setAuthUrl] = useState(str('authorizationEndpoint'))
  const [tokenUrl, setTokenUrl] = useState(str('tokenEndpoint'))
  const [userinfoUrl, setUserinfoUrl] = useState(str('userinfoEndpoint'))
  const [requireVerifiedEmail, setRequireVerifiedEmail] = useState(bool('requireVerifiedEmail'))

  // SAML
  const [idpSsoUrl, setIdpSsoUrl] = useState(str('idpSsoUrl'))
  const [idpEntityId, setIdpEntityId] = useState(str('idpEntityId'))
  const [idpCert, setIdpCert] = useState(str('idpCertificate'))
  const [spEntityId, setSpEntityId] = useState(str('spEntityId'))

  // LDAP
  const [ldapUrl, setLdapUrl] = useState(str('url'))
  const [startTls, setStartTls] = useState(bool('startTls'))
  const [bindDn, setBindDn] = useState(str('bindDn'))
  const [userBase, setUserBase] = useState(str('userBase'))
  const [userFilter, setUserFilter] = useState(str('userFilter', '(uid={username})'))
  const [groupBase, setGroupBase] = useState(str('groupBase'))
  const [groupFilter, setGroupFilter] = useState(str('groupFilter', '(member={dn})'))

  // Shared account rules
  const [autoCreate, setAutoCreate] = useState(bool('autoCreate', true))
  const [allowedDomains, setAllowedDomains] = useState(strList('allowedDomains'))
  const [syncGroups, setSyncGroups] = useState(bool('syncGroups'))
  const [createGroups, setCreateGroups] = useState(bool('createGroups'))
  const [linkByEmail, setLinkByEmail] = useState(bool('linkByEmail'))

  const splitCsv = (s: string) =>
    s
      .split(',')
      .map((x) => x.trim())
      .filter(Boolean)

  const buildConfig = (): Record<string, unknown> => {
    const rules = {
      autoCreate,
      allowedDomains: splitCsv(allowedDomains),
      syncGroups,
      createGroups,
      linkByEmail,
    }
    if (kind === 'oidc' || kind === 'oauth2') {
      return {
        ...cfg,
        ...rules,
        issuer: issuer.trim(),
        clientId: clientId.trim(),
        scopes: splitCsv(scopes),
        authorizationEndpoint: authUrl.trim(),
        tokenEndpoint: tokenUrl.trim(),
        userinfoEndpoint: userinfoUrl.trim(),
        requireVerifiedEmail,
      }
    }
    if (kind === 'saml') {
      return {
        ...cfg,
        ...rules,
        idpSsoUrl: idpSsoUrl.trim(),
        idpEntityId: idpEntityId.trim(),
        idpCertificate: idpCert.trim(),
        spEntityId: spEntityId.trim(),
      }
    }
    return {
      ...cfg,
      ...rules,
      url: ldapUrl.trim(),
      startTls,
      bindDn: bindDn.trim(),
      userBase: userBase.trim(),
      userFilter: userFilter.trim(),
      groupBase: groupBase.trim(),
      groupFilter: groupFilter.trim(),
    }
  }

  const save = useMutation({
    mutationFn: () => {
      const body = {
        slug,
        name,
        kind,
        config: buildConfig(),
        enabled,
        ...(changeSecret ? { secret } : {}),
      }
      return initial ? api.updateSsoProvider(initial.id, body) : api.createSsoProvider(body)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['sso-providers'] })
      onDone()
    },
  })

  return (
    <Card withBorder>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <Stack>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <Group grow align="flex-start">
            <Select
              label="Kind"
              data={[
                { value: 'oidc', label: 'OpenID Connect' },
                { value: 'oauth2', label: 'OAuth 2.0' },
                { value: 'saml', label: 'SAML 2.0' },
                { value: 'ldap', label: 'LDAP directory' },
              ]}
              value={kind}
              onChange={(v) => v && setKind(v as SsoKind)}
              disabled={Boolean(initial)}
              allowDeselect={false}
            />
            <TextInput label="Provider ID" placeholder="corp" value={slug} onChange={(e) => setSlug(e.currentTarget.value.toLowerCase())} required />
            <TextInput label="Display name" placeholder="Corp SSO" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
          </Group>

          {(kind === 'oidc' || kind === 'oauth2') && (
            <Stack>
              <Group grow align="flex-start">
                <TextInput
                  label="Issuer URL"
                  placeholder="https://idp.example"
                  value={issuer}
                  onChange={(e) => setIssuer(e.currentTarget.value)}
                  required={kind === 'oidc'}
                />
                <TextInput label="Client ID" value={clientId} onChange={(e) => setClientId(e.currentTarget.value)} required />
              </Group>
              <Group grow align="flex-start">
                <TextInput
                  label="Authorization endpoint (optional for OIDC)"
                  value={authUrl}
                  onChange={(e) => setAuthUrl(e.currentTarget.value)}
                  required={kind === 'oauth2'}
                />
                <TextInput
                  label="Token endpoint (optional for OIDC)"
                  value={tokenUrl}
                  onChange={(e) => setTokenUrl(e.currentTarget.value)}
                  required={kind === 'oauth2'}
                />
                <TextInput
                  label="Userinfo endpoint (optional for OIDC)"
                  value={userinfoUrl}
                  onChange={(e) => setUserinfoUrl(e.currentTarget.value)}
                  required={kind === 'oauth2'}
                />
              </Group>
              <TextInput label="Scopes (comma-separated)" placeholder="openid, profile, email" value={scopes} onChange={(e) => setScopes(e.currentTarget.value)} />
              <Checkbox
                label="Require verified email claim"
                checked={requireVerifiedEmail}
                onChange={(e) => setRequireVerifiedEmail(e.currentTarget.checked)}
              />
            </Stack>
          )}

          {kind === 'saml' && (
            <Stack>
              <Group grow align="flex-start">
                <TextInput label="IdP SSO URL" placeholder="https://idp.example/sso" value={idpSsoUrl} onChange={(e) => setIdpSsoUrl(e.currentTarget.value)} required />
                <TextInput label="IdP Entity ID" placeholder="https://idp.example" value={idpEntityId} onChange={(e) => setIdpEntityId(e.currentTarget.value)} required />
              </Group>
              <TextInput label="SP Entity ID override (optional)" value={spEntityId} onChange={(e) => setSpEntityId(e.currentTarget.value)} />
              <Textarea
                label="IdP signing certificate (PEM)"
                value={idpCert}
                onChange={(e) => setIdpCert(e.currentTarget.value)}
                autosize
                minRows={4}
                required
              />
            </Stack>
          )}

          {kind === 'ldap' && (
            <Stack>
              <Group grow align="flex-start">
                <TextInput label="LDAP URL" placeholder="ldap://directory.example:389" value={ldapUrl} onChange={(e) => setLdapUrl(e.currentTarget.value)} required />
                <TextInput label="Bind DN (optional)" placeholder="cn=svc,dc=corp" value={bindDn} onChange={(e) => setBindDn(e.currentTarget.value)} />
              </Group>
              <Group grow align="flex-start">
                <TextInput label="User base DN" placeholder="ou=people,dc=corp" value={userBase} onChange={(e) => setUserBase(e.currentTarget.value)} required />
                <TextInput label="User filter" value={userFilter} onChange={(e) => setUserFilter(e.currentTarget.value)} required />
              </Group>
              <Group grow align="flex-start">
                <TextInput label="Group base DN (optional)" placeholder="ou=groups,dc=corp" value={groupBase} onChange={(e) => setGroupBase(e.currentTarget.value)} />
                <TextInput label="Group filter" value={groupFilter} onChange={(e) => setGroupFilter(e.currentTarget.value)} />
              </Group>
              <Checkbox label="Upgrade ldap:// with StartTLS" checked={startTls} onChange={(e) => setStartTls(e.currentTarget.checked)} />
            </Stack>
          )}

          {kind !== 'saml' && (
            <Stack gap="xs">
              {initial && (
                <Checkbox
                  label={initial.hasSecret ? 'Replace client secret / bind password' : 'Set client secret / bind password'}
                  checked={changeSecret}
                  onChange={(e) => setChangeSecret(e.currentTarget.checked)}
                />
              )}
              {changeSecret && (
                <PasswordInput
                  label={kind === 'ldap' ? 'Bind password' : 'Client secret'}
                  value={secret}
                  onChange={(e) => setSecret(e.currentTarget.value)}
                  autoComplete="new-password"
                />
              )}
            </Stack>
          )}

          <TextInput
            label="Allowed email domains (comma-separated, empty for any)"
            placeholder="corp.example"
            value={allowedDomains}
            onChange={(e) => setAllowedDomains(e.currentTarget.value)}
          />
          <Group>
            <Checkbox label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.currentTarget.checked)} />
            <Checkbox label="Create accounts automatically" checked={autoCreate} onChange={(e) => setAutoCreate(e.currentTarget.checked)} />
            <Checkbox label="Sync groups" checked={syncGroups} onChange={(e) => setSyncGroups(e.currentTarget.checked)} />
            <Checkbox label="Create missing groups" checked={createGroups} onChange={(e) => setCreateGroups(e.currentTarget.checked)} />
            <Checkbox label="Link existing accounts by email" checked={linkByEmail} onChange={(e) => setLinkByEmail(e.currentTarget.checked)} />
          </Group>

          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={onDone}>
              Cancel
            </Button>
            <Button type="submit" loading={save.isPending}>
              {initial ? 'Save provider' : 'Add provider'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}

// ---------------------------------------------------------------------------------------------
// Organization settings

function OrgSettingsPanel({ me }: { me: User }) {
  const qc = useQueryClient()
  const settings = useQuery({ queryKey: ['org-settings'], queryFn: api.orgSettings })
  return (
    <PageState query={settings}>
      {(s) => <OrgSettingsForm initial={s} isAdmin={me.isAdmin} onSaved={(next) => qc.setQueryData(['org-settings'], next)} />}
    </PageState>
  )
}

function OrgSettingsForm({
  initial,
  isAdmin,
  onSaved,
}: {
  initial: OrgSettings
  isAdmin: boolean
  onSaved: (next: OrgSettings) => void
}) {
  const [form, setForm] = useState<OrgSettings>(initial)
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.projects, enabled: isAdmin })
  const save = useMutation({
    mutationFn: () => api.updateOrgSettings(form),
    onSuccess: (next) => {
      onSaved(next)
      notifications.show({ color: 'teal', message: 'Organization settings saved' })
    },
  })

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    save.mutate()
  }

  return (
    <Card withBorder maw={680}>
      <form onSubmit={onSubmit}>
        <Stack>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <Switch
            label="Open sign-up"
            description="Allow anyone to create an account from the sign-in page"
            checked={form.openSignup}
            onChange={(e) => setForm({ ...form, openSignup: e.currentTarget.checked })}
          />
          <Switch
            label="Require two-factor authentication"
            description="Require every signed-in user to enroll an authenticator app"
            checked={form.requireTwoFactor}
            onChange={(e) => setForm({ ...form, requireTwoFactor: e.currentTarget.checked })}
          />
          <Select
            label="Password sign-in"
            data={[
              { value: 'everyone', label: 'Everyone (local passwords and LDAP)' },
              { value: 'admins', label: 'Site admins only (everyone else uses SSO)' },
            ]}
            value={form.passwordLogin}
            disabled={!isAdmin}
            allowDeselect={false}
            onChange={(v) => v && setForm({ ...form, passwordLogin: v as OrgSettings['passwordLogin'] })}
          />
          <Select
            label="Who may create projects"
            data={[
              { value: 'everyone', label: 'Everyone' },
              { value: 'permitted', label: 'Only users with org.projects.create' },
            ]}
            value={form.projectCreation}
            allowDeselect={false}
            onChange={(v) => v && setForm({ ...form, projectCreation: v as OrgSettings['projectCreation'] })}
          />
          <Switch
            label="Allow public projects"
            checked={form.allowPublicProjects}
            onChange={(e) => setForm({ ...form, allowPublicProjects: e.currentTarget.checked })}
          />
          <Switch
            label="Workspaces enabled by default"
            checked={form.workspacesEnabled}
            onChange={(e) => setForm({ ...form, workspacesEnabled: e.currentTarget.checked })}
          />
          <Group grow align="flex-start">
            <TextInput
              label="Default branch for new repositories"
              value={form.defaultBranch}
              onChange={(e) => setForm({ ...form, defaultBranch: e.currentTarget.value })}
              required
            />
            <NumberInput
              label="Session lifetime (hours)"
              min={1}
              max={2160}
              value={form.sessionHours}
              onChange={(v) => setForm({ ...form, sessionHours: Number(v) || 1 })}
              required
            />
          </Group>
          <Group grow align="flex-start">
            <NumberInput
              label="Default max repos / project (0 = unlimited)"
              min={0}
              value={form.defaultMaxRepos}
              onChange={(v) => setForm({ ...form, defaultMaxRepos: Number(v) || 0 })}
            />
            <NumberInput
              label="Default max storage MiB / project"
              min={0}
              value={form.defaultMaxStorageMb}
              onChange={(v) => setForm({ ...form, defaultMaxStorageMb: Number(v) || 0 })}
            />
          </Group>
          <Group grow align="flex-start">
            <NumberInput
              label="Default max concurrent runs / project"
              min={0}
              value={form.defaultMaxConcurrentRuns}
              onChange={(v) => setForm({ ...form, defaultMaxConcurrentRuns: Number(v) || 0 })}
            />
            <NumberInput
              label="Default max workspaces / project"
              min={0}
              value={form.defaultMaxWorkspaces}
              onChange={(v) => setForm({ ...form, defaultMaxWorkspaces: Number(v) || 0 })}
            />
          </Group>
          <Switch
            label="Run untrusted pipelines only on isolated runners"
            description="Turn on before letting people you do not trust run pipelines. Jobs of projects not listed below run only on runners marked isolated."
            checked={form.requireIsolatedRunners}
            disabled={!isAdmin}
            onChange={(e) => setForm({ ...form, requireIsolatedRunners: e.currentTarget.checked })}
          />
          {form.requireIsolatedRunners && (
            <MultiSelect
              label="Trusted projects"
              description="Their pipelines may also run on runners that are not isolated (for example ones that deploy)"
              placeholder="None"
              searchable
              disabled={!isAdmin}
              data={(projects.data ?? []).map((p) => ({ value: String(p.id), label: p.slug }))}
              value={form.trustedRunnerProjects.map(String)}
              onChange={(v) => setForm({ ...form, trustedRunnerProjects: v.map(Number) })}
            />
          )}
          <Switch
            label="Maintenance mode"
            description="Pause new repository creations, pipeline runs, and workspace launches"
            checked={form.maintenanceMode}
            onChange={(e) => setForm({ ...form, maintenanceMode: e.currentTarget.checked })}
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
