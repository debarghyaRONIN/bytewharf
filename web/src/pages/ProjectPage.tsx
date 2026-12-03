import {
  Checkbox,
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Breadcrumbs,
  Button,
  Card,
  Group,
  Modal,
  Select,
  Stack,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconBook2, IconBox, IconGitBranch, IconKey, IconPlus, IconTrash, IconUsers, IconWebhook } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import { api, type ProjectWithRole, type RemoteInput, type Role } from '../api'
import { PageState } from '../components/PageState'
import { WebhooksPanel } from './Automation'
import { SecretsPanel } from './CiSettings'
import { ImagesPanel } from './Images'
import { RemoteFields } from './Remotes'

export function ProjectPage() {
  const { project: slug = '' } = useParams()
  const project = useQuery({ queryKey: ['project', slug], queryFn: () => api.project(slug) })

  return (
    <PageState query={project}>
      {(p) => (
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
              Your role: {p.role}
            </Badge>
          </Group>
          <Tabs defaultValue="repos" keepMounted={false}>
            <Tabs.List>
              <Tabs.Tab value="repos" leftSection={<IconBook2 size={16} />}>
                Repositories
              </Tabs.Tab>
              <Tabs.Tab value="images" leftSection={<IconBox size={16} />}>
                Images
              </Tabs.Tab>
              <Tabs.Tab value="members" leftSection={<IconUsers size={16} />}>
                Members
              </Tabs.Tab>
              {p.role === 'admin' && (
                <Tabs.Tab value="secrets" leftSection={<IconKey size={16} />}>
                  Secrets
                </Tabs.Tab>
              )}
              {p.role === 'admin' && (
                <Tabs.Tab value="webhooks" leftSection={<IconWebhook size={16} />}>
                  Webhooks
                </Tabs.Tab>
              )}
            </Tabs.List>
            <Tabs.Panel value="repos" pt="md">
              <RepoList project={p} />
            </Tabs.Panel>
            <Tabs.Panel value="images" pt="md">
              <ImagesPanel project={p} />
            </Tabs.Panel>
            <Tabs.Panel value="members" pt="md">
              <MemberList project={p} />
            </Tabs.Panel>
            {p.role === 'admin' && (
              <Tabs.Panel value="secrets" pt="md">
                <SecretsPanel project={p.slug} />
              </Tabs.Panel>
            )}
            {p.role === 'admin' && (
              <Tabs.Panel value="webhooks" pt="md">
                <WebhooksPanel project={p} />
              </Tabs.Panel>
            )}
          </Tabs>
        </Stack>
      )}
    </PageState>
  )
}

function RepoList({ project }: { project: ProjectWithRole }) {
  const repos = useQuery({ queryKey: ['repos', project.slug], queryFn: () => api.repos(project.slug) })
  const [opened, { open, close }] = useDisclosure(false)
  const isAdmin = project.role === 'admin'

  return (
    <Stack>
      {isAdmin && (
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
                No repositories yet.{isAdmin ? ' Create one to push code to.' : ''}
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
  const [defaultBranch, setDefaultBranch] = useState('main')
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
          <TextInput label="Default branch" value={defaultBranch} onChange={(e) => setDefaultBranch(e.currentTarget.value)} required />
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

const roles: Role[] = ['reader', 'writer', 'admin']

function MemberList({ project }: { project: ProjectWithRole }) {
  const members = useQuery({ queryKey: ['members', project.slug], queryFn: () => api.members(project.slug) })
  const queryClient = useQueryClient()
  const isAdmin = project.role === 'admin'
  const [username, setUsername] = useState('')
  const [role, setRole] = useState<Role>('writer')

  const onError = (err: Error) => notifications.show({ color: 'red', message: err.message })
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['members', project.slug] })

  const setMember = useMutation({
    mutationFn: (v: { username: string; role: Role }) => api.setMember(project.slug, v.username, v.role),
    onSuccess: () => {
      setUsername('')
      refresh()
    },
    onError,
  })
  const remove = useMutation({
    mutationFn: (name: string) => api.removeMember(project.slug, name),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      {isAdmin && (
        <Card withBorder>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              setMember.mutate({ username: username.trim(), role })
            }}
          >
            <Group align="flex-end">
              <TextInput label="Add a member" placeholder="username" value={username} onChange={(e) => setUsername(e.currentTarget.value)} required style={{ flex: 1 }} />
              <Select label="Role" data={roles} value={role} onChange={(v) => v && setRole(v as Role)} allowDeselect={false} w={140} />
              <Button type="submit" loading={setMember.isPending}>
                Add
              </Button>
            </Group>
          </form>
        </Card>
      )}
      <PageState query={members}>
        {(list) => (
          <Card withBorder p={0}>
            <Table verticalSpacing="sm" horizontalSpacing="lg">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>User</Table.Th>
                  <Table.Th w={180}>Role</Table.Th>
                  {isAdmin && <Table.Th w={60} />}
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((m) => (
                  <Table.Tr key={m.userId}>
                    <Table.Td>{m.username}</Table.Td>
                    <Table.Td>
                      {isAdmin ? (
                        <Select
                          size="xs"
                          data={roles}
                          value={m.role}
                          allowDeselect={false}
                          onChange={(v) => v && v !== m.role && setMember.mutate({ username: m.username, role: v as Role })}
                        />
                      ) : (
                        <Badge variant="light">{m.role}</Badge>
                      )}
                    </Table.Td>
                    {isAdmin && (
                      <Table.Td>
                        <ActionIcon variant="subtle" color="red" onClick={() => remove.mutate(m.username)} aria-label={`Remove ${m.username}`}>
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Table.Td>
                    )}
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
