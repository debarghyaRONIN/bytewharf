// Webhooks, inbound pipeline triggers, the merge queue and OpenPGP keys.
import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  ScrollArea,
  Select,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconChevronDown, IconChevronRight, IconPencil, IconPlayerPlay, IconPlus, IconRefresh, IconSend, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Fragment, useState } from 'react'
import { Link } from 'react-router-dom'

import { api, WEBHOOK_EVENTS, type Delivery, type PipelineSchedule, type ProjectWithRole, type Repo, type Webhook, type WebhookInput } from '../api'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { Caches } from './Builds'
import { timeAgo } from './RepoPage'

const statusColor: Record<string, string> = { delivered: 'teal', failed: 'red', pending: 'yellow' }

// ---------------------------------------------------------------------------------------------
// Webhooks (project admins)

export function WebhooksPanel({ project }: { project: ProjectWithRole }) {
  const hooks = useQuery({ queryKey: ['webhooks', project.slug], queryFn: () => api.webhooks(project.slug) })
  const [adding, setAdding] = useState(false)
  return (
    <PageState query={hooks}>
      {(list) => (
        <Stack>
          <Group justify="space-between">
            <Text size="sm" c="dimmed">
              Webhooks send a signed JSON <code>POST</code> to a URL when something happens in this project. The{' '}
              <code>X-Bytewharf-Signature-256</code> header holds <code>sha256=</code> and the HMAC-SHA256 of the body under
              the hook’s secret. Failed deliveries are retried for a few hours.
            </Text>
            {!adding && (
              <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setAdding(true)}>
                Add webhook
              </Button>
            )}
          </Group>
          {adding && <WebhookForm project={project.slug} onDone={() => setAdding(false)} />}
          {list.length === 0 && !adding && (
            <Text c="dimmed" size="sm">
              No webhooks yet.
            </Text>
          )}
          {list.map((h) => (
            <WebhookRow key={h.id} project={project.slug} hook={h} />
          ))}
        </Stack>
      )}
    </PageState>
  )
}

function WebhookRow({ project, hook }: { project: string; hook: Webhook }) {
  const qc = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [open, setOpen] = useState(false)
  const refresh = () => qc.invalidateQueries({ queryKey: ['webhooks', project] })
  const remove = useMutation({ mutationFn: () => api.deleteWebhook(project, hook.id), onSuccess: refresh })
  const ping = useMutation({
    mutationFn: () => api.pingWebhook(project, hook.id),
    onSuccess: () => {
      notifications.show({ message: 'Ping queued' })
      qc.invalidateQueries({ queryKey: ['deliveries', project, hook.id] })
    },
  })
  if (editing) return <WebhookForm project={project} hook={hook} onDone={() => setEditing(false)} />
  return (
    <Card withBorder>
      <Group justify="space-between" wrap="nowrap">
        <Stack gap={4} style={{ minWidth: 0 }}>
          <Group gap="xs">
            <ActionIcon variant="subtle" size="sm" onClick={() => setOpen((o) => !o)} aria-label="Show deliveries">
              {open ? <IconChevronDown size={16} /> : <IconChevronRight size={16} />}
            </ActionIcon>
            <Text fw={600} ff="monospace" truncate>
              {hook.url}
            </Text>
            {!hook.active && <Badge color="gray">off</Badge>}
            {hook.lastStatus && <Badge color={statusColor[hook.lastStatus]}>{hook.lastStatus}</Badge>}
          </Group>
          <Text size="xs" c="dimmed">
            {hook.repo ? `Repository ${hook.repo}` : 'Every repository'} · {hook.events.join(', ')}
            {hook.hasSecret ? ' · signed' : ' · unsigned'}
          </Text>
        </Stack>
        <Group gap={4} wrap="nowrap">
          <Tooltip label="Send a ping">
            <ActionIcon variant="subtle" onClick={() => ping.mutate()} loading={ping.isPending} aria-label="Ping">
              <IconSend size={16} />
            </ActionIcon>
          </Tooltip>
          <Tooltip label="Edit">
            <ActionIcon variant="subtle" onClick={() => setEditing(true)} aria-label="Edit webhook">
              <IconPencil size={16} />
            </ActionIcon>
          </Tooltip>
          <Tooltip label="Delete">
            <ActionIcon
              variant="subtle"
              color="red"
              onClick={() => window.confirm(`Delete the webhook for ${hook.url}?`) && remove.mutate()}
              aria-label="Delete webhook"
            >
              <IconTrash size={16} />
            </ActionIcon>
          </Tooltip>
        </Group>
      </Group>
      {open && <Deliveries project={project} hook={hook} />}
    </Card>
  )
}

function WebhookForm({ project, hook, onDone }: { project: string; hook?: Webhook; onDone: () => void }) {
  const qc = useQueryClient()
  const repos = useQuery({ queryKey: ['repos', project], queryFn: () => api.repos(project) })
  const [url, setUrl] = useState(hook?.url ?? '')
  const [repo, setRepo] = useState<string | null>(hook?.repo ?? null)
  const [events, setEvents] = useState<string[]>(hook?.events ?? ['push', 'pull_request'])
  const [active, setActive] = useState(hook?.active ?? true)
  const [secret, setSecret] = useState('')
  const [changeSecret, setChangeSecret] = useState(!hook)
  const save = useMutation({
    mutationFn: () => {
      const input: WebhookInput = { url, repo, events, active }
      if (changeSecret) input.secret = secret
      return hook ? api.updateWebhook(project, hook.id, input) : api.createWebhook(project, input)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['webhooks', project] })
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
          <TextInput label="Payload URL" placeholder="https://example.com/hooks" required value={url} onChange={(e) => setUrl(e.currentTarget.value)} />
          <Select
            label="Repository"
            placeholder="Every repository"
            clearable
            data={(repos.data ?? []).map((r) => r.slug)}
            value={repo}
            onChange={setRepo}
            w={320}
          />
          <Checkbox.Group label="Events" value={events} onChange={setEvents}>
            <Group mt={6}>
              {WEBHOOK_EVENTS.map((e) => (
                <Checkbox key={e} value={e} label={e} />
              ))}
            </Group>
          </Checkbox.Group>
          {hook && !changeSecret ? (
            <Group>
              <Text size="sm">{hook.hasSecret ? 'A secret is set.' : 'No secret is set.'}</Text>
              <Button variant="subtle" size="xs" onClick={() => setChangeSecret(true)}>
                Change secret
              </Button>
            </Group>
          ) : (
            <TextInput
              label="Secret"
              description="Signs each delivery. Leave empty to send unsigned deliveries."
              value={secret}
              onChange={(e) => setSecret(e.currentTarget.value)}
            />
          )}
          <Switch label="Active" checked={active} onChange={(e) => setActive(e.currentTarget.checked)} />
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <Group>
            <Button type="submit" loading={save.isPending}>
              {hook ? 'Save webhook' : 'Add webhook'}
            </Button>
            <Button variant="default" onClick={onDone}>
              Cancel
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}

function Deliveries({ project, hook }: { project: string; hook: Webhook }) {
  const qc = useQueryClient()
  const list = useQuery({
    queryKey: ['deliveries', project, hook.id],
    queryFn: () => api.deliveries(project, hook.id),
    refetchInterval: 5000,
  })
  const [shown, setShown] = useState<number | null>(null)
  const redeliver = useMutation({
    mutationFn: (d: Delivery) => api.redeliver(project, hook.id, d.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['deliveries', project, hook.id] }),
  })
  return (
    <PageState query={list}>
      {(deliveries) =>
        deliveries.length === 0 ? (
          <Text size="sm" c="dimmed" mt="sm">
            Nothing delivered yet.
          </Text>
        ) : (
          <Table mt="sm" verticalSpacing={6}>
            <Table.Tbody>
              {deliveries.map((d) => (
                <Fragment key={d.id}>
                  <Table.Tr style={{ cursor: 'pointer' }} onClick={() => setShown(shown === d.id ? null : d.id)}>
                    <Table.Td>
                      <Badge color={statusColor[d.status]} variant="light">
                        {d.status}
                      </Badge>
                    </Table.Td>
                    <Table.Td>{d.event}</Table.Td>
                    <Table.Td>
                      <Text size="xs" ff="monospace">
                        {d.responseStatus ?? d.error ?? '—'}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">
                        {d.attempts} attempt{d.attempts === 1 ? '' : 's'} · {timeAgo(d.createdAt)}
                      </Text>
                    </Table.Td>
                    <Table.Td w={40}>
                      <Tooltip label="Send again">
                        <ActionIcon
                          variant="subtle"
                          size="sm"
                          aria-label="Redeliver"
                          onClick={(e) => {
                            e.stopPropagation()
                            redeliver.mutate(d)
                          }}
                        >
                          <IconRefresh size={14} />
                        </ActionIcon>
                      </Tooltip>
                    </Table.Td>
                  </Table.Tr>
                  {shown === d.id && (
                    <Table.Tr>
                      <Table.Td colSpan={5}>
                        <Text size="xs" c="dimmed">
                          Delivery {d.guid}
                        </Text>
                        <ScrollArea.Autosize mah={240}>
                          <Code block>{pretty(d.payload)}</Code>
                        </ScrollArea.Autosize>
                        {d.responseBody && (
                          <>
                            <Text size="xs" c="dimmed" mt="xs">
                              Response
                            </Text>
                            <Code block>{d.responseBody}</Code>
                          </>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  )}
                </Fragment>
              ))}
            </Table.Tbody>
          </Table>
        )
      }
    </PageState>
  )
}

function pretty(json: string) {
  try {
    return JSON.stringify(JSON.parse(json), null, 2)
  } catch {
    return json
  }
}

// ---------------------------------------------------------------------------------------------
// Repository automation: merge queue and inbound triggers

export function RepoAutomation({ repo }: { repo: Repo }) {
  const project = useQuery({ queryKey: ['project', repo.project], queryFn: () => api.project(repo.project) })
  const perms = project.data?.permissions ?? []
  return (
    <Stack>
      <Title order={4}>Merge queue</Title>
      <MergeQueue repo={repo} />
      <Title order={4} mt="md">
        Schedules
      </Title>
      <Schedules repo={repo} canEdit={perms.includes('pipelines.manage')} canRun={perms.includes('pipelines.run')} />
      <Title order={4} mt="md">
        Caches
      </Title>
      <Caches repo={repo} canEdit={perms.includes('pipelines.run')} />
      <Title order={4} mt="md">
        Pipeline triggers
      </Title>
      <Triggers repo={repo} canEdit={perms.includes('pipelines.manage')} />
    </Stack>
  )
}

function Schedules({ repo, canEdit, canRun }: { repo: Repo; canEdit: boolean; canRun: boolean }) {
  const qc = useQueryClient()
  const key = ['schedules', repo.project, repo.slug]
  const list = useQuery({ queryKey: key, queryFn: () => api.schedules(repo.project, repo.slug) })
  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const [name, setName] = useState('')
  const [cron, setCron] = useState('0 3 * * *')
  const [branch, setBranch] = useState(repo.defaultBranch)
  const create = useMutation({
    mutationFn: () => api.createSchedule(repo.project, repo.slug, { name, cron, branch, active: true }),
    onSuccess: () => {
      setName('')
      refresh()
    },
  })
  const toggle = useMutation({
    mutationFn: (s: PipelineSchedule) =>
      api.updateSchedule(repo.project, repo.slug, s.id, { name: s.name, cron: s.cron, branch: s.branch, active: !s.active }),
    onSuccess: refresh,
  })
  const remove = useMutation({ mutationFn: (id: number) => api.deleteSchedule(repo.project, repo.slug, id), onSuccess: refresh })
  const runNow = useMutation({
    mutationFn: (id: number) => api.runSchedule(repo.project, repo.slug, id),
    onSuccess: (run) => {
      notifications.show({ message: `Started run #${run.number}` })
      refresh()
    },
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })
  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Schedules start the pipeline on a branch at set times, with event <code>schedule</code>. Times use five-field cron
        syntax in UTC, e.g. <code>0 3 * * 1-5</code> for 03:00 on weekdays, or <code>@daily</code>.
      </Text>
      {canEdit && (
        <Card withBorder>
          <form
            onSubmit={(e) => {
              e.preventDefault()
              create.mutate()
            }}
          >
            <Group align="flex-end">
              <TextInput label="Name" placeholder="nightly" required value={name} onChange={(e) => setName(e.currentTarget.value)} style={{ flex: 1 }} />
              <TextInput label="Cron (UTC)" required value={cron} onChange={(e) => setCron(e.currentTarget.value)} w={160} ff="monospace" />
              <TextInput label="Branch" required value={branch} onChange={(e) => setBranch(e.currentTarget.value)} w={160} />
              <Button type="submit" loading={create.isPending}>
                Add schedule
              </Button>
            </Group>
          </form>
          {create.error && (
            <Alert color="red" mt="md">
              {create.error.message}
            </Alert>
          )}
        </Card>
      )}
      <PageState query={list}>
        {(schedules) =>
          schedules.length === 0 ? (
            <Text size="sm" c="dimmed">
              No schedules.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>When</Table.Th>
                    <Table.Th>Next run</Table.Th>
                    <Table.Th>Last run</Table.Th>
                    <Table.Th w={150} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {schedules.map((s) => (
                    <Table.Tr key={s.id}>
                      <Table.Td>
                        {s.name}
                        <Text size="xs" c="dimmed">
                          {s.branch}
                        </Text>
                      </Table.Td>
                      <Table.Td ff="monospace">{s.cron}</Table.Td>
                      <Table.Td>{s.active && s.nextRunAt ? new Date(s.nextRunAt).toUTCString().replace(' GMT', ' UTC') : 'Paused'}</Table.Td>
                      <Table.Td>
                        {s.lastRun !== null ? (
                          <Anchor component={Link} to={`/${repo.project}/${repo.slug}/pipelines/${s.lastRun}`}>
                            #{s.lastRun}
                          </Anchor>
                        ) : (
                          '—'
                        )}
                        {s.lastError && (
                          <Text size="xs" c="red">
                            {s.lastError}
                          </Text>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4} wrap="nowrap" justify="flex-end">
                          {canRun && (
                            <Tooltip label="Run now">
                              <ActionIcon variant="subtle" onClick={() => runNow.mutate(s.id)} aria-label={`Run ${s.name} now`}>
                                <IconPlayerPlay size={16} />
                              </ActionIcon>
                            </Tooltip>
                          )}
                          {canEdit && (
                            <>
                              <Switch size="xs" checked={s.active} onChange={() => toggle.mutate(s)} aria-label={`Turn ${s.name} on or off`} />
                              <ActionIcon variant="subtle" color="red" onClick={() => window.confirm('Delete this schedule?') && remove.mutate(s.id)} aria-label={`Delete ${s.name}`}>
                                <IconTrash size={16} />
                              </ActionIcon>
                            </>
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

function MergeQueue({ repo }: { repo: Repo }) {
  const queue = useQuery({
    queryKey: ['queue', repo.project, repo.slug],
    queryFn: () => api.queue(repo.project, repo.slug),
    refetchInterval: 5000,
  })
  return (
    <PageState query={queue}>
      {(list) =>
        list.length === 0 ? (
          <Text size="sm" c="dimmed">
            The queue is empty. Branch rules can send pull requests through it, so each one is tested as merged with
            everything ahead of it before it lands.
          </Text>
        ) : (
          <Card withBorder p={0}>
            <Table verticalSpacing="sm" horizontalSpacing="lg">
              <Table.Tbody>
                {list.map((e) => (
                  <Table.Tr key={e.id}>
                    <Table.Td>
                      <Anchor component={Link} to={`/${repo.project}/${repo.slug}/pulls/${e.prNumber}`}>
                        #{e.prNumber} {e.prTitle}
                      </Anchor>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" ff="monospace">
                        {e.targetBranch}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Badge color={e.status === 'testing' ? 'blue' : e.status === 'failed' ? 'red' : 'gray'} variant="light">
                        {e.status}
                      </Badge>
                      {e.runNumber !== null && (
                        <Anchor component={Link} size="sm" ml="xs" to={`/${repo.project}/${repo.slug}/pipelines/${e.runNumber}`}>
                          run #{e.runNumber}
                        </Anchor>
                      )}
                      {e.error && (
                        <Text size="xs" c="red">
                          {e.error}
                        </Text>
                      )}
                    </Table.Td>
                    <Table.Td>
                      <Text size="xs" c="dimmed">
                        {e.enqueuedBy} · {timeAgo(e.enqueuedAt)}
                      </Text>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
        )
      }
    </PageState>
  )
}

function Triggers({ repo, canEdit }: { repo: Repo; canEdit: boolean }) {
  const qc = useQueryClient()
  const key = ['triggers', repo.project, repo.slug]
  const list = useQuery({ queryKey: key, queryFn: () => api.triggers(repo.project, repo.slug), enabled: canEdit })
  const [name, setName] = useState('')
  const [branch, setBranch] = useState(repo.defaultBranch)
  const [created, setCreated] = useState<string | null>(null)
  const create = useMutation({
    mutationFn: () => api.createTrigger(repo.project, repo.slug, { name, branch }),
    onSuccess: (t) => {
      setCreated(t.url)
      setName('')
      qc.invalidateQueries({ queryKey: key })
    },
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteTrigger(repo.project, repo.slug, id),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  })
  if (!canEdit) {
    return (
      <Text size="sm" c="dimmed">
        Project admins can create URLs that start this repository’s pipeline.
      </Text>
    )
  }
  return (
    <Stack>
      <Text size="sm" c="dimmed">
        A <code>POST</code> to a trigger URL starts the pipeline on its branch with event <code>webhook</code>. Steps get
        the request body (up to 64 KiB) in <code>BYTEWHARF_TRIGGER_PAYLOAD</code>.
      </Text>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput label="Name" placeholder="deploy" required value={name} onChange={(e) => setName(e.currentTarget.value)} style={{ flex: 1 }} />
            <TextInput label="Branch" required value={branch} onChange={(e) => setBranch(e.currentTarget.value)} w={200} />
            <Button type="submit" loading={create.isPending}>
              Create trigger
            </Button>
          </Group>
        </form>
        {create.error && (
          <Alert color="red" mt="md">
            {create.error.message}
          </Alert>
        )}
        {created && (
          <Alert color="teal" mt="md" title="Copy the trigger URL now" withCloseButton onClose={() => setCreated(null)}>
            <Stack gap="xs">
              <Text size="sm">It holds the trigger’s secret and won’t be shown again.</Text>
              <CopyField value={created} />
            </Stack>
          </Alert>
        )}
      </Card>
      <PageState query={list}>
        {(triggers) =>
          triggers.length === 0 ? null : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Branch</Table.Th>
                    <Table.Th>Created</Table.Th>
                    <Table.Th>Last used</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {triggers.map((t) => (
                    <Table.Tr key={t.id}>
                      <Table.Td>{t.name}</Table.Td>
                      <Table.Td ff="monospace">{t.branch}</Table.Td>
                      <Table.Td>
                        {t.createdBy} · {timeAgo(t.createdAt)}
                      </Table.Td>
                      <Table.Td>{t.lastUsedAt ? timeAgo(t.lastUsedAt) : 'Never'}</Table.Td>
                      <Table.Td>
                        <ActionIcon variant="subtle" color="red" onClick={() => window.confirm('Delete this trigger? Callers using its URL will get errors.') && remove.mutate(t.id)} aria-label={`Delete ${t.name}`}>
                          <IconTrash size={16} />
                        </ActionIcon>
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

// ---------------------------------------------------------------------------------------------
// OpenPGP keys (account settings)

export function GpgKeys() {
  const keys = useQuery({ queryKey: ['gpg-keys'], queryFn: api.gpgKeys })
  const qc = useQueryClient()
  const refresh = () => qc.invalidateQueries({ queryKey: ['gpg-keys'] })
  const [armored, setArmored] = useState('')
  const add = useMutation({
    mutationFn: () => api.addGpgKey(armored),
    onSuccess: () => {
      setArmored('')
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: api.deleteGpgKey, onSuccess: refresh })
  return (
    <Stack>
      <Text c="dimmed">
        Commits signed with a registered key, by a committer address on that key, show as verified. SSH keys above sign
        commits too. Export a key with <code>gpg --armor --export you@example.com</code>; it must list your account’s
        address.
      </Text>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            add.mutate()
          }}
        >
          <Stack>
            {add.error && <Alert color="red">{add.error.message}</Alert>}
            <Textarea
              label="Public key"
              placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"
              autosize
              minRows={3}
              maxRows={10}
              required
              value={armored}
              onChange={(e) => setArmored(e.currentTarget.value)}
              styles={{ input: { fontFamily: 'monospace', fontSize: 12 } }}
            />
            <Group justify="flex-end">
              <Button type="submit" loading={add.isPending}>
                Add key
              </Button>
            </Group>
          </Stack>
        </form>
      </Card>
      <PageState query={keys}>
        {(list) =>
          list.length === 0 ? (
            <Text c="dimmed" size="sm">
              No OpenPGP keys yet.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Fingerprint</Table.Th>
                    <Table.Th>Addresses</Table.Th>
                    <Table.Th>Added</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((k) => (
                    <Table.Tr key={k.id}>
                      <Table.Td>
                        <Text size="xs" ff="monospace">
                          {k.fingerprint}
                        </Text>
                      </Table.Td>
                      <Table.Td>{k.emails.join(', ')}</Table.Td>
                      <Table.Td>{timeAgo(k.createdAt)}</Table.Td>
                      <Table.Td>
                        <ActionIcon variant="subtle" color="red" onClick={() => window.confirm('Remove this key?') && remove.mutate(k.id)} aria-label="Remove key">
                          <IconTrash size={16} />
                        </ActionIcon>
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
