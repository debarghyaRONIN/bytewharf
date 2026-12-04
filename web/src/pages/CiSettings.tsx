import { ActionIcon, Alert, Badge, Button, Card, Code, Group, PasswordInput, Stack, Switch, Table, Text, TextInput, Title } from '@mantine/core'
import { IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api } from '../api'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { timeAgo } from './RepoPage'

/** Project secrets: write-only values that pipeline steps can ask for. */
export function SecretsPanel({ project }: { project: string }) {
  const qc = useQueryClient()
  const secrets = useQuery({ queryKey: ['secrets', project], queryFn: () => api.secrets(project) })
  const [name, setName] = useState('')
  const [value, setValue] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['secrets', project] })
  const save = useMutation({
    mutationFn: () => api.setSecret(project, name.trim(), value),
    onSuccess: () => {
      setName('')
      setValue('')
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: (n: string) => api.deleteSecret(project, n), onSuccess: refresh })

  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Secrets are encrypted on the server and never shown again. A pipeline step receives one as an environment variable
        only if it lists it, e.g. <Code>secrets: [DEPLOY_TOKEN]</Code>, and its value is masked in logs. Saving an existing
        name replaces its value.
      </Text>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput
              label="Name"
              placeholder="DEPLOY_TOKEN"
              value={name}
              onChange={(e) => setName(e.currentTarget.value.toUpperCase())}
              required
              w={220}
            />
            <PasswordInput
              label="Value"
              value={value}
              onChange={(e) => setValue(e.currentTarget.value)}
              required
              style={{ flex: 1 }}
              autoComplete="off"
            />
            <Button type="submit" loading={save.isPending}>
              Save secret
            </Button>
          </Group>
        </form>
        {save.error && (
          <Alert color="red" mt="md">
            {save.error.message}
          </Alert>
        )}
      </Card>
      <PageState query={secrets}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No secrets yet.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Updated</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((s) => (
                    <Table.Tr key={s.name}>
                      <Table.Td>
                        <Code>{s.name}</Code>
                      </Table.Td>
                      <Table.Td>{timeAgo(s.updatedAt)}</Table.Td>
                      <Table.Td>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label={`Delete ${s.name}`}
                          onClick={() => window.confirm(`Delete secret ${s.name}?`) && remove.mutate(s.name)}
                        >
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

/** Runners, for site admins. */
export function RunnersPanel() {
  const qc = useQueryClient()
  const runners = useQuery({ queryKey: ['runners'], queryFn: api.runners, refetchInterval: 15000 })
  const [name, setName] = useState('')
  const [token, setToken] = useState<string | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['runners'] })
  const create = useMutation({
    mutationFn: () => api.createRunner(name.trim()),
    onSuccess: (r) => {
      setToken(r.token)
      setName('')
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: api.deleteRunner, onSuccess: refresh })
  const pause = useMutation({ mutationFn: (r: { id: number; paused: boolean }) => api.pauseRunner(r.id, r.paused), onSuccess: refresh })
  const queue = useQuery({ queryKey: ['runner-queue'], queryFn: api.runnerQueue, refetchInterval: 10000 })
  const origin = window.location.origin

  return (
    <Stack>
      <Title order={2}>Runners</Title>
      <Text c="dimmed">
        A runner is a machine with Docker that executes pipeline steps. Register one here, then start{' '}
        <Code style={{ whiteSpace: 'nowrap' }}>bytewharf-runner</Code> on it with the token.
      </Text>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput
              label="Runner name"
              placeholder="build-1"
              value={name}
              onChange={(e) => setName(e.currentTarget.value)}
              required
              style={{ flex: 1 }}
            />
            <Button type="submit" loading={create.isPending}>
              Register runner
            </Button>
          </Group>
        </form>
        {create.error && (
          <Alert color="red" mt="md">
            {create.error.message}
          </Alert>
        )}
        {token && (
          <Alert color="teal" mt="md" title="Copy the runner token now" withCloseButton onClose={() => setToken(null)}>
            <Stack gap="xs">
              <Text size="sm">It won't be shown again. Start the runner with:</Text>
              <CopyField value={token} />
              <Code block>{`BYTEWHARF_URL=${origin} \\\nBYTEWHARF_RUNNER_TOKEN=${token} \\\nBYTEWHARF_RUNNER_LABELS=linux,x64 \\\nbytewharf-runner`}</Code>
            </Stack>
          </Alert>
        )}
      </Card>
      {queue.data && (
        <Card withBorder>
          <Group gap="xl">
            <QueueStat label="Queued jobs" value={queue.data.queued} />
            <QueueStat label="Running" value={queue.data.runningJobs} />
            <QueueStat label="Online runners" value={queue.data.runnersOnline} />
            <QueueStat label="Free slots" value={Math.max(0, queue.data.capacity - queue.data.runningJobs)} />
            {queue.data.oldestQueuedAt && <QueueStat label="Longest wait" value={timeAgo(queue.data.oldestQueuedAt).replace(' ago', '')} />}
          </Group>
          {queue.data.byLabels
            .filter((g) => g.runners === 0)
            .map((g) => (
              <Alert key={g.labels.join(',')} color="orange" mt="sm">
                {g.queued} queued job{g.queued === 1 ? '' : 's'} need a runner with{' '}
                {g.labels.length ? `labels ${g.labels.join(', ')}` : 'no particular labels'}, and none is online.
              </Alert>
            ))}
          <Text size="xs" c="dimmed" mt="sm">
            Autoscalers can read this report at <Code>GET /api/v1/runner/queue</Code> with a runner token and start runners with{' '}
            <Code>BYTEWHARF_RUNNER_EPHEMERAL=1</Code>, which exit after one job.
          </Text>
        </Card>
      )}
      <PageState query={runners}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No runners registered. Pipelines stay queued until one is.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Labels</Table.Th>
                    <Table.Th>Running</Table.Th>
                    <Table.Th>Last contact</Table.Th>
                    <Table.Th>Active</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((r) => (
                    <Table.Tr key={r.id}>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <span className="runner-dot" data-online={r.online || undefined} />
                          <Text size="sm" fw={500}>
                            {r.name}
                          </Text>
                        </Group>
                        <Text size="xs" c="dimmed">
                          {r.online ? 'online' : 'offline'}
                          {r.version && ` · v${r.version}`} · {r.capacity} slot{r.capacity === 1 ? '' : 's'}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4}>
                          {r.labels.length === 0 ? (
                            <Text size="xs" c="dimmed">
                              none
                            </Text>
                          ) : (
                            r.labels.map((l) => (
                              <Badge key={l} variant="light" size="sm">
                                {l}
                              </Badge>
                            ))
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        {r.jobs.length === 0 ? (
                          <Text size="xs" c="dimmed">
                            idle
                          </Text>
                        ) : (
                          r.jobs.map((j, i) => (
                            <Text key={i} size="xs">
                              {j.repo} #{j.runNumber} {j.job}
                            </Text>
                          ))
                        )}
                      </Table.Td>
                      <Table.Td>{r.lastSeenAt ? timeAgo(r.lastSeenAt) : 'Never'}</Table.Td>
                      <Table.Td>
                        <Switch
                          checked={!r.paused}
                          onChange={(e) => pause.mutate({ id: r.id, paused: !e.currentTarget.checked })}
                          aria-label={`${r.paused ? 'Resume' : 'Pause'} ${r.name}`}
                        />
                      </Table.Td>
                      <Table.Td>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label={`Remove ${r.name}`}
                          onClick={() => window.confirm(`Remove runner ${r.name}? Its token stops working.`) && remove.mutate(r.id)}
                        >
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

function QueueStat({ label, value }: { label: string; value: number | string }) {
  return (
    <div>
      <Text size="xs" c="dimmed" tt="uppercase" fw={600}>
        {label}
      </Text>
      <Text fw={700} size="lg">
        {value}
      </Text>
    </div>
  )
}
