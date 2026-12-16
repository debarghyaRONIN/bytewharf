import { ActionIcon, Alert, Badge, Button, Card, Group, NumberInput, PasswordInput, SegmentedControl, Stack, Table, Text, TextInput, Tooltip } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconRefresh, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api, type RemoteInput, type Repo } from '../api'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { timeAgo } from './RepoPage'

/** Clone URLs, with a switch between HTTP and SSH when the server offers SSH. */
export function CloneUrl({ repo }: { repo: Repo }) {
  const [kind, setKind] = useState<'http' | 'ssh'>('http')
  const url = kind === 'ssh' && repo.sshCloneUrl ? repo.sshCloneUrl : repo.cloneUrl
  return (
    <Stack gap={4}>
      {repo.sshCloneUrl && (
        <SegmentedControl
          size="xs"
          w={140}
          value={kind}
          onChange={(v) => setKind(v as 'http' | 'ssh')}
          data={[
            { value: 'http', label: 'HTTP' },
            { value: 'ssh', label: 'SSH' },
          ]}
        />
      )}
      <CopyField label="Clone URL" value={url} />
    </Stack>
  )
}

/** Fields for another server's URL and credentials. */
export function RemoteFields({ value, onChange }: { value: RemoteInput; onChange: (v: RemoteInput) => void }) {
  return (
    <>
      <TextInput
        label="Repository URL"
        placeholder="https://git.example.com/team/app.git"
        value={value.url}
        onChange={(e) => onChange({ ...value, url: e.currentTarget.value })}
        required
      />
      <Group grow>
        <TextInput
          label="Username"
          description="Leave empty for public repositories"
          value={value.username ?? ''}
          onChange={(e) => onChange({ ...value, username: e.currentTarget.value })}
          autoComplete="off"
        />
        <PasswordInput
          label="Password or token"
          description="Stored encrypted, never shown"
          value={value.password ?? ''}
          onChange={(e) => onChange({ ...value, password: e.currentTarget.value })}
          autoComplete="new-password"
        />
      </Group>
    </>
  )
}

/** A repository's mirrors: where it pulls from and the servers it pushes to. Admins only. */
export function Remotes({ repo }: { repo: Repo }) {
  const key = ['remotes', repo.project, repo.slug]
  const remotes = useQuery({
    queryKey: key,
    queryFn: () => api.remotes(repo.project, repo.slug),
    refetchInterval: 5000,
  })
  const queryClient = useQueryClient()
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: key })
    queryClient.invalidateQueries({ queryKey: ['repo', repo.project, repo.slug] })
  }
  const onError = (err: Error) => notifications.show({ color: 'red', message: err.message })
  const [input, setInput] = useState<RemoteInput>({ url: '', intervalMinutes: 60 })

  const add = useMutation({
    mutationFn: () => api.addRemote(repo.project, repo.slug, input),
    onSuccess: () => {
      setInput({ url: '', intervalMinutes: 60 })
      refresh()
    },
  })
  const sync = useMutation({
    mutationFn: (id: number) => api.syncRemote(repo.project, repo.slug, id),
    onSuccess: () => {
      notifications.show({ message: 'Sync started' })
      setTimeout(refresh, 1500)
    },
    onError,
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteRemote(repo.project, repo.slug, id),
    onSuccess: refresh,
    onError,
  })

  return (
    <Stack>
      <Text c="dimmed" size="sm">
        Push mirrors receive every branch and tag of this repository after each change, and on their interval. A pull mirror
        keeps this repository a read-only copy of another; remove it to make the repository an ordinary one.
      </Text>
      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            add.mutate()
          }}
        >
          <Stack>
            <Text fw={600}>Add a push mirror</Text>
            {add.error && <Alert color="red">{add.error.message}</Alert>}
            <RemoteFields value={input} onChange={setInput} />
            <Group justify="space-between" align="flex-end">
              <NumberInput
                label="Also sync every (minutes)"
                min={5}
                max={10080}
                w={200}
                value={input.intervalMinutes}
                onChange={(v) => setInput({ ...input, intervalMinutes: Number(v) || 60 })}
              />
              <Button type="submit" loading={add.isPending}>
                Add mirror
              </Button>
            </Group>
          </Stack>
        </form>
      </Card>
      <PageState query={remotes}>
        {(list) =>
          list.length === 0 ? (
            <Text c="dimmed" size="sm">
              No mirrors.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Direction</Table.Th>
                    <Table.Th>URL</Table.Th>
                    <Table.Th>Last sync</Table.Th>
                    <Table.Th w={90} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((r) => (
                    <Table.Tr key={r.id}>
                      <Table.Td>
                        <Badge variant="light" color={r.direction === 'pull' ? 'blue' : 'grape'}>
                          {r.direction === 'pull' ? 'Pull' : 'Push'}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" style={{ wordBreak: 'break-all' }}>
                          {r.url}
                        </Text>
                        <Text size="xs" c="dimmed">
                          every {r.intervalMinutes} min{r.hasCredentials ? ' · with credentials' : ''}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        {r.syncedAt ? timeAgo(r.syncedAt) : 'Not yet'}
                        {r.syncError && (
                          <Text size="xs" c="red">
                            {r.syncError}
                          </Text>
                        )}
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4} wrap="nowrap">
                          <Tooltip label="Sync now">
                            <ActionIcon variant="subtle" onClick={() => sync.mutate(r.id)} aria-label="Sync now">
                              <IconRefresh size={16} />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label="Remove">
                            <ActionIcon variant="subtle" color="red" onClick={() => window.confirm('Remove this mirror?') && remove.mutate(r.id)} aria-label="Remove mirror">
                              <IconTrash size={16} />
                            </ActionIcon>
                          </Tooltip>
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

/** The SSH keys section of the settings page. */
export function SshKeys() {
  const keys = useQuery({ queryKey: ['ssh-keys'], queryFn: api.sshKeys })
  const queryClient = useQueryClient()
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['ssh-keys'] })
  const [name, setName] = useState('')
  const [publicKey, setPublicKey] = useState('')
  const add = useMutation({
    mutationFn: () => api.addSshKey({ name, publicKey }),
    onSuccess: () => {
      setName('')
      setPublicKey('')
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: api.deleteSshKey, onSuccess: refresh })

  return (
    <Stack>
      <Text c="dimmed">
        Add a public key (the contents of a file such as <code>~/.ssh/id_ed25519.pub</code>) to clone and push over SSH.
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
            <TextInput label="Name" placeholder="Taken from the key's comment if empty" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <TextInput
              label="Public key"
              placeholder="ssh-ed25519 AAAA… you@laptop"
              value={publicKey}
              onChange={(e) => setPublicKey(e.currentTarget.value)}
              required
              styles={{ input: { fontFamily: 'monospace' } }}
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
              No SSH keys yet.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Fingerprint</Table.Th>
                    <Table.Th>Last used</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((k) => (
                    <Table.Tr key={k.id}>
                      <Table.Td>{k.name}</Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace">
                          {k.fingerprint}
                        </Text>
                      </Table.Td>
                      <Table.Td>{k.lastUsedAt ? timeAgo(k.lastUsedAt) : 'Never'}</Table.Td>
                      <Table.Td>
                        <ActionIcon variant="subtle" color="red" onClick={() => window.confirm('Remove this SSH key? Clients using it can no longer connect.') && remove.mutate(k.id)} aria-label={`Remove ${k.name}`}>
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
