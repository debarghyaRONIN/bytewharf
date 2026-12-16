import { ActionIcon, Button, Card, Group, Stack, Table, Text, TextInput, Title, Tooltip } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconLock, IconLockOpen } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api, type Repo } from '../api'

/** Git LFS file locks of a repository: the same locks `git lfs lock` takes. */
export function LfsLocksPanel({ repo, canForce }: { repo: Repo; canForce: boolean }) {
  const qc = useQueryClient()
  const key = ['lfs-locks', repo.project, repo.slug]
  const locks = useQuery({ queryKey: key, queryFn: () => api.listLfsLocks(repo.project, repo.slug) })
  const [path, setPath] = useState('')
  const done = () => qc.invalidateQueries({ queryKey: key })
  const fail = (e: unknown) => notifications.show({ color: 'red', message: (e as Error).message })
  const lock = useMutation({
    mutationFn: () => api.createLfsLock(repo.project, repo.slug, path.trim(), repo.defaultBranch),
    onSuccess: () => {
      setPath('')
      done()
    },
    onError: fail,
  })
  const unlock = useMutation({
    mutationFn: ({ id, force }: { id: string; force: boolean }) =>
      api.unlockLfsLock(repo.project, repo.slug, Number(id), force),
    onSuccess: done,
    onError: fail,
  })
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (path.trim()) lock.mutate()
  }
  const list = locks.data?.locks ?? []

  return (
    <Card withBorder>
      <Stack>
        <div>
          <Title order={4}>Git LFS file locks</Title>
          <Text size="sm" c="dimmed">
            A lock stops others from pushing changes to a file, for files that cannot be merged. Lock from git with{' '}
            <code>git lfs lock &lt;path&gt;</code> or here.
          </Text>
        </div>
        <form onSubmit={submit}>
          <Group align="flex-end">
            <TextInput
              label="Path"
              placeholder="assets/level1.psd"
              value={path}
              onChange={(e) => setPath(e.currentTarget.value)}
              style={{ flex: 1 }}
            />
            <Button type="submit" leftSection={<IconLock size={16} />} loading={lock.isPending}>
              Lock
            </Button>
          </Group>
        </form>
        {list.length === 0 ? (
          <Text size="sm" c="dimmed">
            No files are locked.
          </Text>
        ) : (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Path</Table.Th>
                <Table.Th>Locked by</Table.Th>
                <Table.Th>Since</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((l) => (
                <Table.Tr key={l.id}>
                  <Table.Td>
                    <code>{l.path}</code>
                  </Table.Td>
                  <Table.Td>{l.owner.name}</Table.Td>
                  <Table.Td>{new Date(l.locked_at).toLocaleString()}</Table.Td>
                  <Table.Td>
                    <Group gap={4} justify="flex-end">
                      <Tooltip label="Unlock">
                        <ActionIcon
                          variant="subtle"
                          aria-label={`Unlock ${l.path}`}
                          onClick={() => unlock.mutate({ id: l.id, force: false })}
                        >
                          <IconLockOpen size={16} />
                        </ActionIcon>
                      </Tooltip>
                      {canForce && (
                        <Button
                          size="xs"
                          variant="subtle"
                          color="red"
                          onClick={() =>
                            window.confirm(`Remove ${l.owner.name}'s lock on ${l.path}?`) &&
                            unlock.mutate({ id: l.id, force: true })
                          }
                        >
                          Force unlock
                        </Button>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </Stack>
    </Card>
  )
}
