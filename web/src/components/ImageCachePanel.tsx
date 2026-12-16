import { ActionIcon, Button, Card, Group, Stack, Table, Text, Title, Tooltip } from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { api } from '../api'
import { formatBytes } from '../pages/Images'
import { timeAgo } from '../pages/RepoPage'

/** Step images runners share through the server, so each is pulled from its registry once. */
export function ImageCachePanel({ projectSlug, canManage }: { projectSlug: string; canManage: boolean }) {
  const qc = useQueryClient()
  const key = ['image-cache', projectSlug]
  const cache = useQuery({ queryKey: key, queryFn: () => api.projectLayerCaches(projectSlug) })
  const done = () => qc.invalidateQueries({ queryKey: key })
  const fail = (e: unknown) => notifications.show({ color: 'red', message: (e as Error).message })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteProjectLayerCache(projectSlug, id),
    onSuccess: done,
    onError: fail,
  })
  const prune = useMutation({
    mutationFn: () => api.pruneProjectLayerCaches(projectSlug),
    onSuccess: (r) => {
      notifications.show({ color: 'teal', message: `Removed ${r.deleted} expired image(s)` })
      done()
    },
    onError: fail,
  })
  const entries = cache.data?.entries ?? []

  return (
    <Card withBorder>
      <Stack>
        <Group justify="space-between" align="flex-start">
          <div>
            <Title order={4}>Shared image cache</Title>
            <Text size="sm" c="dimmed">
              Container runners keep the step images they pulled here; another runner that lacks an image loads it from
              the cache instead of its registry. Unused images expire after 14 days.
            </Text>
          </div>
          {canManage && (
            <Button variant="default" size="xs" loading={prune.isPending} onClick={() => prune.mutate()}>
              Remove expired
            </Button>
          )}
        </Group>
        {cache.data && (
          <Text size="sm">
            {entries.length} image(s), {formatBytes(cache.data.totalBytes)}, used {cache.data.totalHits} time(s) by
            other runners
          </Text>
        )}
        {entries.length > 0 && (
          <Table>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Image</Table.Th>
                <Table.Th>Size</Table.Th>
                <Table.Th>Loads</Table.Th>
                <Table.Th>Last used</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {entries.map((e) => (
                <Table.Tr key={e.id}>
                  <Table.Td>
                    <code>{e.scopeKey.replace(/^image:/, '')}</code>
                    <Text size="xs" c="dimmed">
                      {e.layerDigest.slice(0, 19)}…
                    </Text>
                  </Table.Td>
                  <Table.Td>{formatBytes(e.sizeBytes)}</Table.Td>
                  <Table.Td>{e.hitCount}</Table.Td>
                  <Table.Td>{timeAgo(e.lastHitAt)}</Table.Td>
                  <Table.Td>
                    {canManage && (
                      <Tooltip label="Remove from the cache">
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label={`Remove ${e.scopeKey}`}
                          onClick={() => remove.mutate(e.id)}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Tooltip>
                    )}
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
