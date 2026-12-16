import { ActionIcon, Badge, Card, Code, Group, Stack, Table, Text, Tooltip, UnstyledButton } from '@mantine/core'
import { IconBox, IconChevronDown, IconChevronRight, IconStack2, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api, type ImageSummary, type ProjectWithRole } from '../api'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { ContainerRegistriesPanel } from '../components/PackagesPanel'
import { timeAgo } from './RepoPage'

export function formatBytes(n: number) {
  if (n < 1024) return `${n} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let v = n / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`
}

const isIndex = (mediaType: string) => mediaType.includes('index') || mediaType.includes('manifest.list')

/** The project's container images, with push instructions when there are none. */
export function ImagesPanel({ project }: { project: ProjectWithRole }) {
  const images = useQuery({ queryKey: ['images', project.slug], queryFn: () => api.images(project.slug) })

  return (
    <PageState query={images}>
      {({ registry, images: list }) => {
        const prefix = `${registry}/${project.slug}`
        return (
          <Stack>
            {list.length === 0 ? (
              <Card withBorder p="lg">
                <Stack gap="xs">
                  <Text fw={600}>No images yet</Text>
                  <Text size="sm" c="dimmed">
                    Push with Docker, signing in with your username and an access token:
                  </Text>
                  <Code block>{`docker login ${registry}\ndocker tag my-app ${prefix}/my-app:latest\ndocker push ${prefix}/my-app:latest`}</Code>
                  <Text size="sm" c="dimmed">
                    Pipelines can push too: each run gets <Code>BYTEWHARF_REGISTRY</Code>,{' '}
                    <Code>BYTEWHARF_REGISTRY_USER</Code> and <Code>BYTEWHARF_REGISTRY_PASSWORD</Code>, valid for this
                    project while the run lasts, and <Code>BYTEWHARF_IMAGE_PREFIX</Code> ({prefix}).
                  </Text>
                </Stack>
              </Card>
            ) : (
              <>
                <Text size="sm" c="dimmed">
                  Images are pushed to <Code>{prefix}/&lt;name&gt;</Code>. Readers can pull; writers can push.
                </Text>
                <Stack gap="xs">
                  {list.map((img) => (
                    <ImageRow key={img.name} project={project} image={img} prefix={prefix} />
                  ))}
                </Stack>
              </>
            )}
            <ContainerRegistriesPanel
              projectSlug={project.slug}
              canManage={project.permissions.includes('registry.push')}
            />
          </Stack>
        )
      }}
    </PageState>
  )
}

function ImageRow({ project, image, prefix }: { project: ProjectWithRole; image: ImageSummary; prefix: string }) {
  const [open, setOpen] = useState(false)
  const qc = useQueryClient()
  const canDelete = project.permissions.includes('registry.delete')
  const remove = useMutation({
    mutationFn: () => api.deleteImage(project.slug, image.name),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['images', project.slug] }),
  })

  return (
    <Card withBorder p={0}>
      <Group justify="space-between" wrap="nowrap" style={{ padding: '10px 14px' }}>
        <UnstyledButton onClick={() => setOpen((o) => !o)} style={{ flex: 1 }}>
          <Group gap="sm" wrap="nowrap">
            {open ? <IconChevronDown size={16} /> : <IconChevronRight size={16} />}
            <IconBox size={18} color="var(--mantine-color-teal-6)" />
            <Text fw={600}>{image.name}</Text>
            <Text size="xs" c="dimmed">
              {image.tagCount === 1 ? '1 tag' : `${image.tagCount} tags`} · updated {timeAgo(image.updatedAt)}
            </Text>
          </Group>
        </UnstyledButton>
        {canDelete && (
          <Tooltip label="Delete image">
            <ActionIcon
              variant="subtle"
              color="red"
              aria-label={`Delete image ${image.name}`}
              loading={remove.isPending}
              onClick={() =>
                window.confirm(`Delete ${image.name} and all its tags? Pulls of it will stop working.`) && remove.mutate()
              }
            >
              <IconTrash size={16} />
            </ActionIcon>
          </Tooltip>
        )}
      </Group>
      {open && <TagTable project={project} name={image.name} prefix={prefix} />}
    </Card>
  )
}

function TagTable({ project, name, prefix }: { project: ProjectWithRole; name: string; prefix: string }) {
  const qc = useQueryClient()
  const tags = useQuery({ queryKey: ['image-tags', project.slug, name], queryFn: () => api.imageTags(project.slug, name) })
  const canWrite = project.permissions.includes('registry.push')
  const remove = useMutation({
    mutationFn: (tag: string) => api.deleteImageTag(project.slug, name, tag),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['image-tags', project.slug, name] })
      qc.invalidateQueries({ queryKey: ['images', project.slug] })
    },
  })

  return (
    <div style={{ borderTop: '1px solid var(--mantine-color-default-border)' }}>
      <PageState query={tags}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed" p="md">
              No tags. Untagged content can still be pulled by digest.
            </Text>
          ) : (
            <Stack gap={0}>
              <div style={{ padding: '10px 14px' }}>
                <CopyField label="Pull" value={`docker pull ${prefix}/${name}:${list[0].name}`} />
              </div>
              <Table verticalSpacing="xs" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Tag</Table.Th>
                    <Table.Th>Digest</Table.Th>
                    <Table.Th>Size</Table.Th>
                    <Table.Th>Pushed</Table.Th>
                    {canWrite && <Table.Th w={50} />}
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((t) => (
                    <Table.Tr key={t.name}>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          <Code>{t.name}</Code>
                          {isIndex(t.mediaType) && (
                            <Tooltip label="An index of images for several platforms">
                              <Badge size="xs" variant="light" leftSection={<IconStack2 size={10} />}>
                                multi-platform
                              </Badge>
                            </Tooltip>
                          )}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        <Tooltip label={t.digest}>
                          <Text size="xs" ff="monospace">
                            {t.digest.slice(7, 19)}
                          </Text>
                        </Tooltip>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm">{formatBytes(t.totalSize)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm">{timeAgo(t.updatedAt)}</Text>
                      </Table.Td>
                      {canWrite && (
                        <Table.Td>
                          <ActionIcon
                            variant="subtle"
                            color="red"
                            size="sm"
                            aria-label={`Delete tag ${t.name}`}
                            onClick={() => window.confirm(`Delete tag ${t.name}?`) && remove.mutate(t.name)}
                          >
                            <IconTrash size={14} />
                          </ActionIcon>
                        </Table.Td>
                      )}
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Stack>
          )
        }
      </PageState>
      {remove.error && (
        <Text size="xs" c="red" p="sm">
          {remove.error.message}
        </Text>
      )}
    </div>
  )
}
