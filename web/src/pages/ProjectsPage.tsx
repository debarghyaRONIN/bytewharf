import { Alert, Badge, Button, Card, Group, Modal, SimpleGrid, Stack, Switch, Text, Textarea, TextInput, Title } from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { IconFolder, IconLock, IconPlus, IconWorld } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api } from '../api'
import { PageState } from '../components/PageState'

export function ProjectsPage() {
  const projects = useQuery({ queryKey: ['projects'], queryFn: api.projects })
  const [opened, { open, close }] = useDisclosure(false)

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={2}>Projects</Title>
        <Button leftSection={<IconPlus size={16} />} onClick={open}>
          New project
        </Button>
      </Group>

      <PageState query={projects}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="xl">
              <Stack align="center" gap="xs">
                <IconFolder size={40} stroke={1.4} color="var(--mantine-color-dimmed)" />
                <Text fw={600}>No projects yet</Text>
                <Text c="dimmed" size="sm" ta="center" maw={420}>
                  A project holds repositories and decides who can read or push to them.
                </Text>
                <Button mt="sm" onClick={open}>
                  Create your first project
                </Button>
              </Stack>
            </Card>
          ) : (
            <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }}>
              {list.map((p) => (
                <Card key={p.id} withBorder component={Link} to={`/${p.slug}`} padding="lg">
                  <Group justify="space-between" mb={6} wrap="nowrap">
                    <Text fw={600} truncate>
                      {p.name}
                    </Text>
                    <Badge
                      variant="light"
                      color={p.isPublic ? 'teal' : 'gray'}
                      leftSection={p.isPublic ? <IconWorld size={12} /> : <IconLock size={12} />}
                    >
                      {p.isPublic ? 'Public' : 'Private'}
                    </Badge>
                  </Group>
                  <Text size="xs" c="dimmed" ff="monospace" mb="xs">
                    {p.slug}
                  </Text>
                  <Text size="sm" c="dimmed" lineClamp={2}>
                    {p.description || 'No description'}
                  </Text>
                </Card>
              ))}
            </SimpleGrid>
          )
        }
      </PageState>

      <Modal opened={opened} onClose={close} title="New project">
        <CreateProjectForm onDone={close} />
      </Modal>
    </Stack>
  )
}

function CreateProjectForm({ onDone }: { onDone: () => void }) {
  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [isPublic, setIsPublic] = useState(false)
  const queryClient = useQueryClient()
  const navigate = useNavigate()

  const create = useMutation({
    mutationFn: () => api.createProject({ slug, name, description, isPublic }),
    onSuccess: (p) => {
      queryClient.invalidateQueries({ queryKey: ['projects'] })
      onDone()
      navigate(`/${p.slug}`)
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
        <TextInput
          label="Name"
          value={name}
          onChange={(e) => {
            const v = e.currentTarget.value
            setName(v)
            setSlug(
              v
                .toLowerCase()
                .replace(/[^a-z0-9._-]+/g, '-')
                .replace(/^-+|-+$/g, ''),
            )
          }}
          required
          data-autofocus
        />
        <TextInput
          label="Project ID"
          description="Used in URLs and clone addresses"
          value={slug}
          onChange={(e) => setSlug(e.currentTarget.value)}
          required
        />
        <Textarea label="Description" value={description} onChange={(e) => setDescription(e.currentTarget.value)} autosize minRows={2} />
        <Switch
          label="Public"
          description="Anyone, signed in or not, can read this project's code"
          checked={isPublic}
          onChange={(e) => setIsPublic(e.currentTarget.checked)}
        />
        <Group justify="flex-end">
          <Button type="submit" loading={create.isPending}>
            Create project
          </Button>
        </Group>
      </Stack>
    </form>
  )
}
