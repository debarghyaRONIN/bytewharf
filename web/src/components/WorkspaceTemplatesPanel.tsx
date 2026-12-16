import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Stack,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconPencil, IconPlus, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api, type WorkspaceTemplate, type WorkspaceTemplateInput } from '../api'
import { PageState } from './PageState'

export function parseEnvLines(text: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const idx = line.indexOf('=')
    if (idx <= 0) continue
    out[line.slice(0, idx).trim()] = line.slice(idx + 1)
  }
  return out
}

export function formatEnvLines(env: Record<string, string>): string {
  return Object.entries(env)
    .map(([k, v]) => `${k}=${v}`)
    .join('\n')
}

export function parsePortsCsv(text: string): number[] {
  return text
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535)
}

export function WorkspaceTemplatesPanel({ project, canManage = true }: { project?: string; canManage?: boolean }) {
  const qc = useQueryClient()
  const key = ['workspace-templates', project ?? 'org']
  const templates = useQuery({
    queryKey: key,
    queryFn: () => (project ? api.projectWorkspaceTemplates(project) : api.orgWorkspaceTemplates()),
  })
  const [editing, setEditing] = useState<WorkspaceTemplate | 'new' | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const remove = useMutation({
    mutationFn: (id: number) =>
      project ? api.deleteProjectWorkspaceTemplate(project, id) : api.deleteOrgWorkspaceTemplate(id),
    onSuccess: refresh,
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={4}>{project ? 'Workspace templates' : 'Organization workspace templates'}</Title>
          <Text size="sm" c="dimmed">
            Preconfigure container images, CPU/memory limits, environment variables, forwarded ports, and setup commands.
          </Text>
        </div>
        {canManage && !editing && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setEditing('new')}>
            New template
          </Button>
        )}
      </Group>

      {editing && (
        <TemplateForm
          project={project}
          initial={editing === 'new' ? undefined : editing}
          onDone={() => {
            setEditing(null)
            refresh()
          }}
        />
      )}

      <PageState query={templates}>
        {(list) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No workspace templates yet.
            </Text>
          ) : (
            <Stack>
              {list.map((t) => {
                const editable = canManage && (!project || t.scope === 'project')
                return (
                  <Card key={t.id} withBorder>
                    <Group justify="space-between" wrap="nowrap" align="flex-start">
                      <Stack gap={4}>
                        <Group gap="xs">
                          <Text fw={600}>{t.name}</Text>
                          <Code>{t.slug}</Code>
                          {project && t.scope === 'org' && (
                            <Badge variant="light" color="blue" size="sm">
                              organization
                            </Badge>
                          )}
                          {t.image && (
                            <Badge variant="light" color="gray" size="sm">
                              {t.image}
                            </Badge>
                          )}
                          {(t.cpus || t.memory) && (
                            <Badge variant="light" size="sm">
                              {[t.cpus && `${t.cpus} CPU`, t.memory].filter(Boolean).join(' · ')}
                            </Badge>
                          )}
                        </Group>
                        {t.description && (
                          <Text size="xs" c="dimmed">
                            {t.description}
                          </Text>
                        )}
                        <Group gap="xs">
                          {t.ports.length > 0 && (
                            <Text size="xs" c="dimmed">
                              Ports: {t.ports.join(', ')}
                            </Text>
                          )}
                          {Object.keys(t.env).length > 0 && (
                            <Text size="xs" c="dimmed">
                              Env: {Object.keys(t.env).join(', ')}
                            </Text>
                          )}
                        </Group>
                      </Stack>
                      {editable && (
                        <Group gap={4}>
                          <ActionIcon variant="subtle" onClick={() => setEditing(t)} aria-label={`Edit ${t.name}`}>
                            <IconPencil size={16} />
                          </ActionIcon>
                          <ActionIcon
                            variant="subtle"
                            color="red"
                            onClick={() => window.confirm(`Delete template ${t.name}?`) && remove.mutate(t.id)}
                            aria-label={`Delete ${t.name}`}
                          >
                            <IconTrash size={16} />
                          </ActionIcon>
                        </Group>
                      )}
                    </Group>
                  </Card>
                )
              })}
            </Stack>
          )
        }
      </PageState>
    </Stack>
  )
}

function TemplateForm({
  project,
  initial,
  onDone,
}: {
  project?: string
  initial?: WorkspaceTemplate
  onDone: () => void
}) {
  const [slug, setSlug] = useState(initial?.slug ?? '')
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [image, setImage] = useState(initial?.image ?? '')
  const [homeDir, setHomeDir] = useState(initial?.homeDir ?? '')
  const [cpus, setCpus] = useState(initial?.cpus ?? '')
  const [memory, setMemory] = useState(initial?.memory ?? '')
  const [ports, setPorts] = useState((initial?.ports ?? []).join(', '))
  const [env, setEnv] = useState(formatEnvLines(initial?.env ?? {}))
  const [setupScript, setSetupScript] = useState(initial?.setupScript ?? '')

  const save = useMutation({
    mutationFn: () => {
      const body: WorkspaceTemplateInput = {
        slug,
        name,
        description,
        image,
        homeDir,
        cpus,
        memory,
        ports: parsePortsCsv(ports),
        env: parseEnvLines(env),
        setupScript,
      }
      if (project) {
        return initial
          ? api.updateProjectWorkspaceTemplate(project, initial.id, body)
          : api.createProjectWorkspaceTemplate(project, body)
      }
      return initial ? api.updateOrgWorkspaceTemplate(initial.id, body) : api.createOrgWorkspaceTemplate(body)
    },
    onSuccess: onDone,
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
            <TextInput label="Template ID" placeholder="rust-dev" value={slug} onChange={(e) => setSlug(e.currentTarget.value.toLowerCase())} required />
            <TextInput label="Display name" placeholder="Rust toolchain" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
          </Group>
          <TextInput label="Description" value={description} onChange={(e) => setDescription(e.currentTarget.value)} />
          <Group grow align="flex-start">
            <TextInput label="Container image (optional)" placeholder="codercom/code-server:latest" value={image} onChange={(e) => setImage(e.currentTarget.value)} />
            <TextInput label="Home directory (optional)" placeholder="/home/coder" value={homeDir} onChange={(e) => setHomeDir(e.currentTarget.value)} />
          </Group>
          <Group grow align="flex-start">
            <TextInput label="CPUs (optional)" placeholder="2" value={cpus} onChange={(e) => setCpus(e.currentTarget.value)} />
            <TextInput label="Memory (optional)" placeholder="4g" value={memory} onChange={(e) => setMemory(e.currentTarget.value)} />
            <TextInput label="Forwarded ports (comma-separated)" placeholder="3000, 5173" value={ports} onChange={(e) => setPorts(e.currentTarget.value)} />
          </Group>
          <Textarea
            label="Environment variables (KEY=VALUE per line)"
            placeholder="NODE_ENV=development"
            value={env}
            onChange={(e) => setEnv(e.currentTarget.value)}
            autosize
            minRows={2}
          />
          <Textarea
            label="First-start setup command (optional)"
            placeholder="npm install"
            value={setupScript}
            onChange={(e) => setSetupScript(e.currentTarget.value)}
            autosize
            minRows={2}
          />
          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={onDone}>
              Cancel
            </Button>
            <Button type="submit" loading={save.isPending}>
              {initial ? 'Save template' : 'Create template'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}
