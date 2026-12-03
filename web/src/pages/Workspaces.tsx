import { Alert, Anchor, Badge, Button, Card, Code, Group, Loader, Stack, Switch, Text, Title, Tooltip } from '@mantine/core'
import { IconExternalLink, IconPlayerPlay, IconPlayerStop, IconTerminal2, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, type Repo, type Workspace, type WorkspaceStatus } from '../api'
import { useCurrentUser } from '../App'
import { PageState } from '../components/PageState'
import { timeAgo } from './RepoPage'

const statusColor: Record<WorkspaceStatus, string> = {
  starting: 'blue',
  running: 'teal',
  stopping: 'yellow',
  stopped: 'gray',
  failed: 'red',
}

const busy = (w: Workspace) => w.status === 'starting' || w.status === 'stopping'

/**
 * Opens the workspace in a new tab. The tab is opened before the request, so pop-up blockers
 * allow it, and loses its reference to this page, so the workspace cannot navigate it.
 */
async function openWorkspace(id: number) {
  const tab = window.open('about:blank', '_blank')
  try {
    const { url } = await api.openWorkspace(id)
    if (tab) {
      tab.opener = null
      tab.location.href = url
    } else {
      window.location.href = url
    }
  } catch (err) {
    tab?.close()
    throw err
  }
}

export function WorkspacesPage() {
  const me = useCurrentUser().data
  const [all, setAll] = useState(false)
  const list = useQuery({
    queryKey: ['workspaces', all],
    queryFn: () => api.workspaces(all),
    refetchInterval: (q) => (q.state.data?.workspaces.some(busy) ? 1500 : 15000),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={2}>Workspaces</Title>
          <Text c="dimmed">Work on a repository in VS Code in the browser.</Text>
        </div>
        {me?.isAdmin && <Switch label="Everyone's" checked={all} onChange={(e) => setAll(e.currentTarget.checked)} />}
      </Group>
      <PageState query={list}>
        {({ enabled, idleMinutes, workspaces }) => (
          <Stack>
            {!enabled && (
              <Alert color="yellow" title="Workspaces are turned off">
                The server needs <Code>BYTEWHARF_WORKSPACE_URL</Code> set to run workspaces.
              </Alert>
            )}
            {workspaces.length === 0 ? (
              <Card withBorder p="lg">
                <Text fw={600}>No workspaces yet</Text>
                <Text size="sm" c="dimmed">
                  Open a repository and choose <b>Workspace</b> to start one on the branch you are viewing.
                </Text>
              </Card>
            ) : (
              <>
                <Text size="sm" c="dimmed">
                  Files and settings in a workspace are kept while it is stopped. A workspace that no browser has open
                  for {idleMinutes} minutes is stopped.
                </Text>
                {workspaces.map((w) => (
                  <WorkspaceRow key={w.id} ws={w} mine={w.userId === me?.id} />
                ))}
              </>
            )}
          </Stack>
        )}
      </PageState>
    </Stack>
  )
}

function WorkspaceRow({ ws, mine }: { ws: Workspace; mine: boolean }) {
  const qc = useQueryClient()
  const refresh = () => qc.invalidateQueries({ queryKey: ['workspaces'] })
  const start = useMutation({ mutationFn: () => api.startWorkspace(ws.id), onSettled: refresh })
  const stop = useMutation({ mutationFn: () => api.stopWorkspace(ws.id), onSettled: refresh })
  const remove = useMutation({ mutationFn: () => api.deleteWorkspace(ws.id), onSettled: refresh })
  const open = useMutation({ mutationFn: () => openWorkspace(ws.id) })
  const error = start.error ?? stop.error ?? remove.error ?? open.error

  return (
    <Card withBorder>
      <Group justify="space-between" wrap="nowrap" align="flex-start">
        <Stack gap={4}>
          <Group gap="xs">
            <IconTerminal2 size={18} color="var(--mantine-color-teal-6)" />
            <Anchor component={Link} to={`/${ws.project}/${ws.repo}`} fw={600}>
              {ws.project}/{ws.repo}
            </Anchor>
            <Code>{ws.branch}</Code>
            <Badge color={statusColor[ws.status]} variant="light" leftSection={busy(ws) ? <Loader size={10} /> : null}>
              {ws.status}
            </Badge>
          </Group>
          <Text size="xs" c="dimmed">
            {!mine && `${ws.username} · `}created {timeAgo(ws.createdAt)} · changed {timeAgo(ws.updatedAt)}
          </Text>
          {ws.status === 'failed' && ws.error && (
            <Text size="xs" c="red" ff="monospace" style={{ whiteSpace: 'pre-wrap' }}>
              {ws.error}
            </Text>
          )}
          {error && (
            <Text size="xs" c="red">
              {error.message}
            </Text>
          )}
        </Stack>
        <Group gap="xs" wrap="nowrap">
          {mine && ws.status === 'running' && (
            <Button size="xs" leftSection={<IconExternalLink size={14} />} loading={open.isPending} onClick={() => open.mutate()}>
              Open
            </Button>
          )}
          {mine && (ws.status === 'stopped' || ws.status === 'failed') && (
            <Button size="xs" variant="light" leftSection={<IconPlayerPlay size={14} />} loading={start.isPending} onClick={() => start.mutate()}>
              Start
            </Button>
          )}
          {ws.status === 'running' && (
            <Button size="xs" variant="default" leftSection={<IconPlayerStop size={14} />} loading={stop.isPending} onClick={() => stop.mutate()}>
              Stop
            </Button>
          )}
          <Tooltip label="Delete workspace">
            <Button
              size="xs"
              variant="subtle"
              color="red"
              aria-label="Delete workspace"
              loading={remove.isPending}
              onClick={() =>
                window.confirm(`Delete this workspace? Its files, including unpushed work, are deleted too.`) &&
                remove.mutate()
              }
            >
              <IconTrash size={14} />
            </Button>
          </Tooltip>
        </Group>
      </Group>
    </Card>
  )
}

/** Starts a workspace for the repository at `branch`, or goes to the one that exists. */
export function WorkspaceButton({ repo, branch }: { repo: Repo; branch: string }) {
  const navigate = useNavigate()
  const qc = useQueryClient()
  const create = useMutation({
    mutationFn: async () => {
      const { workspaces } = await api.workspaces()
      const existing = workspaces.find((w) => w.repoId === repo.id && w.branch === branch)
      if (!existing) await api.createWorkspace(repo.project, repo.slug, branch)
      else if (existing.status === 'stopped' || existing.status === 'failed') await api.startWorkspace(existing.id)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['workspaces'] })
      navigate('/workspaces')
    },
  })

  return (
    <Stack gap={4} align="flex-end">
      <Button
        variant="light"
        leftSection={<IconTerminal2 size={16} />}
        loading={create.isPending}
        onClick={() => create.mutate()}
      >
        Workspace
      </Button>
      {create.error && (
        <Text size="xs" c="red">
          {create.error.message}
        </Text>
      )}
    </Stack>
  )
}
