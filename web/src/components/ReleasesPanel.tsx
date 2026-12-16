import {
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Modal,
  Stack,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconPlus, IconRocket, IconRotateClockwise } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api } from '../api'

export function ReleasesPanel({
  projectSlug,
  canWrite,
  canApprove,
}: {
  projectSlug: string
  canWrite: boolean
  canApprove: boolean
}) {
  const qc = useQueryClient()
  const releases = useQuery({ queryKey: ['releases', projectSlug], queryFn: () => api.releases(projectSlug) })
  const calendar = useQuery({ queryKey: ['releaseCal', projectSlug], queryFn: () => api.releaseCalendar(projectSlug) })

  const [opened, modal] = useDisclosure(false)
  const [version, setVersion] = useState('v1.0.0')
  const [title, setTitle] = useState('')
  const [commits, setCommits] = useState('feat: initial release\nfix: health endpoint')
  const [ticket, setTicket] = useState('')
  const [reqApp, setReqApp] = useState(true)

  const createRel = useMutation({
    mutationFn: () =>
      api.createRelease(projectSlug, {
        version: version.trim(),
        title: title.trim() || version.trim(),
        commitMessages: commits.split('\n').filter(Boolean),
        changeTicketProvider: ticket.trim() ? 'jira' : '',
        changeTicketRef: ticket.trim(),
        requiresApproval: reqApp,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['releases', projectSlug] })
      modal.close()
      setTitle('')
      notifications.show({ color: 'teal', message: 'Release created' })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const approve = useMutation({
    mutationFn: (id: number) => api.approveRelease(projectSlug, id, 'approved', 'LGTM'),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['releases', projectSlug] }),
  })

  const promote = useMutation({
    mutationFn: ({ id, env }: { id: number; env: string }) => api.promoteRelease(projectSlug, id, env),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['releases', projectSlug] }),
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const rollback = useMutation({
    mutationFn: (id: number) => api.rollbackRelease(projectSlug, id, 'operator rollback'),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['releases', projectSlug] }),
  })

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Release Management</Title>
          <Text size="sm" c="dimmed">
            SemVer releases, automated release notes, change impact scoring, calendar freeze windows, multi-stage promotion &amp; rollback.
          </Text>
        </div>
        {canWrite && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={modal.open}>
            New Release
          </Button>
        )}
      </Group>

      <Table withTableBorder highlightOnHover>
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Version</Table.Th>
            <Table.Th>Status / Stage</Table.Th>
            <Table.Th>Impact</Table.Th>
            <Table.Th>Ticket</Table.Th>
            <Table.Th>Actions</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {(releases.data ?? []).map((r) => (
            <Table.Tr key={r.id}>
              <Table.Td>
                <Text fw={600}>{r.version}</Text>
                <Text size="xs" c="dimmed">{r.title}</Text>
              </Table.Td>
              <Table.Td>
                <Badge color={r.status === 'released' ? 'teal' : r.status === 'rolled_back' ? 'orange' : 'blue'}>
                  {r.status}
                </Badge>{' '}
                {r.currentStage && <Code>{r.currentStage}</Code>}
              </Table.Td>
              <Table.Td>
                <Badge variant="outline">{r.impactReport?.riskLevel ?? 'low'} ({r.impactScore})</Badge>
              </Table.Td>
              <Table.Td>{r.changeTicketRef || '—'}</Table.Td>
              <Table.Td>
                <Group gap={6}>
                  {canApprove && r.status === 'pending_approval' && (
                    <Button size="xs" variant="light" color="teal" onClick={() => approve.mutate(r.id)}>
                      Approve
                    </Button>
                  )}
                  {canWrite && (r.status === 'approved' || r.status === 'draft' || r.status === 'releasing') && (
                    <Button
                      size="xs"
                      variant="light"
                      leftSection={<IconRocket size={14} />}
                      onClick={() => promote.mutate({ id: r.id, env: r.currentStage === 'staging' ? 'production' : 'staging' })}
                    >
                      Promote
                    </Button>
                  )}
                  {canWrite && (r.status === 'released' || r.status === 'releasing') && (
                    <Button size="xs" variant="light" color="orange" leftSection={<IconRotateClockwise size={14} />} onClick={() => rollback.mutate(r.id)}>
                      Rollback
                    </Button>
                  )}
                </Group>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>

      {(calendar.data ?? []).length > 0 && (
        <Card withBorder p="sm">
          <Text fw={600} mb="xs">Release Calendar &amp; Freeze Windows</Text>
          {(calendar.data ?? []).map((w) => (
            <Text size="sm" key={w.id}>
              <Badge size="xs" color={w.kind === 'freeze' ? 'red' : 'teal'} mr={6}>{w.kind}</Badge>
              <b>{w.name}</b> ({w.environment}) — {w.reason}
            </Text>
          ))}
        </Card>
      )}

      <Modal opened={opened} onClose={modal.close} title="Create Release">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createRel.mutate() }}>
          <Stack gap="sm">
            <TextInput label="Version (SemVer)" value={version} onChange={(e) => setVersion(e.currentTarget.value)} required />
            <TextInput label="Title" value={title} onChange={(e) => setTitle(e.currentTarget.value)} required />
            <TextInput label="Change Ticket (Jira/ServiceNow)" placeholder="CHG-1042" value={ticket} onChange={(e) => setTicket(e.currentTarget.value)} />
            <Textarea label="Commits / PRs for Release Notes" minRows={3} value={commits} onChange={(e) => setCommits(e.currentTarget.value)} />
            <Checkbox label="Require approval before promotion" checked={reqApp} onChange={(e) => setReqApp(e.currentTarget.checked)} />
            <Button type="submit" loading={createRel.isPending}>Create Release</Button>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
