import { Alert, Badge, Button, Card, Code, Group, Stack, Table, Text, TextInput } from '@mantine/core'
import { IconDownload, IconRefresh, IconShieldCheck } from '@tabler/icons-react'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'

import { api, type AuditEvent } from '../api'
import { PageState } from './PageState'

export function AuditLogPanel({ project }: { project?: string }) {
  const [actor, setActor] = useState('')
  const [action, setAction] = useState('')
  const [projectFilter, setProjectFilter] = useState('')
  const [applied, setApplied] = useState<{ actor?: string; action?: string; project?: string }>({})

  const events = useQuery({
    queryKey: ['audit', project ?? 'org', applied],
    queryFn: () =>
      project
        ? api.projectAudit(project, { actor: applied.actor, action: applied.action, limit: 200 })
        : api.adminAudit({ actor: applied.actor, action: applied.action, project: applied.project, limit: 200 }),
  })

  const verify = useQuery({
    queryKey: ['audit-verify'],
    queryFn: api.verifyAudit,
    enabled: !project,
  })

  const apply = () =>
    setApplied({
      actor: actor.trim() || undefined,
      action: action.trim() || undefined,
      project: projectFilter.trim() || undefined,
    })

  return (
    <Stack>
      {!project && verify.data && (
        <Alert
          color={verify.data.intact ? 'teal' : 'red'}
          icon={<IconShieldCheck size={18} />}
          title={verify.data.intact ? 'Audit hash chain intact' : `Audit chain broken at event #${verify.data.firstBroken}`}
        >
          <Group justify="space-between" wrap="wrap">
            <Text size="sm">
              {verify.data.events} event{verify.data.events === 1 ? '' : 's'} verified · latest hash{' '}
              <Code>{verify.data.lastHash.slice(0, 16)}…</Code>
            </Text>
            <Button size="xs" variant="subtle" leftSection={<IconRefresh size={14} />} onClick={() => verify.refetch()}>
              Re-verify
            </Button>
          </Group>
        </Alert>
      )}

      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            apply()
          }}
        >
          <Group align="flex-end" wrap="wrap">
            <TextInput label="Actor" placeholder="username" value={actor} onChange={(e) => setActor(e.currentTarget.value)} />
            <TextInput label="Action prefix" placeholder="POST /projects or auth." value={action} onChange={(e) => setAction(e.currentTarget.value)} />
            {!project && (
              <TextInput label="Project" placeholder="project-slug" value={projectFilter} onChange={(e) => setProjectFilter(e.currentTarget.value)} />
            )}
            <Button type="submit">Filter</Button>
            {!project && (
              <Group gap="xs" ml="auto">
                <Button
                  component="a"
                  href={api.auditExportUrl('csv', applied)}
                  variant="default"
                  size="sm"
                  leftSection={<IconDownload size={15} />}
                >
                  CSV
                </Button>
                <Button
                  component="a"
                  href={api.auditExportUrl('jsonl', applied)}
                  variant="default"
                  size="sm"
                  leftSection={<IconDownload size={15} />}
                >
                  JSONL
                </Button>
              </Group>
            )}
          </Group>
        </form>
      </Card>

      <PageState query={events}>
        {(list: AuditEvent[]) =>
          list.length === 0 ? (
            <Text size="sm" c="dimmed">
              No matching audit events.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="xs" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Time</Table.Th>
                    <Table.Th>Actor</Table.Th>
                    <Table.Th>Action</Table.Th>
                    <Table.Th>Target</Table.Th>
                    {!project && <Table.Th>Project</Table.Th>}
                    <Table.Th>Status</Table.Th>
                    <Table.Th>IP</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((e) => (
                    <Table.Tr key={e.id}>
                      <Table.Td>
                        <Text size="xs" c="dimmed" style={{ whiteSpace: 'nowrap' }}>
                          {new Date(e.at).toLocaleString()}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm" fw={500}>
                          {e.actor}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Code>{e.action}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" ff="monospace" truncate maw={260} title={e.target}>
                          {e.target}
                        </Text>
                      </Table.Td>
                      {!project && (
                        <Table.Td>
                          <Text size="xs">{e.project ?? '—'}</Text>
                        </Table.Td>
                      )}
                      <Table.Td>
                        <Badge size="xs" color={e.status >= 400 ? 'red' : e.status >= 300 ? 'yellow' : 'teal'} variant="light">
                          {e.status}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">
                          {e.ip || '—'}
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
    </Stack>
  )
}
