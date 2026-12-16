import {
  Badge,
  Button,
  Code,
  Group,
  Modal,
  Select,
  Stack,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconHeartbeat, IconPlus, IconSend } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api } from '../api'

const PROVIDERS = ['github', 'gitlab', 'bitbucket', 'jenkins', 'jira', 'slack', 'teams', 'aws', 'azure', 'gcp', 'custom']

export function IntegrationsPanel({
  projectSlug,
  canWrite,
  canManage,
}: {
  projectSlug: string
  canWrite: boolean
  canManage: boolean
}) {
  const qc = useQueryClient()
  const list = useQuery({ queryKey: ['platInt', projectSlug], queryFn: () => api.platformIntegrations(projectSlug) })
  const deliveries = useQuery({ queryKey: ['platDeliv', projectSlug], queryFn: () => api.platformIntegrationDeliveries(projectSlug) })

  const [opened, modal] = useDisclosure(false)
  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const [provider, setProvider] = useState('slack')
  const [baseUrl, setBaseUrl] = useState('')
  const [token, setToken] = useState('')

  const createInt = useMutation({
    mutationFn: () =>
      api.createPlatformIntegration(projectSlug, {
        slug: slug.trim(),
        name: name.trim(),
        provider,
        baseUrl: baseUrl.trim(),
        tokenOrSecret: token.trim(),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['platInt', projectSlug] })
      modal.close()
      setSlug('')
      setName('')
      setToken('')
      notifications.show({ color: 'teal', message: 'Integration configured' })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const checkHealth = useMutation({
    mutationFn: (id: number) => api.checkPlatformIntegrationHealth(projectSlug, id),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['platInt', projectSlug] })
      notifications.show({ color: res.healthStatus === 'healthy' ? 'teal' : 'orange', message: `Health: ${res.healthStatus}` })
    },
  })

  const testDispatch = useMutation({
    mutationFn: (id: number) =>
      api.dispatchPlatformIntegration(projectSlug, id, {
        actionKind: 'notify_chat',
        params: { title: 'Bytewharf test event', message: 'Integration dispatch test' },
      }),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ['platDeliv', projectSlug] })
      notifications.show({ color: d.success ? 'teal' : 'red', message: `Dispatched: HTTP ${d.statusCode}` })
    },
  })

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Platform Integrations &amp; Orchestration</Title>
          <Text size="sm" c="dimmed">
            GitHub, GitLab, Bitbucket, Jenkins, Jira, Slack, Teams, Cloud &amp; webhook connectors alongside GraphQL, OpenAPI &amp; `bw` CLI.
          </Text>
        </div>
        {canManage && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={modal.open}>
            Add Integration
          </Button>
        )}
      </Group>

      <Table withTableBorder highlightOnHover>
        <Table.Thead>
          <Table.Tr><Table.Th>Name</Table.Th><Table.Th>Provider</Table.Th><Table.Th>Endpoint</Table.Th><Table.Th>Health</Table.Th><Table.Th>Actions</Table.Th></Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {(list.data ?? []).map((ig) => (
            <Table.Tr key={ig.id}>
              <Table.Td><Text fw={600}>{ig.name}</Text><Code>{ig.slug}</Code></Table.Td>
              <Table.Td><Badge>{ig.provider}</Badge></Table.Td>
              <Table.Td><Code>{ig.baseUrl || '—'}</Code></Table.Td>
              <Table.Td><Badge color={ig.healthStatus === 'healthy' ? 'teal' : 'gray'}>{ig.healthStatus}</Badge></Table.Td>
              <Table.Td>
                <Group gap={6}>
                  {canManage && (
                    <Button size="xs" variant="light" leftSection={<IconHeartbeat size={14} />} onClick={() => checkHealth.mutate(ig.id)}>
                      Health
                    </Button>
                  )}
                  {canWrite && (
                    <Button size="xs" variant="light" leftSection={<IconSend size={14} />} onClick={() => testDispatch.mutate(ig.id)}>
                      Dispatch
                    </Button>
                  )}
                </Group>
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>

      {(deliveries.data ?? []).length > 0 && (
        <Table withTableBorder>
          <Table.Thead><Table.Tr><Table.Th>Action</Table.Th><Table.Th>Target</Table.Th><Table.Th>Status</Table.Th><Table.Th>Duration</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {(deliveries.data ?? []).map((d) => (
              <Table.Tr key={d.id}>
                <Table.Td>{d.actionKind}</Table.Td>
                <Table.Td><Code>{d.targetUrl}</Code></Table.Td>
                <Table.Td><Badge color={d.success ? 'teal' : 'red'}>{d.statusCode}</Badge></Table.Td>
                <Table.Td>{d.durationMs} ms</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}

      <Modal opened={opened} onClose={modal.close} title="Connect Integration">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createInt.mutate() }}>
          <Stack gap="sm">
            <TextInput label="Slug" value={slug} onChange={(e) => setSlug(e.currentTarget.value)} required />
            <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <Select label="Provider" data={PROVIDERS} value={provider} onChange={(v) => v && setProvider(v)} />
            <TextInput label="Endpoint / Webhook URL" value={baseUrl} onChange={(e) => setBaseUrl(e.currentTarget.value)} />
            <TextInput label="Secret / Token" type="password" value={token} onChange={(e) => setToken(e.currentTarget.value)} />
            <Button type="submit" loading={createInt.isPending}>Save Integration</Button>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
