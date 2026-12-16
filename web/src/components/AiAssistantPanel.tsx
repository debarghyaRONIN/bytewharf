import {
  Badge,
  Button,
  Card,
  Code,
  Group,
  Select,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  Textarea,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconPlayerPlay, IconPlus } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api } from '../api'

export function AiAssistantPanel({
  projectSlug,
  canWrite,
  canApprove,
  canManage,
}: {
  projectSlug: string
  canWrite: boolean
  canApprove: boolean
  canManage: boolean
}) {
  const qc = useQueryClient()
  const [subtab, setSubtab] = useState<string | null>('assistant')
  const [agentSlug, setAgentSlug] = useState('assistant')
  const [prompt, setPrompt] = useState('')
  const [action, setAction] = useState('analyze')
  const [envName, setEnvName] = useState('staging')

  const marketplace = useQuery({ queryKey: ['aiMkt'], queryFn: () => api.aiMarketplace() })
  const agents = useQuery({ queryKey: ['aiAgents', projectSlug], queryFn: () => api.aiAgents(projectSlug) })
  const runs = useQuery({ queryKey: ['aiRuns', projectSlug], queryFn: () => api.aiAgentRuns(projectSlug) })
  const graph = useQuery({ queryKey: ['sdlcGraph', projectSlug], queryFn: () => api.sdlcGraph(projectSlug) })

  const runAgent = useMutation({
    mutationFn: () => api.runAiAgent(projectSlug, { agentSlug, prompt, action, targetEnv: envName }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['aiRuns', projectSlug] })
      qc.invalidateQueries({ queryKey: ['sdlcGraph', projectSlug] })
      notifications.show({ color: r.status === 'completed' ? 'teal' : 'orange', message: `Agent run #${r.id}: ${r.status}` })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const installAgent = useMutation({
    mutationFn: (m: { slug: string; name: string; roleKind: string; description: string; scopes: string[] }) =>
      api.installAiAgent(projectSlug, {
        slug: m.slug,
        name: m.name,
        roleKind: m.roleKind,
        source: 'marketplace',
        description: m.description,
        allowedScopes: m.scopes,
        requiresApproval: true,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['aiAgents', projectSlug] })
      notifications.show({ color: 'teal', message: 'Marketplace agent installed' })
    },
  })

  const approveRun = useMutation({
    mutationFn: ({ id, approved }: { id: number; approved: boolean }) =>
      api.approveAiAgentRun(projectSlug, id, approved),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['aiRuns', projectSlug] }),
  })

  const g = graph.data
  const agentOptions = ['assistant', ...(agents.data ?? []).map((a) => a.slug)]

  return (
    <Stack gap="md">
      <div>
        <Title order={4}>AI Assistant &amp; Autonomous Delivery</Title>
        <Text size="sm" c="dimmed">
          Cross-module SDLC assistant, specialized remediation/SRE/test agents, MCP tools, knowledge graph &amp; human-in-the-loop approvals.
        </Text>
      </div>

      {g && (
        <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm">
          <Card withBorder p="sm"><Text size="xs" c="dimmed">Knowledge Graph Nodes</Text><Text fw={700} size="lg">{g.graphNodesCount}</Text></Card>
          <Card withBorder p="sm"><Text size="xs" c="dimmed">Open Incidents</Text><Text fw={700} size="lg">{g.openIncidents}</Text></Card>
          <Card withBorder p="sm"><Text size="xs" c="dimmed">Open Crit/High Vulns</Text><Text fw={700} size="lg">{g.openCriticalHighVulns}</Text></Card>
          <Card withBorder p="sm"><Text size="xs" c="dimmed">Stale Flags</Text><Text fw={700} size="lg">{g.staleFlags}</Text></Card>
          <Card withBorder p="sm"><Text size="xs" c="dimmed">Est. Cloud Savings</Text><Text fw={700} size="lg">${g.potentialSavingsUsd.toFixed(2)}</Text></Card>
        </SimpleGrid>
      )}

      <Tabs value={subtab} onChange={setSubtab}>
        <Tabs.List>
          <Tabs.Tab value="assistant">Assistant &amp; Runs ({runs.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="marketplace">Agent Marketplace ({marketplace.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="graph">SDLC Knowledge Graph ({g?.graphNodesCount ?? 0})</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="assistant" pt="md">
          <Stack gap="md">
            {canWrite && (
              <Card withBorder p="sm">
                <Stack gap="xs">
                  <Group grow>
                    <Select label="Agent" data={agentOptions} value={agentSlug} onChange={(v) => v && setAgentSlug(v)} />
                    <Select label="Requested Scope" data={['analyze', 'suggest', 'patch', 'rollback', 'deploy']} value={action} onChange={(v) => v && setAction(v)} />
                    <Select label="Target Env" data={['staging', 'production']} value={envName} onChange={(v) => v && setEnvName(v)} />
                  </Group>
                  <Textarea label="Task Prompt" placeholder="e.g. Generate CI pipeline, investigate checkout spike, or remediate CVEs..." value={prompt} onChange={(e) => setPrompt(e.currentTarget.value)} />
                  <Button size="xs" w={180} leftSection={<IconPlayerPlay size={14} />} onClick={() => runAgent.mutate()} loading={runAgent.isPending}>
                    Run Agent
                  </Button>
                </Stack>
              </Card>
            )}

            {(runs.data ?? []).map((r) => (
              <Card key={r.id} withBorder p="sm">
                <Group justify="space-between" mb="xs">
                  <Group gap="xs">
                    <Code>{r.agentSlug}</Code>
                    <Badge color={r.status === 'completed' || r.status === 'approved' ? 'teal' : r.status === 'pending_approval' ? 'orange' : 'red'}>
                      {r.status}
                    </Badge>
                    <Text size="xs" c="dimmed">{r.taskKind} · {r.targetEnv}</Text>
                  </Group>
                  {canApprove && r.status === 'pending_approval' && (
                    <Group gap={6}>
                      <Button size="xs" color="teal" onClick={() => approveRun.mutate({ id: r.id, approved: true })}>Approve</Button>
                      <Button size="xs" color="red" variant="light" onClick={() => approveRun.mutate({ id: r.id, approved: false })}>Reject</Button>
                    </Group>
                  )}
                </Group>
                <Code block>{r.outputMarkdown}</Code>
              </Card>
            ))}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="marketplace" pt="md">
          <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
            {(marketplace.data ?? []).map((m) => (
              <Card key={m.slug} withBorder p="sm">
                <Group justify="space-between">
                  <div>
                    <Text fw={600}>{m.name}</Text>
                    <Text size="xs" c="dimmed">{m.description}</Text>
                  </div>
                  {canManage && (
                    <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => installAgent.mutate(m)}>
                      Install
                    </Button>
                  )}
                </Group>
              </Card>
            ))}
          </SimpleGrid>
        </Tabs.Panel>

        <Tabs.Panel value="graph" pt="md">
          {g && (
            <Table withTableBorder>
              <Table.Thead><Table.Tr><Table.Th>Node Key</Table.Th><Table.Th>Kind</Table.Th><Table.Th>Label</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {g.graphNodes.map((n) => (
                  <Table.Tr key={n.key}><Table.Td><Code>{n.key}</Code></Table.Td><Table.Td>{n.kind}</Table.Td><Table.Td>{n.label}</Table.Td></Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </Tabs.Panel>
      </Tabs>
    </Stack>
  )
}
