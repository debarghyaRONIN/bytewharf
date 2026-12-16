import {
  Badge,
  Button,
  Card,
  Group,
  Modal,
  NumberInput,
  Progress,
  Select,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconPlus } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api } from '../api'

export function CostPanel({
  projectSlug,
  canWrite,
  canManage,
}: {
  projectSlug: string
  canWrite: boolean
  canManage: boolean
}) {
  const qc = useQueryClient()
  const [subtab, setSubtab] = useState<string | null>('overview')

  const dash = useQuery({ queryKey: ['costDash', projectSlug], queryFn: () => api.costDashboard(projectSlug) })
  const records = useQuery({ queryKey: ['costRecords', projectSlug], queryFn: () => api.costRecords(projectSlug) })
  const aiCosts = useQuery({ queryKey: ['costAi', projectSlug], queryFn: () => api.aiUsageCosts(projectSlug) })
  const budgets = useQuery({ queryKey: ['costBudgets', projectSlug], queryFn: () => api.costBudgets(projectSlug) })
  const anomalies = useQuery({ queryKey: ['costAnomalies', projectSlug], queryFn: () => api.costAnomalies(projectSlug) })
  const recs = useQuery({ queryKey: ['costRecs', projectSlug], queryFn: () => api.costRecommendations(projectSlug) })

  const [bOpened, bModal] = useDisclosure(false)
  const [bName, setBName] = useState('')
  const [bLimit, setBLimit] = useState(5000)

  const createBudget = useMutation({
    mutationFn: () =>
      api.createCostBudget(projectSlug, { name: bName.trim(), scopeKind: 'project', monthlyLimitUsd: bLimit }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['costBudgets', projectSlug] })
      bModal.close()
      setBName('')
    },
  })

  const evalBudgets = useMutation({
    mutationFn: () => api.evaluateCostBudgets(projectSlug, 15),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['costBudgets', projectSlug] })
      qc.invalidateQueries({ queryKey: ['costDash', projectSlug] })
      notifications.show({ color: res.alerts.length > 0 ? 'orange' : 'teal', message: `${res.alerts.length} budget alert(s)` })
    },
  })

  const applyRec = useMutation({
    mutationFn: (id: number) => api.applyCostRecommendation(projectSlug, id, 'automated_shutdown_scheduled'),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['costRecs', projectSlug] })
      qc.invalidateQueries({ queryKey: ['costDash', projectSlug] })
    },
  })

  const d = dash.data

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Cloud &amp; AI Cost Management</Title>
          <Text size="sm" c="dimmed">
            Multi-cloud &amp; Kubernetes spend, LLM token attribution, chargeback/showback, anomaly detection, budgets &amp; idle shutdown.
          </Text>
        </div>
        <Group gap="xs">
          {canWrite && (
            <Button size="xs" variant="light" onClick={() => evalBudgets.mutate()} loading={evalBudgets.isPending}>
              Evaluate Budgets
            </Button>
          )}
          {canManage && (
            <Button size="xs" leftSection={<IconPlus size={14} />} onClick={bModal.open}>
              New Budget
            </Button>
          )}
        </Group>
      </Group>

      {d && (
        <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm">
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Combined Spend</Text>
            <Text fw={700} size="lg">${d.combinedSpendUsd.toFixed(2)}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Monthly Forecast</Text>
            <Text fw={700} size="lg">${d.forecastedMonthUsd.toFixed(2)}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">AI / LLM Spend</Text>
            <Text fw={700} size="lg">${d.totalAiSpendUsd.toFixed(2)}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Potential Savings</Text>
            <Text fw={700} size="lg" c="teal">${d.potentialSavingsUsd.toFixed(2)}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Open Anomalies</Text>
            <Text fw={700} size="lg" c={d.openAnomalies > 0 ? 'red' : undefined}>{d.openAnomalies}</Text>
          </Card>
        </SimpleGrid>
      )}

      <Tabs value={subtab} onChange={setSubtab}>
        <Tabs.List>
          <Tabs.Tab value="overview">Chargeback &amp; Cloud ({records.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="ai">AI &amp; LLM Costs ({aiCosts.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="budgets">Budgets ({budgets.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="optimize">Optimizations &amp; Anomalies ({recs.data?.length ?? 0})</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="overview" pt="md">
          <Stack gap="md">
            {d && d.chargebackRows.length > 0 && (
              <Card withBorder p="sm">
                <Text fw={600} mb="xs">Team Chargeback &amp; Showback</Text>
                <Table withTableBorder>
                  <Table.Thead><Table.Tr><Table.Th>Team</Table.Th><Table.Th>Spend (USD)</Table.Th><Table.Th>Share</Table.Th></Table.Tr></Table.Thead>
                  <Table.Tbody>
                    {d.chargebackRows.map((r) => (
                      <Table.Tr key={r.team}>
                        <Table.Td>{r.team}</Table.Td>
                        <Table.Td>${r.spendUsd.toFixed(2)}</Table.Td>
                        <Table.Td>{r.sharePct}%</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              </Card>
            )}
            <Table withTableBorder>
              <Table.Thead><Table.Tr><Table.Th>Provider</Table.Th><Table.Th>Service</Table.Th><Table.Th>Team</Table.Th><Table.Th>Amount</Table.Th><Table.Th>Util (CPU/Mem)</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {(records.data ?? []).map((r) => (
                  <Table.Tr key={r.id}>
                    <Table.Td><Badge>{r.provider}</Badge></Table.Td>
                    <Table.Td>{r.serviceName}</Table.Td>
                    <Table.Td>{r.team}</Table.Td>
                    <Table.Td>${r.amountUsd.toFixed(2)}</Table.Td>
                    <Table.Td>{r.cpuPct}% / {r.memoryPct}%</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="ai" pt="md">
          <Table withTableBorder>
            <Table.Thead><Table.Tr><Table.Th>Provider</Table.Th><Table.Th>Model</Table.Th><Table.Th>Feature</Table.Th><Table.Th>Tokens (In/Out)</Table.Th><Table.Th>Cost</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {(aiCosts.data ?? []).map((a) => (
                <Table.Tr key={a.id}>
                  <Table.Td>{a.provider}</Table.Td>
                  <Table.Td>{a.model}</Table.Td>
                  <Table.Td>{a.featureName}</Table.Td>
                  <Table.Td>{a.promptTokens} / {a.completionTokens}</Table.Td>
                  <Table.Td>${a.costUsd.toFixed(4)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>

        <Tabs.Panel value="budgets" pt="md">
          <Stack gap="sm">
            {(budgets.data ?? []).map((b) => {
              const pct = Math.min(100, (b.currentSpendUsd / Math.max(1, b.monthlyLimitUsd)) * 100)
              return (
                <Card key={b.id} withBorder p="sm">
                  <Group justify="space-between" mb="xs">
                    <Text fw={600}>{b.name} (${b.currentSpendUsd.toFixed(2)} / ${b.monthlyLimitUsd.toFixed(2)})</Text>
                    <Badge color={b.status === 'exceeded' ? 'red' : b.status === 'warning' ? 'orange' : 'teal'}>
                      {b.status} · forecast ${b.forecastUsd.toFixed(2)}
                    </Badge>
                  </Group>
                  <Progress value={pct} color={b.status === 'exceeded' ? 'red' : 'blue'} />
                </Card>
              )
            })}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="optimize" pt="md">
          <Stack gap="sm">
            {(recs.data ?? []).map((rec) => (
              <Card key={rec.id} withBorder p="sm">
                <Group justify="space-between">
                  <div>
                    <Badge size="xs" mr={6}>{rec.kind}</Badge>
                    <Text component="span" fw={600}>Save ${rec.estimatedSaveUsd.toFixed(2)}/mo</Text>
                    <Text size="sm" mt={4}>{rec.summary}</Text>
                  </div>
                  {canWrite && rec.status === 'open' ? (
                    <Button size="xs" variant="light" color="teal" onClick={() => applyRec.mutate(rec.id)}>
                      Apply Shutdown/Resize
                    </Button>
                  ) : (
                    <Badge color="teal">{rec.status}</Badge>
                  )}
                </Group>
              </Card>
            ))}
            {(anomalies.data ?? []).map((an) => (
              <Card key={an.id} withBorder p="sm">
                <Text fw={600} c="red">
                  Anomaly ({an.provider} {an.serviceName}): ${an.actualUsd.toFixed(2)} vs expected ${an.expectedUsd.toFixed(2)} (+{an.deviationPct}%)
                </Text>
              </Card>
            ))}
          </Stack>
        </Tabs.Panel>
      </Tabs>

      <Modal opened={bOpened} onClose={bModal.close} title="New Monthly Budget">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createBudget.mutate() }}>
          <Stack gap="sm">
            <TextInput label="Budget Name" value={bName} onChange={(e) => setBName(e.currentTarget.value)} required />
            <NumberInput label="Monthly Limit (USD)" min={1} value={bLimit} onChange={(v) => setBLimit(Number(v) || 100)} />
            <Select label="Scope" data={['project']} value="project" readOnly />
            <Button type="submit" loading={createBudget.isPending}>Create Budget</Button>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
