import {
  Badge,
  Button,
  Card,
  Code,
  Group,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconPlus } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { api } from '../api'

export function InsightsPanel({
  projectSlug,
  canWrite,
}: {
  projectSlug: string
  canWrite: boolean
}) {
  const qc = useQueryClient()
  const dash = useQuery({
    queryKey: ['insightsDash', projectSlug],
    queryFn: () => api.insightsDashboard(projectSlug, 30),
  })
  const reports = useQuery({
    queryKey: ['insightReports', projectSlug],
    queryFn: () => api.insightReports(projectSlug),
  })

  const genReport = useMutation({
    mutationFn: () => api.createInsightReport(projectSlug, `Engineering Snapshot (30d)`, 30),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['insightReports', projectSlug] })
      notifications.show({ color: 'teal', message: 'Insight report generated' })
    },
  })

  const d = dash.data

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Engineering Insights &amp; DORA Metrics</Title>
          <Text size="sm" c="dimmed">
            DORA benchmarks, CI build &amp; deployment trends, PR cycle times, bottleneck detection, KPIs &amp; custom reports.
          </Text>
        </div>
        {canWrite && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => genReport.mutate()} loading={genReport.isPending}>
            Generate Snapshot Report
          </Button>
        )}
      </Group>

      {d && (
        <>
          <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm">
            <Card withBorder p="sm">
              <Text size="xs" c="dimmed">DORA Tier</Text>
              <Badge size="lg" color={d.dora.doraTier === 'Elite' ? 'teal' : d.dora.doraTier === 'High' ? 'blue' : 'orange'}>
                {d.dora.doraTier}
              </Badge>
            </Card>
            <Card withBorder p="sm">
              <Text size="xs" c="dimmed">Deploy Frequency</Text>
              <Text fw={700} size="lg">{d.dora.deploymentFrequencyPerDay}/day</Text>
            </Card>
            <Card withBorder p="sm">
              <Text size="xs" c="dimmed">Lead Time for Changes</Text>
              <Text fw={700} size="lg">{d.dora.leadTimeForChangesHours}h</Text>
            </Card>
            <Card withBorder p="sm">
              <Text size="xs" c="dimmed">Change Failure Rate</Text>
              <Text fw={700} size="lg">{d.dora.changeFailureRatePct}%</Text>
            </Card>
            <Card withBorder p="sm">
              <Text size="xs" c="dimmed">Build Pass Rate</Text>
              <Text fw={700} size="lg">{d.builds.pipelineSuccessPct}% ({d.builds.totalRuns} runs)</Text>
            </Card>
          </SimpleGrid>

          {d.kpis.length > 0 && (
            <Card withBorder p="sm">
              <Text fw={600} mb="xs">Engineering KPIs</Text>
              <Table withTableBorder>
                <Table.Thead><Table.Tr><Table.Th>KPI</Table.Th><Table.Th>Actual</Table.Th><Table.Th>Target</Table.Th><Table.Th>Status</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.kpis.map((k) => (
                    <Table.Tr key={k.id}>
                      <Table.Td>{k.name}</Table.Td>
                      <Table.Td>{k.actualValue}</Table.Td>
                      <Table.Td>{k.targetValue}</Table.Td>
                      <Table.Td><Badge color={k.met ? 'teal' : 'red'}>{k.met ? 'Met' : 'Missed'}</Badge></Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )}

          {d.bottlenecks.length > 0 && (
            <Card withBorder p="sm">
              <Text fw={600} mb="xs">Identified Bottlenecks</Text>
              <Stack gap="xs">
                {d.bottlenecks.map((b, idx) => (
                  <Text size="sm" key={idx}>
                    <Badge color="orange" size="xs" mr={6}>{b.area}</Badge>
                    <b>{b.target}</b>: {b.detail} — {b.recommendation}
                  </Text>
                ))}
              </Stack>
            </Card>
          )}
        </>
      )}

      {(reports.data ?? []).map((r) => (
        <Card key={r.id} withBorder p="sm">
          <Text fw={600} mb="xs">{r.title}</Text>
          <Code block>{r.markdown}</Code>
        </Card>
      ))}
    </Stack>
  )
}
