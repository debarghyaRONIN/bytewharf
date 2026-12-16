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
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'

import { api } from '../api'

export function ScalePanel() {
  const qc = useQueryClient()
  const ov = useQuery({ queryKey: ['scaleOverview'], queryFn: api.scaleOverview })

  const elect = useMutation({
    mutationFn: () => api.electHaLeader(),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scaleOverview'] })
      notifications.show({ color: 'teal', message: 'HA leader election refreshed' })
    },
  })
  const scaleEval = useMutation({
    mutationFn: () => api.evaluateAutoscaling(),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['scaleOverview'] }),
  })
  const failover = useMutation({
    mutationFn: (code: string) => api.failoverRegion(code, 'Operator DR failover'),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scaleOverview'] })
      notifications.show({ color: 'teal', message: 'Region DR failover completed' })
    },
  })
  const genComp = useMutation({
    mutationFn: () => api.generateEnterpriseCompliance('soc2'),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['scaleOverview'] })
      notifications.show({ color: 'teal', message: 'Compliance report generated' })
    },
  })

  const d = ov.data
  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Enterprise Scale, Multi-Region HA &amp; Compliance</Title>
          <Text size="sm" c="dimmed">
            Control-plane HA leader election, horizontal autoscaling, distributed execution routing, multi-region DR failover &amp; compliance reports.
          </Text>
        </div>
        <Group gap="xs">
          <Button size="xs" variant="light" onClick={() => elect.mutate()}>Refresh Leader</Button>
          <Button size="xs" variant="light" onClick={() => scaleEval.mutate()}>Evaluate Scaling</Button>
          <Button size="xs" onClick={() => genComp.mutate()}>Generate SOC2 Report</Button>
        </Group>
      </Group>

      {d && (
        <>
          <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
            <Card withBorder p="sm">
              <Text fw={600} mb="xs">Cluster Nodes ({d.nodes.length})</Text>
              <Table withTableBorder>
                <Table.Thead><Table.Tr><Table.Th>Node</Table.Th><Table.Th>Region</Table.Th><Table.Th>Role</Table.Th><Table.Th>Load</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.nodes.map((n) => (
                    <Table.Tr key={n.id}>
                      <Table.Td><Code>{n.nodeId}</Code></Table.Td>
                      <Table.Td>{n.region}</Table.Td>
                      <Table.Td><Badge color={n.role === 'leader' ? 'teal' : 'gray'}>{n.role}</Badge></Table.Td>
                      <Table.Td>{n.activeTasks}/{n.capacity}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>

            <Card withBorder p="sm">
              <Text fw={600} mb="xs">Multi-Region Topology &amp; DR ({d.regions.length})</Text>
              <Table withTableBorder>
                <Table.Thead><Table.Tr><Table.Th>Region</Table.Th><Table.Th>Role</Table.Th><Table.Th>Lag</Table.Th><Table.Th>Actions</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {d.regions.map((r) => (
                    <Table.Tr key={r.id}>
                      <Table.Td>{r.regionCode}</Table.Td>
                      <Table.Td><Badge color={r.role === 'primary' ? 'teal' : 'blue'}>{r.role}</Badge></Table.Td>
                      <Table.Td>{r.replicationLagMs} ms</Table.Td>
                      <Table.Td>
                        {r.role !== 'primary' && (
                          <Button size="xs" variant="light" color="orange" onClick={() => failover.mutate(r.regionCode)}>
                            Failover
                          </Button>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          </SimpleGrid>

          {d.complianceReports.map((rep) => (
            <Card key={rep.id} withBorder p="sm">
              <Group justify="space-between" mb="xs">
                <Text fw={600}>{rep.framework.toUpperCase()} Compliance Snapshot</Text>
                <Badge color={rep.overallStatus === 'compliant' ? 'teal' : 'orange'}>
                  {rep.overallStatus} ({rep.scorePct}%)
                </Badge>
              </Group>
              {rep.controls.map((c) => (
                <Text size="xs" key={c.id}>{c.passed ? '✓' : '✗'} <b>{c.id}</b> {c.title} ({c.evidence})</Text>
              ))}
            </Card>
          ))}
        </>
      )}
    </Stack>
  )
}
