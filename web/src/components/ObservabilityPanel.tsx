import {
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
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
import { IconAlertTriangle, IconPlus } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api } from '../api'

export function ObservabilityPanel({
  projectSlug,
  canWrite,
  canManage,
}: {
  projectSlug: string
  canWrite: boolean
  canManage: boolean
}) {
  const qc = useQueryClient()
  const [subtab, setSubtab] = useState<string | null>('slos')
  const [logSearch, setLogSearch] = useState('')

  const dash = useQuery({
    queryKey: ['obsDash', projectSlug],
    queryFn: () => api.obsDashboard(projectSlug),
  })
  const logs = useQuery({
    queryKey: ['obsLogs', projectSlug, logSearch],
    queryFn: () => api.obsLogs(projectSlug, logSearch ? { q: logSearch } : undefined),
  })
  const metrics = useQuery({
    queryKey: ['obsMetrics', projectSlug],
    queryFn: () => api.obsMetrics(projectSlug),
  })
  const traces = useQuery({
    queryKey: ['obsTraces', projectSlug],
    queryFn: () => api.obsTraces(projectSlug),
  })
  const errors = useQuery({
    queryKey: ['obsErrors', projectSlug],
    queryFn: () => api.obsErrors(projectSlug),
  })
  const slos = useQuery({
    queryKey: ['obsSlos', projectSlug],
    queryFn: () => api.obsSlos(projectSlug),
  })
  const alerts = useQuery({
    queryKey: ['obsAlerts', projectSlug],
    queryFn: () => api.obsAlerts(projectSlug),
  })
  const incidents = useQuery({
    queryKey: ['obsIncidents', projectSlug],
    queryFn: () => api.obsIncidents(projectSlug),
  })
  const integrations = useQuery({
    queryKey: ['obsIntegrations', projectSlug],
    queryFn: () => api.obsIntegrations(projectSlug),
  })

  // Create SLO Modal
  const [sloOpened, sloModal] = useDisclosure(false)
  const [sloName, setSloName] = useState('')
  const [sloSvc, setSloSvc] = useState('api')
  const [sloType, setSloType] = useState('availability')
  const [sloTarget, setSloTarget] = useState(99.9)

  const createSlo = useMutation({
    mutationFn: () =>
      api.createObsSlo(projectSlug, {
        name: sloName.trim(),
        service: sloSvc.trim() || 'api',
        sliType: sloType,
        targetPct: sloTarget,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['obsSlos', projectSlug] })
      qc.invalidateQueries({ queryKey: ['obsDash', projectSlug] })
      sloModal.close()
      setSloName('')
      notifications.show({ color: 'teal', message: 'SLO created' })
    },
  })

  // Create Alert Rule Modal
  const [ruleOpened, ruleModal] = useDisclosure(false)
  const [rName, setRName] = useState('')
  const [rMetric, setRMetric] = useState('http_error_rate_pct')
  const [rThreshold, setRThreshold] = useState(5)
  const [rAutoInc, setRAutoInc] = useState(true)

  const createRule = useMutation({
    mutationFn: () =>
      api.createObsAlertRule(projectSlug, {
        name: rName.trim(),
        metricName: rMetric.trim(),
        comparator: 'gt',
        threshold: rThreshold,
        severity: 'critical',
        autoOpenIncident: rAutoInc,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['obsAlerts', projectSlug] })
      ruleModal.close()
      setRName('')
      notifications.show({ color: 'teal', message: 'Alert rule created' })
    },
  })

  const evalAlerts = useMutation({
    mutationFn: () => api.evaluateObsAlerts(projectSlug),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['obsAlerts', projectSlug] })
      qc.invalidateQueries({ queryKey: ['obsIncidents', projectSlug] })
      qc.invalidateQueries({ queryKey: ['obsDash', projectSlug] })
      notifications.show({
        color: res.firedAlerts.length > 0 ? 'orange' : 'teal',
        message: `Evaluated alert rules: ${res.firedAlerts.length} fired`,
      })
    },
  })

  const updateErr = useMutation({
    mutationFn: ({ id, status }: { id: number; status: string }) =>
      api.updateObsError(projectSlug, id, status),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['obsErrors', projectSlug] })
      qc.invalidateQueries({ queryKey: ['obsDash', projectSlug] })
    },
  })

  const updateInc = useMutation({
    mutationFn: ({ id, status }: { id: number; status: string }) =>
      api.updateObsIncident(projectSlug, id, status),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['obsIncidents', projectSlug] })
      qc.invalidateQueries({ queryKey: ['obsDash', projectSlug] })
    },
  })

  // Integration Modal
  const [intOpened, intModal] = useDisclosure(false)
  const [iName, setIName] = useState('')
  const [iKind, setIKind] = useState('prometheus')
  const [iUrl, setIUrl] = useState('')

  const createInt = useMutation({
    mutationFn: () =>
      api.createObsIntegration(projectSlug, {
        name: iName.trim(),
        kind: iKind,
        category: iKind === 'pagerduty' || iKind === 'opsgenie' ? 'incident' : 'monitoring',
        endpointUrl: iUrl.trim(),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['obsIntegrations', projectSlug] })
      intModal.close()
      setIName('')
      setIUrl('')
    },
  })

  const d = dash.data

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Observability &amp; Reliability</Title>
          <Text size="sm" c="dimmed">
            Centralized logs, APM/infra metrics, distributed traces, continuous error tracking, SLO error budgets, alerts &amp; incident root-cause correlation.
          </Text>
        </div>
        {canWrite && (
          <Group gap="xs">
            <Button size="xs" variant="light" onClick={() => evalAlerts.mutate()} loading={evalAlerts.isPending}>
              Evaluate Alerts
            </Button>
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={ruleModal.open}>
              Alert Rule
            </Button>
            <Button size="xs" leftSection={<IconPlus size={14} />} onClick={sloModal.open}>
              New SLO
            </Button>
            {canManage && (
              <Button size="xs" variant="default" leftSection={<IconPlus size={14} />} onClick={intModal.open}>
                Integration
              </Button>
            )}
          </Group>
        )}
      </Group>

      {d && (
        <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm">
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">SLOs Compliant</Text>
            <Text fw={700} size="lg">{d.slosCompliant}/{d.totalSlos}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Open Incidents</Text>
            <Text fw={700} size="lg" c={d.openIncidents > 0 ? 'red' : undefined}>{d.openIncidents}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Mean Time to Recovery</Text>
            <Text fw={700} size="lg">{d.avgMttrMs} ms</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Errors (Open / Regressed)</Text>
            <Text fw={700} size="lg">{d.openErrors} / {d.regressedErrors}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Logs / Traces</Text>
            <Text fw={700} size="lg">{d.totalLogs} / {d.tracesCount}</Text>
          </Card>
        </SimpleGrid>
      )}

      <Tabs value={subtab} onChange={setSubtab}>
        <Tabs.List>
          <Tabs.Tab value="slos">SLOs &amp; Budgets ({slos.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="incidents" leftSection={<IconAlertTriangle size={14} />}>
            Incidents &amp; Alerts ({incidents.data?.length ?? 0})
          </Tabs.Tab>
          <Tabs.Tab value="errors">Errors ({errors.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="logs">Logs ({logs.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="traces">Traces &amp; Metrics ({traces.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="integrations">Integrations ({integrations.data?.length ?? 0})</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="slos" pt="md">
          <Stack gap="sm">
            {(slos.data ?? []).map((s) => (
              <Card key={s.id} withBorder p="sm">
                <Group justify="space-between" mb="xs">
                  <Group gap="xs">
                    <Text fw={600}>{s.name}</Text>
                    <Badge variant="outline">{s.service}</Badge>
                    <Badge size="xs">{s.sliType}</Badge>
                  </Group>
                  <Group gap="xs">
                    <Badge color={s.slaCompliant ? 'teal' : 'red'}>
                      SLI {s.currentSliPct}% (target {s.targetPct}%)
                    </Badge>
                    <Badge color={s.burnRate > 2 ? 'red' : 'blue'}>
                      Budget {s.errorBudgetRemainingPct}% · {s.burnRate}x burn
                    </Badge>
                  </Group>
                </Group>
                <Progress value={s.errorBudgetRemainingPct} color={s.slaCompliant ? 'teal' : 'red'} />
              </Card>
            ))}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="incidents" pt="md">
          <Stack gap="md">
            {(incidents.data ?? []).map((inc) => (
              <Card key={inc.id} withBorder p="sm">
                <Group justify="space-between">
                  <Group gap="xs">
                    <Badge color="red">{inc.severity}</Badge>
                    <Text fw={600}>{inc.title}</Text>
                    <Badge>{inc.status}</Badge>
                    {inc.mttrMs != null && <Badge variant="outline">MTTR {inc.mttrMs}ms</Badge>}
                  </Group>
                  {canWrite && inc.status !== 'resolved' && (
                    <Button size="xs" color="teal" variant="light" onClick={() => updateInc.mutate({ id: inc.id, status: 'resolved' })}>
                      Resolve
                    </Button>
                  )}
                </Group>
                <Text size="sm" mt="xs">{inc.summary}</Text>
                {inc.rootCause && (
                  <Code block mt="xs">{JSON.stringify(inc.rootCause, null, 2)}</Code>
                )}
              </Card>
            ))}
            {(alerts.data ?? []).length > 0 && (
              <Table withTableBorder>
                <Table.Thead>
                  <Table.Tr><Table.Th>Alert</Table.Th><Table.Th>Status</Table.Th><Table.Th>Value</Table.Th></Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {(alerts.data ?? []).map((a) => (
                    <Table.Tr key={a.id}>
                      <Table.Td>{a.message}</Table.Td>
                      <Table.Td><Badge color="orange">{a.status}</Badge></Table.Td>
                      <Table.Td>{a.metricValue}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="errors" pt="md">
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr><Table.Th>Error</Table.Th><Table.Th>Service</Table.Th><Table.Th>Count</Table.Th><Table.Th>Status</Table.Th><Table.Th>Actions</Table.Th></Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(errors.data ?? []).map((er) => (
                <Table.Tr key={er.id}>
                  <Table.Td>
                    <Text fw={500}>{er.errorType}</Text>
                    <Text size="xs" c="dimmed">{er.sampleMessage}</Text>
                  </Table.Td>
                  <Table.Td>{er.service}</Table.Td>
                  <Table.Td>{er.occurrences} (regressed {er.regressionCount})</Table.Td>
                  <Table.Td><Badge color={er.status === 'resolved' ? 'teal' : 'red'}>{er.status}</Badge></Table.Td>
                  <Table.Td>
                    {canWrite && er.status !== 'resolved' && (
                      <Button size="xs" variant="light" onClick={() => updateErr.mutate({ id: er.id, status: 'resolved' })}>
                        Resolve
                      </Button>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>

        <Tabs.Panel value="logs" pt="md">
          <Stack gap="sm">
            <TextInput placeholder="Search logs..." value={logSearch} onChange={(e) => setLogSearch(e.currentTarget.value)} maw={360} />
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr><Table.Th>Level</Table.Th><Table.Th>Service</Table.Th><Table.Th>Message</Table.Th><Table.Th>Trace</Table.Th></Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {(logs.data ?? []).map((l) => (
                  <Table.Tr key={l.id}>
                    <Table.Td><Badge color={l.level === 'error' ? 'red' : 'gray'}>{l.level}</Badge></Table.Td>
                    <Table.Td>{l.service}</Table.Td>
                    <Table.Td>{l.message}</Table.Td>
                    <Table.Td><Code>{l.traceId || '—'}</Code></Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="traces" pt="md">
          <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
            <Table withTableBorder>
              <Table.Thead><Table.Tr><Table.Th>Trace ID</Table.Th><Table.Th>Spans</Table.Th><Table.Th>Max Duration</Table.Th><Table.Th>Errors</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {(traces.data ?? []).map((t) => (
                  <Table.Tr key={t.traceId}>
                    <Table.Td><Code>{t.traceId}</Code></Table.Td>
                    <Table.Td>{t.spanCount}</Table.Td>
                    <Table.Td>{t.maxDurationMs} ms</Table.Td>
                    <Table.Td>{t.errorSpans}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
            <Table withTableBorder>
              <Table.Thead><Table.Tr><Table.Th>Metric</Table.Th><Table.Th>Service</Table.Th><Table.Th>Value</Table.Th></Table.Tr></Table.Thead>
              <Table.Tbody>
                {(metrics.data ?? []).slice(0, 20).map((m) => (
                  <Table.Tr key={m.id}>
                    <Table.Td>{m.metricName} ({m.kind})</Table.Td>
                    <Table.Td>{m.service}</Table.Td>
                    <Table.Td>{m.value} {m.unit}</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </SimpleGrid>
        </Tabs.Panel>

        <Tabs.Panel value="integrations" pt="md">
          <Table withTableBorder>
            <Table.Thead><Table.Tr><Table.Th>Name</Table.Th><Table.Th>Kind</Table.Th><Table.Th>Endpoint</Table.Th><Table.Th>Status</Table.Th></Table.Tr></Table.Thead>
            <Table.Tbody>
              {(integrations.data ?? []).map((ig) => (
                <Table.Tr key={ig.id}>
                  <Table.Td fw={500}>{ig.name}</Table.Td>
                  <Table.Td><Badge>{ig.kind}</Badge></Table.Td>
                  <Table.Td><Code>{ig.endpointUrl}</Code></Table.Td>
                  <Table.Td><Badge color={ig.status === 'healthy' ? 'teal' : 'gray'}>{ig.status}</Badge></Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>
      </Tabs>

      <Modal opened={sloOpened} onClose={sloModal.close} title="Create SLO">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createSlo.mutate() }}>
          <Stack gap="sm">
            <TextInput label="SLO Name" value={sloName} onChange={(e) => setSloName(e.currentTarget.value)} required />
            <TextInput label="Service" value={sloSvc} onChange={(e) => setSloSvc(e.currentTarget.value)} required />
            <Select label="SLI Type" data={['availability', 'latency', 'error_rate']} value={sloType} onChange={(v) => v && setSloType(v)} />
            <NumberInput label="Target (%)" min={50} max={99.999} decimalScale={3} value={sloTarget} onChange={(v) => setSloTarget(Number(v) || 99.9)} />
            <Button type="submit" loading={createSlo.isPending}>Create SLO</Button>
          </Stack>
        </form>
      </Modal>

      <Modal opened={ruleOpened} onClose={ruleModal.close} title="Create Alert Rule">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createRule.mutate() }}>
          <Stack gap="sm">
            <TextInput label="Rule Name" value={rName} onChange={(e) => setRName(e.currentTarget.value)} required />
            <TextInput label="Metric Name" value={rMetric} onChange={(e) => setRMetric(e.currentTarget.value)} required />
            <NumberInput label="Threshold (>)" value={rThreshold} onChange={(v) => setRThreshold(Number(v) || 0)} />
            <Checkbox label="Auto-open correlated incident on alert" checked={rAutoInc} onChange={(e) => setRAutoInc(e.currentTarget.checked)} />
            <Button type="submit" loading={createRule.isPending}>Create Rule</Button>
          </Stack>
        </form>
      </Modal>

      <Modal opened={intOpened} onClose={intModal.close} title="Connect Observability Platform">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createInt.mutate() }}>
          <Stack gap="sm">
            <TextInput label="Name" value={iName} onChange={(e) => setIName(e.currentTarget.value)} required />
            <Select label="Platform" data={['prometheus', 'datadog', 'grafana', 'otlp', 'pagerduty', 'opsgenie', 'webhook']} value={iKind} onChange={(v) => v && setIKind(v)} />
            <TextInput label="Endpoint URL" value={iUrl} onChange={(e) => setIUrl(e.currentTarget.value)} required />
            <Button type="submit" loading={createInt.isPending}>Save Integration</Button>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
