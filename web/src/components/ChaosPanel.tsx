import {
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Modal,
  NumberInput,
  Select,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconFlame, IconPlayerPlay, IconPlus, IconRotateClockwise } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api } from '../api'

const FAULT_OPTIONS: Record<string, string[]> = {
  kubernetes: ['pod_kill', 'pod_network_delay', 'container_kill', 'node_drain'],
  infrastructure: ['disk_fill', 'host_reboot', 'zone_outage', 'clock_skew'],
  network: ['network_latency', 'packet_loss', 'dns_block', 'egress_blackhole'],
  compute: ['cpu_stress', 'memory_stress', 'io_stress'],
  service: ['service_503', 'dependency_drop', 'rate_limit_throttle'],
}

export function ChaosPanel({
  projectSlug,
  canWrite,
  canManage,
}: {
  projectSlug: string
  canWrite: boolean
  canManage: boolean
}) {
  const qc = useQueryClient()
  const [subtab, setSubtab] = useState<string | null>('experiments')

  const report = useQuery({
    queryKey: ['chaosReport', projectSlug],
    queryFn: () => api.chaosReport(projectSlug),
  })
  const policy = useQuery({
    queryKey: ['chaosPolicy', projectSlug],
    queryFn: () => api.chaosPolicy(projectSlug),
  })
  const experiments = useQuery({
    queryKey: ['chaosExperiments', projectSlug],
    queryFn: () => api.chaosExperiments(projectSlug),
  })
  const runs = useQuery({
    queryKey: ['chaosRuns', projectSlug],
    queryFn: () => api.chaosRuns(projectSlug),
  })
  const gamedays = useQuery({
    queryKey: ['chaosGameDays', projectSlug],
    queryFn: () => api.chaosGameDays(projectSlug),
  })

  // Create Experiment Modal
  const [expOpened, expModal] = useDisclosure(false)
  const [name, setName] = useState('')
  const [targetKind, setTargetKind] = useState('kubernetes')
  const [faultType, setFaultType] = useState('pod_kill')
  const [envName, setEnvName] = useState('staging')
  const [blastPct, setBlastPct] = useState(10)
  const [maxTargets, setMaxTargets] = useState(1)
  const [cronExpr, setCronExpr] = useState('')
  const [hypJson, setHypJson] = useState('{ "maxErrorRatePct": 2.0, "maxLatencyMs": 500 }')

  const createExp = useMutation({
    mutationFn: () =>
      api.createChaosExperiment(projectSlug, {
        name: name.trim(),
        targetKind,
        faultType,
        environmentName: envName.trim() || 'staging',
        blastRadiusPct: blastPct,
        maxAffectedTargets: maxTargets,
        scheduleCron: cronExpr.trim(),
        hypothesis: JSON.parse(hypJson),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['chaosExperiments', projectSlug] })
      qc.invalidateQueries({ queryKey: ['chaosReport', projectSlug] })
      expModal.close()
      setName('')
      notifications.show({ color: 'teal', message: 'Chaos experiment created' })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const runExp = useMutation({
    mutationFn: (id: number) => api.runChaosExperiment(projectSlug, id, { approved: false }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['chaosRuns', projectSlug] })
      qc.invalidateQueries({ queryKey: ['chaosReport', projectSlug] })
      notifications.show({
        color: r.status === 'completed' ? 'teal' : 'orange',
        message: `Chaos run #${r.id}: ${r.status} (Resilience ${r.resilienceScore})`,
      })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const rollbackRun = useMutation({
    mutationFn: (id: number) => api.rollbackChaosRun(projectSlug, id, 'operator rollback'),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['chaosRuns', projectSlug] })
      qc.invalidateQueries({ queryKey: ['chaosReport', projectSlug] })
    },
  })

  const runGd = useMutation({
    mutationFn: (id: number) => api.runChaosGameDay(projectSlug, id),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ['chaosRuns', projectSlug] })
      qc.invalidateQueries({ queryKey: ['chaosReport', projectSlug] })
      notifications.show({ color: 'teal', message: `GameDay executed (${res.runs.length} runs)` })
    },
  })

  // Policy State
  const [pPct, setPPct] = useState<number | null>(null)
  const [pTargets, setPTargets] = useState<number | null>(null)
  const [pBlockProd, setPBlockProd] = useState<boolean | null>(null)
  const [pReqHyp, setPReqHyp] = useState<boolean | null>(null)

  const savePolicy = useMutation({
    mutationFn: () =>
      api.updateChaosPolicy(projectSlug, {
        maxBlastRadiusPct: pPct ?? policy.data?.maxBlastRadiusPct ?? 25,
        maxAffectedTargets: pTargets ?? policy.data?.maxAffectedTargets ?? 3,
        blockProductionWithoutApproval:
          pBlockProd ?? policy.data?.blockProductionWithoutApproval ?? true,
        requireSteadyStateHypothesis:
          pReqHyp ?? policy.data?.requireSteadyStateHypothesis ?? true,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['chaosPolicy', projectSlug] })
      notifications.show({ color: 'teal', message: 'Blast-radius guardrails saved' })
    },
  })

  const rep = report.data

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Chaos Engineering &amp; Resilience</Title>
          <Text size="sm" c="dimmed">
            Kubernetes, infrastructure, network, CPU/memory &amp; service faults with steady-state hypothesis validation, blast-radius guardrails &amp; instant rollback.
          </Text>
        </div>
        {canWrite && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={expModal.open}>
            New Chaos Experiment
          </Button>
        )}
      </Group>

      {rep && (
        <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm">
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Resilience Grade</Text>
            <Group gap="xs">
              <Text fw={700} size="lg">{rep.resilienceGrade}</Text>
              <Badge color={rep.averageResilienceScore >= 85 ? 'teal' : 'orange'}>
                {rep.averageResilienceScore}/100
              </Badge>
            </Group>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Experiments / Scheduled</Text>
            <Text fw={700} size="lg">{rep.totalExperiments} / {rep.scheduledExperiments}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Runs / Rollbacks</Text>
            <Text fw={700} size="lg">{rep.totalRuns} / {rep.rolledBackRuns}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Steady-State Pass Rate</Text>
            <Text fw={700} size="lg">{rep.steadyStatePassRatePct}%</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">GameDays</Text>
            <Text fw={700} size="lg">{rep.gamedaysCount}</Text>
          </Card>
        </SimpleGrid>
      )}

      <Tabs value={subtab} onChange={setSubtab}>
        <Tabs.List>
          <Tabs.Tab value="experiments" leftSection={<IconFlame size={14} />}>
            Experiments ({experiments.data?.length ?? 0})
          </Tabs.Tab>
          <Tabs.Tab value="runs">Runs &amp; Rollbacks ({runs.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="gamedays">GameDays ({gamedays.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="policy">Blast-Radius Guardrails</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="experiments" pt="md">
          <Table withTableBorder highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Target / Fault</Table.Th>
                <Table.Th>Env / Blast</Table.Th>
                <Table.Th>Schedule</Table.Th>
                <Table.Th>Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(experiments.data ?? []).map((ex) => (
                <Table.Tr key={ex.id}>
                  <Table.Td fw={500}>{ex.name}</Table.Td>
                  <Table.Td>
                    <Badge size="xs" mr={6}>{ex.targetKind}</Badge>
                    <Code>{ex.faultType}</Code>
                  </Table.Td>
                  <Table.Td>{ex.environmentName} ({ex.blastRadiusPct}% / {ex.maxAffectedTargets})</Table.Td>
                  <Table.Td><Code>{ex.scheduleCron || 'manual'}</Code></Table.Td>
                  <Table.Td>
                    {canWrite && (
                      <Button
                        size="xs"
                        variant="light"
                        color="orange"
                        leftSection={<IconPlayerPlay size={14} />}
                        loading={runExp.isPending}
                        onClick={() => runExp.mutate(ex.id)}
                      >
                        Inject
                      </Button>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>

        <Tabs.Panel value="runs" pt="md">
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Run</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Steady-State (Pre/During/Post)</Table.Th>
                <Table.Th>Score</Table.Th>
                <Table.Th>Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(runs.data ?? []).map((r) => (
                <Table.Tr key={r.id}>
                  <Table.Td>#{r.id}</Table.Td>
                  <Table.Td>
                    <Badge color={r.status === 'completed' ? 'teal' : r.status === 'rolled_back' ? 'orange' : 'red'}>
                      {r.status}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    {r.preSteadyStateOk ? '✓' : '✗'} / {r.duringSteadyStateOk ? '✓' : '✗'} / {r.postSteadyStateOk ? '✓' : '✗'}
                  </Table.Td>
                  <Table.Td>{r.resilienceScore}</Table.Td>
                  <Table.Td>
                    {canWrite && r.status === 'running' && (
                      <Button
                        size="xs"
                        color="red"
                        variant="light"
                        leftSection={<IconRotateClockwise size={14} />}
                        onClick={() => rollbackRun.mutate(r.id)}
                      >
                        Rollback
                      </Button>
                    )}
                    {r.rollbackReason && (
                      <Text size="xs" c="dimmed">{r.rollbackReason}</Text>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>

        <Tabs.Panel value="gamedays" pt="md">
          <Stack gap="sm">
            {(gamedays.data ?? []).map((gd) => (
              <Card key={gd.id} withBorder p="sm">
                <Group justify="space-between">
                  <div>
                    <Text fw={600}>{gd.name}</Text>
                    <Text size="xs" c="dimmed">{gd.description} · Experiments: {gd.experimentIds.join(', ')}</Text>
                  </div>
                  {canWrite && (
                    <Button size="xs" variant="light" onClick={() => runGd.mutate(gd.id)}>
                      Run GameDay
                    </Button>
                  )}
                </Group>
              </Card>
            ))}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="policy" pt="md">
          {policy.data && (
            <Card withBorder p="md" maw={480}>
              <Stack gap="sm">
                <NumberInput
                  label="Max Blast Radius (%)"
                  min={1}
                  max={100}
                  value={pPct ?? policy.data.maxBlastRadiusPct}
                  onChange={(v) => setPPct(Number(v) || 25)}
                />
                <NumberInput
                  label="Max Affected Targets"
                  min={1}
                  value={pTargets ?? policy.data.maxAffectedTargets}
                  onChange={(v) => setPTargets(Number(v) || 1)}
                />
                <Checkbox
                  label="Block production chaos without explicit approval"
                  checked={pBlockProd ?? policy.data.blockProductionWithoutApproval}
                  onChange={(e) => setPBlockProd(e.currentTarget.checked)}
                />
                <Checkbox
                  label="Require steady-state hypothesis"
                  checked={pReqHyp ?? policy.data.requireSteadyStateHypothesis}
                  onChange={(e) => setPReqHyp(e.currentTarget.checked)}
                />
                {canManage && (
                  <Button size="xs" onClick={() => savePolicy.mutate()} loading={savePolicy.isPending}>
                    Save Guardrails
                  </Button>
                )}
              </Stack>
            </Card>
          )}
        </Tabs.Panel>
      </Tabs>

      <Modal opened={expOpened} onClose={expModal.close} title="New Chaos Experiment" size="lg">
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            createExp.mutate()
          }}
        >
          <Stack gap="sm">
            <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <Select
              label="Target Kind"
              data={Object.keys(FAULT_OPTIONS)}
              value={targetKind}
              onChange={(v) => {
                if (v) {
                  setTargetKind(v)
                  setFaultType(FAULT_OPTIONS[v][0])
                }
              }}
            />
            <Select
              label="Fault Type"
              data={FAULT_OPTIONS[targetKind] ?? []}
              value={faultType}
              onChange={(v) => v && setFaultType(v)}
            />
            <TextInput label="Environment" value={envName} onChange={(e) => setEnvName(e.currentTarget.value)} />
            <Group grow>
              <NumberInput label="Blast Radius (%)" min={1} max={100} value={blastPct} onChange={(v) => setBlastPct(Number(v) || 10)} />
              <NumberInput label="Max Targets" min={1} value={maxTargets} onChange={(v) => setMaxTargets(Number(v) || 1)} />
            </Group>
            <TextInput label="Cron Schedule (optional)" placeholder="*/15 * * * *" value={cronExpr} onChange={(e) => setCronExpr(e.currentTarget.value)} />
            <Textarea label="Steady-State Hypothesis JSON" minRows={3} value={hypJson} onChange={(e) => setHypJson(e.currentTarget.value)} />
            <Button type="submit" loading={createExp.isPending}>Create Experiment</Button>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
