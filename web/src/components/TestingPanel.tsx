import {
  Alert,
  Badge,
  Button,
  Card,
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
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { useDisclosure } from '@mantine/hooks'
import { notifications } from '@mantine/notifications'
import { IconBug, IconPlayerPlay, IconPlus, IconShieldCheck } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api, type TestSuiteRun } from '../api'

export function TestingPanel({
  projectSlug,
  canWrite,
}: {
  projectSlug: string
  canWrite: boolean
}) {
  const qc = useQueryClient()
  const [subtab, setSubtab] = useState<string | null>('suites')

  const dashboard = useQuery({
    queryKey: ['testingDashboard', projectSlug],
    queryFn: () => api.testingDashboard(projectSlug),
  })
  const environments = useQuery({
    queryKey: ['testEnvs', projectSlug],
    queryFn: () => api.testEnvironments(projectSlug),
  })
  const suites = useQuery({
    queryKey: ['testSuites', projectSlug],
    queryFn: () => api.testSuites(projectSlug),
  })
  const runs = useQuery({
    queryKey: ['testRuns', projectSlug],
    queryFn: () => api.testRuns(projectSlug),
  })
  const coverage = useQuery({
    queryKey: ['testCoverage', projectSlug],
    queryFn: () => api.coverageReports(projectSlug),
  })
  const flakiness = useQuery({
    queryKey: ['testFlakiness', projectSlug],
    queryFn: () => api.flakyTests(projectSlug),
  })
  const failures = useQuery({
    queryKey: ['testFailures', projectSlug],
    queryFn: () => api.failureClusters(projectSlug),
  })

  // Create Suite Modal
  const [suiteOpened, suiteModal] = useDisclosure(false)
  const [sName, setSName] = useState('')
  const [sKind, setSKind] = useState<string>('api')
  const [sDesc, setSDesc] = useState('')
  const [sConfigJson, setSConfigJson] = useState(
    '{\n  "cases": [\n    {\n      "name": "healthcheck",\n      "kind": "api",\n      "method": "GET",\n      "path": "/healthz",\n      "expectedStatus": 200\n    }\n  ]\n}',
  )
  const [sRetries, setSRetries] = useState(1)

  const createSuite = useMutation({
    mutationFn: () =>
      api.createTestSuite(projectSlug, {
        name: sName.trim(),
        kind: sKind,
        description: sDesc.trim(),
        config: JSON.parse(sConfigJson),
        retries: sRetries,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['testSuites', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testingDashboard', projectSlug] })
      suiteModal.close()
      setSName('')
      setSDesc('')
      notifications.show({ color: 'teal', message: 'Test suite created' })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  // Run Suite State
  const [selectedBrowser, setSelectedBrowser] = useState('chromium')
  const [selectedViewport, setSelectedViewport] = useState('1280x720')
  const [selectedEnvId, setSelectedEnvId] = useState<string | null>(null)
  const [lastRunDetail, setLastRunDetail] = useState<TestSuiteRun | null>(null)

  const runSuite = useMutation({
    mutationFn: (suiteId: number) =>
      api.runTestSuite(projectSlug, suiteId, {
        testEnvId: selectedEnvId ? Number(selectedEnvId) : undefined,
        browser: selectedBrowser,
        viewport: selectedViewport,
      }),
    onSuccess: (res) => {
      setLastRunDetail(res.run)
      qc.invalidateQueries({ queryKey: ['testRuns', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testFlakiness', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testFailures', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testingDashboard', projectSlug] })
      notifications.show({
        color: res.run.status === 'passed' ? 'teal' : 'red',
        message: `Suite finished: ${res.run.passedCases}/${res.run.totalCases} passed`,
      })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  // Create Env Modal
  const [envOpened, envModal] = useDisclosure(false)
  const [eName, setEName] = useState('')
  const [eKind, setEKind] = useState('ephemeral_preview')
  const [eUrl, setEUrl] = useState('')
  const [eBranch, setEBranch] = useState('main')
  const [eTtl, setETtl] = useState(120)

  const createEnv = useMutation({
    mutationFn: () =>
      api.createTestEnvironment(projectSlug, {
        name: eName.trim(),
        kind: eKind,
        baseUrl: eUrl.trim(),
        branch: eBranch.trim() || 'main',
        ttlMinutes: eTtl,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['testEnvs', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testingDashboard', projectSlug] })
      envModal.close()
      setEName('')
      setEUrl('')
      notifications.show({ color: 'teal', message: 'Test environment provisioned' })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const teardownEnv = useMutation({
    mutationFn: (id: number) => api.teardownTestEnvironment(projectSlug, id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['testEnvs', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testingDashboard', projectSlug] })
    },
  })

  // Coverage Ingest Modal
  const [covOpened, covModal] = useDisclosure(false)
  const [cFormat, setCFormat] = useState('lcov')
  const [cBranch, setCBranch] = useState('main')
  const [cThreshold, setCThreshold] = useState(80)
  const [cPayload, setCPayload] = useState(
    'SF:src/main.ts\nLF:20\nLH:18\nBRF:4\nBRH:3\nFNF:2\nFNH:2\nend_of_record',
  )

  const ingestCov = useMutation({
    mutationFn: () =>
      api.ingestCoverage(projectSlug, {
        format: cFormat,
        branch: cBranch.trim() || 'main',
        minThresholdPct: cThreshold,
        payload: cPayload,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['testCoverage', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testingDashboard', projectSlug] })
      covModal.close()
      notifications.show({ color: 'teal', message: 'Coverage report ingested' })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const toggleQuarantine = useMutation({
    mutationFn: ({ testKey, flakeRate, quarantined }: { testKey: string; flakeRate: number; quarantined: boolean }) =>
      api.setTestQuarantine(projectSlug, {
        testKey,
        flakeRate,
        quarantined,
        reason: quarantined ? 'Quarantined due to flakiness' : 'Unquarantined',
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['testFlakiness', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testingDashboard', projectSlug] })
    },
  })

  const triageCluster = useMutation({
    mutationFn: ({ id, status }: { id: number; status: string }) =>
      api.triageFailureCluster(projectSlug, id, { status }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['testFailures', projectSlug] })
      qc.invalidateQueries({ queryKey: ['testingDashboard', projectSlug] })
    },
  })

  const sum = dashboard.data
  const envOptions = (environments.data ?? [])
    .filter((e) => e.status === 'ready')
    .map((e) => ({ value: String(e.id), label: `${e.name} (${e.baseUrl || e.kind})` }))

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Testing &amp; Quality</Title>
          <Text size="sm" c="dimmed">
            Browser automation, E2E/UI/API test suites, ephemeral test sandboxes, coverage gates, flakiness detection &amp; root-cause analysis.
          </Text>
        </div>
        {canWrite && (
          <Group gap="xs">
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={envModal.open}>
              Provision Env
            </Button>
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={covModal.open}>
              Ingest Coverage
            </Button>
            <Button size="xs" leftSection={<IconPlus size={14} />} onClick={suiteModal.open}>
              New Test Suite
            </Button>
          </Group>
        )}
      </Group>

      {sum && (
        <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm">
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Suites / Runs</Text>
            <Text fw={700} size="lg">{sum.totalSuites} / {sum.totalRuns}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Run Pass Rate</Text>
            <Text fw={700} size="lg">{sum.passRatePct}%</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Line Coverage</Text>
            <Group gap="xs">
              <Text fw={700} size="lg">
                {sum.latestLineCoveragePct != null ? `${sum.latestLineCoveragePct}%` : '—'}
              </Text>
              {sum.latestCoverageGatePassed != null && (
                <Badge size="xs" color={sum.latestCoverageGatePassed ? 'teal' : 'red'}>
                  {sum.latestCoverageGatePassed ? 'gate pass' : 'gate fail'}
                </Badge>
              )}
            </Group>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Flaky / Quarantined</Text>
            <Text fw={700} size="lg">{sum.flakyTestsCount} / {sum.quarantinedCount}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Open Failure Clusters</Text>
            <Text fw={700} size="lg" c={sum.openFailureClusters > 0 ? 'red' : undefined}>
              {sum.openFailureClusters}
            </Text>
          </Card>
        </SimpleGrid>
      )}

      <Tabs value={subtab} onChange={setSubtab}>
        <Tabs.List>
          <Tabs.Tab value="suites">Suites &amp; Execution</Tabs.Tab>
          <Tabs.Tab value="environments">Test Environments ({environments.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="coverage">Coverage ({coverage.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="flakiness">Flakiness ({flakiness.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="failures" leftSection={<IconBug size={14} />}>
            Failure Analysis ({failures.data?.length ?? 0})
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="suites" pt="md">
          <Stack gap="md">
            <Card withBorder p="sm">
              <Group gap="sm">
                <Select
                  label="Target Environment"
                  placeholder="Optional provisioned env"
                  clearable
                  data={envOptions}
                  value={selectedEnvId}
                  onChange={setSelectedEnvId}
                  w={260}
                />
                <Select
                  label="Browser"
                  data={['chromium', 'firefox', 'webkit']}
                  value={selectedBrowser}
                  onChange={(v) => v && setSelectedBrowser(v)}
                  w={140}
                />
                <Select
                  label="Viewport"
                  data={['1280x720', '1920x1080', '390x844']}
                  value={selectedViewport}
                  onChange={(v) => v && setSelectedViewport(v)}
                  w={140}
                />
              </Group>
            </Card>

            <Table withTableBorder highlightOnHover>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Suite</Table.Th>
                  <Table.Th>Kind</Table.Th>
                  <Table.Th>Retries</Table.Th>
                  <Table.Th>Actions</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {(suites.data ?? []).map((s) => (
                  <Table.Tr key={s.id}>
                    <Table.Td>
                      <Text fw={500}>{s.name}</Text>
                      <Text size="xs" c="dimmed">{s.description}</Text>
                    </Table.Td>
                    <Table.Td><Badge variant="light">{s.kind}</Badge></Table.Td>
                    <Table.Td>{s.retries}</Table.Td>
                    <Table.Td>
                      {canWrite && (
                        <Button
                          size="xs"
                          variant="light"
                          leftSection={<IconPlayerPlay size={14} />}
                          loading={runSuite.isPending}
                          onClick={() => runSuite.mutate(s.id)}
                        >
                          Run
                        </Button>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>

            {lastRunDetail && (
              <Alert color={lastRunDetail.status === 'passed' ? 'teal' : 'red'} title={`Latest Run #${lastRunDetail.id} (${lastRunDetail.status})`}>
                <Text size="sm">
                  Passed {lastRunDetail.passedCases}/{lastRunDetail.totalCases} in {lastRunDetail.durationMs}ms ({lastRunDetail.browser} @ {lastRunDetail.viewport})
                </Text>
                <Code block mt="xs">{JSON.stringify(lastRunDetail.trace, null, 2)}</Code>
              </Alert>
            )}

            <Title order={5}>Recent Suite Runs</Title>
            <Table withTableBorder>
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Run</Table.Th>
                  <Table.Th>Status</Table.Th>
                  <Table.Th>Browser / Viewport</Table.Th>
                  <Table.Th>Cases (P/F/S)</Table.Th>
                  <Table.Th>Duration</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {(runs.data ?? []).map((r) => (
                  <Table.Tr key={r.id}>
                    <Table.Td>#{r.id}</Table.Td>
                    <Table.Td>
                      <Badge color={r.status === 'passed' ? 'teal' : 'red'}>{r.status}</Badge>
                    </Table.Td>
                    <Table.Td>{r.browser} ({r.viewport})</Table.Td>
                    <Table.Td>{r.passedCases}/{r.failedCases}/{r.skippedCases}</Table.Td>
                    <Table.Td>{r.durationMs} ms</Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="environments" pt="md">
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Name</Table.Th>
                <Table.Th>Kind</Table.Th>
                <Table.Th>Base URL</Table.Th>
                <Table.Th>Branch</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(environments.data ?? []).map((e) => (
                <Table.Tr key={e.id}>
                  <Table.Td fw={500}>{e.name}</Table.Td>
                  <Table.Td>{e.kind}</Table.Td>
                  <Table.Td><Code>{e.baseUrl || '—'}</Code></Table.Td>
                  <Table.Td>{e.branch}</Table.Td>
                  <Table.Td>
                    <Badge color={e.status === 'ready' ? 'teal' : 'gray'}>{e.status}</Badge>
                  </Table.Td>
                  <Table.Td>
                    {canWrite && e.status === 'ready' && (
                      <Button size="xs" variant="light" color="red" onClick={() => teardownEnv.mutate(e.id)}>
                        Teardown
                      </Button>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>

        <Tabs.Panel value="coverage" pt="md">
          <Stack gap="sm">
            {(coverage.data ?? []).map((c) => (
              <Card key={c.id} withBorder p="sm">
                <Group justify="space-between" mb="xs">
                  <Group gap="xs">
                    <Badge variant="outline">{c.format}</Badge>
                    <Text fw={600}>{c.branch}</Text>
                    <Text size="xs" c="dimmed">{c.linesCovered}/{c.linesTotal} lines</Text>
                  </Group>
                  <Group gap="xs">
                    <Badge color={c.deltaLinePct >= 0 ? 'teal' : 'orange'}>
                      {c.deltaLinePct >= 0 ? `+${c.deltaLinePct}%` : `${c.deltaLinePct}%`}
                    </Badge>
                    <Badge color={c.gatePassed ? 'teal' : 'red'}>
                      {c.gatePassed ? `Gate >= ${c.minThresholdPct}% OK` : `Below ${c.minThresholdPct}%`}
                    </Badge>
                  </Group>
                </Group>
                <Progress value={c.linePct} color={c.gatePassed ? 'teal' : 'red'} size="lg" />
                <Text size="xs" mt="xs">
                  Line: {c.linePct}% · Branch: {c.branchPct}% · Function: {c.functionPct}%
                </Text>
              </Card>
            ))}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="flakiness" pt="md">
          <Table withTableBorder>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Test</Table.Th>
                <Table.Th>Source</Table.Th>
                <Table.Th>Runs (P/F)</Table.Th>
                <Table.Th>Flips / Rate</Table.Th>
                <Table.Th>Status</Table.Th>
                <Table.Th>Actions</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {(flakiness.data ?? []).map((f) => (
                <Table.Tr key={`${f.source}:${f.testKey}`}>
                  <Table.Td fw={500}>{f.testKey}</Table.Td>
                  <Table.Td><Badge size="xs">{f.source}</Badge></Table.Td>
                  <Table.Td>{f.totalRuns} ({f.passes}/{f.failures})</Table.Td>
                  <Table.Td>{f.flipCount} flips ({f.flakeRate}%)</Table.Td>
                  <Table.Td>
                    {f.quarantined ? (
                      <Badge color="orange">Quarantined</Badge>
                    ) : (
                      <Badge color={f.lastStatus === 'passed' ? 'teal' : 'red'}>{f.lastStatus}</Badge>
                    )}
                  </Table.Td>
                  <Table.Td>
                    {canWrite && (
                      <Button
                        size="xs"
                        variant="light"
                        leftSection={<IconShieldCheck size={14} />}
                        onClick={() =>
                          toggleQuarantine.mutate({
                            testKey: f.testKey,
                            flakeRate: f.flakeRate,
                            quarantined: !f.quarantined,
                          })
                        }
                      >
                        {f.quarantined ? 'Unquarantine' : 'Quarantine'}
                      </Button>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Tabs.Panel>

        <Tabs.Panel value="failures" pt="md">
          <Stack gap="sm">
            {(failures.data ?? []).map((cl) => (
              <Card key={cl.id} withBorder p="sm">
                <Group justify="space-between">
                  <Group gap="xs">
                    <Badge color="red">{cl.category}</Badge>
                    <Text fw={600}>{cl.testName}</Text>
                    <Code>{cl.signature}</Code>
                    <Badge variant="outline">x{cl.occurrenceCount}</Badge>
                  </Group>
                  {canWrite ? (
                    <Select
                      size="xs"
                      w={150}
                      data={['open', 'investigating', 'known_issue', 'resolved']}
                      value={cl.status}
                      onChange={(st) => st && triageCluster.mutate({ id: cl.id, status: st })}
                    />
                  ) : (
                    <Badge>{cl.status}</Badge>
                  )}
                </Group>
                <Text size="sm" mt="xs" c="red">{cl.sampleMessage}</Text>
                <Text size="xs" mt="xs" c="dimmed">
                  Hint: {cl.remediationHint} {cl.firstCommitSha ? `· First commit: ${cl.firstCommitSha}` : ''}
                </Text>
              </Card>
            ))}
          </Stack>
        </Tabs.Panel>
      </Tabs>

      <Modal opened={suiteOpened} onClose={suiteModal.close} title="New Test Suite" size="lg">
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            createSuite.mutate()
          }}
        >
          <Stack gap="sm">
            <TextInput label="Name" value={sName} onChange={(e) => setSName(e.currentTarget.value)} required />
            <Select label="Kind" data={['api', 'ui', 'browser', 'e2e']} value={sKind} onChange={(v) => v && setSKind(v)} />
            <TextInput label="Description" value={sDesc} onChange={(e) => setSDesc(e.currentTarget.value)} />
            <NumberInput label="Retries" min={0} max={5} value={sRetries} onChange={(v) => setSRetries(Number(v) || 0)} />
            <Textarea label="Suite Config JSON" minRows={6} autosize value={sConfigJson} onChange={(e) => setSConfigJson(e.currentTarget.value)} />
            <Button type="submit" loading={createSuite.isPending}>Create Suite</Button>
          </Stack>
        </form>
      </Modal>

      <Modal opened={envOpened} onClose={envModal.close} title="Provision Test Environment">
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            createEnv.mutate()
          }}
        >
          <Stack gap="sm">
            <TextInput label="Name" value={eName} onChange={(e) => setEName(e.currentTarget.value)} required />
            <Select
              label="Kind"
              data={['ephemeral_preview', 'container_compose', 'k8s_namespace', 'mock_sandbox']}
              value={eKind}
              onChange={(v) => v && setEKind(v)}
            />
            <TextInput label="Base URL" placeholder="https://pr-42.preview.internal" value={eUrl} onChange={(e) => setEUrl(e.currentTarget.value)} />
            <TextInput label="Branch" value={eBranch} onChange={(e) => setEBranch(e.currentTarget.value)} />
            <NumberInput label="TTL (minutes)" min={5} value={eTtl} onChange={(v) => setETtl(Number(v) || 120)} />
            <Button type="submit" loading={createEnv.isPending}>Provision</Button>
          </Stack>
        </form>
      </Modal>

      <Modal opened={covOpened} onClose={covModal.close} title="Ingest Coverage Report" size="lg">
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            ingestCov.mutate()
          }}
        >
          <Stack gap="sm">
            <Select label="Format" data={['lcov', 'cobertura', 'json']} value={cFormat} onChange={(v) => v && setCFormat(v)} />
            <TextInput label="Branch" value={cBranch} onChange={(e) => setCBranch(e.currentTarget.value)} />
            <NumberInput label="Min Threshold (%)" min={0} max={100} value={cThreshold} onChange={(v) => setCThreshold(Number(v) || 0)} />
            <Textarea label="Report Payload" minRows={6} autosize value={cPayload} onChange={(e) => setCPayload(e.currentTarget.value)} />
            <Button type="submit" loading={ingestCov.isPending}>Ingest</Button>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
