import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  Modal,
  MultiSelect,
  NumberInput,
  PasswordInput,
  Progress,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconCheck,
  IconDownload,
  IconPlayerPlay,
  IconPlugConnected,
  IconPlus,
  IconRefresh,
  IconShieldCheck,
  IconTrash,
  IconWand,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import {
  api,
  type ScannerIntegration,
  type SecurityComplianceReport,
  type SecurityFinding,
  type SecurityPolicy,
  type SecurityScanRun,
} from '../api'
import { timeAgo } from '../pages/RepoPage'
import { PageState } from './PageState'

type SecSection = 'dashboard' | 'findings' | 'scans' | 'policies' | 'compliance' | 'integrations' | 'audit'

const SEV_COLOR: Record<string, string> = {
  critical: 'red',
  high: 'orange',
  medium: 'yellow',
  low: 'blue',
  info: 'gray',
}

const TIER_COLOR: Record<string, string> = {
  P0: 'red',
  P1: 'orange',
  P2: 'yellow',
  P3: 'blue',
}

export function SecurityPanel({
  projectSlug,
  canPush,
}: {
  projectSlug: string
  canPush: boolean
}) {
  const [section, setSection] = useState<SecSection>('dashboard')
  return (
    <Stack gap="md">
      <SegmentedControl
        size="xs"
        value={section}
        onChange={(v) => setSection(v as SecSection)}
        data={[
          { label: 'Dashboard', value: 'dashboard' },
          { label: 'Findings & Triage', value: 'findings' },
          { label: 'STO Scans', value: 'scans' },
          { label: 'Policies', value: 'policies' },
          { label: 'Compliance', value: 'compliance' },
          { label: 'Scanners', value: 'integrations' },
          { label: 'Audit Trail', value: 'audit' },
        ]}
      />
      {section === 'dashboard' && <DashboardSection projectSlug={projectSlug} />}
      {section === 'findings' && <FindingsSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'scans' && <ScansSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'policies' && <PoliciesSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'compliance' && <ComplianceSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'integrations' && (
        <ScannerIntegrationsPanel projectSlug={projectSlug} canManage={canPush} />
      )}
      {section === 'audit' && <SecurityAuditSection projectSlug={projectSlug} />}
    </Stack>
  )
}

function DashboardSection({ projectSlug }: { projectSlug: string }) {
  const dash = useQuery({
    queryKey: ['security-dashboard', projectSlug],
    queryFn: () => api.securityDashboard(projectSlug),
  })
  return (
    <PageState query={dash}>
      {(d) => (
        <Stack gap="md">
          <SimpleGrid cols={{ base: 2, md: 4 }}>
            <Card withBorder p="md">
              <Text size="xs" c="dimmed">
                Open Findings
              </Text>
              <Title order={2} c={d.totalOpen > 0 ? 'red' : 'teal'}>
                {d.totalOpen}
              </Title>
              <Text size="xs" c="dimmed">
                {d.totalResolved} resolved · {d.totalSuppressed} suppressed
              </Text>
            </Card>
            <Card withBorder p="md">
              <Text size="xs" c="dimmed">
                Risk Score
              </Text>
              <Title order={2}>{d.overallRiskScore.toFixed(1)}</Title>
              <Progress
                mt={6}
                size="sm"
                value={d.overallRiskScore}
                color={d.overallRiskScore >= 75 ? 'red' : d.overallRiskScore >= 40 ? 'orange' : 'teal'}
              />
            </Card>
            <Card withBorder p="md">
              <Text size="xs" c="dimmed">
                Policy Gate Status
              </Text>
              <Badge size="lg" mt={6} color={d.gatePassing ? 'teal' : 'red'}>
                {d.gatePassing ? 'PASSING' : 'BLOCKED'}
              </Badge>
              <Text size="xs" c="dimmed" mt={4}>
                {d.activePolicies} active rule(s)
              </Text>
            </Card>
            <Card withBorder p="md">
              <Text size="xs" c="dimmed">
                Mean Time to Remediate
              </Text>
              <Title order={2}>{d.mttrHours.toFixed(1)}h</Title>
              <Text size="xs" c="dimmed">
                across resolved findings
              </Text>
            </Card>
          </SimpleGrid>

          <SimpleGrid cols={{ base: 1, md: 2 }}>
            <Card withBorder>
              <Title order={5} mb="xs">
                Open Findings by Category &amp; Priority
              </Title>
              <Stack gap="xs">
                <Group gap="xs" wrap="wrap">
                  {Object.entries(d.byCategory).length === 0 ? (
                    <Text size="sm" c="dimmed">
                      No open findings across categories.
                    </Text>
                  ) : (
                    Object.entries(d.byCategory).map(([k, v]) => (
                      <Badge key={k} variant="light">
                        {k}: {v}
                      </Badge>
                    ))
                  )}
                </Group>
                <Group gap="xs" wrap="wrap">
                  {Object.entries(d.byPriorityTier).map(([t, v]) => (
                    <Badge key={t} color={TIER_COLOR[t] ?? 'gray'}>
                      {t}: {v}
                    </Badge>
                  ))}
                </Group>
              </Stack>
            </Card>

            <Card withBorder>
              <Title order={5} mb="xs">
                Highest-Risk Files
              </Title>
              {d.topRiskyFiles.length === 0 ? (
                <Text size="sm" c="dimmed">
                  Clean — no risky files detected.
                </Text>
              ) : (
                <Table verticalSpacing={4}>
                  <Table.Tbody>
                    {d.topRiskyFiles.map((f) => (
                      <Table.Tr key={f.filePath}>
                        <Table.Td>
                          <Code>{f.filePath}</Code>
                        </Table.Td>
                        <Table.Td>{f.openCount} open</Table.Td>
                        <Table.Td align="right">weight {f.riskWeight.toFixed(0)}</Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              )}
            </Card>
          </SimpleGrid>
        </Stack>
      )}
    </PageState>
  )
}

function FindingsSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const [cat, setCat] = useState<string>('all')
  const [status, setStatus] = useState<string>('open')
  const [selected, setSelected] = useState<SecurityFinding | null>(null)

  const findings = useQuery({
    queryKey: ['security-findings', projectSlug, cat, status],
    queryFn: () =>
      api.securityFindings(projectSlug, {
        category: cat === 'all' ? undefined : cat,
        status: status === 'all' ? undefined : status,
      }),
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['security-findings', projectSlug] })
    qc.invalidateQueries({ queryKey: ['security-dashboard', projectSlug] })
    qc.invalidateQueries({ queryKey: ['security-audit', projectSlug] })
  }

  const update = useMutation({
    mutationFn: ({ id, nextStatus }: { id: number; nextStatus: string }) =>
      api.updateSecurityFinding(projectSlug, id, { status: nextStatus }),
    onSuccess: () => {
      refresh()
      notifications.show({ color: 'teal', message: 'Finding status updated' })
    },
  })

  const remediate = useMutation({
    mutationFn: (id: number) =>
      api.remediateSecurityFinding(projectSlug, id, {
        markResolved: true,
        resolutionNote: 'Applied remediation guidance',
      }),
    onSuccess: (r) => {
      setSelected(r.finding)
      refresh()
      notifications.show({ color: 'teal', message: 'Finding remediated & resolved' })
    },
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between" wrap="wrap">
        <Group gap="xs">
          <Select
            size="xs"
            w={150}
            value={cat}
            data={[
              { value: 'all', label: 'All Categories' },
              { value: 'sast', label: 'SAST' },
              { value: 'sca', label: 'SCA' },
              { value: 'secret', label: 'Secrets' },
              { value: 'container', label: 'Container' },
              { value: 'iac', label: 'IaC' },
              { value: 'kubernetes', label: 'Kubernetes' },
              { value: 'license', label: 'License' },
            ]}
            onChange={(v) => v && setCat(v)}
          />
          <Select
            size="xs"
            w={140}
            value={status}
            data={[
              { value: 'open', label: 'Open' },
              { value: 'in_progress', label: 'In Progress' },
              { value: 'resolved', label: 'Resolved' },
              { value: 'suppressed', label: 'Suppressed' },
              { value: 'all', label: 'All Statuses' },
            ]}
            onChange={(v) => v && setStatus(v)}
          />
        </Group>
        <AnchorExportSarif projectSlug={projectSlug} />
      </Group>

      <PageState query={findings}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="md">
              <Text size="sm" c="dimmed">
                No security findings match the current filter.
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="xs" horizontalSpacing="sm">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Priority</Table.Th>
                    <Table.Th>Severity</Table.Th>
                    <Table.Th>Category</Table.Th>
                    <Table.Th>Title &amp; Location</Table.Th>
                    <Table.Th>Status</Table.Th>
                    <Table.Th />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((f) => (
                    <Table.Tr key={f.id}>
                      <Table.Td>
                        <Badge size="sm" color={TIER_COLOR[f.priorityTier] ?? 'gray'}>
                          {f.priorityTier} ({f.priorityScore.toFixed(0)})
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="sm" variant="light" color={SEV_COLOR[f.severity] ?? 'gray'}>
                          {f.severity}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="outline">
                          {f.category}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Text
                          size="sm"
                          fw={500}
                          style={{ cursor: 'pointer' }}
                          onClick={() => setSelected(f)}
                        >
                          {f.title}
                        </Text>
                        <Text size="xs" c="dimmed">
                          <Code>{f.ruleId}</Code> · {f.filePath || f.componentName}:{f.startLine}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs" variant="light">
                          {f.status}
                        </Badge>
                      </Table.Td>
                      <Table.Td align="right">
                        {canPush && f.status === 'open' && (
                          <Group gap={4} justify="flex-end">
                            <Tooltip label="Apply Remediation & Resolve">
                              <ActionIcon
                                size="sm"
                                color="teal"
                                variant="subtle"
                                onClick={() => remediate.mutate(f.id)}
                              >
                                <IconWand size={14} />
                              </ActionIcon>
                            </Tooltip>
                            <Tooltip label="Suppress Finding">
                              <ActionIcon
                                size="sm"
                                color="gray"
                                variant="subtle"
                                onClick={() => update.mutate({ id: f.id, nextStatus: 'suppressed' })}
                              >
                                <IconCheck size={14} />
                              </ActionIcon>
                            </Tooltip>
                          </Group>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )
        }
      </PageState>

      <Modal
        opened={selected !== null}
        onClose={() => setSelected(null)}
        title={selected?.title}
        size="lg"
      >
        {selected && (
          <Stack gap="sm">
            <Group gap="xs">
              <Badge color={TIER_COLOR[selected.priorityTier]}>{selected.priorityTier}</Badge>
              <Badge color={SEV_COLOR[selected.severity]}>{selected.severity}</Badge>
              <Code>{selected.cweOrCve || selected.ruleId}</Code>
              <Badge variant="outline">{selected.scanner}</Badge>
            </Group>
            <Text size="sm">{selected.description}</Text>
            {selected.snippet && (
              <div>
                <Text size="xs" fw={600}>
                  Evidence Snippet ({selected.filePath}:{selected.startLine})
                </Text>
                <Code block>{selected.snippet}</Code>
              </div>
            )}
            <div>
              <Text size="xs" fw={600}>
                Remediation Guidance
              </Text>
              <Text size="sm" c="dimmed">
                {selected.remediationSummary}
              </Text>
              {selected.remediationPatch && <Code block mt={4}>{selected.remediationPatch}</Code>}
            </div>
          </Stack>
        )}
      </Modal>
    </Stack>
  )
}

function AnchorExportSarif({ projectSlug }: { projectSlug: string }) {
  return (
    <Button
      component="a"
      href={`/api/v1/projects/${encodeURIComponent(projectSlug)}/security/sarif`}
      size="xs"
      variant="light"
      leftSection={<IconDownload size={14} />}
    >
      Export SARIF 2.1
    </Button>
  )
}

function ScansSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const repos = useQuery({ queryKey: ['repos', projectSlug], queryFn: () => api.repos(projectSlug) })
  const scans = useQuery({
    queryKey: ['security-scans', projectSlug],
    queryFn: () => api.securityScans(projectSlug),
  })
  const [repoId, setRepoId] = useState<string | null>(null)
  const [scanners, setScanners] = useState<string[]>([
    'sast',
    'sca',
    'container',
    'iac',
    'kubernetes',
    'secret',
    'license',
  ])

  const runScan = useMutation({
    mutationFn: () =>
      api.runSecurityScan(projectSlug, {
        repoId: repoId ? Number(repoId) : undefined,
        scanners,
      }),
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['security-scans', projectSlug] })
      qc.invalidateQueries({ queryKey: ['security-findings', projectSlug] })
      qc.invalidateQueries({ queryKey: ['security-dashboard', projectSlug] })
      notifications.show({
        color: r.policyPassed ? 'teal' : 'orange',
        message: `STO scan #${r.id} finished: ${r.totalFindings} findings (${r.status})`,
      })
    },
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Card withBorder>
          <Stack gap="xs">
            <Group grow align="flex-end">
              <Select
                label="Repository"
                placeholder="Select repository"
                value={repoId}
                data={(repos.data ?? []).map((r) => ({ value: String(r.id), label: r.slug }))}
                onChange={setRepoId}
              />
              <MultiSelect
                label="Scanners (STO Pipeline)"
                value={scanners}
                data={['sast', 'sca', 'container', 'iac', 'kubernetes', 'secret', 'license']}
                onChange={setScanners}
              />
              <Button
                leftSection={<IconPlayerPlay size={14} />}
                loading={runScan.isPending}
                onClick={() => runScan.mutate()}
              >
                Run STO Security Scan
              </Button>
            </Group>
          </Stack>
        </Card>
      )}
      <PageState query={scans}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="md">
              <Text size="sm" c="dimmed">
                No security scans run yet.
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="xs" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Run</Table.Th>
                    <Table.Th>Status</Table.Th>
                    <Table.Th>Scanners</Table.Th>
                    <Table.Th>Findings</Table.Th>
                    <Table.Th>Risk Score</Table.Th>
                    <Table.Th>Started</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((s: SecurityScanRun) => (
                    <Table.Tr key={s.id}>
                      <Table.Td>
                        <Code>#{s.id}</Code>{' '}
                        <Text span size="xs" c="dimmed">
                          {s.triggerSource}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Badge color={s.policyPassed ? 'teal' : 'red'} size="sm">
                          {s.status}
                        </Badge>
                      </Table.Td>
                      <Table.Td>
                        <Group gap={4}>
                          {s.scanners.map((sc) => (
                            <Badge key={sc} size="xs" variant="light">
                              {sc}
                            </Badge>
                          ))}
                        </Group>
                      </Table.Td>
                      <Table.Td>
                        {s.totalFindings} ({s.criticalCount}C / {s.highCount}H / {s.mediumCount}M)
                      </Table.Td>
                      <Table.Td>{s.riskScore.toFixed(1)}</Table.Td>
                      <Table.Td>{timeAgo(s.startedAt)}</Table.Td>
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

function PoliciesSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const policies = useQuery({
    queryKey: ['security-policies', projectSlug],
    queryFn: () => api.securityPolicies(projectSlug),
  })
  const [name, setName] = useState('Production Gate')
  const [maxCritical, setMaxCritical] = useState<number>(0)
  const [maxHigh, setMaxHigh] = useState<number>(5)
  const [blockSecrets, setBlockSecrets] = useState(true)
  const [deniedLicenses, setDeniedLicenses] = useState('GPL-3.0, AGPL-3.0')

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['security-policies', projectSlug] })
    qc.invalidateQueries({ queryKey: ['security-dashboard', projectSlug] })
  }

  const create = useMutation({
    mutationFn: () =>
      api.createSecurityPolicy(projectSlug, {
        name,
        maxCritical,
        maxHigh,
        maxMedium: 25,
        blockSecrets,
        deniedLicenses: deniedLicenses
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        enforceOnPr: true,
        enforceOnCd: true,
      }),
    onSuccess: refresh,
  })

  const remove = useMutation({
    mutationFn: (id: number) => api.deleteSecurityPolicy(projectSlug, id),
    onSuccess: refresh,
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Card withBorder>
          <Stack gap="xs">
            <Title order={5}>Add Security Gate Policy</Title>
            <Group grow>
              <TextInput label="Policy Name" value={name} onChange={(e) => setName(e.currentTarget.value)} />
              <NumberInput label="Max Critical" min={0} value={maxCritical} onChange={(v) => setMaxCritical(Number(v) || 0)} />
              <NumberInput label="Max High" min={0} value={maxHigh} onChange={(v) => setMaxHigh(Number(v) || 0)} />
            </Group>
            <Group grow align="center">
              <TextInput
                label="Denied Licenses (comma-separated)"
                value={deniedLicenses}
                onChange={(e) => setDeniedLicenses(e.currentTarget.value)}
              />
              <Switch
                mt="md"
                label="Block on leaked secrets"
                checked={blockSecrets}
                onChange={(e) => setBlockSecrets(e.currentTarget.checked)}
              />
              <Button mt="md" leftSection={<IconPlus size={14} />} loading={create.isPending} onClick={() => create.mutate()}>
                Create Policy
              </Button>
            </Group>
          </Stack>
        </Card>
      )}
      <PageState query={policies}>
        {(list) => (
          <Stack gap="xs">
            {list.map((p: SecurityPolicy) => (
              <Card key={p.id} withBorder>
                <Group justify="space-between">
                  <div>
                    <Text fw={600}>{p.name}</Text>
                    <Text size="xs" c="dimmed">
                      Max critical: {p.maxCritical} · Max high: {p.maxHigh} · Block secrets:{' '}
                      {p.blockSecrets ? 'yes' : 'no'}
                      {p.deniedLicenses.length > 0 && ` · Denied licenses: ${p.deniedLicenses.join(', ')}`}
                    </Text>
                  </div>
                  {canPush && (
                    <ActionIcon color="red" variant="subtle" onClick={() => remove.mutate(p.id)}>
                      <IconTrash size={14} />
                    </ActionIcon>
                  )}
                </Group>
              </Card>
            ))}
          </Stack>
        )}
      </PageState>
    </Stack>
  )
}

function ComplianceSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const reports = useQuery({
    queryKey: ['security-compliance', projectSlug],
    queryFn: () => api.complianceReports(projectSlug),
  })
  const [framework, setFramework] = useState('soc2')

  const generate = useMutation({
    mutationFn: () => api.generateComplianceReport(projectSlug, framework),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['security-compliance', projectSlug] }),
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Group>
          <Select
            size="xs"
            value={framework}
            data={[
              { value: 'soc2', label: 'SOC 2 Type II' },
              { value: 'iso27001', label: 'ISO 27001' },
              { value: 'owasp-top10', label: 'OWASP Top 10' },
              { value: 'nist-800-53', label: 'NIST 800-53' },
              { value: 'pci-dss', label: 'PCI-DSS' },
            ]}
            onChange={(v) => v && setFramework(v)}
          />
          <Button
            size="xs"
            leftSection={<IconShieldCheck size={14} />}
            loading={generate.isPending}
            onClick={() => generate.mutate()}
          >
            Generate Compliance Report
          </Button>
        </Group>
      )}
      <PageState query={reports}>
        {(list) => (
          <Stack gap="xs">
            {list.map((r: SecurityComplianceReport) => (
              <Card key={r.id} withBorder>
                <Group justify="space-between" mb="xs">
                  <Group gap="xs">
                    <Title order={5}>{r.framework.toUpperCase()}</Title>
                    <Badge
                      color={
                        r.overallStatus === 'compliant'
                          ? 'teal'
                          : r.overallStatus === 'partial'
                            ? 'orange'
                            : 'red'
                      }
                    >
                      {r.overallStatus} ({r.passRate.toFixed(0)}%)
                    </Badge>
                    <Text size="xs" c="dimmed">
                      {r.controlsPassed}/{r.controlsTotal} controls · {timeAgo(r.createdAt)}
                    </Text>
                  </Group>
                  <Button
                    component="a"
                    href={`/api/v1/projects/${encodeURIComponent(projectSlug)}/security/compliance-reports/${r.id}/export?format=markdown`}
                    size="xs"
                    variant="subtle"
                    leftSection={<IconDownload size={14} />}
                  >
                    Export Markdown
                  </Button>
                </Group>
                {(r.report.controls ?? []).length > 0 && (
                  <Table verticalSpacing={4}>
                    <Table.Tbody>
                      {r.report.controls!.map((c) => (
                        <Table.Tr key={c.controlId}>
                          <Table.Td>
                            <Code>{c.controlId}</Code>
                          </Table.Td>
                          <Table.Td>{c.title}</Table.Td>
                          <Table.Td>
                            <Badge size="xs" color={c.status === 'pass' ? 'teal' : 'red'}>
                              {c.status}
                            </Badge>
                          </Table.Td>
                          <Table.Td>{c.evidence}</Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                )}
              </Card>
            ))}
          </Stack>
        )}
      </PageState>
    </Stack>
  )
}

export function ScannerIntegrationsPanel({
  projectSlug,
  canManage,
}: {
  projectSlug?: string
  canManage: boolean
}) {
  const qc = useQueryClient()
  const key = ['security-scanners', projectSlug ?? 'org']
  const listQuery = useQuery({
    queryKey: key,
    queryFn: () =>
      projectSlug ? api.projectSecurityScanners(projectSlug) : api.adminSecurityScanners(),
  })
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')
  const [tool, setTool] = useState('trivy')
  const [category, setCategory] = useState('container')
  const [endpointUrl, setEndpointUrl] = useState('')
  const [token, setToken] = useState('')

  const refresh = () => qc.invalidateQueries({ queryKey: key })

  const create = useMutation({
    mutationFn: () => {
      const body = { name, tool, category, endpointUrl, token }
      return projectSlug
        ? api.createProjectSecurityScanner(projectSlug, body)
        : api.adminCreateSecurityScanner(body)
    },
    onSuccess: () => {
      setName('')
      setEndpointUrl('')
      setToken('')
      setAdding(false)
      refresh()
    },
  })

  const check = useMutation({
    mutationFn: (id: number) =>
      projectSlug ? api.testProjectSecurityScanner(projectSlug, id) : api.adminTestSecurityScanner(id),
    onSuccess: refresh,
  })

  const remove = useMutation({
    mutationFn: (id: number) =>
      projectSlug ? api.deleteProjectSecurityScanner(projectSlug, id) : api.adminDeleteSecurityScanner(id),
    onSuccess: refresh,
  })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    create.mutate()
  }

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <div>
          <Title order={4}>Security Scanner Integrations</Title>
          <Text size="sm" c="dimmed">
            Connect Semgrep, Trivy, Grype, Gitleaks, Checkov, Kubescape, or SARIF webhooks.
          </Text>
        </div>
        {canManage && (
          <Button size="xs" leftSection={<IconPlugConnected size={14} />} onClick={() => setAdding((v) => !v)}>
            {adding ? 'Cancel' : 'Add scanner'}
          </Button>
        )}
      </Group>

      {adding && (
        <Card withBorder>
          <form onSubmit={submit}>
            <Stack>
              {create.error && <Alert color="red">{create.error.message}</Alert>}
              <Group grow>
                <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
                <Select
                  label="Tool"
                  value={tool}
                  data={['builtin', 'semgrep', 'trivy', 'grype', 'gitleaks', 'checkov', 'kubescape', 'sarif-webhook']}
                  onChange={(v) => v && setTool(v)}
                />
                <Select
                  label="Category"
                  value={category}
                  data={['all', 'sast', 'sca', 'container', 'iac', 'kubernetes', 'secret', 'license']}
                  onChange={(v) => v && setCategory(v)}
                />
              </Group>
              <Group grow>
                <TextInput
                  label="Endpoint URL (optional for builtin)"
                  value={endpointUrl}
                  onChange={(e) => setEndpointUrl(e.currentTarget.value)}
                />
                <PasswordInput label="API Token" value={token} onChange={(e) => setToken(e.currentTarget.value)} />
              </Group>
              <Group justify="flex-end">
                <Button type="submit" loading={create.isPending}>
                  Save scanner
                </Button>
              </Group>
            </Stack>
          </form>
        </Card>
      )}

      <PageState query={listQuery}>
        {(list) =>
          list.length === 0 ? (
            <Card withBorder p="md">
              <Text size="sm" c="dimmed">
                No external security scanners configured (built-in STO scanners active).
              </Text>
            </Card>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="xs" horizontalSpacing="md">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Tool</Table.Th>
                    <Table.Th>Category</Table.Th>
                    <Table.Th>Health</Table.Th>
                    <Table.Th />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((s: ScannerIntegration) => (
                    <Table.Tr key={s.id}>
                      <Table.Td>
                        <Text size="sm" fw={600}>
                          {s.name}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Badge size="xs">{s.tool}</Badge>
                      </Table.Td>
                      <Table.Td>{s.category}</Table.Td>
                      <Table.Td>
                        <Tooltip label={s.statusMessage || 'Not tested'}>
                          <Badge
                            size="sm"
                            color={
                              s.status === 'healthy' ? 'teal' : s.status === 'unreachable' ? 'red' : 'gray'
                            }
                          >
                            {s.status}
                          </Badge>
                        </Tooltip>
                      </Table.Td>
                      <Table.Td align="right">
                        <Group gap={4} justify="flex-end">
                          {canManage && (
                            <ActionIcon size="sm" variant="subtle" onClick={() => check.mutate(s.id)}>
                              <IconRefresh size={14} />
                            </ActionIcon>
                          )}
                          {canManage && (!projectSlug || s.projectId !== null) && (
                            <ActionIcon size="sm" color="red" variant="subtle" onClick={() => remove.mutate(s.id)}>
                              <IconTrash size={14} />
                            </ActionIcon>
                          )}
                        </Group>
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

function SecurityAuditSection({ projectSlug }: { projectSlug: string }) {
  const audit = useQuery({
    queryKey: ['security-audit', projectSlug],
    queryFn: () => api.securityAudit(projectSlug),
  })
  return (
    <PageState query={audit}>
      {(list) => (
        <Card withBorder p={0}>
          <Table verticalSpacing="xs" horizontalSpacing="md">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Actor</Table.Th>
                <Table.Th>Action</Table.Th>
                <Table.Th>Target</Table.Th>
                <Table.Th>Time</Table.Th>
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((ev) => (
                <Table.Tr key={ev.id}>
                  <Table.Td>{ev.actorUsername}</Table.Td>
                  <Table.Td>
                    <Badge size="xs" variant="light">
                      {ev.action}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Code>
                      {ev.targetType}:{ev.targetId}
                    </Code>
                  </Table.Td>
                  <Table.Td>{timeAgo(ev.createdAt)}</Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}
    </PageState>
  )
}
