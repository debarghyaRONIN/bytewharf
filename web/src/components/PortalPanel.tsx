import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  Modal,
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
import { IconBook2, IconPlayerPlay, IconPlus, IconShieldCheck } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api, type ScorecardEval } from '../api'

export function PortalPanel({
  projectSlug,
  canWrite,
}: {
  projectSlug: string
  canWrite: boolean
}) {
  const qc = useQueryClient()
  const [subtab, setSubtab] = useState<string | null>('catalog')
  const [search, setSearch] = useState('')
  const [lastScorecard, setLastScorecard] = useState<ScorecardEval | null>(null)

  const analytics = useQuery({
    queryKey: ['portalAnalytics', projectSlug],
    queryFn: () => api.portalAnalytics(projectSlug),
  })
  const catalog = useQuery({
    queryKey: ['portalCatalog', projectSlug, search],
    queryFn: () => api.portalCatalog(projectSlug, search || undefined),
  })
  const templates = useQuery({
    queryKey: ['portalTemplates', projectSlug],
    queryFn: () => api.portalTemplates(projectSlug),
  })
  const workflows = useQuery({
    queryKey: ['portalWorkflows', projectSlug],
    queryFn: () => api.portalWorkflows(projectSlug),
  })
  const onboarding = useQuery({
    queryKey: ['portalOnboarding', projectSlug],
    queryFn: () => api.portalOnboarding(projectSlug),
  })

  // Register Entity Modal
  const [entOpened, entModal] = useDisclosure(false)
  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const [kind, setKind] = useState('service')
  const [owner, setOwner] = useState('platform-eng')
  const [tier, setTier] = useState('tier-1')
  const [docs, setDocs] = useState('# Overview\nService docs.')

  const createEntity = useMutation({
    mutationFn: () =>
      api.createCatalogEntity(projectSlug, {
        slug: slug.trim(),
        name: name.trim(),
        kind,
        ownerTeam: owner.trim(),
        tier,
        docsMarkdown: docs,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['portalCatalog', projectSlug] })
      qc.invalidateQueries({ queryKey: ['portalAnalytics', projectSlug] })
      entModal.close()
      setSlug('')
      setName('')
      notifications.show({ color: 'teal', message: 'Catalog entity registered' })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const evalScorecard = useMutation({
    mutationFn: (entityId: number) => api.evaluateScorecard(projectSlug, entityId),
    onSuccess: (res) => {
      setLastScorecard(res)
      qc.invalidateQueries({ queryKey: ['portalAnalytics', projectSlug] })
      notifications.show({
        color: res.standardsPassed ? 'teal' : 'orange',
        message: `Scorecard: ${res.scorePct}% (${res.level})`,
      })
    },
  })

  // Golden Path Modal
  const [tplOpened, tplModal] = useDisclosure(false)
  const [tSlug, setTSlug] = useState('')
  const [tName, setTName] = useState('')
  const [tCat, setTCat] = useState('service')

  const createTpl = useMutation({
    mutationFn: () =>
      api.createPortalTemplate(projectSlug, {
        slug: tSlug.trim(),
        name: tName.trim(),
        category: tCat,
        isGoldenPath: true,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['portalTemplates', projectSlug] })
      qc.invalidateQueries({ queryKey: ['portalAnalytics', projectSlug] })
      tplModal.close()
      setTSlug('')
      setTName('')
    },
  })

  const execTpl = useMutation({
    mutationFn: (id: number) =>
      api.executePortalTemplate(projectSlug, id, {
        serviceName: `svc-${Date.now() % 10000}`,
        ownerTeam: 'platform-eng',
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['portalCatalog', projectSlug] })
      qc.invalidateQueries({ queryKey: ['portalWorkflows', projectSlug] })
      qc.invalidateQueries({ queryKey: ['portalAnalytics', projectSlug] })
      notifications.show({ color: 'teal', message: 'Golden path scaffolded & registered' })
    },
  })

  const toggleOnb = useMutation({
    mutationFn: ({ id, completed }: { id: number; completed: boolean }) =>
      api.toggleOnboardingTask(projectSlug, id, completed),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['portalOnboarding', projectSlug] })
      qc.invalidateQueries({ queryKey: ['portalAnalytics', projectSlug] })
    },
  })

  const [newTask, setNewTask] = useState('')
  const addOnb = useMutation({
    mutationFn: () => api.createOnboardingTask(projectSlug, newTask.trim(), 'setup'),
    onSuccess: () => {
      setNewTask('')
      qc.invalidateQueries({ queryKey: ['portalOnboarding', projectSlug] })
      qc.invalidateQueries({ queryKey: ['portalAnalytics', projectSlug] })
    },
  })

  const a = analytics.data

  return (
    <Stack gap="md">
      <Group justify="space-between">
        <div>
          <Title order={4}>Internal Developer Portal</Title>
          <Text size="sm" c="dimmed">
            Software &amp; service catalog, ownership, dependency mapping, Golden Path self-service templates, scorecards &amp; onboarding.
          </Text>
        </div>
        {canWrite && (
          <Group gap="xs">
            <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={tplModal.open}>
              Golden Path Template
            </Button>
            <Button size="xs" leftSection={<IconPlus size={14} />} onClick={entModal.open}>
              Register Service
            </Button>
          </Group>
        )}
      </Group>

      {a && (
        <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="sm">
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Catalog Entities (Tier-1)</Text>
            <Text fw={700} size="lg">{a.totalEntities} ({a.tier1Entities})</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Golden Paths / Workflows</Text>
            <Text fw={700} size="lg">{a.goldenPathTemplates} / {a.selfServiceRuns}</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Avg Scorecard</Text>
            <Text fw={700} size="lg">{a.avgScorecardPct}%</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Standards Compliance</Text>
            <Text fw={700} size="lg">{a.standardsCompliancePct}%</Text>
          </Card>
          <Card withBorder p="sm">
            <Text size="xs" c="dimmed">Onboarding</Text>
            <Text fw={700} size="lg">{a.onboardingCompleted}/{a.onboardingTotal}</Text>
          </Card>
        </SimpleGrid>
      )}

      <Tabs value={subtab} onChange={setSubtab}>
        <Tabs.List>
          <Tabs.Tab value="catalog" leftSection={<IconBook2 size={14} />}>
            Software Catalog ({catalog.data?.length ?? 0})
          </Tabs.Tab>
          <Tabs.Tab value="templates">Golden Paths &amp; Self-Service ({templates.data?.length ?? 0})</Tabs.Tab>
          <Tabs.Tab value="onboarding">Onboarding ({onboarding.data?.length ?? 0})</Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="catalog" pt="md">
          <Stack gap="sm">
            <TextInput placeholder="Discover services by name, slug or tag..." value={search} onChange={(e) => setSearch(e.currentTarget.value)} maw={360} />
            <Table withTableBorder highlightOnHover>
              <Table.Thead>
                <Table.Tr><Table.Th>Service</Table.Th><Table.Th>Kind / Tier</Table.Th><Table.Th>Owner Team</Table.Th><Table.Th>Lifecycle</Table.Th><Table.Th>Actions</Table.Th></Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {(catalog.data ?? []).map((e) => (
                  <Table.Tr key={e.id}>
                    <Table.Td>
                      <Text fw={600}>{e.name}</Text>
                      <Code>{e.slug}</Code>
                    </Table.Td>
                    <Table.Td>
                      <Badge size="xs" mr={4}>{e.kind}</Badge>
                      <Badge size="xs" variant="outline">{e.tier}</Badge>
                    </Table.Td>
                    <Table.Td>{e.ownerTeam || 'unassigned'}</Table.Td>
                    <Table.Td>{e.lifecycle}</Table.Td>
                    <Table.Td>
                      {canWrite && (
                        <Button size="xs" variant="light" leftSection={<IconShieldCheck size={14} />} onClick={() => evalScorecard.mutate(e.id)}>
                          Scorecard
                        </Button>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
            {lastScorecard && (
              <Alert color={lastScorecard.standardsPassed ? 'teal' : 'orange'} title={`Scorecard: ${lastScorecard.scorePct}% (${lastScorecard.level})`}>
                <Stack gap={4}>
                  {lastScorecard.results.map((r) => (
                    <Text size="xs" key={r.rule}>
                      {r.passed ? '✓' : '✗'} {r.rule} ({r.category}, weight {r.weight})
                    </Text>
                  ))}
                </Stack>
              </Alert>
            )}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="templates" pt="md">
          <Stack gap="md">
            <SimpleGrid cols={{ base: 1, md: 2 }} spacing="sm">
              {(templates.data ?? []).map((t) => (
                <Card key={t.id} withBorder p="sm">
                  <Group justify="space-between">
                    <div>
                      <Group gap="xs">
                        <Text fw={600}>{t.name}</Text>
                        {t.isGoldenPath && <Badge color="yellow" size="xs">Golden Path</Badge>}
                      </Group>
                      <Text size="xs" c="dimmed">{t.category} · {t.description}</Text>
                    </div>
                    {canWrite && (
                      <Button size="xs" variant="light" leftSection={<IconPlayerPlay size={14} />} onClick={() => execTpl.mutate(t.id)}>
                        Scaffold
                      </Button>
                    )}
                  </Group>
                </Card>
              ))}
            </SimpleGrid>
            {(workflows.data ?? []).length > 0 && (
              <Table withTableBorder>
                <Table.Thead><Table.Tr><Table.Th>Workflow</Table.Th><Table.Th>Kind</Table.Th><Table.Th>Status</Table.Th><Table.Th>Duration</Table.Th></Table.Tr></Table.Thead>
                <Table.Tbody>
                  {(workflows.data ?? []).map((w) => (
                    <Table.Tr key={w.id}>
                      <Table.Td>#{w.id}</Table.Td>
                      <Table.Td>{w.kind}</Table.Td>
                      <Table.Td><Badge color="teal">{w.status}</Badge></Table.Td>
                      <Table.Td>{w.durationMs} ms</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </Stack>
        </Tabs.Panel>

        <Tabs.Panel value="onboarding" pt="md">
          <Stack gap="sm">
            {canWrite && (
              <Group gap="xs">
                <TextInput placeholder="Add onboarding step..." value={newTask} onChange={(e) => setNewTask(e.currentTarget.value)} w={300} />
                <Button size="xs" onClick={() => newTask.trim() && addOnb.mutate()}>Add</Button>
              </Group>
            )}
            {(onboarding.data ?? []).map((t) => (
              <Card key={t.id} withBorder p="xs">
                <Checkbox
                  label={t.title}
                  checked={t.completed}
                  onChange={(e) => toggleOnb.mutate({ id: t.id, completed: e.currentTarget.checked })}
                />
              </Card>
            ))}
          </Stack>
        </Tabs.Panel>
      </Tabs>

      <Modal opened={entOpened} onClose={entModal.close} title="Register Software Catalog Entity">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createEntity.mutate() }}>
          <Stack gap="sm">
            <TextInput label="Slug" value={slug} onChange={(e) => setSlug(e.currentTarget.value)} required />
            <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
            <Select label="Kind" data={['service', 'api', 'website', 'library', 'database', 'queue']} value={kind} onChange={(v) => v && setKind(v)} />
            <TextInput label="Owner Team" value={owner} onChange={(e) => setOwner(e.currentTarget.value)} />
            <Select label="Tier" data={['tier-1', 'tier-2', 'tier-3']} value={tier} onChange={(v) => v && setTier(v)} />
            <Textarea label="TechDocs Markdown" minRows={3} value={docs} onChange={(e) => setDocs(e.currentTarget.value)} />
            <Button type="submit" loading={createEntity.isPending}>Register</Button>
          </Stack>
        </form>
      </Modal>

      <Modal opened={tplOpened} onClose={tplModal.close} title="New Golden Path Template">
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); createTpl.mutate() }}>
          <Stack gap="sm">
            <TextInput label="Slug" value={tSlug} onChange={(e) => setTSlug(e.currentTarget.value)} required />
            <TextInput label="Name" value={tName} onChange={(e) => setTName(e.currentTarget.value)} required />
            <Select label="Category" data={['service', 'infrastructure', 'deployment']} value={tCat} onChange={(v) => v && setTCat(v)} />
            <Button type="submit" loading={createTpl.isPending}>Create Template</Button>
          </Stack>
        </form>
      </Modal>
    </Stack>
  )
}
