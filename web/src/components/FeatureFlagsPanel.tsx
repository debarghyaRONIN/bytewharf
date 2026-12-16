import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  NumberInput,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconCheck,
  IconFlag,
  IconFlask,
  IconHistory,
  IconKey,
  IconPlus,
  IconTrash,
  IconTrendingUp,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import {
  api,
  type Experiment,
  type FeatureFlag,
  type FlagChangeRequest,
  type FlagSdkKey,
  type FlagSegment,
} from '../api'
import { PageState } from './PageState'

type Section = 'flags' | 'segments' | 'experiments' | 'approvals' | 'sdks'

export function FeatureFlagsPanel({
  projectSlug,
  canPush,
  canApprove,
}: {
  projectSlug: string
  canPush: boolean
  canApprove: boolean
}) {
  const [section, setSection] = useState<Section>('flags')
  return (
    <Stack gap="md">
      <SegmentedControl
        size="xs"
        value={section}
        onChange={(v) => setSection(v as Section)}
        data={[
          { label: 'Flags & Rollouts', value: 'flags' },
          { label: 'User Segments', value: 'segments' },
          { label: 'A/B Experiments', value: 'experiments' },
          { label: 'Change Approvals', value: 'approvals' },
          { label: 'SDKs & Keys', value: 'sdks' },
        ]}
      />
      {section === 'flags' && <FlagsSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'segments' && <SegmentsSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'experiments' && <ExperimentsSection projectSlug={projectSlug} canPush={canPush} />}
      {section === 'approvals' && <ApprovalsSection projectSlug={projectSlug} canApprove={canApprove} />}
      {section === 'sdks' && <SdkSection projectSlug={projectSlug} canPush={canPush} />}
    </Stack>
  )
}

function FlagsSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const flags = useQuery({ queryKey: ['flags', projectSlug], queryFn: () => api.featureFlags(projectSlug) })
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const detail = useQuery({
    queryKey: ['flag-detail', projectSlug, selectedId],
    queryFn: () => api.featureFlagDetail(projectSlug, selectedId!),
    enabled: selectedId !== null,
  })
  const analytics = useQuery({
    queryKey: ['flag-analytics', projectSlug, selectedId],
    queryFn: () => api.flagAnalytics(projectSlug, selectedId!),
    enabled: selectedId !== null,
  })

  const [key, setKey] = useState('')
  const [name, setName] = useState('')
  const [env, setEnv] = useState('production')
  const [rolloutPct, setRolloutPct] = useState(50)
  const [evalUser, setEvalUser] = useState('user-42')
  const [evalRes, setEvalRes] = useState<string | null>(null)

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['flags', projectSlug] })
    if (selectedId !== null) {
      qc.invalidateQueries({ queryKey: ['flag-detail', projectSlug, selectedId] })
      qc.invalidateQueries({ queryKey: ['flag-analytics', projectSlug, selectedId] })
    }
  }

  const create = useMutation({
    mutationFn: () => api.createFeatureFlag(projectSlug, { key, name, kind: 'boolean', defaultVariation: 'off' }),
    onSuccess: (f) => {
      setKey('')
      setName('')
      setSelectedId(f.id)
      refresh()
    },
  })

  const saveEnv = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.updateFlagEnv(projectSlug, id, env, {
        enabled,
        fallthrough: {
          rollout: [
            { variation: 'on', weight: rolloutPct },
            { variation: 'off', weight: 100 - rolloutPct },
          ],
        },
        progressive: { steps: [10, 25, 50, 100], stepIndex: 0, targetVariation: 'on' },
      }),
    onSuccess: refresh,
  })

  const advance = useMutation({
    mutationFn: (id: number) => api.advanceFlagRollout(projectSlug, id, env),
    onSuccess: refresh,
  })

  const rollback = useMutation({
    mutationFn: ({ id, ver }: { id: number; ver: number }) => api.rollbackFlagEnv(projectSlug, id, env, ver),
    onSuccess: refresh,
  })

  const cleanup = useMutation({
    mutationFn: () => api.cleanupStaleFlags(projectSlug, true),
    onSuccess: (r) => {
      refresh()
      notifications.show({ color: 'teal', message: `Archived ${r.affected} stale/paused flag(s)` })
    },
  })

  const evalMut = useMutation({
    mutationFn: (flagKey: string) => api.evaluateFlags(projectSlug, { flagKey, environment: env, userKey: evalUser }),
    onSuccess: (r) => {
      const first = r.results[0]
      setEvalRes(first ? `${first.variation} (value=${JSON.stringify(first.value)}, reason=${first.reason}, bucket=${first.bucket})` : 'none')
      refresh()
    },
  })

  return (
    <Stack gap="sm">
      <Group justify="space-between">
        <div>
          <Title order={4}>Feature Flags</Title>
          <Text size="sm" c="dimmed">
            Environment targeting, percentage &amp; progressive rollouts, snapshot rollback, and stale cleanup.
          </Text>
        </div>
        {canPush && (
          <Button size="xs" variant="subtle" color="orange" leftSection={<IconTrash size={14} />} onClick={() => cleanup.mutate()}>
            Cleanup Stale Flags
          </Button>
        )}
      </Group>

      {canPush && (
        <Card withBorder>
          <Group grow align="flex-end">
            <TextInput label="Flag Key" placeholder="new-checkout-flow" value={key} onChange={(e) => setKey(e.currentTarget.value.toLowerCase())} />
            <TextInput label="Name" placeholder="New Checkout Flow" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <Button leftSection={<IconPlus size={14} />} loading={create.isPending} onClick={() => create.mutate()}>
              Create Flag
            </Button>
          </Group>
        </Card>
      )}

      <PageState query={flags}>
        {(list) => (
          <SimpleGrid cols={{ base: 1, md: 2 }}>
            {list.map((f: FeatureFlag) => (
              <Card key={f.id} withBorder>
                <Group justify="space-between">
                  <Group gap="xs">
                    <Button variant="subtle" size="xs" px={4} leftSection={<IconFlag size={14} />} onClick={() => setSelectedId(f.id)}>
                      {f.name}
                    </Button>
                    <Code>{f.key}</Code>
                  </Group>
                  <Badge size="xs" color={f.lifecycleStatus === 'active' ? 'teal' : 'gray'}>
                    {f.lifecycleStatus}
                  </Badge>
                </Group>
                <Text size="xs" c="dimmed" mt={4}>
                  {f.evaluationsCount} evaluations recorded
                </Text>
              </Card>
            ))}
          </SimpleGrid>
        )}
      </PageState>

      {selectedId !== null && detail.data && (
        <Card withBorder>
          <Group justify="space-between" mb="sm">
            <Title order={5}>
              {detail.data.flag.name} (<Code>{detail.data.flag.key}</Code>)
            </Title>
            <Button size="xs" variant="subtle" onClick={() => setSelectedId(null)}>
              Close
            </Button>
          </Group>
          <Group grow align="flex-end" mb="sm">
            <Select label="Environment" value={env} data={['development', 'staging', 'production']} onChange={(v) => v && setEnv(v)} />
            <NumberInput label="Rollout % (on)" min={0} max={100} value={rolloutPct} onChange={(v) => setRolloutPct(Number(v) || 0)} />
            {canPush && (
              <Group gap="xs">
                <Button size="xs" onClick={() => saveEnv.mutate({ id: detail.data!.flag.id, enabled: true })}>
                  Save &amp; Enable
                </Button>
                <Button size="xs" variant="light" leftSection={<IconTrendingUp size={12} />} onClick={() => advance.mutate(detail.data!.flag.id)}>
                  Advance Progressive
                </Button>
              </Group>
            )}
          </Group>
          <Group align="flex-end" mb="sm">
            <TextInput size="xs" label="Test Evaluation userKey" value={evalUser} onChange={(e) => setEvalUser(e.currentTarget.value)} />
            <Button size="xs" variant="outline" onClick={() => evalMut.mutate(detail.data!.flag.key)}>
              Evaluate
            </Button>
            {evalRes && <Code>{evalRes}</Code>}
          </Group>
          {analytics.data && (
            <Text size="xs" c="dimmed" mb="xs">
              Analytics breakdown: <Code>{JSON.stringify(analytics.data.breakdown)}</Code>
            </Text>
          )}
          {detail.data.snapshots.filter((s) => s.environment === env).length > 0 && (
            <Group gap="xs" wrap="wrap">
              {detail.data.snapshots
                .filter((s) => s.environment === env)
                .map((s) => (
                  <Button
                    key={s.id}
                    size="compact-xs"
                    variant="subtle"
                    leftSection={<IconHistory size={12} />}
                    onClick={() => rollback.mutate({ id: detail.data!.flag.id, ver: s.version })}
                  >
                    Rollback v{s.version} ({s.note})
                  </Button>
                ))}
            </Group>
          )}
        </Card>
      )}
    </Stack>
  )
}

function SegmentsSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const segs = useQuery({ queryKey: ['flag-segments', projectSlug], queryFn: () => api.flagSegments(projectSlug) })
  const [key, setKey] = useState('')
  const [name, setName] = useState('')
  const [attr, setAttr] = useState('plan')
  const [val, setVal] = useState('enterprise')

  const create = useMutation({
    mutationFn: () =>
      api.createFlagSegment(projectSlug, {
        key,
        name,
        rules: [{ attribute: attr, op: 'eq', values: [val] }],
        included: [],
        excluded: [],
      }),
    onSuccess: () => {
      setKey('')
      setName('')
      qc.invalidateQueries({ queryKey: ['flag-segments', projectSlug] })
    },
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Card withBorder>
          <Group grow align="flex-end">
            <TextInput label="Segment Key" placeholder="enterprise-beta" value={key} onChange={(e) => setKey(e.currentTarget.value)} />
            <TextInput label="Name" placeholder="Enterprise Beta" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <TextInput label="Attribute" value={attr} onChange={(e) => setAttr(e.currentTarget.value)} />
            <TextInput label="Equals Value" value={val} onChange={(e) => setVal(e.currentTarget.value)} />
            <Button onClick={() => create.mutate()}>Create Segment</Button>
          </Group>
        </Card>
      )}
      <PageState query={segs}>
        {(list) => (
          <Stack gap="xs">
            {list.map((s: FlagSegment) => (
              <Card key={s.id} withBorder>
                <Group justify="space-between">
                  <div>
                    <Text fw={600}>{s.name}</Text>
                    <Code>{s.key}</Code>
                  </div>
                  <Text size="xs" c="dimmed">
                    {s.rules.length} rule(s)
                  </Text>
                </Group>
              </Card>
            ))}
          </Stack>
        )}
      </PageState>
    </Stack>
  )
}

function ExperimentsSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const exps = useQuery({ queryKey: ['experiments', projectSlug], queryFn: () => api.experiments(projectSlug) })
  const flags = useQuery({ queryKey: ['flags', projectSlug], queryFn: () => api.featureFlags(projectSlug) })
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const detail = useQuery({
    queryKey: ['experiment-detail', projectSlug, selectedId],
    queryFn: () => api.experimentDetail(projectSlug, selectedId!),
    enabled: selectedId !== null,
  })
  const [flagId, setFlagId] = useState<string | null>(null)
  const [key, setKey] = useState('')
  const [name, setName] = useState('')
  const [hypothesis, setHypothesis] = useState('New checkout improves conversion by >= 10%')

  const create = useMutation({
    mutationFn: () =>
      api.createExperiment(projectSlug, {
        flagId: Number(flagId),
        environment: 'production',
        key,
        name,
        hypothesis,
        primaryMetric: 'checkout_success',
      }),
    onSuccess: (ex) => {
      setKey('')
      setName('')
      setSelectedId(ex.id)
      qc.invalidateQueries({ queryKey: ['experiments', projectSlug] })
    },
  })

  const finish = useMutation({
    mutationFn: ({ id, winner }: { id: number; winner: string }) => api.completeExperiment(projectSlug, id, winner),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['experiments', projectSlug] })
      if (selectedId) qc.invalidateQueries({ queryKey: ['experiment-detail', projectSlug, selectedId] })
    },
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Card withBorder>
          <Group grow align="flex-end">
            <Select label="Feature Flag" value={flagId} data={(flags.data ?? []).map((f) => ({ value: String(f.id), label: f.key }))} onChange={setFlagId} />
            <TextInput label="Experiment Key" placeholder="checkout-v2-ab" value={key} onChange={(e) => setKey(e.currentTarget.value)} />
            <TextInput label="Name" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <TextInput label="Hypothesis" value={hypothesis} onChange={(e) => setHypothesis(e.currentTarget.value)} />
            <Button leftSection={<IconFlask size={14} />} onClick={() => create.mutate()}>
              Start Experiment
            </Button>
          </Group>
        </Card>
      )}
      <PageState query={exps}>
        {(list) => (
          <Stack gap="xs">
            {list.map((e: Experiment) => (
              <Card key={e.id} withBorder>
                <Group justify="space-between">
                  <div>
                    <Button variant="subtle" size="xs" px={0} onClick={() => setSelectedId(e.id)}>
                      {e.name} (<Code>{e.key}</Code>)
                    </Button>
                    <Text size="xs" c="dimmed">
                      {e.hypothesis} · metric: {e.primaryMetric}
                    </Text>
                  </div>
                  <Badge size="sm" color={e.status === 'completed' ? 'teal' : 'blue'}>
                    {e.status} {e.winnerVariation ? `(${e.winnerVariation})` : ''}
                  </Badge>
                </Group>
              </Card>
            ))}
          </Stack>
        )}
      </PageState>

      {selectedId !== null && detail.data && (
        <Card withBorder>
          <Title order={5} mb="xs">
            Statistical Comparison: {detail.data.experiment.name}
          </Title>
          <SimpleGrid cols={2}>
            <Card withBorder p="sm">
              <Text fw={600}>Control ({detail.data.comparison.control.variation})</Text>
              <Text size="sm">
                {detail.data.comparison.control.conversions} / {detail.data.comparison.control.exposures} (
                {detail.data.comparison.control.conversionRatePct}%)
              </Text>
            </Card>
            <Card withBorder p="sm">
              <Text fw={600}>Treatment ({detail.data.comparison.treatment.variation})</Text>
              <Text size="sm">
                {detail.data.comparison.treatment.conversions} / {detail.data.comparison.treatment.exposures} (
                {detail.data.comparison.treatment.conversionRatePct}%)
              </Text>
            </Card>
          </SimpleGrid>
          <Group mt="sm" justify="space-between">
            <Text size="sm">
              Uplift: <b>{detail.data.comparison.relativeUpliftPct}%</b> · z={detail.data.comparison.zScore} · p=
              {detail.data.comparison.pValue} · Significant:{' '}
              <Badge size="xs" color={detail.data.comparison.statisticallySignificant ? 'teal' : 'gray'}>
                {detail.data.comparison.statisticallySignificant ? 'YES' : 'NO'}
              </Badge>
            </Text>
            {canPush && detail.data.experiment.status !== 'completed' && (
              <Button
                size="xs"
                color="teal"
                onClick={() =>
                  finish.mutate({
                    id: detail.data!.experiment.id,
                    winner: detail.data!.comparison.recommendedWinner ?? detail.data!.comparison.treatment.variation,
                  })
                }
              >
                Ship Winner
              </Button>
            )}
          </Group>
        </Card>
      )}
    </Stack>
  )
}

function ApprovalsSection({ projectSlug, canApprove }: { projectSlug: string; canApprove: boolean }) {
  const qc = useQueryClient()
  const crs = useQuery({ queryKey: ['flag-crs', projectSlug], queryFn: () => api.flagChangeRequests(projectSlug) })
  const approve = useMutation({
    mutationFn: (id: number) => api.approveFlagChangeRequest(projectSlug, id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['flag-crs', projectSlug] }),
  })
  return (
    <PageState query={crs}>
      {(list) => (
        <Stack gap="xs">
          {list.map((c: FlagChangeRequest) => (
            <Card key={c.id} withBorder>
              <Group justify="space-between">
                <div>
                  <Text fw={600}>{c.title}</Text>
                  <Badge size="xs">{c.status}</Badge>
                </div>
                {canApprove && c.status === 'pending_approval' && (
                  <ActionIcon color="teal" onClick={() => approve.mutate(c.id)}>
                    <IconCheck size={16} />
                  </ActionIcon>
                )}
              </Group>
            </Card>
          ))}
        </Stack>
      )}
    </PageState>
  )
}

function SdkSection({ projectSlug, canPush }: { projectSlug: string; canPush: boolean }) {
  const qc = useQueryClient()
  const keys = useQuery({ queryKey: ['flag-sdk-keys', projectSlug], queryFn: () => api.flagSdkKeys(projectSlug) })
  const [env, setEnv] = useState('production')
  const [name, setName] = useState('backend-api')
  const [createdSecret, setCreatedSecret] = useState<string | null>(null)

  const create = useMutation({
    mutationFn: () => api.createFlagSdkKey(projectSlug, env, name),
    onSuccess: (r) => {
      setCreatedSecret(r.secret)
      qc.invalidateQueries({ queryKey: ['flag-sdk-keys', projectSlug] })
    },
  })

  return (
    <Stack gap="sm">
      {canPush && (
        <Card withBorder>
          <Group grow align="flex-end">
            <Select label="Environment" value={env} data={['development', 'staging', 'production']} onChange={(v) => v && setEnv(v)} />
            <TextInput label="Key Name" value={name} onChange={(e) => setName(e.currentTarget.value)} />
            <Button leftSection={<IconKey size={14} />} onClick={() => create.mutate()}>
              Create SDK Key
            </Button>
          </Group>
          {createdSecret && (
            <Alert mt="sm" color="teal" title="Copy SDK Key Now">
              <Code>{createdSecret}</Code>
            </Alert>
          )}
        </Card>
      )}
      <Card withBorder>
        <Title order={6} mb="xs">
          SDK Quickstart (REST / Node / Python / Go)
        </Title>
        <Code block>
          {`curl -X POST ${window.location.origin}/sdk/flags/evaluate \\
  -H "X-SDK-Key: bwsdk_..." \\
  -H "Content-Type: application/json" \\
  -d '{"flagKey":"new-checkout-flow","userKey":"user-42","attributes":{"plan":"enterprise"}}'`}
        </Code>
      </Card>
      <PageState query={keys}>
        {(list) => (
          <Table>
            <Table.Tbody>
              {list.map((k: FlagSdkKey) => (
                <Table.Tr key={k.id}>
                  <Table.Td>{k.name}</Table.Td>
                  <Table.Td>
                    <Badge size="xs">{k.environment}</Badge>
                  </Table.Td>
                  <Table.Td>
                    <Code>{k.keyPrefix}...</Code>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
    </Stack>
  )
}

export function unusedSwitchImportGuard() {
  return Switch
}
