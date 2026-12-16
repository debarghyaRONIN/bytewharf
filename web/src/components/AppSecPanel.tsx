import {
  Alert,
  Badge,
  Button,
  Card,
  Group,
  Select,
  SimpleGrid,
  Stack,
  Table,
  Text,
  Textarea,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconShieldCheck } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api } from '../api'

export function AppSecPanel({
  projectSlug,
  canWrite,
}: {
  projectSlug: string
  canWrite: boolean
}) {
  const qc = useQueryClient()
  const posture = useQuery({ queryKey: ['appsecPosture', projectSlug], queryFn: () => api.appsecPosture(projectSlug) })
  const dast = useQuery({ queryKey: ['dastScans', projectSlug], queryFn: () => api.dastScans(projectSlug) })
  const endpoints = useQuery({ queryKey: ['apiPosture', projectSlug], queryFn: () => api.apiPostureEndpoints(projectSlug) })
  const threats = useQuery({ queryKey: ['runtimeThreats', projectSlug], queryFn: () => api.runtimeThreats(projectSlug) })

  const [targetUrl, setTargetUrl] = useState('')
  const [inspectKind, setInspectKind] = useState<'rasp' | 'ai_prompt'>('ai_prompt')
  const [payload, setPayload] = useState('')
  const [lastInspect, setLastInspect] = useState<string | null>(null)

  const runDast = useMutation({
    mutationFn: () => api.runDastScan(projectSlug, targetUrl.trim()),
    onSuccess: (s) => {
      qc.invalidateQueries({ queryKey: ['dastScans', projectSlug] })
      qc.invalidateQueries({ queryKey: ['appsecPosture', projectSlug] })
      notifications.show({ color: s.findingsCount > 0 ? 'orange' : 'teal', message: `DAST finished: ${s.findingsCount} finding(s)` })
    },
    onError: (e) => notifications.show({ color: 'red', message: (e as Error).message }),
  })

  const runInspect = useMutation({
    mutationFn: () => api.inspectRuntimePayload(projectSlug, inspectKind, payload),
    onSuccess: (r) => {
      setLastInspect(`${r.action.toUpperCase()} (${r.threatType}) -> ${r.sanitizedText}`)
      qc.invalidateQueries({ queryKey: ['runtimeThreats', projectSlug] })
      qc.invalidateQueries({ queryKey: ['appsecPosture', projectSlug] })
    },
  })

  const p = posture.data

  return (
    <Stack gap="md">
      <div>
        <Title order={4}>Application &amp; AI Security</Title>
        <Text size="sm" c="dimmed">
          DAST web/API scanning, API security posture, RASP runtime threat detection, prompt-injection defense &amp; AI firewall.
        </Text>
      </div>

      {p && (
        <SimpleGrid cols={{ base: 2, sm: 4 }} spacing="sm">
          <Card withBorder p="sm"><Text size="xs" c="dimmed">API Posture Score</Text><Text fw={700} size="lg">{p.avgApiPostureScore}/100</Text></Card>
          <Card withBorder p="sm"><Text size="xs" c="dimmed">AI Posture Score</Text><Text fw={700} size="lg">{p.aiPostureScore}/100</Text></Card>
          <Card withBorder p="sm"><Text size="xs" c="dimmed">Threats Blocked</Text><Text fw={700} size="lg" c="red">{p.blockedThreats}</Text></Card>
          <Card withBorder p="sm"><Text size="xs" c="dimmed">DAST Scans</Text><Text fw={700} size="lg">{p.dastScans}</Text></Card>
        </SimpleGrid>
      )}

      {canWrite && (
        <SimpleGrid cols={{ base: 1, md: 2 }} spacing="md">
          <Card withBorder p="sm">
            <Text fw={600} mb="xs">Run DAST Probe</Text>
            <Group gap="xs">
              <TextInput placeholder="https://staging.example.com" value={targetUrl} onChange={(e) => setTargetUrl(e.currentTarget.value)} style={{ flex: 1 }} />
              <Button size="xs" leftSection={<IconShieldCheck size={14} />} onClick={() => runDast.mutate()} loading={runDast.isPending}>
                Scan
              </Button>
            </Group>
          </Card>

          <Card withBorder p="sm">
            <Text fw={600} mb="xs">RASP / AI Firewall Inspector</Text>
            <Stack gap="xs">
              <Select size="xs" data={[{ value: 'ai_prompt', label: 'AI Prompt Firewall' }, { value: 'rasp', label: 'HTTP/RASP Payload' }]} value={inspectKind} onChange={(v) => v && setInspectKind(v as 'rasp' | 'ai_prompt')} />
              <Textarea size="xs" placeholder="Test payload or LLM prompt..." value={payload} onChange={(e) => setPayload(e.currentTarget.value)} />
              <Button size="xs" onClick={() => runInspect.mutate()} loading={runInspect.isPending}>Inspect</Button>
              {lastInspect && <Alert color="blue" p="xs">{lastInspect}</Alert>}
            </Stack>
          </Card>
        </SimpleGrid>
      )}

      {(dast.data ?? []).length > 0 && (
        <Table withTableBorder>
          <Table.Thead><Table.Tr><Table.Th>Target</Table.Th><Table.Th>Findings</Table.Th><Table.Th>Crit / High</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {(dast.data ?? []).map((s) => (
              <Table.Tr key={s.id}><Table.Td>{s.targetUrl}</Table.Td><Table.Td>{s.findingsCount}</Table.Td><Table.Td>{s.criticalCount} / {s.highCount}</Table.Td></Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}

      {(endpoints.data ?? []).length > 0 && (
        <Table withTableBorder>
          <Table.Thead><Table.Tr><Table.Th>API Endpoint</Table.Th><Table.Th>Score</Table.Th><Table.Th>Risk</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {(endpoints.data ?? []).map((ep) => (
              <Table.Tr key={ep.id}><Table.Td>{ep.method} {ep.pathPattern}</Table.Td><Table.Td>{ep.postureScore}</Table.Td><Table.Td><Badge color={ep.riskLevel === 'low' ? 'teal' : 'red'}>{ep.riskLevel}</Badge></Table.Td></Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}

      {(threats.data ?? []).length > 0 && (
        <Table withTableBorder>
          <Table.Thead><Table.Tr><Table.Th>Sensor</Table.Th><Table.Th>Threat</Table.Th><Table.Th>Action</Table.Th><Table.Th>Rule</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {(threats.data ?? []).map((t) => (
              <Table.Tr key={t.id}><Table.Td>{t.sensorKind}</Table.Td><Table.Td><Badge color="red">{t.threatType}</Badge></Table.Td><Table.Td>{t.action}</Table.Td><Table.Td>{t.ruleMatched}</Table.Td></Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
      )}
    </Stack>
  )
}
