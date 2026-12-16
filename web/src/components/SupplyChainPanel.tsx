import {
  ActionIcon,
  Alert,
  Anchor,
  Badge,
  Button,
  Card,
  Code,
  CopyButton,
  FileButton,
  Group,
  Modal,
  SegmentedControl,
  Select,
  SimpleGrid,
  Stack,
  Switch,
  Table,
  Text,
  Textarea,
  TextInput,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import {
  IconCheck,
  IconDownload,
  IconEye,
  IconKey,
  IconRefresh,
  IconShieldCheck,
  IconTrash,
  IconX,
} from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import {
  api,
  type FindingCounts,
  type SbomCreated,
  type Severity,
  type VerifyPolicy,
  type VerifyResult,
  type VulnerabilityFinding,
} from '../api'
import { timeAgo } from '../pages/RepoPage'
import { PageState } from './PageState'

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: 'red',
  high: 'orange',
  medium: 'yellow',
  low: 'blue',
  unknown: 'gray',
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge color={SEVERITY_COLORS[severity] ?? 'gray'} variant="light" style={{ flexShrink: 0 }}>
      {severity}
    </Badge>
  )
}

function Counts({ counts }: { counts: FindingCounts }) {
  const levels: Severity[] = ['critical', 'high', 'medium', 'low', 'unknown']
  const shown = levels.filter((l) => counts[l] > 0)
  if (shown.length === 0) {
    return (
      <Badge color="teal" variant="light">
        none open
      </Badge>
    )
  }
  return (
    <Group gap={4} wrap="nowrap">
      {shown.map((l) => (
        <Tooltip key={l} label={l}>
          <Badge color={SEVERITY_COLORS[l]} variant="filled" size="sm">
            {counts[l]}
          </Badge>
        </Tooltip>
      ))}
    </Group>
  )
}

const short = (digest: string) => (digest ? `${digest.slice(0, 19)}…` : '')

type Section = 'sboms' | 'vulnerabilities' | 'attestations' | 'verify' | 'keys'

/** What a project builds from, what is wrong with it, and what is signed about it. */
export function SupplyChainPanel({
  projectSlug,
  canPush,
  canManage,
}: {
  projectSlug: string
  canPush: boolean
  canManage: boolean
}) {
  const [section, setSection] = useState<Section>('sboms')
  return (
    <Stack>
      <SegmentedControl
        value={section}
        onChange={(v) => setSection(v as Section)}
        data={[
          { label: 'Bills of materials', value: 'sboms' },
          { label: 'Vulnerabilities', value: 'vulnerabilities' },
          { label: 'Attestations', value: 'attestations' },
          { label: 'Verify', value: 'verify' },
          { label: 'Signing keys', value: 'keys' },
        ]}
      />
      {section === 'sboms' && <Sboms project={projectSlug} canPush={canPush} />}
      {section === 'vulnerabilities' && <Vulnerabilities project={projectSlug} canPush={canPush} />}
      {section === 'attestations' && <Attestations project={projectSlug} canPush={canPush} />}
      {section === 'verify' && <Verify project={projectSlug} />}
      {section === 'keys' && <Keys project={projectSlug} canManage={canManage} />}
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// SBOMs

function Sboms({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const sboms = useQuery({ queryKey: ['sboms', project], queryFn: () => api.sboms(project) })
  const repos = useQuery({ queryKey: ['repos', project], queryFn: () => api.repos(project) })
  const [repo, setRepo] = useState<string | null>(null)
  const [ref, setRef] = useState('')
  const [result, setResult] = useState<SbomCreated | null>(null)
  const [uploading, setUploading] = useState(false)
  const [open, setOpen] = useState<number | null>(null)
  const [search, setSearch] = useState('')
  const [term, setTerm] = useState('')
  const uses = useQuery({
    queryKey: ['components', project, term],
    queryFn: () => api.findComponents(project, term),
    enabled: term.length > 0,
  })

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['sboms', project] })
    qc.invalidateQueries({ queryKey: ['vulnerabilities', project] })
  }
  const generate = useMutation({
    mutationFn: () => api.generateSbom(project, { repo: repo ?? '', ref: ref || undefined }),
    onSuccess: (r) => {
      setResult(r)
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteSbom(project, id),
    onSuccess: refresh,
  })
  const rescan = useMutation({
    mutationFn: (id: number) => api.rescanSbom(project, id),
    onSuccess: refresh,
  })

  return (
    <Stack>
      <Text size="sm" c="dimmed">
        A bill of materials lists the third-party components something is built from. Generate one from the lockfiles in a
        repository, or upload a CycloneDX or SPDX document. Each is checked against the advisory database, now and whenever
        it changes. Pipelines can upload theirs with <Code>PUT /pkg/{project}/supply-chain/sbom</Code> and their registry
        password.
      </Text>
      {canPush && (
        <Card withBorder>
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault()
              generate.mutate()
            }}
          >
            <Group align="end">
              <Select
                label="Repository"
                placeholder="Pick one"
                data={(repos.data ?? []).map((r) => r.slug)}
                value={repo}
                onChange={setRepo}
                searchable
              />
              <TextInput
                label="Branch, tag or commit"
                placeholder="default branch"
                value={ref}
                onChange={(e) => setRef(e.currentTarget.value)}
              />
              <Button type="submit" disabled={!repo} loading={generate.isPending}>
                Generate from lockfiles
              </Button>
              <Button variant="default" onClick={() => setUploading(true)}>
                Upload SBOM
              </Button>
            </Group>
          </form>
          {generate.isError && (
            <Alert color="red" mt="sm">
              {generate.error.message}
            </Alert>
          )}
          {result && (
            <Alert color={result.files.length ? 'teal' : 'yellow'} mt="sm" withCloseButton onClose={() => setResult(null)}>
              <Text size="sm">
                {result.sbom.componentCount} components from {result.files.length} lockfiles
                {result.files.length > 0 && <> ({result.files.join(', ')})</>}; {result.findings} vulnerable.
              </Text>
              {result.warnings.map((w) => (
                <Text key={w} size="xs" c="dimmed">
                  {w}
                </Text>
              ))}
            </Alert>
          )}
        </Card>
      )}
      <PageState query={sboms} empty="No bills of materials yet.">
        {(list) => (
          <Table striped highlightOnHover>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Subject</Table.Th>
                <Table.Th>Version</Table.Th>
                <Table.Th>Source</Table.Th>
                <Table.Th>Components</Table.Th>
                <Table.Th>Open findings</Table.Th>
                <Table.Th>Created</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((s) => (
                <Table.Tr key={s.id}>
                  <Table.Td>
                    <Group gap="xs" wrap="nowrap">
                      <Badge variant="outline" size="sm">
                        {s.subjectKind}
                      </Badge>
                      <Text size="sm">{s.subjectName}</Text>
                    </Group>
                    {s.subjectDigest && (
                      <Text size="xs" c="dimmed" ff="monospace">
                        {short(s.subjectDigest)}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" ff={s.commitSha ? 'monospace' : undefined}>
                      {s.commitSha ? s.commitSha.slice(0, 10) : s.subjectVersion || '—'}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">
                      {s.source} · {s.format === 'spdx' ? 'SPDX' : 'CycloneDX'}
                    </Text>
                  </Table.Td>
                  <Table.Td>{s.componentCount}</Table.Td>
                  <Table.Td>
                    <Counts counts={s.openFindings} />
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{timeAgo(s.createdAt)}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Group gap={4} wrap="nowrap" justify="end">
                      <Tooltip label="Components">
                        <ActionIcon variant="subtle" aria-label="Show components" onClick={() => setOpen(s.id)}>
                          <IconEye size={16} />
                        </ActionIcon>
                      </Tooltip>
                      <Tooltip label="Download document">
                        <ActionIcon
                          variant="subtle"
                          aria-label="Download SBOM"
                          component="a"
                          href={api.sbomDocumentUrl(project, s.id)}
                        >
                          <IconDownload size={16} />
                        </ActionIcon>
                      </Tooltip>
                      {canPush && (
                        <>
                          <Tooltip label="Scan again">
                            <ActionIcon
                              variant="subtle"
                              aria-label="Scan again"
                              loading={rescan.isPending && rescan.variables === s.id}
                              onClick={() => rescan.mutate(s.id)}
                            >
                              <IconRefresh size={16} />
                            </ActionIcon>
                          </Tooltip>
                          <Tooltip label="Delete">
                            <ActionIcon
                              variant="subtle"
                              color="red"
                              aria-label="Delete SBOM"
                              onClick={() => {
                                if (window.confirm(`Delete the SBOM of ${s.subjectName}?`)) remove.mutate(s.id)
                              }}
                            >
                              <IconTrash size={16} />
                            </ActionIcon>
                          </Tooltip>
                        </>
                      )}
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
      <Card withBorder>
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            setTerm(search.trim())
          }}
        >
          <Group align="end">
            <TextInput
              label="Where is a dependency used?"
              placeholder="lodash, or pkg:npm/lodash@4.17.20"
              value={search}
              onChange={(e) => setSearch(e.currentTarget.value)}
              style={{ flex: 1 }}
            />
            <Button type="submit" variant="default" disabled={!search.trim()}>
              Search
            </Button>
          </Group>
        </form>
        {term && (
          <PageState query={uses} empty={`Nothing uses ${term}.`}>
            {(list) => (
              <Table mt="sm">
                <Table.Tbody>
                  {list.map((u) => (
                    <Table.Tr key={`${u.sbomId}-${u.purl}`}>
                      <Table.Td>
                        <Code>{u.purl || `${u.name}@${u.version}`}</Code>
                      </Table.Td>
                      <Table.Td>
                        <Anchor size="sm" onClick={() => setOpen(u.sbomId)}>
                          {u.subjectName} {u.subjectVersion && `(${u.subjectVersion.slice(0, 12)})`}
                        </Anchor>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </PageState>
        )}
      </Card>
      {uploading && <UploadSbom project={project} onClose={() => setUploading(false)} onDone={refresh} />}
      {open !== null && <SbomDetailModal project={project} id={open} onClose={() => setOpen(null)} />}
    </Stack>
  )
}

function UploadSbom({ project, onClose, onDone }: { project: string; onClose: () => void; onDone: () => void }) {
  const [kind, setKind] = useState<string>('image')
  const [name, setName] = useState('')
  const [version, setVersion] = useState('')
  const [digest, setDigest] = useState('')
  const [doc, setDoc] = useState('')
  const [error, setError] = useState('')
  const upload = useMutation({
    mutationFn: () => {
      let document: unknown
      try {
        document = JSON.parse(doc)
      } catch {
        throw new Error('The document is not valid JSON')
      }
      return api.uploadSbom(project, { subjectKind: kind, subjectName: name, subjectVersion: version, subjectDigest: digest, document })
    },
    onSuccess: (r) => {
      notifications.show({ color: 'teal', message: `Stored ${r.sbom.componentCount} components; ${r.findings} vulnerable` })
      onDone()
      onClose()
    },
    onError: (e: Error) => setError(e.message),
  })
  return (
    <Modal opened onClose={onClose} title="Upload a bill of materials" size="lg">
      <Stack>
        <Group grow>
          <Select
            label="Subject"
            data={['image', 'package', 'artifact', 'repo']}
            value={kind}
            onChange={(v) => setKind(v ?? 'image')}
            allowDeselect={false}
          />
          <TextInput label="Name" required value={name} onChange={(e) => setName(e.currentTarget.value)} />
          <TextInput label="Version" value={version} onChange={(e) => setVersion(e.currentTarget.value)} />
        </Group>
        <TextInput
          label="Digest"
          description="sha256:… of what it describes; the SBOM is then signed as an attestation about it"
          value={digest}
          onChange={(e) => setDigest(e.currentTarget.value)}
        />
        <Group>
          <FileButton
            accept="application/json,.json"
            onChange={(f) => {
              f?.text().then(setDoc)
            }}
          >
            {(props) => (
              <Button variant="default" size="xs" {...props}>
                Choose a file
              </Button>
            )}
          </FileButton>
          <Text size="xs" c="dimmed">
            CycloneDX or SPDX, as JSON
          </Text>
        </Group>
        <Textarea
          label="Document"
          autosize
          minRows={6}
          maxRows={14}
          value={doc}
          onChange={(e) => setDoc(e.currentTarget.value)}
          styles={{ input: { fontFamily: 'monospace', fontSize: 12 } }}
        />
        {error && <Alert color="red">{error}</Alert>}
        <Group justify="end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => upload.mutate()} loading={upload.isPending} disabled={!name.trim() || !doc.trim()}>
            Upload
          </Button>
        </Group>
      </Stack>
    </Modal>
  )
}

function SbomDetailModal({ project, id, onClose }: { project: string; id: number; onClose: () => void }) {
  const detail = useQuery({ queryKey: ['sbom', project, id], queryFn: () => api.sbom(project, id) })
  const [filter, setFilter] = useState('')
  return (
    <Modal opened onClose={onClose} title="Bill of materials" size="xl">
      <PageState query={detail}>
        {(d) => {
          const vulnerable = new Set(d.findings.filter((f) => f.status === 'open').map((f) => `${f.ecosystem}/${f.componentName}@${f.componentVersion}`))
          const shown = d.components.filter((c) => !filter || c.purl.includes(filter) || c.name.includes(filter))
          return (
            <Stack>
              <Group justify="space-between">
                <Text fw={500}>
                  {d.sbom.subjectName} {d.sbom.subjectVersion && <Code>{d.sbom.subjectVersion.slice(0, 12)}</Code>}
                </Text>
                <Counts counts={d.sbom.openFindings} />
              </Group>
              <Group gap="xs">
                {Object.entries(d.licenses).map(([l, n]) => (
                  <Badge key={l} variant="outline" color={l === 'unknown' ? 'gray' : 'blue'}>
                    {l}: {n}
                  </Badge>
                ))}
              </Group>
              <TextInput placeholder="Filter components" value={filter} onChange={(e) => setFilter(e.currentTarget.value)} />
              <Table striped>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Component</Table.Th>
                    <Table.Th>Version</Table.Th>
                    <Table.Th>License</Table.Th>
                    <Table.Th>From</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {shown.slice(0, 500).map((c) => (
                    <Table.Tr key={c.id}>
                      <Table.Td>
                        <Group gap={6} wrap="nowrap">
                          {vulnerable.has(`${c.ecosystem}/${c.name}@${c.version}`) && (
                            <Tooltip label="Has open vulnerabilities">
                              <Badge color="red" size="xs" variant="filled">
                                !
                              </Badge>
                            </Tooltip>
                          )}
                          <Text size="sm">{c.name}</Text>
                          <Text size="xs" c="dimmed">
                            {c.ecosystem}
                          </Text>
                        </Group>
                      </Table.Td>
                      <Table.Td>{c.version}</Table.Td>
                      <Table.Td>{c.license || '—'}</Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">
                          {c.origin}
                        </Text>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
              {shown.length > 500 && (
                <Text size="xs" c="dimmed">
                  Showing 500 of {shown.length}; download the document for all of them.
                </Text>
              )}
            </Stack>
          )
        }}
      </PageState>
    </Modal>
  )
}

// -------------------------------------------------------------------------------------------------
// Vulnerabilities

function Vulnerabilities({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const [status, setStatus] = useState<string>('open')
  const findings = useQuery({
    queryKey: ['vulnerabilities', project, status],
    queryFn: () => api.vulnerabilities(project, { status: status === 'all' ? undefined : status }),
  })
  const [ignoring, setIgnoring] = useState<VulnerabilityFinding | null>(null)
  const [reason, setReason] = useState('')
  const change = useMutation({
    mutationFn: ({ id, to, why }: { id: number; to: 'open' | 'ignored'; why: string }) =>
      api.setVulnerabilityStatus(project, id, to, why),
    onSuccess: () => {
      setIgnoring(null)
      setReason('')
      qc.invalidateQueries({ queryKey: ['vulnerabilities', project] })
      qc.invalidateQueries({ queryKey: ['sboms', project] })
    },
  })
  return (
    <Stack>
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          Components with a known vulnerability, from the advisories an administrator imported.
        </Text>
        <SegmentedControl
          size="xs"
          value={status}
          onChange={setStatus}
          data={[
            { label: 'Open', value: 'open' },
            { label: 'Ignored', value: 'ignored' },
            { label: 'All', value: 'all' },
          ]}
        />
      </Group>
      <PageState query={findings} empty={status === 'open' ? 'No open vulnerabilities.' : 'Nothing here.'}>
        {(list) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Severity</Table.Th>
                <Table.Th>Advisory</Table.Th>
                <Table.Th>Component</Table.Th>
                <Table.Th>Fixed in</Table.Th>
                <Table.Th>In</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {list.map((f) => (
                <Table.Tr key={f.id}>
                  <Table.Td>
                    <SeverityBadge severity={f.severity} />
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm" fw={500}>
                      {f.advisoryId}
                    </Text>
                    {f.aliases.length > 0 && (
                      <Text size="xs" c="dimmed">
                        {f.aliases.join(', ')}
                      </Text>
                    )}
                    <Text size="xs">{f.summary}</Text>
                    {f.status === 'ignored' && (
                      <Text size="xs" c="dimmed" fs="italic">
                        Ignored by {f.ignoredBy ?? 'someone'}: {f.ignoreReason}
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Code>
                      {f.componentName}@{f.componentVersion}
                    </Code>
                    <Text size="xs" c="dimmed">
                      {f.ecosystem}
                    </Text>
                  </Table.Td>
                  <Table.Td>{f.fixedVersion || <Text size="xs" c="dimmed">no fix yet</Text>}</Table.Td>
                  <Table.Td>
                    <Text size="sm">{f.subjectName}</Text>
                  </Table.Td>
                  <Table.Td>
                    {canPush &&
                      (f.status === 'open' ? (
                        <Button size="compact-xs" variant="default" onClick={() => setIgnoring(f)}>
                          Ignore
                        </Button>
                      ) : (
                        <Button
                          size="compact-xs"
                          variant="default"
                          onClick={() => change.mutate({ id: f.id, to: 'open', why: '' })}
                        >
                          Reopen
                        </Button>
                      ))}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
      <Modal opened={ignoring !== null} onClose={() => setIgnoring(null)} title="Ignore this finding">
        {ignoring && (
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault()
              change.mutate({ id: ignoring.id, to: 'ignored', why: reason })
            }}
          >
            <Stack>
              <Text size="sm">
                {ignoring.advisoryId} in {ignoring.componentName}@{ignoring.componentVersion}. It stays ignored when the
                SBOM is scanned again.
              </Text>
              <Textarea
                label="Why"
                required
                placeholder="The vulnerable function is never called"
                value={reason}
                onChange={(e) => setReason(e.currentTarget.value)}
              />
              {change.isError && <Alert color="red">{change.error.message}</Alert>}
              <Group justify="end">
                <Button type="submit" loading={change.isPending} disabled={!reason.trim()}>
                  Ignore
                </Button>
              </Group>
            </Stack>
          </form>
        )}
      </Modal>
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Attestations

function Attestations({ project, canPush }: { project: string; canPush: boolean }) {
  const qc = useQueryClient()
  const [digest, setDigest] = useState('')
  const [filter, setFilter] = useState('')
  const list = useQuery({
    queryKey: ['attestations', project, filter],
    queryFn: () => api.attestations(project, { digest: filter || undefined }),
  })
  const [view, setView] = useState<Record<string, unknown> | null>(null)
  const [creating, setCreating] = useState(false)
  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Signed statements about artifacts, as in-toto statements in DSSE envelopes. Successful pipelines sign SLSA
        provenance for the artifacts they keep and the images they push; SBOMs for a digest are signed too.
      </Text>
      <Group align="end">
        <TextInput
          label="Digest"
          placeholder="sha256:…"
          value={digest}
          onChange={(e) => setDigest(e.currentTarget.value)}
          style={{ flex: 1 }}
        />
        <Button variant="default" onClick={() => setFilter(digest.trim())}>
          Filter
        </Button>
        {canPush && <Button onClick={() => setCreating(true)}>Sign a statement</Button>}
      </Group>
      <PageState query={list} empty="Nothing signed yet.">
        {(items) => (
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Subject</Table.Th>
                <Table.Th>Predicate</Table.Th>
                <Table.Th>Signed by</Table.Th>
                <Table.Th>When</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {items.map((a) => (
                <Table.Tr key={a.id}>
                  <Table.Td>
                    <Text size="sm">{a.subjectName}</Text>
                    <Text size="xs" c="dimmed" ff="monospace">
                      {short(a.subjectDigest)}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    <Text size="sm">{a.predicateType}</Text>
                    {a.runId && (
                      <Text size="xs" c="dimmed">
                        from a pipeline run
                      </Text>
                    )}
                  </Table.Td>
                  <Table.Td>
                    <Code>{a.keyId.slice(0, 16)}</Code>
                    <Text size="xs" c="dimmed">
                      {a.createdBy ?? 'pipeline'}
                    </Text>
                  </Table.Td>
                  <Table.Td>{timeAgo(a.createdAt)}</Table.Td>
                  <Table.Td>
                    <Group gap={4} wrap="nowrap">
                      <ActionIcon variant="subtle" aria-label="Show statement" onClick={() => setView(a.statement)}>
                        <IconEye size={16} />
                      </ActionIcon>
                      <ActionIcon
                        variant="subtle"
                        aria-label="Download envelope"
                        component="a"
                        href={api.attestationEnvelopeUrl(project, a.id)}
                      >
                        <IconDownload size={16} />
                      </ActionIcon>
                    </Group>
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        )}
      </PageState>
      <Modal opened={view !== null} onClose={() => setView(null)} title="Signed statement" size="xl">
        <Code block style={{ maxHeight: '70vh', overflow: 'auto' }}>
          {JSON.stringify(view, null, 2)}
        </Code>
      </Modal>
      {creating && (
        <SignStatement
          project={project}
          onClose={() => setCreating(false)}
          onDone={() => qc.invalidateQueries({ queryKey: ['attestations', project] })}
        />
      )}
    </Stack>
  )
}

function SignStatement({ project, onClose, onDone }: { project: string; onClose: () => void; onDone: () => void }) {
  const [name, setName] = useState('')
  const [digest, setDigest] = useState('')
  const [type, setType] = useState('https://in-toto.io/attestation/test-result/v0.1')
  const [predicate, setPredicate] = useState('{\n  "result": "PASSED"\n}')
  const [error, setError] = useState('')
  const sign = useMutation({
    mutationFn: () => {
      let p: unknown
      try {
        p = JSON.parse(predicate)
      } catch {
        throw new Error('The predicate is not valid JSON')
      }
      return api.createAttestation(project, { subjectName: name, subjectDigest: digest, predicateType: type, predicate: p })
    },
    onSuccess: () => {
      onDone()
      onClose()
    },
    onError: (e: Error) => setError(e.message),
  })
  return (
    <Modal opened onClose={onClose} title="Sign a statement" size="lg">
      <Stack>
        <TextInput label="Subject" required placeholder="app.tar.gz" value={name} onChange={(e) => setName(e.currentTarget.value)} />
        <TextInput label="Digest" required placeholder="sha256:…" value={digest} onChange={(e) => setDigest(e.currentTarget.value)} />
        <TextInput label="Predicate type" required value={type} onChange={(e) => setType(e.currentTarget.value)} />
        <Textarea
          label="Predicate"
          autosize
          minRows={4}
          value={predicate}
          onChange={(e) => setPredicate(e.currentTarget.value)}
          styles={{ input: { fontFamily: 'monospace', fontSize: 12 } }}
        />
        {error && <Alert color="red">{error}</Alert>}
        <Group justify="end">
          <Button variant="default" onClick={onClose}>
            Cancel
          </Button>
          <Button onClick={() => sign.mutate()} loading={sign.isPending}>
            Sign
          </Button>
        </Group>
      </Stack>
    </Modal>
  )
}

// -------------------------------------------------------------------------------------------------
// Verify

function Verify({ project }: { project: string }) {
  const [digest, setDigest] = useState('')
  const [requireProvenance, setRequireProvenance] = useState(true)
  const [requireSbom, setRequireSbom] = useState(false)
  const [failOn, setFailOn] = useState<NonNullable<VerifyPolicy['failOn']>>('critical')
  const [result, setResult] = useState<VerifyResult | null>(null)
  const verify = useMutation({
    mutationFn: () => api.verifyDigest(project, digest.trim(), { requireProvenance, requireSbom, failOn }),
    onSuccess: setResult,
  })
  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Check what this project signed about an artifact or image before you deploy it. Pipelines can ask the same with{' '}
        <Code>POST /pkg/{project}/supply-chain/verify</Code>, which answers 409 when the policy fails.
      </Text>
      <Card withBorder>
        <form
          onSubmit={(e: FormEvent) => {
            e.preventDefault()
            verify.mutate()
          }}
        >
          <Stack>
            <TextInput
              label="Digest"
              required
              placeholder="sha256:…"
              value={digest}
              onChange={(e) => setDigest(e.currentTarget.value)}
            />
            <Group>
              <Switch
                label="Require SLSA provenance"
                checked={requireProvenance}
                onChange={(e) => setRequireProvenance(e.currentTarget.checked)}
              />
              <Switch
                label="Require a signed SBOM"
                checked={requireSbom}
                onChange={(e) => setRequireSbom(e.currentTarget.checked)}
              />
              <Select
                label="Fail on open vulnerabilities of"
                data={[
                  { value: 'critical', label: 'critical severity' },
                  { value: 'high', label: 'high or worse' },
                  { value: 'medium', label: 'medium or worse' },
                  { value: 'low', label: 'any severity' },
                  { value: 'none', label: 'never' },
                ]}
                value={failOn}
                onChange={(v) => setFailOn((v ?? 'critical') as typeof failOn)}
                allowDeselect={false}
              />
            </Group>
            <Group>
              <Button type="submit" leftSection={<IconShieldCheck size={16} />} loading={verify.isPending} disabled={!digest.trim()}>
                Verify
              </Button>
            </Group>
          </Stack>
        </form>
      </Card>
      {verify.isError && <Alert color="red">{verify.error.message}</Alert>}
      {result && (
        <Card withBorder>
          <Stack>
            <Group>
              {result.verified ? (
                <Badge color="teal" size="lg" leftSection={<IconCheck size={14} />}>
                  Verified
                </Badge>
              ) : (
                <Badge color="red" size="lg" leftSection={<IconX size={14} />}>
                  Not verified
                </Badge>
              )}
              <Code>{result.digest}</Code>
            </Group>
            {result.reasons.map((r) => (
              <Text key={r} size="sm" c="red">
                {r}
              </Text>
            ))}
            <SimpleGrid cols={3}>
              <Text size="sm">Provenance: {result.provenance ? 'signed' : 'missing'}</Text>
              <Text size="sm">SBOM: {result.sbom ? 'signed' : 'missing'}</Text>
              <Group gap="xs">
                <Text size="sm">Open vulnerabilities:</Text>
                <Counts counts={result.vulnerabilities} />
              </Group>
            </SimpleGrid>
            {result.attestations.length > 0 && (
              <Table>
                <Table.Tbody>
                  {result.attestations.map((a) => (
                    <Table.Tr key={a.id}>
                      <Table.Td>
                        {a.signatureValid ? (
                          <Badge color="teal" variant="light">
                            valid signature
                          </Badge>
                        ) : (
                          <Badge color="red" variant="light">
                            bad signature
                          </Badge>
                        )}
                      </Table.Td>
                      <Table.Td>{a.predicateType}</Table.Td>
                      <Table.Td>
                        <Text size="xs" c="dimmed">
                          {a.builder ?? ''}
                        </Text>
                      </Table.Td>
                      <Table.Td>{timeAgo(a.createdAt)}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )}
          </Stack>
        </Card>
      )}
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Keys

function Keys({ project, canManage }: { project: string; canManage: boolean }) {
  const qc = useQueryClient()
  const keys = useQuery({ queryKey: ['signing-keys', project], queryFn: () => api.signingKeys(project) })
  const rotate = useMutation({
    mutationFn: () => api.rotateSigningKey(project),
    onSuccess: () => {
      notifications.show({ color: 'teal', message: 'New signing key created; the old one still verifies what it signed' })
      qc.invalidateQueries({ queryKey: ['signing-keys', project] })
    },
  })
  return (
    <Stack>
      <Group justify="space-between">
        <Text size="sm" c="dimmed">
          The project signs with an Ed25519 key that never leaves the server. Give the public key to anyone who checks
          the signatures outside Bytewharf.
        </Text>
        {canManage && (
          <Button
            variant="default"
            leftSection={<IconKey size={16} />}
            loading={rotate.isPending}
            onClick={() => {
              if (window.confirm('Create a new signing key? New signatures will use it.')) rotate.mutate()
            }}
          >
            Rotate key
          </Button>
        )}
      </Group>
      <PageState query={keys} empty="No key yet: one is created the first time something is signed.">
        {(list) => (
          <Stack>
            {list.map((k) => (
              <Card key={k.id} withBorder>
                <Group justify="space-between">
                  <Group gap="xs">
                    <Code>{k.keyId}</Code>
                    {k.active ? (
                      <Badge color="teal">active</Badge>
                    ) : (
                      <Badge color="gray">retired {k.retiredAt ? timeAgo(k.retiredAt) : ''}</Badge>
                    )}
                  </Group>
                  <CopyButton value={k.pem}>
                    {({ copied, copy }) => (
                      <Button size="compact-xs" variant="default" onClick={copy}>
                        {copied ? 'Copied' : 'Copy PEM'}
                      </Button>
                    )}
                  </CopyButton>
                </Group>
                <Code block mt="xs">
                  {k.pem}
                </Code>
              </Card>
            ))}
          </Stack>
        )}
      </PageState>
    </Stack>
  )
}

// -------------------------------------------------------------------------------------------------
// Advisories (administration)

/** The vulnerability database every project's SBOMs are checked against. */
export function AdvisoriesPanel() {
  const qc = useQueryClient()
  const [search, setSearch] = useState('')
  const [q, setQ] = useState('')
  const list = useQuery({ queryKey: ['advisories', q], queryFn: () => api.advisories(q) })
  const [url, setUrl] = useState('')
  const [doc, setDoc] = useState('')
  const done = (r: { imported: number; added: number }) => {
    notifications.show({
      color: 'teal',
      message: `Imported ${r.imported} advisories (${r.added} new); every SBOM is being scanned again`,
    })
    setDoc('')
    qc.invalidateQueries({ queryKey: ['advisories'] })
  }
  const importDoc = useMutation({
    mutationFn: () => {
      let parsed: unknown
      try {
        parsed = JSON.parse(doc)
      } catch {
        throw new Error('That is not valid JSON')
      }
      return api.importAdvisories(parsed)
    },
    onSuccess: done,
  })
  const sync = useMutation({ mutationFn: () => api.syncAdvisories(url.trim()), onSuccess: done })
  const remove = useMutation({
    mutationFn: (id: number) => api.deleteAdvisory(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['advisories'] }),
  })
  return (
    <Stack>
      <Text size="sm" c="dimmed">
        Advisories in the OSV format: one record, a list, or an object with a <Code>vulns</Code> list. Importing them
        rescans every bill of materials in every project.
      </Text>
      <SimpleGrid cols={{ base: 1, md: 2 }}>
        <Card withBorder>
          <Stack>
            <Text fw={500}>Import</Text>
            <Group>
              <FileButton accept="application/json,.json" onChange={(f) => f?.text().then(setDoc)}>
                {(props) => (
                  <Button size="xs" variant="default" {...props}>
                    Choose a file
                  </Button>
                )}
              </FileButton>
            </Group>
            <Textarea
              placeholder='{"id": "GHSA-…", "affected": [...]}'
              autosize
              minRows={4}
              maxRows={10}
              value={doc}
              onChange={(e) => setDoc(e.currentTarget.value)}
              styles={{ input: { fontFamily: 'monospace', fontSize: 12 } }}
            />
            {importDoc.isError && <Alert color="red">{importDoc.error.message}</Alert>}
            <Group>
              <Button onClick={() => importDoc.mutate()} loading={importDoc.isPending} disabled={!doc.trim()}>
                Import
              </Button>
            </Group>
          </Stack>
        </Card>
        <Card withBorder>
          <Stack>
            <Text fw={500}>Download from a feed</Text>
            <TextInput
              label="URL of an OSV JSON export"
              placeholder="https://mirror.example.com/osv/npm.json"
              value={url}
              onChange={(e) => setUrl(e.currentTarget.value)}
            />
            {sync.isError && <Alert color="red">{sync.error.message}</Alert>}
            <Group>
              <Button onClick={() => sync.mutate()} loading={sync.isPending} disabled={!url.trim()}>
                Download and import
              </Button>
            </Group>
          </Stack>
        </Card>
      </SimpleGrid>
      <form
        onSubmit={(e: FormEvent) => {
          e.preventDefault()
          setQ(search.trim())
        }}
      >
        <Group align="end">
          <TextInput
            label="Search"
            placeholder="ID, CVE, package or words in the summary"
            value={search}
            onChange={(e) => setSearch(e.currentTarget.value)}
            style={{ flex: 1 }}
          />
          <Button type="submit" variant="default">
            Search
          </Button>
        </Group>
      </form>
      <PageState query={list}>
        {(r) =>
          r.advisories.length === 0 ? (
            <Text c="dimmed" size="sm" ta="center" py="md">
              {r.total === 0 ? 'No advisories imported yet.' : 'No advisory matches.'}
            </Text>
          ) : (
            <Stack gap="xs">
              <Text size="xs" c="dimmed">
                {r.advisories.length} shown of {r.total} in the database
              </Text>
              <Table striped>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Severity</Table.Th>
                    <Table.Th>Advisory</Table.Th>
                    <Table.Th>Packages</Table.Th>
                    <Table.Th>Published</Table.Th>
                    <Table.Th />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {r.advisories.map((a) => (
                    <Table.Tr key={a.id}>
                      <Table.Td>
                        <SeverityBadge severity={a.severity} />
                      </Table.Td>
                      <Table.Td>
                        <Group gap="xs">
                          <Text size="sm" fw={500}>
                            {a.advisoryId}
                          </Text>
                          {a.withdrawn && (
                            <Badge color="gray" size="xs">
                              withdrawn
                            </Badge>
                          )}
                        </Group>
                        {a.aliases.length > 0 && (
                          <Text size="xs" c="dimmed">
                            {a.aliases.join(', ')}
                          </Text>
                        )}
                        <Text size="xs">{a.summary}</Text>
                      </Table.Td>
                      <Table.Td>
                        {a.packages.map((p) => (
                          <Text key={`${p.ecosystem}/${p.name}`} size="xs">
                            {p.ecosystem}/{p.name}
                            {p.fixedVersion && ` (fixed in ${p.fixedVersion})`}
                          </Text>
                        ))}
                      </Table.Td>
                      <Table.Td>
                        <Text size="sm">{timeAgo(a.publishedAt ?? a.importedAt)}</Text>
                      </Table.Td>
                      <Table.Td>
                        <ActionIcon
                          variant="subtle"
                          color="red"
                          aria-label="Delete advisory"
                          onClick={() => {
                            if (window.confirm(`Delete ${a.advisoryId}? Its findings go away at the next scan.`))
                              remove.mutate(a.id)
                          }}
                        >
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Stack>
          )
        }
      </PageState>
    </Stack>
  )
}
