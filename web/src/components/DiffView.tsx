import { Badge, Card, Group, Stack, Text } from '@mantine/core'
import { useState } from 'react'

import type { FileDiff } from '../api'

const statusColor: Record<FileDiff['status'], string> = {
  added: 'teal',
  deleted: 'red',
  renamed: 'blue',
  modified: 'gray',
}

interface Line {
  kind: 'hunk' | 'add' | 'del' | 'ctx' | 'note'
  text: string
  oldNo?: number
  newNo?: number
}

// parsePatch turns unified-diff hunks into numbered lines.
function parsePatch(patch: string): Line[] {
  const lines: Line[] = []
  let oldNo = 0
  let newNo = 0
  for (const raw of patch.replace(/\n$/, '').split('\n')) {
    if (raw.startsWith('@@')) {
      const m = /^@@ -(\d+)(?:,\d+)? \+(\d+)/.exec(raw)
      if (m) {
        oldNo = Number(m[1])
        newNo = Number(m[2])
      }
      lines.push({ kind: 'hunk', text: raw })
    } else if (raw.startsWith('+')) {
      lines.push({ kind: 'add', text: raw.slice(1), newNo: newNo++ })
    } else if (raw.startsWith('-')) {
      lines.push({ kind: 'del', text: raw.slice(1), oldNo: oldNo++ })
    } else if (raw.startsWith('\\')) {
      lines.push({ kind: 'note', text: raw })
    } else {
      lines.push({ kind: 'ctx', text: raw.slice(1), oldNo: oldNo++, newNo: newNo++ })
    }
  }
  return lines
}

const rowStyle: Record<Line['kind'], React.CSSProperties> = {
  hunk: { background: 'light-dark(var(--mantine-color-blue-0), rgba(34,139,230,0.12))', color: 'var(--mantine-color-dimmed)' },
  add: { background: 'light-dark(var(--mantine-color-teal-0), rgba(18,184,134,0.14))' },
  del: { background: 'light-dark(var(--mantine-color-red-0), rgba(250,82,82,0.14))' },
  ctx: {},
  note: { color: 'var(--mantine-color-dimmed)', fontStyle: 'italic' },
}

const marker: Record<Line['kind'], string> = { hunk: '', add: '+', del: '-', ctx: ' ', note: '' }

function FilePatch({ file }: { file: FileDiff }) {
  const [open, setOpen] = useState(file.additions + file.deletions < 400)
  return (
    <Card withBorder p={0}>
      <Group
        px="md"
        py={8}
        justify="space-between"
        style={{ cursor: 'pointer', borderBottom: open ? '1px solid var(--mantine-color-default-border)' : undefined }}
        onClick={() => setOpen(!open)}
        wrap="nowrap"
      >
        <Group gap="xs" wrap="nowrap" style={{ minWidth: 0 }}>
          <Text size="sm" c="dimmed" w={12}>
            {open ? '▾' : '▸'}
          </Text>
          <Text size="sm" ff="monospace" fw={600} truncate>
            {file.oldPath ? `${file.oldPath} → ${file.path}` : file.path}
          </Text>
          <Badge size="xs" variant="light" color={statusColor[file.status]}>
            {file.status}
          </Badge>
        </Group>
        <Text size="xs" ff="monospace" style={{ whiteSpace: 'nowrap' }}>
          <Text span c="teal" inherit>
            +{file.additions}
          </Text>{' '}
          <Text span c="red" inherit>
            −{file.deletions}
          </Text>
        </Text>
      </Group>
      {open &&
        (file.binary ? (
          <Text p="md" size="sm" c="dimmed">
            Binary file not shown.
          </Text>
        ) : file.tooLarge ? (
          <Text p="md" size="sm" c="dimmed">
            This diff is too large to show.
          </Text>
        ) : !file.patch ? (
          <Text p="md" size="sm" c="dimmed">
            No content changes.
          </Text>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="diff-table">
              <tbody>
                {parsePatch(file.patch).map((l, i) => (
                  <tr key={i} style={rowStyle[l.kind]}>
                    <td className="diff-no">{l.oldNo ?? ''}</td>
                    <td className="diff-no">{l.newNo ?? ''}</td>
                    <td className="diff-code">
                      {marker[l.kind]}
                      {l.text}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
    </Card>
  )
}

export function DiffView({ files, truncated }: { files: FileDiff[]; truncated?: boolean }) {
  const additions = files.reduce((n, f) => n + f.additions, 0)
  const deletions = files.reduce((n, f) => n + f.deletions, 0)
  return (
    <Stack gap="sm">
      <Text size="sm" c="dimmed">
        {files.length} file{files.length === 1 ? '' : 's'} changed,{' '}
        <Text span c="teal" inherit>
          {additions} addition{additions === 1 ? '' : 's'}
        </Text>
        ,{' '}
        <Text span c="red" inherit>
          {deletions} deletion{deletions === 1 ? '' : 's'}
        </Text>
        {truncated && ' (only the first files are shown)'}
      </Text>
      {files.map((f) => (
        <FilePatch key={f.path} file={f} />
      ))}
    </Stack>
  )
}
