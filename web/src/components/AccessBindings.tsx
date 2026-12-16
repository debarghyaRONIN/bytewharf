import { ActionIcon, Alert, Badge, Button, Card, Group, SegmentedControl, Select, Stack, Table, Text } from '@mantine/core'
import { IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'

import { api, type Binding, type BindingInput } from '../api'

export function AccessBindings({
  queryKey,
  bindings,
  inherited = [],
  canManage,
  onAdd,
  onRemove,
  emptyText = 'No direct role bindings yet.',
}: {
  queryKey: unknown[]
  bindings: Binding[]
  inherited?: Binding[]
  canManage: boolean
  onAdd: (b: BindingInput) => Promise<unknown>
  onRemove: (id: number) => Promise<void>
  emptyText?: string
}) {
  const qc = useQueryClient()
  const roles = useQuery({ queryKey: ['roles'], queryFn: api.roles })
  const groups = useQuery({ queryKey: ['groups'], queryFn: api.groups })
  const [userSearch, setUserSearch] = useState('')
  const users = useQuery({
    queryKey: ['users-search', userSearch],
    queryFn: () => api.searchUsers(userSearch),
    enabled: canManage,
  })

  const [kind, setKind] = useState<'user' | 'group'>('user')
  const [subject, setSubject] = useState<string | null>(null)
  const [role, setRole] = useState<string | null>('writer')

  const refresh = () => qc.invalidateQueries({ queryKey })

  const add = useMutation({
    mutationFn: () => onAdd(kind === 'user' ? { user: subject!, role: role! } : { group: subject!, role: role! }),
    onSuccess: () => {
      setSubject(null)
      setUserSearch('')
      refresh()
    },
  })

  const remove = useMutation({
    mutationFn: onRemove,
    onSuccess: refresh,
  })

  const roleOptions = (roles.data ?? []).map((r) => ({
    value: r.name,
    label: r.description ? `${r.name} — ${r.description}` : r.name,
  }))
  const subjectOptions =
    kind === 'user'
      ? (users.data ?? []).map((u) => ({ value: u.username, label: u.username }))
      : (groups.data ?? []).map((g) => ({ value: g.name, label: g.name }))

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (!subject || !role) return
    add.mutate()
  }

  return (
    <Stack>
      {canManage && (
        <Card withBorder>
          <form onSubmit={onSubmit}>
            <Stack gap="sm">
              <Group align="flex-end" wrap="wrap">
                <div>
                  <Text size="xs" fw={500} mb={4}>
                    Grant to
                  </Text>
                  <SegmentedControl
                    value={kind}
                    onChange={(v) => {
                      setKind(v as 'user' | 'group')
                      setSubject(null)
                    }}
                    data={[
                      { value: 'user', label: 'User' },
                      { value: 'group', label: 'Group' },
                    ]}
                  />
                </div>
                <Select
                  label={kind === 'user' ? 'User' : 'Group'}
                  placeholder={kind === 'user' ? 'Pick a user' : 'Pick a group'}
                  data={subjectOptions}
                  value={subject}
                  onChange={setSubject}
                  onSearchChange={kind === 'user' ? setUserSearch : undefined}
                  searchable
                  required
                  style={{ flex: 1, minWidth: 180 }}
                />
                <Select
                  label="Role"
                  data={roleOptions}
                  value={role}
                  onChange={setRole}
                  searchable
                  allowDeselect={false}
                  style={{ flex: 1, minWidth: 200 }}
                />
                <Button type="submit" loading={add.isPending} disabled={!subject || !role}>
                  Grant role
                </Button>
              </Group>
              {(add.error || remove.error) && (
                <Alert color="red">{(add.error ?? remove.error)!.message}</Alert>
              )}
            </Stack>
          </form>
        </Card>
      )}

      {bindings.length === 0 ? (
        <Text size="sm" c="dimmed">
          {emptyText}
        </Text>
      ) : (
        <Card withBorder p={0}>
          <Table verticalSpacing="sm" horizontalSpacing="lg">
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Subject</Table.Th>
                <Table.Th>Type</Table.Th>
                <Table.Th>Role</Table.Th>
                {canManage && <Table.Th w={60} />}
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {bindings.map((b) => (
                <Table.Tr key={b.id}>
                  <Table.Td fw={500}>{b.subjectName}</Table.Td>
                  <Table.Td>
                    <Badge variant="light" color={b.subjectKind === 'group' ? 'teal' : 'gray'} size="sm">
                      {b.subjectKind}
                    </Badge>
                  </Table.Td>
                  <Table.Td>
                    <Badge variant="light">{b.role}</Badge>
                  </Table.Td>
                  {canManage && (
                    <Table.Td>
                      <ActionIcon
                        variant="subtle"
                        color="red"
                        onClick={() => window.confirm('Remove this role binding? Its holder loses the access it grants.') && remove.mutate(b.id)}
                        loading={remove.isPending && remove.variables === b.id}
                        aria-label={`Remove ${b.subjectName}`}
                      >
                        <IconTrash size={16} />
                      </ActionIcon>
                    </Table.Td>
                  )}
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Card>
      )}

      {inherited.length > 0 && (
        <Stack gap="xs">
          <Text size="sm" fw={600} c="dimmed">
            Inherited access
          </Text>
          <Card withBorder p={0}>
            <Table verticalSpacing="xs" horizontalSpacing="lg">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Subject</Table.Th>
                  <Table.Th>Scope</Table.Th>
                  <Table.Th>Role</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {inherited.map((b) => (
                  <Table.Tr key={b.id}>
                    <Table.Td>
                      {b.subjectName}{' '}
                      <Badge variant="light" color={b.subjectKind === 'group' ? 'teal' : 'gray'} size="xs">
                        {b.subjectKind}
                      </Badge>
                    </Table.Td>
                    <Table.Td>
                      <Text size="sm" c="dimmed">
                        {b.scope === 'org' ? 'Organization' : `Resource group: ${b.scopeName}`}
                      </Text>
                    </Table.Td>
                    <Table.Td>
                      <Badge variant="light">{b.role}</Badge>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          </Card>
        </Stack>
      )}
    </Stack>
  )
}
