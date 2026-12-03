import { ActionIcon, Alert, Button, Card, Group, Stack, Table, Text, TextInput, Title } from '@mantine/core'
import { IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api } from '../api'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { RunnersPanel } from './CiSettings'
import { GpgKeys } from './Automation'
import { SshKeys } from './Remotes'
import { timeAgo } from './RepoPage'

export function SettingsPage() {
  const me = useQuery({ queryKey: ['me'], queryFn: api.me })
  const tokens = useQuery({ queryKey: ['tokens'], queryFn: api.tokens })
  const queryClient = useQueryClient()
  const [name, setName] = useState('')
  const [created, setCreated] = useState<string | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['tokens'] })

  const create = useMutation({
    mutationFn: () => api.createToken(name),
    onSuccess: (t) => {
      setCreated(t.token)
      setName('')
      refresh()
    },
  })
  const remove = useMutation({ mutationFn: api.deleteToken, onSuccess: refresh })

  return (
    <Stack maw={760}>
      <Title order={2}>Access tokens</Title>
      <Text c="dimmed">
        Use a token as the password when Git asks for one, or as <code>Authorization: Bearer &lt;token&gt;</code> for the API.
      </Text>

      <Card withBorder>
        <form
          onSubmit={(e) => {
            e.preventDefault()
            create.mutate()
          }}
        >
          <Group align="flex-end">
            <TextInput label="Token name" placeholder="laptop" value={name} onChange={(e) => setName(e.currentTarget.value)} required style={{ flex: 1 }} />
            <Button type="submit" loading={create.isPending}>
              Create token
            </Button>
          </Group>
        </form>
        {create.error && (
          <Alert color="red" mt="md">
            {create.error.message}
          </Alert>
        )}
        {created && (
          <Alert color="teal" mt="md" title="Copy your token now" withCloseButton onClose={() => setCreated(null)}>
            <Stack gap="xs">
              <Text size="sm">It won't be shown again.</Text>
              <CopyField value={created} />
            </Stack>
          </Alert>
        )}
      </Card>

      <PageState query={tokens}>
        {(list) =>
          list.length === 0 ? (
            <Text c="dimmed" size="sm">
              No tokens yet.
            </Text>
          ) : (
            <Card withBorder p={0}>
              <Table verticalSpacing="sm" horizontalSpacing="lg">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Name</Table.Th>
                    <Table.Th>Created</Table.Th>
                    <Table.Th>Last used</Table.Th>
                    <Table.Th w={60} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((t) => (
                    <Table.Tr key={t.id}>
                      <Table.Td>{t.name}</Table.Td>
                      <Table.Td>{timeAgo(t.createdAt)}</Table.Td>
                      <Table.Td>{t.lastUsedAt ? timeAgo(t.lastUsedAt) : 'Never'}</Table.Td>
                      <Table.Td>
                        <ActionIcon variant="subtle" color="red" onClick={() => remove.mutate(t.id)} aria-label={`Revoke ${t.name}`}>
                          <IconTrash size={16} />
                        </ActionIcon>
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </Card>
          )
        }
      </PageState>
      <Title order={2} mt="lg">
        SSH keys
      </Title>
      <SshKeys />
      <Title order={2} mt="lg">
        OpenPGP keys
      </Title>
      <GpgKeys />
      {me.data?.isAdmin && <RunnersPanel />}
    </Stack>
  )
}
