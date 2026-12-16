import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Code,
  Group,
  PasswordInput,
  SimpleGrid,
  Stack,
  Table,
  Tabs,
  Text,
  TextInput,
  Title,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconKey, IconLock, IconShieldCheck, IconTrash, IconUserCheck } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'

import { api, type TwoFactorSetup } from '../api'
import { CopyField } from '../components/CopyField'
import { PageState } from '../components/PageState'
import { GpgKeys } from './Automation'
import { SshKeys } from './Remotes'
import { timeAgo } from './RepoPage'

export function SettingsPage() {
  const [params, setParams] = useSearchParams()
  const linked = params.get('linked')
  const linkError = params.get('linkError')
  const twoFactor = useQuery({ queryKey: ['two-factor'], queryFn: api.twoFactorStatus })
  const me = useQuery({ queryKey: ['me'], queryFn: api.me })
  const mustEnroll = Boolean(twoFactor.data?.required && !me.data?.twoFactor)
  const [tab, setTab] = useState<string>('security')
  const activeTab = mustEnroll ? 'security' : tab

  return (
    <Stack maw={860}>
      <Title order={2}>Account settings</Title>

      {mustEnroll && (
        <Alert color="orange" title="Two-factor authentication is required">
          Your organization requires two-factor authentication before you can use projects, repositories, or other tools.
          Set it up below to continue.
        </Alert>
      )}
      {linked && (
        <Alert color="teal" withCloseButton onClose={() => setParams({})}>
          External sign-in provider linked to your account.
        </Alert>
      )}
      {linkError && (
        <Alert color="red" withCloseButton onClose={() => setParams({})}>
          {linkError}
        </Alert>
      )}

      <Tabs value={activeTab} onChange={(v) => v && !mustEnroll && setTab(v)} keepMounted={false}>
        <Tabs.List>
          <Tabs.Tab value="security" leftSection={<IconShieldCheck size={16} />}>
            Security
          </Tabs.Tab>
          <Tabs.Tab value="tokens" leftSection={<IconKey size={16} />} disabled={mustEnroll}>
            Access tokens
          </Tabs.Tab>
          <Tabs.Tab value="keys" leftSection={<IconLock size={16} />} disabled={mustEnroll}>
            SSH & OpenPGP keys
          </Tabs.Tab>
          <Tabs.Tab value="access" leftSection={<IconUserCheck size={16} />} disabled={mustEnroll}>
            My access
          </Tabs.Tab>
        </Tabs.List>

        <Tabs.Panel value="security" pt="md">
          <SecurityPanel />
        </Tabs.Panel>
        <Tabs.Panel value="tokens" pt="md">
          <TokensPanel />
        </Tabs.Panel>
        <Tabs.Panel value="keys" pt="md">
          <Stack>
            <Title order={3}>SSH keys</Title>
            <SshKeys />
            <Title order={3} mt="md">
              OpenPGP keys
            </Title>
            <GpgKeys />
          </Stack>
        </Tabs.Panel>
        <Tabs.Panel value="access" pt="md">
          <MyAccessPanel />
        </Tabs.Panel>
      </Tabs>
    </Stack>
  )
}

function SecurityPanel() {
  const me = useQuery({ queryKey: ['me'], queryFn: api.me })
  return (
    <Stack>
      <TwoFactorPanel />
      {me.data?.source === 'local' && <PasswordPanel />}
      <SessionsPanel />
      <IdentitiesPanel source={me.data?.source ?? 'local'} />
    </Stack>
  )
}

function TwoFactorPanel() {
  const qc = useQueryClient()
  const status = useQuery({ queryKey: ['two-factor'], queryFn: api.twoFactorStatus })
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null)
  const [code, setCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [manageCode, setManageCode] = useState('')

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['two-factor'] })
    qc.invalidateQueries({ queryKey: ['me'] })
  }

  const startSetup = useMutation({
    mutationFn: api.twoFactorSetup,
    onSuccess: (s) => {
      setSetup(s)
      setCode('')
    },
  })

  const enable = useMutation({
    mutationFn: () => api.twoFactorEnable(code),
    onSuccess: (res) => {
      setSetup(null)
      setCode('')
      setRecoveryCodes(res.recoveryCodes)
      refresh()
    },
  })

  const regenerate = useMutation({
    mutationFn: () => api.twoFactorRecoveryCodes(manageCode),
    onSuccess: (res) => {
      setManageCode('')
      setRecoveryCodes(res.recoveryCodes)
      refresh()
    },
  })

  const disable = useMutation({
    mutationFn: () => api.twoFactorDisable(manageCode),
    onSuccess: () => {
      setManageCode('')
      setRecoveryCodes(null)
      refresh()
    },
  })

  return (
    <Card withBorder>
      <Stack>
        <Group justify="space-between">
          <div>
            <Title order={4}>Two-factor authentication</Title>
            <Text size="sm" c="dimmed">
              Require a six-digit code from an authenticator app when signing in with a password.
            </Text>
          </div>
          {status.data && (
            <Badge color={status.data.enabled ? 'teal' : status.data.required ? 'orange' : 'gray'} variant="light">
              {status.data.enabled ? 'Enabled' : status.data.required ? 'Required' : 'Off'}
            </Badge>
          )}
        </Group>

        {recoveryCodes && (
          <Alert color="teal" title="Save your recovery codes" withCloseButton onClose={() => setRecoveryCodes(null)}>
            <Stack gap="xs">
              <Text size="sm">
                Each code works once if you lose your authenticator device. They will not be shown again.
              </Text>
              <SimpleGrid cols={{ base: 2, sm: 5 }} spacing="xs">
                {recoveryCodes.map((c) => (
                  <Code key={c}>{c}</Code>
                ))}
              </SimpleGrid>
              <CopyField value={recoveryCodes.join('\n')} />
            </Stack>
          </Alert>
        )}

        <PageState query={status}>
          {(st) =>
            !st.enabled ? (
              <Stack>
                {startSetup.error && <Alert color="red">{startSetup.error.message}</Alert>}
                {!setup ? (
                  <Group>
                    <Button onClick={() => startSetup.mutate()} loading={startSetup.isPending}>
                      Set up two-factor authentication
                    </Button>
                  </Group>
                ) : (
                  <Stack>
                    <Text size="sm">
                      Scan this QR code in your authenticator app (or enter the secret manually), then enter the current
                      six-digit code.
                    </Text>
                    <Group align="flex-start" gap="lg">
                      <img
                        src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qrSvg)}`}
                        alt="Two-factor QR code"
                        width={176}
                        height={176}
                        style={{ background: '#fff', padding: 8, borderRadius: 8 }}
                      />
                      <Stack style={{ flex: 1, minWidth: 220 }}>
                        <Text size="xs" c="dimmed">
                          Secret key
                        </Text>
                        <CopyField value={setup.secret} />
                        <form
                          onSubmit={(e) => {
                            e.preventDefault()
                            enable.mutate()
                          }}
                        >
                          <Group align="flex-end">
                            <TextInput
                              label="Verification code"
                              placeholder="123456"
                              value={code}
                              onChange={(e) => setCode(e.currentTarget.value)}
                              required
                              style={{ flex: 1 }}
                            />
                            <Button type="submit" loading={enable.isPending}>
                              Enable
                            </Button>
                            <Button variant="subtle" color="gray" onClick={() => setSetup(null)}>
                              Cancel
                            </Button>
                          </Group>
                        </form>
                        {enable.error && <Alert color="red">{enable.error.message}</Alert>}
                      </Stack>
                    </Group>
                  </Stack>
                )}
              </Stack>
            ) : (
              <Stack>
                <Text size="sm" c="dimmed">
                  Unused recovery codes remaining: <strong>{st.recoveryCodesLeft}</strong>.
                </Text>
                {(regenerate.error || disable.error) && (
                  <Alert color="red">{(regenerate.error ?? disable.error)!.message}</Alert>
                )}
                <Group align="flex-end">
                  <TextInput
                    label="Current authenticator or recovery code"
                    placeholder="123456"
                    value={manageCode}
                    onChange={(e) => setManageCode(e.currentTarget.value)}
                    style={{ flex: 1, maxWidth: 280 }}
                  />
                  <Button
                    variant="light"
                    disabled={!manageCode.trim()}
                    loading={regenerate.isPending}
                    onClick={() => regenerate.mutate()}
                  >
                    New recovery codes
                  </Button>
                  {!st.required && (
                    <Button
                      variant="light"
                      color="red"
                      disabled={!manageCode.trim()}
                      loading={disable.isPending}
                      onClick={() => disable.mutate()}
                    >
                      Disable 2FA
                    </Button>
                  )}
                </Group>
              </Stack>
            )
          }
        </PageState>
      </Stack>
    </Card>
  )
}

function PasswordPanel() {
  const qc = useQueryClient()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [mismatch, setMismatch] = useState(false)

  const change = useMutation({
    mutationFn: () => api.changePassword(current, next),
    onSuccess: () => {
      setCurrent('')
      setNext('')
      setConfirm('')
      qc.invalidateQueries({ queryKey: ['sessions'] })
      notifications.show({ color: 'teal', message: 'Password updated and other sessions signed out' })
    },
  })

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (next !== confirm) {
      setMismatch(true)
      return
    }
    setMismatch(false)
    change.mutate()
  }

  return (
    <Card withBorder>
      <form onSubmit={onSubmit}>
        <Stack>
          <Title order={4}>Change password</Title>
          <Text size="sm" c="dimmed">
            Changing your password signs out your other browser sessions.
          </Text>
          {mismatch && <Alert color="red">New passwords do not match.</Alert>}
          {change.error && <Alert color="red">{change.error.message}</Alert>}
          <Group grow align="flex-start">
            <PasswordInput
              label="Current password"
              value={current}
              onChange={(e) => setCurrent(e.currentTarget.value)}
              autoComplete="current-password"
              required
            />
            <PasswordInput
              label="New password"
              description="At least 10 characters"
              value={next}
              onChange={(e) => setNext(e.currentTarget.value)}
              autoComplete="new-password"
              required
            />
            <PasswordInput
              label="Confirm new password"
              value={confirm}
              onChange={(e) => setConfirm(e.currentTarget.value)}
              autoComplete="new-password"
              required
            />
          </Group>
          <Group justify="flex-end">
            <Button type="submit" loading={change.isPending}>
              Update password
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}

function SessionsPanel() {
  const qc = useQueryClient()
  const sessions = useQuery({ queryKey: ['sessions'], queryFn: api.sessions })
  const refresh = () => qc.invalidateQueries({ queryKey: ['sessions'] })
  const revoke = useMutation({ mutationFn: api.endSession, onSuccess: refresh })
  const revokeOthers = useMutation({ mutationFn: api.endOtherSessions, onSuccess: refresh })

  return (
    <Card withBorder>
      <Stack>
        <Group justify="space-between">
          <div>
            <Title order={4}>Active sessions</Title>
            <Text size="sm" c="dimmed">
              Browsers currently signed in to your account.
            </Text>
          </div>
          {(sessions.data?.length ?? 0) > 1 && (
            <Button size="xs" variant="light" color="red" loading={revokeOthers.isPending} onClick={() => window.confirm('Sign out every other session?') && revokeOthers.mutate()}>
              Sign out other sessions
            </Button>
          )}
        </Group>
        <PageState query={sessions}>
          {(list) => (
            <Table verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Session</Table.Th>
                  <Table.Th>Expires</Table.Th>
                  <Table.Th w={80} />
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {list.map((s) => (
                  <Table.Tr key={s.id}>
                    <Table.Td>
                      <Group gap="xs">
                        <Code>{s.id}</Code>
                        {s.current && (
                          <Badge size="xs" color="teal" variant="light">
                            Current
                          </Badge>
                        )}
                      </Group>
                    </Table.Td>
                    <Table.Td>{new Date(s.expiresAt).toLocaleString()}</Table.Td>
                    <Table.Td>
                      {!s.current && (
                        <Button size="xs" variant="subtle" color="red" onClick={() => window.confirm('End this session?') && revoke.mutate(s.id)}>
                          Revoke
                        </Button>
                      )}
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )}
        </PageState>
      </Stack>
    </Card>
  )
}

function IdentitiesPanel({ source }: { source: string }) {
  const qc = useQueryClient()
  const linked = useQuery({ queryKey: ['identities'], queryFn: api.identities })
  const providers = useQuery({ queryKey: ['sso-public'], queryFn: api.publicSsoProviders })
  const unlink = useMutation({
    mutationFn: api.unlinkIdentity,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['identities'] }),
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  const linkedSlugs = new Set((linked.data ?? []).map((i) => i.provider))
  const available = (providers.data?.providers ?? []).filter((p) => !linkedSlugs.has(p.slug))

  return (
    <Card withBorder>
      <Stack>
        <Title order={4}>Linked sign-in providers</Title>
        <PageState query={linked}>
          {(list) =>
            list.length === 0 ? (
              <Text size="sm" c="dimmed">
                No external identities linked.
              </Text>
            ) : (
              <Table verticalSpacing="xs">
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Provider</Table.Th>
                    <Table.Th>Subject</Table.Th>
                    <Table.Th>Last sign-in</Table.Th>
                    <Table.Th w={90} />
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {list.map((i) => (
                    <Table.Tr key={i.provider}>
                      <Table.Td>
                        <Text fw={500} size="sm">
                          {i.providerName}
                        </Text>
                      </Table.Td>
                      <Table.Td>
                        <Code>{i.subject}</Code>
                      </Table.Td>
                      <Table.Td>{i.lastLogin ? timeAgo(i.lastLogin) : 'Never'}</Table.Td>
                      <Table.Td>
                        {source !== i.provider && (
                          <Button size="xs" variant="subtle" color="red" onClick={() => unlink.mutate(i.provider)}>
                            Unlink
                          </Button>
                        )}
                      </Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            )
          }
        </PageState>
        {available.length > 0 && (
          <Group>
            {available.map((p) => (
              <Button key={p.slug} component="a" href={`/api/v1/sso/${encodeURIComponent(p.slug)}/start?link=true`} size="xs" variant="default">
                Link {p.name}
              </Button>
            ))}
          </Group>
        )}
      </Stack>
    </Card>
  )
}

function TokensPanel() {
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
    <Stack>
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
                        <ActionIcon variant="subtle" color="red" onClick={() => window.confirm('Revoke this token? Anything using it stops working.') && remove.mutate(t.id)} aria-label={`Revoke ${t.name}`}>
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
    </Stack>
  )
}

function MyAccessPanel() {
  const access = useQuery({ queryKey: ['my-access'], queryFn: api.myAccess })
  return (
    <PageState query={access}>
      {(a) => (
        <Stack>
          <Card withBorder>
            <Stack gap="xs">
              <Title order={4}>Organization permissions</Title>
              {a.orgPermissions.length === 0 ? (
                <Text size="sm" c="dimmed">
                  None.
                </Text>
              ) : (
                <Group gap="xs">
                  {a.orgPermissions.map((p) => (
                    <Badge key={p} variant="light">
                      {p}
                    </Badge>
                  ))}
                </Group>
              )}
            </Stack>
          </Card>

          <Card withBorder>
            <Stack gap="xs">
              <Title order={4}>Groups</Title>
              {a.groups.length === 0 ? (
                <Text size="sm" c="dimmed">
                  You are not in any group.
                </Text>
              ) : (
                <Group gap="xs">
                  {a.groups.map((g) => (
                    <Badge key={g.id} variant="light" color="teal">
                      {g.name}
                    </Badge>
                  ))}
                </Group>
              )}
            </Stack>
          </Card>

          <Card withBorder>
            <Stack gap="xs">
              <Title order={4}>Role bindings</Title>
              {a.bindings.length === 0 ? (
                <Text size="sm" c="dimmed">
                  No direct or group role bindings.
                </Text>
              ) : (
                <Table verticalSpacing="xs">
                  <Table.Thead>
                    <Table.Tr>
                      <Table.Th>Scope</Table.Th>
                      <Table.Th>Target</Table.Th>
                      <Table.Th>Via</Table.Th>
                      <Table.Th>Role</Table.Th>
                    </Table.Tr>
                  </Table.Thead>
                  <Table.Tbody>
                    {a.bindings.map((b) => (
                      <Table.Tr key={b.id}>
                        <Table.Td>{b.scope.replace('_', ' ')}</Table.Td>
                        <Table.Td>{b.scopeName}</Table.Td>
                        <Table.Td>
                          {b.subjectKind === 'group' ? `Group: ${b.subjectName}` : 'Direct'}
                        </Table.Td>
                        <Table.Td>
                          <Badge variant="light">{b.role}</Badge>
                        </Table.Td>
                      </Table.Tr>
                    ))}
                  </Table.Tbody>
                </Table>
              )}
            </Stack>
          </Card>
        </Stack>
      )}
    </PageState>
  )
}
