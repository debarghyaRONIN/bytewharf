import {
  ActionIcon,
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Code,
  Group,
  NumberInput,
  PasswordInput,
  Select,
  Stack,
  Text,
  TextInput,
  Title,
  Tooltip,
} from '@mantine/core'
import { notifications } from '@mantine/notifications'
import { IconPencil, IconPlugConnected, IconPlus, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api, type ConnectorKind, type SecretConnector } from '../api'
import { PageState } from './PageState'
import { timeAgo } from '../pages/RepoPage'

const kindLabels: Record<ConnectorKind, string> = {
  vault: 'HashiCorp Vault',
  aws_secrets_manager: 'AWS Secrets Manager',
  azure_key_vault: 'Azure Key Vault',
}

const authModesByKind: Record<ConnectorKind, { value: string; label: string }[]> = {
  vault: [
    { value: 'token', label: 'Token' },
    { value: 'approle', label: 'AppRole (role_id + secret_id)' },
  ],
  aws_secrets_manager: [
    { value: 'access_key', label: 'IAM Access Key (SigV4)' },
    { value: 'bearer_token', label: 'Bearer token' },
  ],
  azure_key_vault: [
    { value: 'client_credentials', label: 'Service Principal (client credentials)' },
    { value: 'bearer_token', label: 'Bearer token' },
  ],
}

export function ConnectorsPanel({ project }: { project?: string }) {
  const qc = useQueryClient()
  const key = ['connectors', project ?? 'org']
  const list = useQuery({
    queryKey: key,
    queryFn: () => (project ? api.projectConnectors(project) : api.orgConnectors()),
  })
  const [editing, setEditing] = useState<SecretConnector | 'new' | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: key })

  const remove = useMutation({
    mutationFn: (id: number) => (project ? api.deleteProjectConnector(project, id) : api.deleteOrgConnector(id)),
    onSuccess: refresh,
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  const test = useMutation({
    mutationFn: (id: number) => (project ? api.testProjectConnector(project, id) : api.testOrgConnector(id)),
    onSuccess: (res) => {
      refresh()
      notifications.show({
        color: res.ok ? 'teal' : 'red',
        message: res.ok ? 'Connection and authentication succeeded' : res.error || 'Connection failed',
      })
    },
    onError: (e: Error) => notifications.show({ color: 'red', message: e.message }),
  })

  return (
    <Stack>
      <Group justify="space-between">
        <div>
          <Title order={4}>{project ? 'External secret connectors' : 'Organization secret connectors'}</Title>
          <Text size="sm" c="dimmed">
            Connect HashiCorp Vault, AWS Secrets Manager, or Azure Key Vault to resolve secrets at runtime without storing
            their values locally.
          </Text>
        </div>
        {!editing && (
          <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setEditing('new')}>
            Add connector
          </Button>
        )}
      </Group>

      {editing && (
        <ConnectorForm
          project={project}
          initial={editing === 'new' ? undefined : editing}
          onDone={() => {
            setEditing(null)
            refresh()
          }}
        />
      )}

      <PageState query={list}>
        {(items) =>
          items.length === 0 ? (
            <Text size="sm" c="dimmed">
              No secret connectors configured.
            </Text>
          ) : (
            <Stack>
              {items.map((c) => {
                const editable = !project || c.scope === 'project'
                return (
                  <Card key={c.id} withBorder>
                    <Group justify="space-between" wrap="nowrap">
                      <Stack gap={4}>
                        <Group gap="xs">
                          <Text fw={600}>{c.name}</Text>
                          <Code>{c.slug}</Code>
                          <Badge variant="light">{kindLabels[c.kind] ?? c.kind}</Badge>
                          <Badge variant="light" color="gray">
                            {c.authMode}
                          </Badge>
                          {project && c.scope === 'org' && (
                            <Badge variant="light" color="blue">
                              organization
                            </Badge>
                          )}
                          {!c.enabled && (
                            <Badge variant="light" color="gray">
                              disabled
                            </Badge>
                          )}
                          {c.lastStatus && (
                            <Badge variant="light" color={c.lastStatus === 'ok' ? 'teal' : 'red'}>
                              {c.lastStatus === 'ok' ? 'verified' : 'failed'}
                            </Badge>
                          )}
                        </Group>
                        {c.lastTestedAt && (
                          <Text size="xs" c={c.lastStatus === 'error' ? 'red' : 'dimmed'}>
                            Tested {timeAgo(c.lastTestedAt)}
                            {c.lastError ? `: ${c.lastError}` : ''}
                          </Text>
                        )}
                      </Stack>
                      <Group gap={4} wrap="nowrap">
                        <Tooltip label="Test authentication and connection">
                          <ActionIcon
                            variant="subtle"
                            color="teal"
                            loading={test.isPending && test.variables === c.id}
                            onClick={() => test.mutate(c.id)}
                            aria-label={`Test ${c.name}`}
                          >
                            <IconPlugConnected size={16} />
                          </ActionIcon>
                        </Tooltip>
                        {editable && (
                          <>
                            <ActionIcon variant="subtle" onClick={() => setEditing(c)} aria-label={`Edit ${c.name}`}>
                              <IconPencil size={16} />
                            </ActionIcon>
                            <ActionIcon
                              variant="subtle"
                              color="red"
                              onClick={() => window.confirm(`Delete connector ${c.name}?`) && remove.mutate(c.id)}
                              aria-label={`Delete ${c.name}`}
                            >
                              <IconTrash size={16} />
                            </ActionIcon>
                          </>
                        )}
                      </Group>
                    </Group>
                  </Card>
                )
              })}
            </Stack>
          )
        }
      </PageState>
    </Stack>
  )
}

function ConnectorForm({
  project,
  initial,
  onDone,
}: {
  project?: string
  initial?: SecretConnector
  onDone: () => void
}) {
  const cfg = (initial?.config ?? {}) as Record<string, unknown>
  const str = (k: string, def = '') => (typeof cfg[k] === 'string' ? (cfg[k] as string) : def)
  const num = (k: string, def: number) => (typeof cfg[k] === 'number' ? (cfg[k] as number) : def)

  const [kind, setKind] = useState<ConnectorKind>(initial?.kind ?? 'vault')
  const [authMode, setAuthMode] = useState(initial?.authMode ?? authModesByKind[kind][0].value)
  const [slug, setSlug] = useState(initial?.slug ?? '')
  const [name, setName] = useState(initial?.name ?? '')
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  const [secret, setSecret] = useState('')
  const [changeSecret, setChangeSecret] = useState(!initial)

  // Vault
  const [vaultAddr, setVaultAddr] = useState(str('address'))
  const [vaultNs, setVaultNs] = useState(str('namespace'))
  const [vaultMount, setVaultMount] = useState(str('mount', 'secret'))
  const [kvVersion, setKvVersion] = useState(num('kvVersion', 2))
  const [roleId, setRoleId] = useState(str('roleId'))

  // AWS
  const [region, setRegion] = useState(str('region', 'us-east-1'))
  const [endpoint, setEndpoint] = useState(str('endpoint'))
  const [accessKeyId, setAccessKeyId] = useState(str('accessKeyId'))
  const [sessionToken, setSessionToken] = useState(str('sessionToken'))

  // Azure
  const [vaultUrl, setVaultUrl] = useState(str('vaultUrl'))
  const [tenantId, setTenantId] = useState(str('tenantId'))
  const [clientId, setClientId] = useState(str('clientId'))
  const [tokenEndpoint, setTokenEndpoint] = useState(str('tokenEndpoint'))
  const [apiVersion, setApiVersion] = useState(str('apiVersion', '7.4'))

  const buildConfig = (): Record<string, unknown> => {
    if (kind === 'vault') {
      return {
        address: vaultAddr.trim(),
        namespace: vaultNs.trim(),
        mount: vaultMount.trim(),
        kvVersion,
        roleId: roleId.trim(),
      }
    }
    if (kind === 'aws_secrets_manager') {
      return {
        region: region.trim(),
        endpoint: endpoint.trim(),
        accessKeyId: accessKeyId.trim(),
        sessionToken: sessionToken.trim(),
      }
    }
    return {
      vaultUrl: vaultUrl.trim(),
      tenantId: tenantId.trim(),
      clientId: clientId.trim(),
      tokenEndpoint: tokenEndpoint.trim(),
      apiVersion: apiVersion.trim(),
    }
  }

  const save = useMutation({
    mutationFn: () => {
      const payload = {
        slug,
        name,
        kind,
        authMode,
        config: buildConfig(),
        enabled,
        ...(changeSecret ? { secret } : {}),
      }
      if (project) {
        return initial
          ? api.updateProjectConnector(project, initial.id, payload)
          : api.createProjectConnector(project, payload)
      }
      return initial ? api.updateOrgConnector(initial.id, payload) : api.createOrgConnector(payload)
    },
    onSuccess: onDone,
  })

  return (
    <Card withBorder>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <Stack>
          {save.error && <Alert color="red">{save.error.message}</Alert>}
          <Group grow align="flex-start">
            <Select
              label="Backend"
              data={[
                { value: 'vault', label: 'HashiCorp Vault' },
                { value: 'aws_secrets_manager', label: 'AWS Secrets Manager' },
                { value: 'azure_key_vault', label: 'Azure Key Vault' },
              ]}
              value={kind}
              disabled={Boolean(initial)}
              allowDeselect={false}
              onChange={(v) => {
                if (!v) return
                const next = v as ConnectorKind
                setKind(next)
                setAuthMode(authModesByKind[next][0].value)
              }}
            />
            <Select
              label="Authentication method"
              data={authModesByKind[kind]}
              value={authMode}
              allowDeselect={false}
              onChange={(v) => v && setAuthMode(v)}
            />
          </Group>
          <Group grow align="flex-start">
            <TextInput label="Connector ID" placeholder="prod-vault" value={slug} onChange={(e) => setSlug(e.currentTarget.value.toLowerCase())} required />
            <TextInput label="Display name" placeholder="Production Vault" value={name} onChange={(e) => setName(e.currentTarget.value)} required />
          </Group>

          {kind === 'vault' && (
            <Stack>
              <Group grow align="flex-start">
                <TextInput label="Vault address" placeholder="https://vault.example:8200" value={vaultAddr} onChange={(e) => setVaultAddr(e.currentTarget.value)} required />
                <TextInput label="Namespace (optional)" value={vaultNs} onChange={(e) => setVaultNs(e.currentTarget.value)} />
              </Group>
              <Group grow align="flex-start">
                <TextInput label="KV mount" value={vaultMount} onChange={(e) => setVaultMount(e.currentTarget.value)} required />
                <NumberInput label="KV version" min={1} max={2} value={kvVersion} onChange={(v) => setKvVersion(Number(v) || 2)} />
                {authMode === 'approle' && (
                  <TextInput label="AppRole role_id" value={roleId} onChange={(e) => setRoleId(e.currentTarget.value)} required />
                )}
              </Group>
            </Stack>
          )}

          {kind === 'aws_secrets_manager' && (
            <Stack>
              <Group grow align="flex-start">
                <TextInput label="AWS region" value={region} onChange={(e) => setRegion(e.currentTarget.value)} required />
                <TextInput label="Custom endpoint (optional)" placeholder="https://..." value={endpoint} onChange={(e) => setEndpoint(e.currentTarget.value)} />
              </Group>
              {authMode === 'access_key' && (
                <Group grow align="flex-start">
                  <TextInput label="Access key ID" value={accessKeyId} onChange={(e) => setAccessKeyId(e.currentTarget.value)} required />
                  <TextInput label="Session token (optional)" value={sessionToken} onChange={(e) => setSessionToken(e.currentTarget.value)} />
                </Group>
              )}
            </Stack>
          )}

          {kind === 'azure_key_vault' && (
            <Stack>
              <Group grow align="flex-start">
                <TextInput label="Vault URL" placeholder="https://my-vault.vault.azure.net" value={vaultUrl} onChange={(e) => setVaultUrl(e.currentTarget.value)} required />
                <TextInput label="API version" value={apiVersion} onChange={(e) => setApiVersion(e.currentTarget.value)} />
              </Group>
              {authMode === 'client_credentials' && (
                <Group grow align="flex-start">
                  <TextInput label="Tenant ID" value={tenantId} onChange={(e) => setTenantId(e.currentTarget.value)} required />
                  <TextInput label="Client ID" value={clientId} onChange={(e) => setClientId(e.currentTarget.value)} required />
                  <TextInput label="Token endpoint override (optional)" value={tokenEndpoint} onChange={(e) => setTokenEndpoint(e.currentTarget.value)} />
                </Group>
              )}
            </Stack>
          )}

          {initial && (
            <Checkbox
              label={initial.hasSecret ? 'Replace stored credential' : 'Set credential'}
              checked={changeSecret}
              onChange={(e) => setChangeSecret(e.currentTarget.checked)}
            />
          )}
          {changeSecret && (
            <PasswordInput
              label={
                kind === 'vault'
                  ? authMode === 'approle'
                    ? 'AppRole secret_id'
                    : 'Vault token'
                  : kind === 'aws_secrets_manager'
                    ? authMode === 'access_key'
                      ? 'AWS secret access key'
                      : 'Bearer token'
                    : authMode === 'client_credentials'
                      ? 'Client secret'
                      : 'Bearer token'
              }
              value={secret}
              onChange={(e) => setSecret(e.currentTarget.value)}
              autoComplete="new-password"
              required={!initial}
            />
          )}

          <Checkbox label="Enabled" checked={enabled} onChange={(e) => setEnabled(e.currentTarget.checked)} />

          <Group justify="flex-end">
            <Button variant="subtle" color="gray" onClick={onDone}>
              Cancel
            </Button>
            <Button type="submit" loading={save.isPending}>
              {initial ? 'Save connector' : 'Create connector'}
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}
