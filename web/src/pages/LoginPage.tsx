import { Alert, Anchor, Button, Center, Divider, Paper, PasswordInput, Stack, Text, TextInput, Title } from '@mantine/core'
import { IconAnchor, IconShieldCheck } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'

import { api } from '../api'
import { safeNext } from '../App'

export function LoginPage() {
  const [params] = useSearchParams()
  const next = safeNext(params.get('next'))
  const ssoError = params.get('ssoError')
  const setup = useQuery({ queryKey: ['setup'], queryFn: api.setup })
  const sso = useQuery({
    queryKey: ['sso-public'],
    queryFn: api.publicSsoProviders,
    enabled: setup.data !== undefined && !setup.data.needsFirstUser,
  })
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [login, setLogin] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [ticket, setTicket] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const queryClient = useQueryClient()

  const firstUser = setup.data?.needsFirstUser ?? false
  const signingUp = firstUser || mode === 'signup'
  const providers = sso.data?.providers ?? []
  const adminsOnly = sso.data?.settings.passwordLogin === 'admins'

  const submit = useMutation({
    mutationFn: () => (signingUp ? api.signup(login, email, password) : api.login(login, password)),
    onSuccess: (res) => {
      if ('twoFactorRequired' in res) {
        setTicket(res.ticket)
        setCode('')
        return
      }
      // Signing in swaps to the signed-in routes, where /login forwards to ?next.
      queryClient.setQueryData(['me'], res)
    },
  })

  const verify = useMutation({
    mutationFn: () => api.loginSecondFactor(ticket!, code),
    onSuccess: (user) => {
      queryClient.setQueryData(['me'], user)
    },
  })

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    submit.mutate()
  }

  const onVerify = (e: FormEvent) => {
    e.preventDefault()
    verify.mutate()
  }

  if (ticket) {
    return (
      <Center mih="100vh" p="md">
        <Paper withBorder shadow="sm" p="xl" w={400} maw="100%">
          <form onSubmit={onVerify}>
            <Stack>
              <Stack gap={4} align="center">
                <span className="brand-mark" style={{ width: 44, height: 44, borderRadius: 12 }}>
                  <IconShieldCheck size={24} />
                </span>
                <Title order={2}>Two-factor check</Title>
                <Text c="dimmed" size="sm" ta="center">
                  Enter the six-digit code from your authenticator app, or a recovery code.
                </Text>
              </Stack>

              {verify.error && <Alert color="red">{verify.error.message}</Alert>}

              <TextInput
                label="Code"
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(e.currentTarget.value)}
                autoComplete="one-time-code"
                required
                autoFocus
              />
              <Button type="submit" loading={verify.isPending} fullWidth>
                Verify
              </Button>
              <Button
                variant="subtle"
                color="gray"
                onClick={() => {
                  setTicket(null)
                  setCode('')
                  verify.reset()
                }}
              >
                Back to sign in
              </Button>
            </Stack>
          </form>
        </Paper>
      </Center>
    )
  }

  return (
    <Center mih="100vh" p="md">
      <Paper withBorder shadow="sm" p="xl" w={400} maw="100%">
        <form onSubmit={onSubmit}>
          <Stack>
            <Stack gap={4} align="center">
              <span className="brand-mark" style={{ width: 44, height: 44, borderRadius: 12 }}>
                <IconAnchor size={26} />
              </span>
              <Title order={2}>Bytewharf</Title>
              <Text c="dimmed" size="sm" ta="center">
                {firstUser
                  ? 'Create the first account. It becomes the site admin.'
                  : signingUp
                    ? 'Create an account'
                    : 'Sign in to continue'}
              </Text>
            </Stack>

            {ssoError && <Alert color="red">{ssoError}</Alert>}
            {submit.error && <Alert color="red">{submit.error.message}</Alert>}

            {!signingUp && providers.length > 0 && (
              <>
                <Stack gap="xs">
                  {providers.map((p) => (
                    <Button
                      key={p.slug}
                      component="a"
                      href={`/api/v1/sso/${encodeURIComponent(p.slug)}/start?next=${encodeURIComponent(next)}`}
                      variant="default"
                      fullWidth
                    >
                      Continue with {p.name}
                    </Button>
                  ))}
                </Stack>
                <Divider label={adminsOnly ? 'Site administrators & directory' : 'or'} labelPosition="center" />
              </>
            )}

            <TextInput
              label={signingUp ? 'Username' : 'Username or email'}
              value={login}
              onChange={(e) => setLogin(e.currentTarget.value)}
              autoComplete="username"
              required
              autoFocus={providers.length === 0}
            />
            {signingUp && (
              <TextInput
                label="Email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.currentTarget.value)}
                autoComplete="email"
                required
              />
            )}
            <PasswordInput
              label="Password"
              description={signingUp ? 'At least 10 characters' : undefined}
              value={password}
              onChange={(e) => setPassword(e.currentTarget.value)}
              autoComplete={signingUp ? 'new-password' : 'current-password'}
              required
            />
            <Button type="submit" loading={submit.isPending} fullWidth>
              {signingUp ? 'Create account' : 'Sign in'}
            </Button>

            {!firstUser && setup.data?.signupOpen && (
              <Text size="sm" ta="center">
                {mode === 'login' ? 'No account? ' : 'Have an account? '}
                <Anchor component="button" type="button" onClick={() => setMode(mode === 'login' ? 'signup' : 'login')}>
                  {mode === 'login' ? 'Sign up' : 'Sign in'}
                </Anchor>
              </Text>
            )}
          </Stack>
        </form>
      </Paper>
    </Center>
  )
}
