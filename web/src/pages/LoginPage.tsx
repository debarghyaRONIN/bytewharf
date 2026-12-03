import { Alert, Anchor, Button, Center, Paper, PasswordInput, Stack, Text, TextInput, Title } from '@mantine/core'
import { IconAnchor } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'

import { api } from '../api'

export function LoginPage() {
  const setup = useQuery({ queryKey: ['setup'], queryFn: api.setup })
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [login, setLogin] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [params] = useSearchParams()

  const firstUser = setup.data?.needsFirstUser ?? false
  const signingUp = firstUser || mode === 'signup'

  const submit = useMutation({
    mutationFn: () => (signingUp ? api.signup(login, email, password) : api.login(login, password)),
    onSuccess: (user) => {
      queryClient.setQueryData(['me'], user)
      const next = params.get('next')
      // Only follow same-site paths, never "//evil.example".
      navigate(next && next.startsWith('/') && !next.startsWith('//') ? next : '/', { replace: true })
    },
  })

  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    submit.mutate()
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

            {submit.error && <Alert color="red">{submit.error.message}</Alert>}

            <TextInput
              label={signingUp ? 'Username' : 'Username or email'}
              value={login}
              onChange={(e) => setLogin(e.currentTarget.value)}
              autoComplete="username"
              required
              autoFocus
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
