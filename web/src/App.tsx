import { Alert, Button, Center, Loader, Stack } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { Navigate, Route, Routes, useLocation, useSearchParams } from 'react-router-dom'

import { api, ApiError } from './api'
import { Layout } from './components/Layout'
import { AdminPage } from './pages/AdminPage'
import { LoginPage } from './pages/LoginPage'
import { ProjectPage } from './pages/ProjectPage'
import { ProjectsPage } from './pages/ProjectsPage'
import { RepoPage } from './pages/RepoPage'
import { SettingsPage } from './pages/SettingsPage'
import { WorkspacesPage } from './pages/Workspaces'

export function useCurrentUser() {
  return useQuery({
    queryKey: ['me'],
    queryFn: async () => {
      try {
        return await api.me()
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) return null
        throw err
      }
    },
  })
}

export function App() {
  const me = useCurrentUser()
  const location = useLocation()
  const twoFactor = useQuery({
    queryKey: ['two-factor'],
    queryFn: api.twoFactorStatus,
    enabled: Boolean(me.data),
  })

  if (me.isPending || (me.data && twoFactor.isPending)) {
    return (
      <Center h="100vh">
        <Loader />
      </Center>
    )
  }

  if (me.isError) {
    // The server answered, but not with "signed out": say so rather than show the sign-in page.
    return (
      <Center h="100vh">
        <Stack align="center" maw={420}>
          <Alert color="red" title="Bytewharf could not load your account">
            {me.error instanceof Error ? me.error.message : 'The server did not answer.'}
          </Alert>
          <Button variant="light" onClick={() => me.refetch()}>
            Try again
          </Button>
        </Stack>
      </Center>
    )
  }

  if (!me.data) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="*"
          element={<Navigate to={`/login?next=${encodeURIComponent(location.pathname + location.search)}`} replace />}
        />
      </Routes>
    )
  }

  const twoFactorBlocked = Boolean(twoFactor.data?.required && !me.data.twoFactor)

  if (twoFactorBlocked) {
    return (
      <Layout user={me.data} twoFactorBlocked>
        <Routes>
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/settings" replace />} />
        </Routes>
      </Layout>
    )
  }

  return (
    <Layout user={me.data}>
      <Routes>
        <Route path="/" element={<ProjectsPage />} />
        <Route path="/login" element={<AfterLogin />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/admin" element={<AdminPage />} />
        <Route path="/workspaces" element={<WorkspacesPage />} />
        <Route path="/:project" element={<ProjectPage />} />
        <Route path="/:project/:repo/*" element={<RepoPage />} />
      </Routes>
    </Layout>
  )
}

/** Only same-site paths are followed, never "//evil.example" or absolute URLs. */
export function safeNext(next: string | null) {
  return next && next.startsWith('/') && !next.startsWith('//') && !next.startsWith('/\\') ? next : '/'
}

/** A signed-in visit to /login goes on to where the sign-in was meant to lead. */
function AfterLogin() {
  const [params] = useSearchParams()
  return <Navigate to={safeNext(params.get('next'))} replace />
}
