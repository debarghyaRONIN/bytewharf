import { Center, Loader } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { Navigate, Route, Routes, useLocation, useSearchParams } from 'react-router-dom'

import { api, ApiError } from './api'
import { Layout } from './components/Layout'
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

  if (me.isPending) {
    return (
      <Center h="100vh">
        <Loader />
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

  return (
    <Layout user={me.data}>
      <Routes>
        <Route path="/" element={<ProjectsPage />} />
        <Route path="/login" element={<AfterLogin />} />
        <Route path="/settings" element={<SettingsPage />} />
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
