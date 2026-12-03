import { Center, Loader } from '@mantine/core'
import { useQuery } from '@tanstack/react-query'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'

import { api, ApiError } from './api'
import { Layout } from './components/Layout'
import { LoginPage } from './pages/LoginPage'
import { ProjectPage } from './pages/ProjectPage'
import { ProjectsPage } from './pages/ProjectsPage'
import { RepoPage } from './pages/RepoPage'
import { SettingsPage } from './pages/SettingsPage'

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
        <Route path="/login" element={<Navigate to="/" replace />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/:project" element={<ProjectPage />} />
        <Route path="/:project/:repo/*" element={<RepoPage />} />
      </Routes>
    </Layout>
  )
}
