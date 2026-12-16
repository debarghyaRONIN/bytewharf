import { ActionIcon, AppShell, Avatar, Button, Container, Group, Menu, Text, UnstyledButton, useMantineColorScheme } from '@mantine/core'
import { IconAnchor, IconLogout, IconMoon, IconSettings, IconShield, IconSun, IconTerminal2 } from '@tabler/icons-react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, type User } from '../api'
import { NotificationsBell } from '../pages/Builds'

export function Layout({
  user,
  twoFactorBlocked = false,
  children,
}: {
  user: User
  twoFactorBlocked?: boolean
  children: ReactNode
}) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { colorScheme, toggleColorScheme } = useMantineColorScheme()
  const access = useQuery({
    queryKey: ['my-access'],
    queryFn: api.myAccess,
    enabled: !twoFactorBlocked,
  })
  const canAdmin = !twoFactorBlocked && (user.isAdmin || (access.data?.orgPermissions.length ?? 0) > 0)

  const logout = async () => {
    try {
      await api.logout()
    } catch {
      // The session cookie is cleared either way; the server ends the session when it can.
    } finally {
      queryClient.clear()
      navigate('/login')
    }
  }

  return (
    <AppShell header={{ height: 56 }} padding="lg">
      <AppShell.Header>
        <Container size="xl" h="100%">
          <Group h="100%" justify="space-between">
            <UnstyledButton component={Link} to={twoFactorBlocked ? '/settings' : '/'}>
              <Group gap={10}>
                <span className="brand-mark">
                  <IconAnchor size={18} stroke={2.2} />
                </span>
                <Text fw={700} size="lg">
                  Bytewharf
                </Text>
              </Group>
            </UnstyledButton>
            <Group gap="xs">
              {!twoFactorBlocked && (
                <>
                  <Button
                    component={Link}
                    to="/workspaces"
                    variant="subtle"
                    color="gray"
                    size="sm"
                    leftSection={<IconTerminal2 size={16} />}
                  >
                    Workspaces
                  </Button>
                  {canAdmin && (
                    <Button
                      component={Link}
                      to="/admin"
                      variant="subtle"
                      color="gray"
                      size="sm"
                      leftSection={<IconShield size={16} />}
                    >
                      Administration
                    </Button>
                  )}
                  <NotificationsBell />
                </>
              )}
              <ActionIcon variant="subtle" color="gray" onClick={toggleColorScheme} aria-label="Toggle colour scheme">
                {colorScheme === 'dark' ? <IconSun size={18} /> : <IconMoon size={18} />}
              </ActionIcon>
              <Menu position="bottom-end" width={210}>
                <Menu.Target>
                  <UnstyledButton aria-label="Account menu">
                    <Group gap={8}>
                      <Avatar size={30} color="teal" radius="xl">
                        {user.username.slice(0, 2).toUpperCase()}
                      </Avatar>
                      <Text size="sm" fw={500} visibleFrom="xs">
                        {user.username}
                      </Text>
                    </Group>
                  </UnstyledButton>
                </Menu.Target>
                <Menu.Dropdown>
                  <Menu.Label>{user.isAdmin ? 'Site admin' : 'Signed in'}</Menu.Label>
                  <Menu.Item component={Link} to="/settings" leftSection={<IconSettings size={16} />}>
                    Account settings
                  </Menu.Item>
                  {canAdmin && (
                    <Menu.Item component={Link} to="/admin" leftSection={<IconShield size={16} />}>
                      Administration
                    </Menu.Item>
                  )}
                  <Menu.Item onClick={logout} leftSection={<IconLogout size={16} />}>
                    Sign out
                  </Menu.Item>
                </Menu.Dropdown>
              </Menu>
            </Group>
          </Group>
        </Container>
      </AppShell.Header>
      <AppShell.Main>
        <Container size="xl">{children}</Container>
      </AppShell.Main>
    </AppShell>
  )
}
