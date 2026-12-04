import { ActionIcon, AppShell, Avatar, Button, Container, Group, Menu, Text, UnstyledButton, useMantineColorScheme } from '@mantine/core'
import { IconAnchor, IconKey, IconLogout, IconMoon, IconSun, IconTerminal2 } from '@tabler/icons-react'
import { useQueryClient } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { api, type User } from '../api'
import { NotificationsBell } from '../pages/Builds'

export function Layout({ user, children }: { user: User; children: ReactNode }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { colorScheme, toggleColorScheme } = useMantineColorScheme()

  const logout = async () => {
    await api.logout()
    queryClient.clear()
    navigate('/login')
  }

  return (
    <AppShell header={{ height: 56 }} padding="lg">
      <AppShell.Header>
        <Container size="xl" h="100%">
          <Group h="100%" justify="space-between">
            <UnstyledButton component={Link} to="/">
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
              <NotificationsBell />
              <ActionIcon variant="subtle" color="gray" onClick={toggleColorScheme} aria-label="Toggle colour scheme">
                {colorScheme === 'dark' ? <IconSun size={18} /> : <IconMoon size={18} />}
              </ActionIcon>
              <Menu position="bottom-end" width={200}>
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
                  <Menu.Item component={Link} to="/settings" leftSection={<IconKey size={16} />}>
                    Access tokens
                  </Menu.Item>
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
