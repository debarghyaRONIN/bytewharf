import { Alert, Center, Loader, Text } from '@mantine/core'
import type { UseQueryResult } from '@tanstack/react-query'
import type { ReactNode } from 'react'

import { ApiError } from '../api'

// PageState renders a query's loading and error states, and its data once it has some. With
// `empty`, an empty list shows that message instead.
export function PageState<T>({
  query,
  children,
  empty,
}: {
  query: UseQueryResult<T>
  children: (data: T) => ReactNode
  empty?: string
}) {
  if (query.isPending) {
    return (
      <Center py="xl">
        <Loader size="sm" />
      </Center>
    )
  }
  if (query.isError) {
    const notFound = query.error instanceof ApiError && query.error.status === 404
    return (
      <Alert color={notFound ? 'gray' : 'red'} title={notFound ? 'Not found' : 'Something went wrong'}>
        {notFound ? "This doesn't exist, or you don't have access to it." : query.error.message}
      </Alert>
    )
  }
  if (empty !== undefined && Array.isArray(query.data) && query.data.length === 0) {
    return (
      <Text c="dimmed" size="sm" py="md" ta="center">
        {empty}
      </Text>
    )
  }
  return <>{children(query.data)}</>
}
