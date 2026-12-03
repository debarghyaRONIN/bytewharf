import { Alert, Center, Loader } from '@mantine/core'
import type { UseQueryResult } from '@tanstack/react-query'
import type { ReactNode } from 'react'

import { ApiError } from '../api'

// PageState renders a query's loading and error states, and its data once it has some.
export function PageState<T>({ query, children }: { query: UseQueryResult<T>; children: (data: T) => ReactNode }) {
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
  return <>{children(query.data)}</>
}
