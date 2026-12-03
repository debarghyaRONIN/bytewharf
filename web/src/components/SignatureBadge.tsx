import { Badge, Tooltip } from '@mantine/core'
import { IconRosetteDiscountCheck, IconRosetteDiscount } from '@tabler/icons-react'

import type { Verification } from '../api'

/** Shows whether a signed commit's signature checks out against a registered key. */
export function SignatureBadge({ verification }: { verification?: Verification }) {
  if (!verification) return null
  if (verification.verified) {
    return (
      <Tooltip label={`Signed by ${verification.signer} with a registered key`}>
        <Badge variant="light" color="teal" size="sm" leftSection={<IconRosetteDiscountCheck size={12} />}>
          Verified
        </Badge>
      </Tooltip>
    )
  }
  return (
    <Tooltip label={verification.reason ?? 'The signature could not be verified'}>
      <Badge variant="light" color="gray" size="sm" leftSection={<IconRosetteDiscount size={12} />}>
        Unverified
      </Badge>
    </Tooltip>
  )
}
