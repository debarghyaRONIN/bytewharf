import { ActionIcon, Badge, Button, Card, Checkbox, Group, NumberInput, Stack, Text, TextInput, Tooltip } from '@mantine/core'
import { IconPencil, IconPlus, IconShieldLock, IconTrash } from '@tabler/icons-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'

import { api, type BranchRule, type BranchRuleSettings, type Repo } from '../api'
import { PageState } from '../components/PageState'

const blank: BranchRuleSettings = {
  pattern: '',
  requirePullRequest: true,
  requiredApprovals: 1,
  dismissStaleApprovals: true,
  requirePipeline: false,
  blockForcePush: true,
  blockDeletion: true,
  adminsBypass: false,
  requireCodeOwnerReview: false,
  requireSignedCommits: false,
  requireMergeQueue: false,
}

/** What a rule asks for, as short labels. */
function summary(r: BranchRuleSettings) {
  const out: string[] = []
  if (r.requirePullRequest) out.push('pull requests only')
  if (r.requiredApprovals > 0)
    out.push(`${r.requiredApprovals} approval${r.requiredApprovals === 1 ? '' : 's'}${r.dismissStaleApprovals ? ' of latest commit' : ''}`)
  if (r.requireCodeOwnerReview) out.push('code owner review')
  if (r.requirePipeline) out.push('passing pipeline')
  if (r.requireMergeQueue) out.push('merge queue')
  if (r.requireSignedCommits) out.push('signed commits')
  if (r.blockForcePush) out.push('no force push')
  if (r.blockDeletion) out.push('no deletion')
  if (r.adminsBypass) out.push('admins may bypass')
  return out
}

export function BranchRules({ repo }: { repo: Repo }) {
  const project = useQuery({ queryKey: ['project', repo.project], queryFn: () => api.project(repo.project) })
  const rules = useQuery({
    queryKey: ['branch-rules', repo.project, repo.slug],
    queryFn: () => api.branchRules(repo.project, repo.slug),
  })
  const [adding, setAdding] = useState(false)
  const canEdit = project.data?.permissions.includes('repos.manage') ?? false

  return (
    <PageState query={rules}>
      {(list) => (
        <Stack>
          <Group justify="space-between">
            <Text size="sm" c="dimmed">
              Rules protect the branches their pattern matches; <code>*</code> matches any characters, including{' '}
              <code>/</code>. Where several rules match, the strictest setting of each applies.
            </Text>
            {canEdit && !adding && (
              <Button size="xs" leftSection={<IconPlus size={14} />} onClick={() => setAdding(true)}>
                Add rule
              </Button>
            )}
          </Group>
          {adding && <RuleForm repo={repo} initial={blank} onDone={() => setAdding(false)} />}
          {list.length === 0 && !adding && (
            <Card withBorder p="lg">
              <Text fw={600}>No branch rules</Text>
              <Text size="sm" c="dimmed">
                Anyone with the writer role can push to, force-push and delete any branch.
              </Text>
            </Card>
          )}
          {list.map((r) => (
            <RuleRow key={r.id} repo={repo} rule={r} canEdit={canEdit} />
          ))}
        </Stack>
      )}
    </PageState>
  )
}

function RuleRow({ repo, rule, canEdit }: { repo: Repo; rule: BranchRule; canEdit: boolean }) {
  const qc = useQueryClient()
  const [editing, setEditing] = useState(false)
  const remove = useMutation({
    mutationFn: () => api.deleteBranchRule(repo.project, repo.slug, rule.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['branch-rules', repo.project, repo.slug] }),
  })
  if (editing) return <RuleForm repo={repo} initial={rule} id={rule.id} onDone={() => setEditing(false)} />

  return (
    <Card withBorder>
      <Group justify="space-between" wrap="nowrap">
        <Stack gap={6}>
          <Group gap="xs">
            <IconShieldLock size={18} color="var(--mantine-color-teal-6)" />
            <Text fw={600} ff="monospace">
              {rule.pattern}
            </Text>
          </Group>
          <Group gap={6}>
            {summary(rule).map((s) => (
              <Badge key={s} variant="light" color={s.startsWith('admins') ? 'orange' : 'gray'} size="sm">
                {s}
              </Badge>
            ))}
          </Group>
          {remove.error && (
            <Text size="xs" c="red">
              {remove.error.message}
            </Text>
          )}
        </Stack>
        {canEdit && (
          <Group gap={4} wrap="nowrap">
            <Tooltip label="Edit rule">
              <ActionIcon variant="subtle" aria-label={`Edit rule ${rule.pattern}`} onClick={() => setEditing(true)}>
                <IconPencil size={16} />
              </ActionIcon>
            </Tooltip>
            <Tooltip label="Delete rule">
              <ActionIcon
                variant="subtle"
                color="red"
                aria-label={`Delete rule ${rule.pattern}`}
                loading={remove.isPending}
                onClick={() => window.confirm(`Delete the rule for ${rule.pattern}?`) && remove.mutate()}
              >
                <IconTrash size={16} />
              </ActionIcon>
            </Tooltip>
          </Group>
        )}
      </Group>
    </Card>
  )
}

function RuleForm({ repo, initial, id, onDone }: { repo: Repo; initial: BranchRuleSettings; id?: number; onDone: () => void }) {
  const qc = useQueryClient()
  const [r, setR] = useState<BranchRuleSettings>({
    pattern: initial.pattern,
    requirePullRequest: initial.requirePullRequest,
    requiredApprovals: initial.requiredApprovals,
    dismissStaleApprovals: initial.dismissStaleApprovals,
    requirePipeline: initial.requirePipeline,
    blockForcePush: initial.blockForcePush,
    blockDeletion: initial.blockDeletion,
    adminsBypass: initial.adminsBypass,
    requireCodeOwnerReview: initial.requireCodeOwnerReview,
    requireSignedCommits: initial.requireSignedCommits,
    requireMergeQueue: initial.requireMergeQueue,
  })
  const save = useMutation({
    mutationFn: () =>
      id === undefined
        ? api.createBranchRule(repo.project, repo.slug, r)
        : api.updateBranchRule(repo.project, repo.slug, id, r),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['branch-rules', repo.project, repo.slug] })
      onDone()
    },
  })
  const flag = (key: keyof BranchRuleSettings, label: string, description: string) => (
    <Checkbox
      label={label}
      description={description}
      checked={r[key] as boolean}
      onChange={(e) => {
        const checked = e.currentTarget.checked
        setR((cur) => ({ ...cur, [key]: checked }))
      }}
    />
  )

  return (
    <Card withBorder>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <Stack>
          <TextInput
            label="Branch pattern"
            placeholder="main or release/*"
            required
            value={r.pattern}
            onChange={(e) => {
              const pattern = e.currentTarget.value
              setR((cur) => ({ ...cur, pattern }))
            }}
            w={320}
          />
          {flag('requirePullRequest', 'Require a pull request', 'Existing branches change only by merging; pushes to them are refused.')}
          <NumberInput
            label="Required approvals"
            description="Approving reviews from writers other than the author; changes requested also block."
            min={0}
            max={10}
            w={320}
            value={r.requiredApprovals}
            onChange={(v) => setR((cur) => ({ ...cur, requiredApprovals: typeof v === 'number' ? v : 0 }))}
          />
          {flag('dismissStaleApprovals', 'Only count approvals of the latest commit', 'A new push needs a fresh review.')}
          {flag(
            'requireCodeOwnerReview',
            'Require code owner review',
            'Each changed path needs an approval from an owner named in the target branch’s CODEOWNERS file.',
          )}
          {flag('requirePipeline', 'Require a passing pipeline', 'The latest run on the pull request’s commit must succeed.')}
          {flag(
            'requireMergeQueue',
            'Merge through the merge queue',
            'Pull requests are queued, tested as merged, then landed one at a time.',
          )}
          {flag(
            'requireSignedCommits',
            'Require signed commits',
            'Every commit a push adds must carry a signature from a key registered to its committer.',
          )}
          {flag('blockForcePush', 'Block force pushes', 'Pushes must not rewrite the branch’s history.')}
          {flag('blockDeletion', 'Block deletion', 'The branch cannot be deleted by a push.')}
          {flag('adminsBypass', 'Let project admins bypass', 'Admins may push past the rule, and merge past it when they choose to.')}
          {save.error && (
            <Text size="sm" c="red">
              {save.error.message}
            </Text>
          )}
          <Group>
            <Button type="submit" loading={save.isPending}>
              {id === undefined ? 'Create rule' : 'Save rule'}
            </Button>
            <Button variant="default" onClick={onDone}>
              Cancel
            </Button>
          </Group>
        </Stack>
      </form>
    </Card>
  )
}
