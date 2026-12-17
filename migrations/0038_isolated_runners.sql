-- Runners a site admin has confirmed run jobs in a sandbox on a machine of their own. With the
-- organization setting requireIsolatedRunners on, other runners take only jobs from projects
-- the admin trusts.
ALTER TABLE runners ADD COLUMN isolated INTEGER NOT NULL DEFAULT 0;
-- Runners an autoscale policy provisions inherit its flag.
ALTER TABLE runner_autoscale_policies ADD COLUMN isolated INTEGER NOT NULL DEFAULT 0;
