ALTER TABLE policies
  ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'security',
  ADD COLUMN IF NOT EXISTS severity TEXT NOT NULL DEFAULT 'high',
  ADD COLUMN IF NOT EXISTS remediation_guidance TEXT NOT NULL DEFAULT '';

ALTER TABLE findings
  ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'security';

CREATE TABLE IF NOT EXISTS baselines (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organisation_id UUID NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  environment_id UUID REFERENCES environments(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT 'linux_server',
  state JSONB NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO policies (id,organisation_id,name,status,description,category,severity,remediation_guidance)
VALUES
  ('00000000-0000-0000-0000-000000000101','00000000-0000-0000-0000-000000000001','SSH Password Authentication','enabled','PasswordAuthentication must be disabled on managed Linux servers.','ssh','high','Set PasswordAuthentication no in sshd_config and reload SSH.')
ON CONFLICT (id) DO NOTHING;

INSERT INTO policy_versions (policy_id,version,definition)
VALUES (
  '00000000-0000-0000-0000-000000000101',1,
  '{"observation_key":"PasswordAuthentication","operator":"equals","expected":"no","resource_types":["linux_server"]}'
) ON CONFLICT (policy_id,version) DO NOTHING;

INSERT INTO policies (id,organisation_id,name,status,description,category,severity,remediation_guidance)
VALUES
  ('00000000-0000-0000-0000-000000000102','00000000-0000-0000-0000-000000000001','SSH Root Login','enabled','PermitRootLogin must be disabled on managed Linux servers.','ssh','critical','Set PermitRootLogin no in sshd_config and reload SSH.')
ON CONFLICT (id) DO NOTHING;

INSERT INTO policy_versions (policy_id,version,definition)
VALUES (
  '00000000-0000-0000-0000-000000000102',1,
  '{"observation_key":"PermitRootLogin","operator":"equals","expected":"no","resource_types":["linux_server"]}'
) ON CONFLICT (policy_id,version) DO NOTHING;

INSERT INTO baselines (id,organisation_id,environment_id,name,description,resource_type,state,status)
VALUES (
  '00000000-0000-0000-0000-000000000201',
  '00000000-0000-0000-0000-000000000001',
  '00000000-0000-0000-0000-000000000002',
  'Linux Secure SSH Baseline','Requires password authentication and direct root login to be disabled.','linux_server',
  '{"PasswordAuthentication":"no","PermitRootLogin":"no"}','active'
) ON CONFLICT (id) DO NOTHING;
