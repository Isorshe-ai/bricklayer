ALTER TABLE ansible_adapters
  ADD COLUMN IF NOT EXISTS verification_playbook_path TEXT NOT NULL DEFAULT '';
