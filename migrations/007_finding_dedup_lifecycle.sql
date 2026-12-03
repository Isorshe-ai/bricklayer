ALTER TABLE findings
  DROP CONSTRAINT IF EXISTS findings_resource_id_deduplication_key_status_key;

WITH ranked_open_findings AS (
  SELECT id,
         ROW_NUMBER() OVER (
           PARTITION BY resource_id, deduplication_key
           ORDER BY last_detected_at DESC, first_detected_at DESC, id
         ) AS rank
  FROM findings
  WHERE status NOT IN ('resolved', 'false_positive')
)
UPDATE findings AS finding
SET status = 'resolved',
    resolution_time = COALESCE(finding.resolution_time, NOW())
FROM ranked_open_findings AS ranked
WHERE finding.id = ranked.id
  AND ranked.rank > 1;

CREATE UNIQUE INDEX IF NOT EXISTS findings_open_deduplication_idx
  ON findings (resource_id, deduplication_key)
  WHERE status NOT IN ('resolved', 'false_positive');
