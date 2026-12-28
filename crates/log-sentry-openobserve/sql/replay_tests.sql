-- What "sentry-cli replay" did to test the rules. A row covers one rule.
SELECT rule_id, device, target, min(started_at) AS started_at, max(ended_at) AS ended_at
FROM "log_sentry_replay"
WHERE result <> 'not_tested'
GROUP BY run_id, rule_id, device, target
