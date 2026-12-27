-- One row for each rule, device and target, with the most serious rules first.
-- OpenObserve writes this stream when it runs the rules from sentry-rules.
SELECT
    rule_id,
    device,
    target,
    max(detail) AS detail,
    max(rule_title) AS title,
    max(rule_level) AS level,
    max(rule_author) AS author,
    max(rule_about) AS about,
    max(rule_url) AS url,
    max(source_stream) AS source_stream,
    sum(matches) AS matches,
    max(_timestamp) AS last_seen,
    max(CASE rule_level WHEN 'critical' THEN 3 WHEN 'high' THEN 2 ELSE 1 END) AS seriousness
FROM "sigma_alerts"
GROUP BY rule_id, device, target
-- OpenObserve ignores an expression here, so it has to be a column.
ORDER BY seriousness DESC, last_seen DESC, rule_id, device, target
