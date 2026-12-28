-- How much each rule stored about each device.
SELECT
    rule_id,
    max(rule_title) AS rule_title,
    device,
    count(*) AS matches,
    max(_timestamp) AS stored_at
FROM "sigma_alerts"
GROUP BY rule_id, device
