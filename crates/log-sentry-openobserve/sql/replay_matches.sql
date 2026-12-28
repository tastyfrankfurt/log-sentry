-- What the rules stored about the device that tests them.
SELECT rule_id, device, target, max(last_seen) AS last_seen
FROM "sigma_alerts"
WHERE device = {{device}}
GROUP BY rule_id, device, target
