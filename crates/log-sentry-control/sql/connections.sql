-- The connections with addresses on the lists of known bad addresses, which the rules
-- service stores. The matches of other rules have no lists.
SELECT
    first_seen, last_seen, device, target, lists, direction, action, dst_port, matches
FROM "sigma_alerts"
WHERE source_stream = 'unifi' AND lists IS NOT NULL AND lists <> ''
ORDER BY last_seen, device, target, dst_port, action
