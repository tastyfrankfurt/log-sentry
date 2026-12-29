-- One row for each device, name and record type that it asked Unbound for.
SELECT
    client AS device, domain, qtype,
    count(*) AS queries, max(_timestamp) AS last_seen
FROM ({{lookups}})
WHERE re_match(client, {{private}})
GROUP BY client, domain, qtype
ORDER BY last_seen DESC, device, domain, qtype
