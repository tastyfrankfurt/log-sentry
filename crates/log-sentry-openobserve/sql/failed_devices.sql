-- The devices that looked up many names that do not exist, one row for each
-- part of the time in which they went over the limit.
-- Pi-hole's line about a missing name does not say who asked. So this counts the
-- lookups of a name in the same part of the time in which it was missing.
SELECT device, part, times, names, last_seen
FROM (
    SELECT
        queries.client AS device, queries.part AS part,
        count(*) AS times, count(DISTINCT queries.domain) AS names,
        max(queries._timestamp) AS last_seen
    FROM (
        SELECT _timestamp, client, domain, CAST(_timestamp / {{length}} AS BIGINT) AS part
        FROM "pihole" WHERE action = 'query'
    ) AS queries
    JOIN (
        SELECT domain, CAST(_timestamp / {{length}} AS BIGINT) AS part
        FROM "pihole" WHERE action = 'nxdomain'
        GROUP BY domain, CAST(_timestamp / {{length}} AS BIGINT)
    ) AS missing ON queries.domain = missing.domain AND queries.part = missing.part
    WHERE re_match(queries.client, {{private}}) AND queries.client NOT IN ('127.0.0.1', '::1')
    GROUP BY queries.client, queries.part
)
WHERE times > {{more_than}}
ORDER BY last_seen DESC, device
