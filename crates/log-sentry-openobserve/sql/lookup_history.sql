-- How much a device looked up in each part of the time before the end. Part 0 is
-- the last one.
-- Pi-hole's line about a missing name does not say who asked. So a name counts as
-- missing if it was missing for anyone in the same part.
SELECT
    queries.part AS part,
    sum(queries.times) AS lookups,
    count(*) AS names,
    count(missing.domain) AS missing
FROM (
    SELECT
        domain, CAST(({{end}} - _timestamp) / {{length}} AS BIGINT) AS part,
        count(*) AS times
    FROM "pihole" WHERE action = 'query' AND client = {{device}}
    GROUP BY domain, CAST(({{end}} - _timestamp) / {{length}} AS BIGINT)
) AS queries
LEFT JOIN (
    SELECT domain, CAST(({{end}} - _timestamp) / {{length}} AS BIGINT) AS part
    FROM "pihole" WHERE action = 'nxdomain'
    GROUP BY domain, CAST(({{end}} - _timestamp) / {{length}} AS BIGINT)
) AS missing ON queries.domain = missing.domain AND queries.part = missing.part
GROUP BY queries.part
ORDER BY part
