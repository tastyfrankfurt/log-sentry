-- The names that a device looked up, those that do not exist first.
SELECT queries.domain AS domain, queries.times AS times, missing.domain IS NOT NULL AS missing
FROM (
    SELECT domain, count(*) AS times
    FROM "pihole" WHERE action = 'query' AND client = {{device}}
    GROUP BY domain
) AS queries
LEFT JOIN (
    SELECT domain FROM "pihole" WHERE action = 'nxdomain' GROUP BY domain
) AS missing ON queries.domain = missing.domain
ORDER BY missing DESC, times DESC, domain
