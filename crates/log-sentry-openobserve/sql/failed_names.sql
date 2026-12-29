-- The names behind a row of failed_devices.sql, over the time of that part.
SELECT queries.domain AS domain, queries.qtype AS qtype, count(*) AS queries
FROM (
    SELECT domain, qtype FROM "pihole" WHERE action = 'query' AND client = {{device}}
) AS queries
JOIN (
    SELECT domain FROM "pihole" WHERE action = 'nxdomain' GROUP BY domain
) AS missing ON queries.domain = missing.domain
GROUP BY queries.domain, queries.qtype
ORDER BY queries DESC, domain, qtype
