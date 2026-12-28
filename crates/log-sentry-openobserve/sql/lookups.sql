-- lookups
-- One row for each device and name that it looked up.
SELECT
    client, domain,
    count(*) AS times, min(_timestamp) AS first_seen, max(_timestamp) AS last_seen
FROM "pihole"
WHERE action = 'query'
GROUP BY client, domain
ORDER BY times DESC, client, domain
