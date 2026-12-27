-- One row for each name the device looked up, closest to the alert first.
SELECT
    domain,
    qtype,
    count(*) AS queries,
    min("timestamp") AS first_seen,
    min(abs(_timestamp - {{alert_time}})) AS distance
FROM "pihole"
WHERE action = 'query' AND client = {{device}}
GROUP BY domain, qtype
ORDER BY distance, domain, qtype
