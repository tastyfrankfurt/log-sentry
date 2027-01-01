-- The connections from an address in each part of the time before the end. Part 0
-- is the last one. The hours say how regular the contact with the target is.
SELECT
    part,
    sum(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END) AS allowed,
    sum(CASE WHEN action = 'denied' THEN 1 ELSE 0 END) AS blocked,
    sum(CASE WHEN dst_ip = {{target}} THEN 1 ELSE 0 END) AS to_target,
    count(DISTINCT CASE WHEN dst_ip = {{target}} THEN hour END) AS target_hours
FROM (
    SELECT
        action, dst_ip,
        CAST(({{end}} - _timestamp) / {{length}} AS BIGINT) AS part,
        CAST(({{end}} - _timestamp) / 3600000000 AS BIGINT) AS hour
    FROM ({{events}})
    WHERE src_ip = {{device}}
)
GROUP BY part
ORDER BY part
