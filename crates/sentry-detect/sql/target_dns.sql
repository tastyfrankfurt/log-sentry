-- The devices that looked up a name.
SELECT client AS device, count(*) AS times, min(_timestamp) AS first_seen
FROM "pihole"
WHERE action = 'query' AND domain = {{domain}}
GROUP BY client
ORDER BY times DESC, device
