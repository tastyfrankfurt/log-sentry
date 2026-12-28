-- The names that Pi-hole blocked, for any device.
SELECT domain, max(_timestamp) AS last_seen
FROM "pihole"
WHERE action = 'blocked'
GROUP BY domain
ORDER BY last_seen DESC, domain
