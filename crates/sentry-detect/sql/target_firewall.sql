-- The devices that connected to an address.
SELECT src_ip AS device, count(*) AS times, min(_timestamp) AS first_seen
FROM "unifi"
WHERE log_type = 'firewall' AND dst_ip = {{address}} AND src_ip IS NOT NULL
GROUP BY src_ip
ORDER BY times DESC, device
