-- The devices that connected to an address. What a firewall rule dropped is left
-- out.
SELECT src_ip AS device, count(*) AS times, min(_timestamp) AS first_seen
FROM "unifi"
WHERE log_type = 'firewall' AND dst_ip = {{address}} AND src_ip IS NOT NULL
  AND re_match(message, {{dropped}}) IS NOT TRUE
GROUP BY src_ip
ORDER BY times DESC, device
