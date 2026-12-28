-- One row for each address and port that the device connected to.
SELECT dst_ip, dst_port, count(*) AS times, min(_timestamp) AS first_seen
FROM "unifi"
WHERE log_type = 'firewall' AND src_ip = {{device}}
GROUP BY dst_ip, dst_port
ORDER BY times DESC, dst_ip, dst_port
