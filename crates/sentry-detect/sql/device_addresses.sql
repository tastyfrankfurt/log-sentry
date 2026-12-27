-- Some IPS alerts name a client only by MAC address. This finds recent rows
-- that show which IP address the client had.
SELECT client_ip, message
FROM "unifi"
WHERE lower(client_mac) = {{mac}}
   OR lower(message) LIKE concat('%unifisrcclientmac=', {{mac}}, '%')
ORDER BY _timestamp DESC
