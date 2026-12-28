-- Some IPS alerts name a client only by MAC address. This finds recent rows
-- that show which IP address the client had.
SELECT client_ip, message
FROM "unifi"
WHERE lower(client_mac) = {{mac}}
   OR substr(split_part(lower(message), 'unifisrcclientmac=', 2), 1, 17) = {{mac}}
ORDER BY _timestamp DESC
