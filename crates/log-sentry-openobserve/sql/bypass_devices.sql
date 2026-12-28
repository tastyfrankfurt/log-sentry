-- Devices on the home network that sent DNS (53) or DNS over TLS (853) to a
-- public address, without going through an allowed resolver.
-- src_ip is missing on rows with an empty MAC, such as VPN traffic, so the
-- address is then read from the message.
SELECT device AS src_ip, max(_timestamp) AS last_seen
FROM (
    SELECT
        _timestamp,
        dst_ip,
        coalesce(src_ip, split_part(split_part(message, ' SRC=', 2), ' ', 1)) AS device
    FROM "unifi"
    WHERE log_type = 'firewall' AND dst_port IN (53, 853)
)
WHERE device NOT IN ({{allowed}})
  AND re_match(device, {{private}})
  AND re_not_match(dst_ip, {{private}})
GROUP BY device
ORDER BY last_seen DESC, device
