-- Devices on the home network that sent DNS (53) or DNS over TLS (853) to a
-- public address, without going through an allowed resolver.
SELECT src_ip, max(_timestamp) AS last_seen
FROM "unifi"
WHERE log_type = 'firewall'
  AND dst_port IN (53, 853)
  AND src_ip NOT IN ({{allowed}})
  AND re_match(src_ip, {{private}})
  AND re_not_match(dst_ip, {{private}})
GROUP BY src_ip
ORDER BY last_seen DESC, src_ip
