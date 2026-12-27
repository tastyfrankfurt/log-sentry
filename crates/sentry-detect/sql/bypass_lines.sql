SELECT _timestamp, message
FROM "unifi"
WHERE log_type = 'firewall'
  AND dst_port IN (53, 853)
  AND src_ip = {{device}}
  AND re_not_match(dst_ip, {{private}})
ORDER BY _timestamp DESC
