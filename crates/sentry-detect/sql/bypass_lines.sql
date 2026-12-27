SELECT _timestamp, message
FROM "unifi"
WHERE log_type = 'firewall'
  AND dst_port IN (53, 853)
  AND coalesce(src_ip, split_part(split_part(message, ' SRC=', 2), ' ', 1)) = {{device}}
  AND re_not_match(dst_ip, {{private}})
ORDER BY _timestamp DESC
