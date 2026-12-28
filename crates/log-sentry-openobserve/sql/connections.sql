-- connections
-- One row for each pair of addresses and port. Pairs inside the home network are left out.
SELECT
    src_ip, dst_ip, dst_port, action,
    count(*) AS times, min(_timestamp) AS first_seen, max(_timestamp) AS last_seen
FROM ({{events}})
WHERE NOT (re_match(src_ip, {{private}}) AND re_match(dst_ip, {{private}}))
GROUP BY src_ip, dst_ip, dst_port, action
ORDER BY times DESC, src_ip, dst_ip, dst_port, action
