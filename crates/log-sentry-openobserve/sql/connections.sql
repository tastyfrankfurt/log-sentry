-- connections
-- One row for each pair of addresses and port. Pairs inside the home network are left out,
-- and so is what the firewall blocked from the internet, because that happens all the time.
-- The lists of known bad addresses are not in here, so the search costs the same with any list.
SELECT
    src_ip, dst_ip, dst_port, action,
    count(*) AS times, min(_timestamp) AS first_seen, max(_timestamp) AS last_seen
FROM ({{events}})
WHERE NOT (re_match(src_ip, {{private}}) AND re_match(dst_ip, {{private}}))
    AND NOT (action = 'denied' AND src_ip NOT IN ('unclear', '') AND NOT re_match(src_ip, {{private}}))
GROUP BY src_ip, dst_ip, dst_port, action
ORDER BY times DESC, src_ip, dst_ip, dst_port, action
