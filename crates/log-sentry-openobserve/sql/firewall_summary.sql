-- firewall_summary
-- How many connections the firewall logged, as Microsoft's rules see them.
SELECT
    "NetworkDirection" AS direction, "EventResult" AS result, count(*) AS times
FROM ({{sessions}})
GROUP BY "NetworkDirection", "EventResult"
ORDER BY direction, result
