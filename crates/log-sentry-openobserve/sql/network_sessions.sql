-- network_sessions
-- UniFi's connections with Microsoft's column names. Microsoft calls this
-- schema ASIM: https://learn.microsoft.com/azure/sentinel/normalization-schema-network
SELECT
    _timestamp AS "TimeGenerated",
    src_ip AS "SrcIpAddr",
    dst_ip AS "DstIpAddr",
    dst_port AS "DstPortNumber",
    CASE
        WHEN re_match(src_ip, {{private}}) AND re_match(dst_ip, {{private}}) THEN 'Local'
        WHEN re_match(src_ip, {{private}}) THEN 'Outbound'
        WHEN re_match(dst_ip, {{private}}) THEN 'Inbound'
        ELSE 'External'
    END AS "NetworkDirection",
    CASE WHEN action = 'denied' THEN 'Failure' ELSE 'Success' END AS "EventResult",
    1 AS "EventCount",
    'Ubiquiti' AS "EventVendor",
    'UniFi' AS "EventProduct",
    CAST(NULL AS BIGINT) AS "SrcPortNumber",
    CAST(NULL AS VARCHAR) AS "NetworkProtocol",
    CAST(NULL AS BIGINT) AS "SrcBytes",
    CAST(NULL AS BIGINT) AS "DstBytes"
FROM ({{events}})
