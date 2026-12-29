-- The lookups of home devices with Microsoft's column names. Microsoft calls
-- this schema ASIM: https://learn.microsoft.com/azure/sentinel/normalization-schema-dns
-- A lookup that got two different errors is there twice.
-- 'NA' is Microsoft's word for a result that is not known. Those of Pi-hole's own
-- computer are left out, because it is not one of the devices that ask it.
SELECT
    _timestamp AS "TimeGenerated",
    _timestamp AS "EventStartTime",
    _timestamp AS "EventEndTime",
    client AS "SrcIpAddr",
    domain AS "DnsQuery",
    domain AS "Domain",
    qtype AS "DnsQueryTypeName",
    rcode AS "EventResultDetails",
    rcode AS "DnsResponseCodeName",
    CASE WHEN rcode = 'NA' THEN 'NA' ELSE 'Failure' END AS "EventResult",
    1 AS "EventCount",
    'Pi-hole' AS "EventVendor",
    'Pi-hole' AS "EventProduct",
    'pihole' AS "Dvc",
    '' AS "_ResourceId",
    CAST(NULL AS VARCHAR) AS "DnsResponseName"
FROM ({{lookups}})
WHERE client NOT IN ('127.0.0.1', '::1')
