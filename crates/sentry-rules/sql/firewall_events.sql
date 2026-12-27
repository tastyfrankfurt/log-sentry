-- firewall_events
-- Allowed and blocked connections in the same form.
--
-- UniFi writes an allowed connection to its own columns, but a blocked one as
-- CEF text, event class 203. That text also holds device names, and a name can
-- look like another field. So a source that appears twice is "unclear", and is
-- never taken for a device.
--
-- src_ip is missing on rows with an empty MAC, such as VPN traffic.
SELECT
    _timestamp,
    CASE
        WHEN log_type = 'firewall'
            THEN coalesce(src_ip, split_part(split_part(message, ' SRC=', 2), ' ', 1))
        WHEN split_part(message, ' UNIFIsrcClientIp=', 3) <> '' THEN 'unclear'
        ELSE split_part(split_part(message, ' UNIFIsrcClientIp=', 2), ' ', 1)
    END AS src_ip,
    CASE
        WHEN log_type = 'firewall' THEN dst_ip
        ELSE split_part(split_part(message, ' UNIFIdstDeviceIp=', 2), ' ', 1)
    END AS dst_ip,
    CASE
        WHEN log_type = 'firewall' THEN CAST(dst_port AS BIGINT)
        ELSE TRY_CAST(split_part(split_part(message, ' dpt=', 2), ' ', 1) AS BIGINT)
    END AS dst_port,
    CASE WHEN log_type = 'firewall' THEN 'allowed' ELSE 'denied' END AS action
FROM "unifi"
WHERE log_type = 'firewall'
    OR (
        message LIKE '0|Ubiquiti|UniFi Network|%|203|Blocked by Firewall|%'
        -- Answers to mDNS and SSDP go to random ports, which looks like a scan.
        AND message NOT LIKE '% proto=UDP spt=5353 %'
        AND message NOT LIKE '% proto=UDP spt=1900 %'
    )
