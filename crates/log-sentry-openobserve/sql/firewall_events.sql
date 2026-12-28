-- firewall_events
-- Allowed and blocked connections in the same form.
--
-- A line of a firewall rule has its own columns. The rule's name at its start
-- says what happened, such as [LAN_WAN-D-10000]: A is accept, D is drop and R is
-- reject. The rest of the line is not looked at, because it has free text.
--
-- UniFi also writes blocked connections as CEF text, event class 203. That text
-- holds device names, and a name can look like another field. So a source that
-- appears twice is "unclear", and is never taken for a device.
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
    CASE
        WHEN log_type <> 'firewall' OR log_type IS NULL THEN 'denied'
        WHEN re_match(message, '^[^=]*\[[^\]=]*-[DR]-[0-9]+\]') THEN 'denied'
        ELSE 'allowed'
    END AS action
FROM "unifi"
WHERE (
        log_type = 'firewall'
        -- Answers to mDNS and SSDP go to random ports, which looks like a scan
        -- if they are blocked.
        AND (
            re_match(message, '^[^=]*\[[^\]=]*-[DR]-[0-9]+\]')
            AND (message LIKE '% PROTO=UDP SPT=5353 %' OR message LIKE '% PROTO=UDP SPT=1900 %')
        ) IS NOT TRUE
    )
    OR (
        message LIKE '0|Ubiquiti|UniFi Network|%|203|Blocked by Firewall|%'
        AND message NOT LIKE '% proto=UDP spt=5353 %'
        AND message NOT LIKE '% proto=UDP spt=1900 %'
    )
