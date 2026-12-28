-- device_blocked
-- Connections that the firewall blocked. UniFi writes them as CEF text, event
-- class 203 is "Blocked by Firewall", or as a line of the firewall rule that
-- dropped them. The CEF text can name the device in another field too, so the
-- source is checked again after this.
SELECT _timestamp, message
FROM "unifi"
WHERE (
        message LIKE '0|Ubiquiti|UniFi Network|%|203|Blocked by Firewall|%'
        AND strpos(message, {{device}}) > 0
    )
    OR (
        log_type = 'firewall'
        AND re_match(message, {{dropped}})
        AND coalesce(src_ip, split_part(split_part(message, ' SRC=', 2), ' ', 1)) = {{device}}
    )
ORDER BY _timestamp DESC
