-- device_blocked
-- Connections that the firewall blocked, as CEF text. Event class 203 is
-- "Blocked by Firewall". The text can name the device in another field too, so
-- the source is checked again after this.
SELECT _timestamp, message
FROM "unifi"
WHERE message LIKE '0|Ubiquiti|UniFi Network|%|203|Blocked by Firewall|%'
  AND strpos(message, {{device}}) > 0
ORDER BY _timestamp DESC
