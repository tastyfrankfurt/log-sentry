-- UniFi sends IPS alerts as CEF text. Event class 200 is "Threat Detected".
-- log_type is not used, because it is not set the same way on every alert.
SELECT _timestamp, message
FROM "unifi"
WHERE message LIKE '0|Ubiquiti|UniFi Network|%|200|Threat Detected|%'
ORDER BY _timestamp DESC
