-- The same from Unbound, which also logs the name for other errors. It only has
-- these lines with its setting "log-replies: yes".
SELECT _timestamp, rtrim(domain, '.') AS domain, rcode FROM "unbound"
WHERE log_type = 'reply' AND rcode IN ('NXDOMAIN', 'SERVFAIL', 'REFUSED')
