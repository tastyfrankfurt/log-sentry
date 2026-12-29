-- The lookups whose name failed at about the same time, or with ANTI those whose
-- name did not. These joins keep each lookup once, however often the name
-- failed. Lines can arrive out of order, so a failure can seem to come first.
SELECT asked._timestamp, asked.client, asked.domain, asked.qtype, {{rcode}} AS rcode
FROM ({{lookups}}) AS asked
LEFT {{kind}} JOIN ({{failures}}) AS failed
    ON asked.domain = failed.domain
    AND failed._timestamp >= asked._timestamp - 5000000
    AND failed._timestamp <= asked._timestamp + 10000000
