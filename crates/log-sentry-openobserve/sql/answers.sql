-- The answers that Pi-hole gave, with the devices that asked.
-- The line of an answer has only the name. So it belongs to every device that
-- looked that name up at about the same time, which can be more than one.
-- Lines can arrive out of order, so an answer can seem to come first.
SELECT
    replies._timestamp AS _timestamp, queries.client AS client,
    replies.domain AS domain, queries.qtype AS qtype, replies.reply AS answer
FROM (
    SELECT _timestamp, domain, reply FROM "pihole"
    WHERE action IN ('reply', 'cached') AND reply IS NOT NULL
) AS replies
JOIN (
    SELECT _timestamp, client, domain, qtype FROM "pihole" WHERE action = 'query'
) AS queries ON replies.domain = queries.domain
WHERE replies._timestamp >= queries._timestamp - 5000000
    AND replies._timestamp <= queries._timestamp + 10000000
GROUP BY replies._timestamp, queries.client, replies.domain, queries.qtype, replies.reply
