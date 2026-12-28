-- Who looked up the name that a test of the rules made up.
SELECT client
FROM "pihole"
WHERE action = 'query' AND domain = {{domain}}
