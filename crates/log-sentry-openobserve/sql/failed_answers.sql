-- The names that a lookup failed for, and how. Neither Pi-hole's line nor
-- Unbound's says which of the home devices asked.
-- Pi-hole's line about any other error leaves out the name. For a lookup of the
-- name of an address, it has the address in place of the name. So those are not
-- found here.
SELECT _timestamp, domain, 'NXDOMAIN' AS rcode FROM "pihole" WHERE action = 'nxdomain'
