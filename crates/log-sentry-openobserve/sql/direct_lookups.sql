-- Lookups that devices sent straight to Unbound. A lookup through Pi-hole has
-- Pi-hole's address, which is one of the allowed ones, and is in the Pi-hole
-- logs already. Those of Unbound's own computer are left out as well.
-- Unbound writes a dot at the end of each name, and Pi-hole does not.
SELECT _timestamp, 'query' AS action, client, rtrim(domain, '.') AS domain, qtype
FROM "unbound"
WHERE log_type = 'query' AND client NOT IN ('127.0.0.1', '::1', {{allowed}})
