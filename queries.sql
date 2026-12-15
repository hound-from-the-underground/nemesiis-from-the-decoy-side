-- NemesIIS from the decoy side: the queries.
-- PostgreSQL. Map the names to your own store:
--
--   http_events(source_ip inet, seen_at timestamptz, target text, method text,
--               path text, headers text, user_agent text, ja4 text)
--
--   target  = what the receiving server or decoy is (for example 'iis', 'nginx').
--   path    = the request path as received, still percent-encoded.
--   headers = the request headers as text. If you do not store them, queries 4 and 5
--             cannot be answered, which is the point made in section 5 of the article.
--   ja4     = the JA4 TLS client fingerprint, null on a plain-HTTP connection.

-- 0. The request shape. A cookieless-session segment in the path, followed by a
--    reference into the Windows component store. No legitimate client sends both.
--    Every run carries a random marker, so match the shape and never a full path.
CREATE OR REPLACE VIEW nemesiis_requests AS
SELECT *
FROM http_events
WHERE path LIKE '%/(X(%'
  AND path ILIKE '%/Windows/WinSxS/%';

-- 1. Timeline: requests, sources and targets per day.
SELECT date_trunc('day', seen_at) AS day,
       count(*)                   AS requests,
       count(DISTINCT source_ip)  AS sources,
       count(DISTINCT target)     AS targets
FROM nemesiis_requests
GROUP BY 1 ORDER BY 1;

-- 2. How much of it was sent to something that is not IIS?
SELECT target, count(*) AS requests, count(DISTINCT source_ip) AS sources
FROM nemesiis_requests
GROUP BY 1 ORDER BY 2 DESC;

-- 3. The Go tool. A complete run is 539 distinct paths: 11 prefixes times 49 builds.
SELECT source_ip,
       count(DISTINCT path)                               AS distinct_paths,
       count(DISTINCT split_part(path, '(X(', 1))         AS prefixes,
       bool_or(path LIKE '/ClientWebServic/%')            AS misspelled_prefix,
       min(seen_at) AS first_seen, max(seen_at) - min(seen_at) AS duration
FROM nemesiis_requests
WHERE user_agent = 'nemesiis-go'
   OR ja4 = 't13i131000_f57a46bbacb6_e5728521abd4'
GROUP BY 1 ORDER BY first_seen;

-- 4. Class per source, by the most serious thing it sent. A keyword read of the
--    percent-encoded path and the headers. It is a triage aid, not a parser.
SELECT source_ip,
       CASE WHEN bool_or(path ILIKE '%assembly%' AND path ILIKE '%webclient%') THEN 'loader'
            WHEN bool_or(path ILIKE '%shell%' OR path ILIKE '%process%')       THEN 'command'
            ELSE 'verification' END                                            AS payload_class,
       bool_or(path ILIKE '%Request.Headers%')                                 AS input_from_request_header,
       count(*) AS requests
FROM nemesiis_requests
GROUP BY 1 ORDER BY 2, 4 DESC;

-- 5. Addresses named inside request headers by loader requests. Block these inbound
--    as well as outbound: ours began sending the loader two hours later.
SELECT DISTINCT m[1] AS url_in_header
FROM nemesiis_requests,
     LATERAL regexp_matches(headers, '(https?://[0-9A-Za-z._:-]+/[^"\s]*)', 'g') AS m
WHERE path ILIKE '%assembly%' AND path ILIKE '%webclient%';

-- 6. Single-purpose check: did these sources do anything else in the last 30 days?
SELECT n.source_ip, count(e.*) AS other_requests
FROM (SELECT DISTINCT source_ip FROM nemesiis_requests) n
LEFT JOIN http_events e
       ON e.source_ip = n.source_ip
      AND e.seen_at > now() - interval '30 days'
      AND NOT (e.path LIKE '%/(X(%' AND e.path ILIKE '%/Windows/WinSxS/%')
GROUP BY 1 ORDER BY 2 DESC;
