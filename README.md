# NemesIIS from the decoy side: companion material

Indicators and queries behind the article
["NemesIIS from the decoy side"](https://wahukeza.com/research/nemesiis-from-the-decoy-side):
five days of CVE-2026-142748 attempts recorded by internet-facing decoys, 8,170 requests
from 77 source addresses, between 2026-12-10 18:52 UTC and 2026-12-15 04:52 UTC.

| File | What it is |
|---|---|
| [sources.csv](sources.csv) | One row per source address: network, first and last seen, request counts, tool family, payload class, JA4. |
| [addresses.txt](addresses.txt) | The same 77 addresses, one per line, for a blocklist. |
| [indicators.md](indicators.md) | Everything that is not an address: stage URL and hashes, user agents, JA4, path and payload markers, and what a static analysis of the stage found (host artefacts, network beacon, recovery notes). |
| [queries.sql](queries.sql) | Six queries to find and class the same traffic in your own web logs. |

## Read this before you block anything

- These addresses **sent the exploit request to a decoy**. That is all the list claims.
  Nothing here says an address compromised a real server, and nothing attributes any
  address to a named group.
- 76 of the 77 did nothing else on our instance in the previous 30 days. They are rented,
  single-purpose hosts. Expect the list to go stale within weeks, and expect some of
  these addresses to belong to someone else by then.
- The data is one instance of about 30 decoys out of a fleet of several hundred. It is a
  sample, not a census.

## sources.csv

- `first_seen`, `last_seen`: first and last NemesIIS request from the address, UTC.
- `requests`, `distinct_paths`: NemesIIS requests only. Other traffic is not counted.
- `decoys_hit`: how many different decoys the address sent the request to.
- `requests_at_non_iis_decoys`: how many of its requests went to decoys that present as
  something other than IIS (a VPN gateway, a network console, nginx, a router and so on).
  Zero means the address aimed.
- `user_agent_family`: `nemesiis-go`, `nemesiis-cve-2026-142748-poc`,
  `nemesiis-cve-2026-142748-c/1.0` are sent verbatim. `bare-mozilla` is exactly
  `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` with nothing after it. `none` sent no
  user agent. `browser-like` sent full, varying browser strings.
- `payload_class`: the most serious thing the address sent.
  - `verification` (61): prints a marker or sets a response header. Runs no command.
  - `command` (14): runs an operating system command.
  - `loader` (2): downloads a .NET assembly from a second server and loads it in memory.
- `input_from_request_header`: the injected code takes its command or URL from a request
  header. True for all 16 command and loader sources.
- `downloads`: the request also fetches something from elsewhere.
- `ja4`: TLS client fingerprints seen from the address, space separated. Empty when the
  address only used plain HTTP.

The classes come from reading what was sent. We did not run any of it.

## What is not here, on purpose

- No request text. The payloads are described by what they do. Working requests are in
  the public write-ups of the vulnerability and add nothing to a blocklist.
- Nothing about which decoys were hit or how they answered.
- The stage file itself, and its decompiled source. Hashes are in `indicators.md`.

## Using the queries

`queries.sql` is written for PostgreSQL against a generic `http_events` table described at
the top of the file. Query 0 defines the request shape, and the rest build on it. Queries
4 and 5 need stored request headers.
