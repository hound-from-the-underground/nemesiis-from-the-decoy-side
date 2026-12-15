# Indicators other than source addresses

Observed between 2026-12-10 and 2026-12-15 on one instance of about 30 decoys.
Source counts are out of 77 addresses.

## Delivery

| Indicator | What it is |
|---|---|
| `hxxp://198.211.104[.]54/data.js` | Stage URL named in the loader's request header, 12 to 13 Dec |
| `d9f305c22d7e20373a1b8e92a21684a31118c01935349b9922b6a6abb9158653` | SHA-256 of the stage as fetched 2026-12-13 06:38:51 UTC. 207,360 bytes, served as `text/javascript`. Not yet reverse engineered. |
| `168.144.137[.]247` | Sent the loader 114 times, 12 Dec 19:09 to 13 Dec 01:01 UTC |
| `198.211.104[.]54` | The delivery server. Sent the loader itself 113 times, 13 Dec 02:54 to 06:38 UTC |

## Client

| Indicator | Sources | Note |
|---|---|---|
| User agent `nemesiis-go` | 25 | 6,188 of 8,170 requests |
| User agent `nemesiis-cve-2026-142748-poc` | 8 | |
| User agent `nemesiis-cve-2026-142748-c/1.0` | 1 | |
| User agent `Mozilla/5.0 (Windows NT 10.0; Win64; x64)`, nothing after it | 29 | Too generic alone. Use with the path shape. |
| JA4 `t13i131000_f57a46bbacb6_e5728521abd4` | 17 | The Go tool over TLS, reached by IP address (no SNI) |
| JA4 `t12i210600_76e208dd3e22_f28add8e7af0` | 7 | Seen with the bare Mozilla user agent |
| JA4 `t12i210600_76e208dd3e22_2dae41c691ec` | 7 | Seen with the bare Mozilla user agent |

The JA4 values were recorded on connections made to a bare IP address. A client that
connects by host name sends a `server_name` extension, so the same tool will show `d`
in place of `i` and an extension count one higher.

## Request

| Indicator | Note |
|---|---|
| Path contains `/(X(` and `/Windows/WinSxS/` | The request shape. Match this and never a full path: every run carries a random marker. |
| Path prefix `/ClientWebServic/` | The Go tool's misspelling of a WSUS path |
| 539 distinct paths from one address | A complete run of the Go tool: 11 prefixes times 49 component builds |
| Request header `X-Cmd` | Carried the command for the first source seen. Other sources use random header names. |

## Payload markers

| Indicator | Sources | Note |
|---|---|---|
| Check string `NEMESIIS-RCE` | 62 | Printed with the machine name. Also reported by Huntress. |
| Response header `X-NemesIIS` | 32 | Set by the payload, carries the run's marker |
| Response header `X-Marker` | 2 | Set by the payload |

A response from one of your own servers that carries any of these three means the
payload ran.
