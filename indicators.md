# Indicators other than source addresses

Observed between 2026-12-10 and 2026-12-15 on one instance of about 30 decoys.
Source counts are out of 77 addresses.

## Delivery

| Indicator | What it is |
|---|---|
| `hxxp://198.211.104[.]54/data.js` | Stage URL named in the loader's request header, 12 to 13 Dec |
| `d9f305c22d7e20373a1b8e92a21684a31118c01935349b9922b6a6abb9158653` | SHA-256 of the stage as fetched 2026-12-13 06:38:51 UTC. 207,360 bytes, served as `text/javascript`. A .NET loader, see "Inside the stage" below. |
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

## Inside the stage

From a static reading of the captured file (decompiled offline, never executed). The outer
layer is a privilege-escalation loader; the inner layer is the file encryptor that public
reporting calls Sorry ransomware. Other builds may differ.

### Files

| Indicator | What it is |
|---|---|
| `d9f305c22d7e20373a1b8e92a21684a31118c01935349b9922b6a6abb9158653` | Loader, 207,360 bytes, .NET assembly `single_any`, entry class `D` |
| `651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08` | Encryptor as embedded in the loader (resource `payload.bin`, AES-256-CBC), 53,264 bytes |
| `79b3b8b1760bb33a4040d6c4c7d23937492cc8805c0ed0d65bd0e942ebfe633d` | Encryptor decrypted, 53,248 bytes, .NET assembly `FileEncryptor20`, class `WindowsUpgrade.Upgrade` |
| `IVgBsOqxV2cWI6VsH2DIFCaJPqvgqbuNDjx/5xCp00Y=` | AES key of the embedded resource, base64. Also appears in clear in `project.xml`. |
| `zyoIIB4x7Ucv3a3yfYkWSg==` | AES IV of the embedded resource, base64 |
| `7584478F2ACF7AA64AFFAA5A6D486B83706F1602B2C2617A60287B1FB12E9A284B369A2AD0F4` | qTox ID in the ransom note |

### On the host

| Indicator | Note |
|---|---|
| `C:\Windows\Temp\H_<6 hex>\` | The loader's log folder. **Not cleaned up.** Holds `parent.txt` (output of `whoami.exe`), `work.txt`, `host.txt`, `tool_efs.log`, `tool_sweet.log`, `tool_god.log`, `marker.txt`, `payload.txt` (`STARTED` or `FAIL`). |
| `C:\Windows\Temp\high_<pid>.txt`, `C:\Windows\Temp\recv.log` | Written by one escalation path |
| `%TEMP%\nemesis_url\main_<pid>.txt` | Status file in the IIS worker's temp folder |
| `C:\ProgramData\DeviceHealth_<10 hex>\` | Work folder with `payload.dat`, `project.xml`, `task.xml`. Removed on success. |
| `C:\ProgramData\DeviceHealth_marker_<10 hex>.txt` | Marker. Removed on success. |
| Scheduled task `\Microsoft\Windows\DeviceHealth\D<10 hex>` | Author "Microsoft", description "Device Health", runs `MSBuild.exe` as SYSTEM once, then is deleted |
| `MSBuild.exe /nologo /v:q /nr:false /m:1 "<...>\project.xml"` | The command line that starts the encryptor |
| `w3wp.exe` starting `whoami.exe` or `schtasks.exe /Create ... /XML` | The loader at work |
| `net.exe stop MSSQLSERVER`; `wmic.exe service where "name like 'mssql%'" call stopservice` (and `mysql%`) | The encryptor stopping databases |
| Mutex `Global\WinSingle` | Encryptor, one instance per host |
| Event `Local\E42790e7ace40` | Loader |
| Thread names `nemes_admin`, `nemes_external`, `nemes_payload` | Loader, visible in a memory image |
| Files ending `.sorry`; work files `.tmpab`, `.tmpac`; `README.md` in each folder | Encryptor |

### On the network

The encryptor reports to `198.211.104[.]54`, TCP 80, at start, after each of three passes
and at the end. It sends and never reads a reply:

```
GET /favicon.ico HTTP/1.1
Host: google.com
Connection: close
User-Agent: Chrome-<stage>|<machine>|<user>|<cpu count>|<CLR version>|<admin True/False>|<local addresses>
```

`<stage>` is `init`, `group: N failed/succeeded`, `completed` or `repeat`. A request that
claims `Host: google.com` and goes to an address that is not Google, or a user agent that
starts `Chrome-init|` or `Chrome-completed|`, is the rule.

### For recovery

- Before it deletes an original file the encryptor overwrites only the beginning: all of it
  up to 1 MiB, the first 1 MiB up to 50 MiB, the first 10 MiB up to 100 MiB, the first
  30 MiB above that. The remainder is deleted, not wiped.
- Neither layer deletes shadow copies, clears event logs or changes boot settings.
- We found no way to decrypt without the operator's key: per-file AES-256-GCM keys, wrapped
  by a per-run RSA-2048 key, wrapped by a master public key in the binary.

Image an affected server before anything is written to it.
