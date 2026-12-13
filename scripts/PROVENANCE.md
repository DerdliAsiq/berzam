# Where the built-in checks come from

Each check was written for Berzam from the protocol's own specification or the product's own
documentation, under GPL-3.0-or-later. None is translated or derived from a script or data file
of Nmap or of any other scanner.

| Check | Written from |
|---|---|
| `redis` | Redis protocol and command documentation (`PING`) |
| `ftp-anonymous` | RFC 959, RFC 1635 |
| `smb-signing` | Microsoft MS-SMB2 (NEGOTIATE) |
| `smb1` | Microsoft MS-CIFS 2.2.4.52, MS-SMB |
| `telnet` | RFC 854 |
| `vnc` | RFC 6143 |
| `rdp` | Microsoft MS-RDPBCGR 2.2.1.1, RFC 1006 |
| `mongodb` | MongoDB wire protocol (OP_MSG), BSON specification |
| `postgresql` | PostgreSQL frontend/backend protocol (SSLRequest) |
| `elasticsearch` | Elasticsearch REST API documentation |
| `docker` | Docker Engine API (`GET /version`) |
| `memcached` | memcached `doc/protocol.txt` |
| `mqtt` | OASIS MQTT 3.1.1 |
| `ssh-algorithms` | RFC 4253 |
| `http-login` | RFC 9110, RFC 7617, HTML |
| `http-headers` | RFC 6797 |
| `old-tls` | RFC 4346, RFC 8996 |

A new check adds its row here.
