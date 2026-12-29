# Changelog

Notable user-visible changes are recorded here.

## Unreleased

### Fixed

- Queries and prepared statements preserve CRLF in text values and report warnings from the final result packet.

## 0.3.2 - 2026-12-04

### Fixed

- Queries and prepared statements retain fractional seconds in TIME, DATETIME, and TIMESTAMP values.
- Quitting a transaction body in `with-mysql-transaction` rolls back its writes.

## 0.3.1 - 2026-12-02

### Fixed

- A protocol or transport error while reading a synchronous command now closes the connection and clears its pending response. A timeout before the first response packet can still be drained.

## 0.3.0 - 2026-11-27

### Added

- `mysql-query-rows-async` delivers rows in batches while the query runs, with the same column definitions and values as an ordinary query.

### Fixed

- Text columns with a binary collation now decode as text. Binary strings and GEOMETRY still return their original bytes.

## 0.2.5 - 2026-11-03

### Added

- `mysql-refresh-current-database` asks the server which database a connection uses and records it, so `mysql-current-database` follows a `USE` that was run through `mysql-query`.
- `mysql-query-async` sends a text query without waiting. The process filter reads the response as it arrives and the callback runs once, from a timer, with the result or an error condition. The connection stays busy until then and refuses other commands; `mysql-async-pending-p` reports whether a query is still waiting for its response. After a `mysql-query-error`, such as a query stopped by KILL QUERY, the connection stays usable, and any other error closes it.

### Fixed

- A TLS certificate that fails verification signals `mysql-connection-error` naming the host and GnuTLS's reasons, such as an untrusted authority or a host name that does not match, where it signaled a bare `gnutls-error`. This includes the automatic TLS retry after `caching_sha2_password` asks for full authentication, as on the first login after a MySQL 8.4 or 9 server restarts with its self-signed certificate.
- Send each packet header and payload fragment in one socket write to avoid delayed-ACK waits caused by separate short writes. Packet bytes, fragmentation and sequence numbering are unchanged.
- An ERR packet that answers authentication signals `mysql-auth-error` only when it refuses the credentials themselves, SQLSTATE class 28 such as error 1045, or carries no SQLSTATE. Any other refusal, such as an unknown database (1049), a database the user may not use (1044), a locked account or too many connections (1040), now signals `mysql-connection-error` with the server's message, where it was reported as failed authentication. An ERR sent in place of the handshake is a `mysql-connection-error` too; it was read as a handshake of protocol version 255, or, when the server closed the connection before Emacs saw it open, lost behind "Failed to connect".

## 0.2.4 - 2026-07-15

### Changed

- Every packet sequence is validated, and logical messages and command responses are bounded by `mysql-max-message-bytes` and `mysql-max-response-bytes`. Authentication packets fail closed, and prepared binary rows honor column signedness and decode text, JSON, DECIMAL, BIT, and binary values from full column metadata.
