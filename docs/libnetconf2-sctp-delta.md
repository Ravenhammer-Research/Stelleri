# libnetconf2 DTLS-over-SCTP delta: patch series and upstreaming

> **Warning: do not `git subtree pull` `3rdparty/libnetconf2` without
> preserving this delta.** It is not upstream. A plain pull either
> conflicts or silently drops the DTLS-over-SCTP transport stellerid
> serves. Either upstream it first, or re-apply the patch series below
> on top of the new tag and re-run the SCTP tests before committing.

Actual upstreaming cannot be done from this tree (it needs a CESNET
issue/MR and review); this document is the patch-series record that
makes that possible and keeps subtree pulls honest until then. The
delta was 14 files, +1221/-19 at commits `808a165bd` + `7a606c735`
(see TODO.md); the 2026-12-27 audit fixes are layered on top. It was
re-applied on libnetconf2 v4.8.2 (with libyang v6.5.2) on 2027-01-01:
14 files, +2391/-21 against the v4.8.2 tree, including the two SCTP
source files. That update is where the SSH/TLS split below and the
`session_crypto_*` file renames come from.
The accept-dispatch fix (same day) additionally touches
`session_server.c`, which is not an SCTP file: it is part of the
delta and must be preserved/re-applied with it.

## What the delta is

DTLS-over-SCTP (RFC 6083) NETCONF transport for libnetconf2, OpenSSL
backend only. **Plain SCTP does not exist** and must not be re-added:
`NC_TI_SCTP_DTLS` is the only SCTP transport, listeners reject any
other transport, and there is no unauthenticated SCTP path.

Protocol, inside the DTLS tunnel before the NETCONF `<hello>`, always
exactly two NUL-terminated lines:

1. username — must be named by the verified client certificate
   (dNSName/URI/email SAN if present, else subject CN), so a
   certificate cannot claim another user's identity;
2. password — empty when the client has none. Always sent and always
   read, so PAM/no-PAM mismatch cannot desynchronise the stream into
   the `<hello>`. A non-empty password is rejected when no PAM service
   is configured; when one is, PAM must actually prompt for it
   (a service that never asks fails closed).

The client verifies the server certificate against the CA **and**
against the host it connected to (dNSName SAN, or iPAddress SAN for an
IP literal). DTLS 1.2 is the floor. One DTLS record is one SCTP user
message on stream 0; only one stream is negotiated.

## SSH-never build coupling (explicit)

stellerid will never serve SSH or plain-TLS NETCONF endpoints. Up to
libnetconf2 v4.6.4 the delta built with `ENABLE_SSH_TLS=ON`, because
the transport was compiled under that combined guard. v4.8.2 split it
into `ENABLE_SSH`/`ENABLE_TLS` (`NC_SSH`/`NC_TLS`), and the delta now
compiles entirely under the TLS guard: `session_p.h` (`ti.dtls`), the
OpenSSL crypto backend, the server accept dispatch, session free/poll
paths, and libnetconf2's own CMake source list (the two SCTP files are
added in its `ENABLE_TLS` block). So the build sets `ENABLE_SSH=OFF`
-- no libssh dependency at all -- and `ENABLE_TLS=ON` as a build-time
coupling only: no SSH/TLS endpoint is ever configured, and libcurl/
OpenSSL/PAM are runtime dependencies. One delta hunk exists solely
because of the split: upstream v4.8.2 detects and links libpam only
inside its `ENABLE_SSH` CMake block, so libnetconf2's `CMakeLists.txt`
repeats that detection for `ENABLE_TLS` builds, or the in-tunnel PAM
password check would silently compile out (`HAVE_LIBPAM` unset).
`cmake/Dependencies.cmake` says the same at the point of decision.

## Patch series (logical order)

1. **Transport type and session storage** — `NC_TI_SCTP_DTLS`,
   `ti.dtls {session, config, ctx, sock}` in `session_p.h`, session
   free/poll/read/write dispatch treating it like TLS with an SCTP fd.
2. **OpenSSL DTLS backend** — `session_crypto_openssl.c` (renamed
   from `session_openssl.c` in v4.8.2; likewise `session_mbedtls.c`
   → `session_crypto_mbedtls.c`, `session_wrapper.h` →
   `session_crypto_wrapper.h`): DTLS `SSL_CTX`
   creation (1.2 floor, no compression), custom datagram BIO over the
   one-to-one SCTP socket (OpenSSL's `BIO_new_dgram_sctp()` fails on
   connected sockets with this kernel/OpenSSL), verify-peer setup,
   read/write/fd wraps selecting `ti.dtls`, plus the delta's two extra
   wraps declared in `session_p.h`:
   `nc_tls_config_up_ref_wrap()` (share a cached server config) and
   `nc_tls_peer_cert_matches_username_wrap()` (cert-to-username).
   The MbedTLS backend has no equivalents: it carries failing stubs
   for all of these wraps and a DTLS config constructor that fails, so
   the transport links and fails closed there. stelleri forces OpenSSL
   (`CMAKE_DISABLE_FIND_PACKAGE_MbedTLS`). The delta's hostname/IP
   verification hunk in this file was dropped in the v4.8.2 update:
   upstream `nc_client_tls_set_hostname_wrap()` now does the
   iPAddress-SAN matching itself. Upstream also renamed
   `nc_tls_import_{cert,privkey}_file_wrap`/`nc_tls_{cert,privkey}_destroy_wrap`
   to `nc_import_*`/`nc_*_destroy_wrap`; the SCTP files use the new
   names.
3. **Server transport** — `session_server_sctp.c`:
   `nc_server_sctp_set_dtls_params()` (validates and builds/caches the
   `SSL_CTX` at configuration time), `nc_sock_listen_sctp()`,
   `nc_server_add_sctp_listener()` (bind-registry entry; bypasses the
   YANG endpoint choice — see below),
   `nc_server_remove_sctp_listener()` (unlinks one bind-registry
   entry, frees its per-listener parameters and closes its socket
   under `binds_lock`, so removing one configured endpoint unbinds
   it while other listeners and established sessions keep serving),
   `nc_accept_dtls_session()` (handshake, cert-to-username,
   preamble, optional PAM).
   2026-12-27 per-endpoint round: `nc_bind_entry.sctp_params`
   carries each listener's own certificate material, PAM service
   and ietf-x509-cert-to-name mapping (RFC 7407; fingerprint in
   tls-fingerprint hex form, map-types specified / san-rfc822-name
   / san-dns-name / san-ip-address / san-any / common-name, first
   matching entry wins, mapped name must equal the in-tunnel
   username); `nc_server_add_sctp_listener_ex()` registers it with
   `sctp_bindx()` multihoming (one socket, same-family addresses)
   and INIT stream counts; `nc_accept_dtls_session_ex(session,
   sock, entry)` selects it. **The accept dispatch passes the
   bind-registry entry it accepted from to
   `nc_accept_dtls_session_ex()`** (`session_server.c`:
   `nc_server_accept_binds()` snapshots each DTLS listener's
   entry under `binds_lock` before polling — deep copy via
   `nc_sctp_dtls_params_dup()`, config up-refed — because the
   registry entry itself may be removed or swap-moved while the
   handshake runs with no lock held; `nc_accept()` hands the
   matched snapshot to `nc_accept_dtls_session_ex()` and frees it
   after. A snapshot failure fails the accept rather than polling
   a listener that could not be served with its own identity, and
   `_ex` additionally checks the accepted socket's local port
   against the snapshot, failing closed if the listener was
   removed and its descriptor reused during the poll.
   stellerid therefore no longer configures the legacy global
   parameter set at all: endpoints with differing
   material/PAM/mapping each serve their own identity, and the
   global set remains only for listeners registered with the
   legacy `nc_server_add_sctp_listener()` API. Registry
   teardown/reconcile frees `sctp_params` for entries it destroys
   without `nc_server_remove_sctp_listener()`
   (`nc_server_bind_entry_close()`), and reconcile does not
   unbind DTLS-over-SCTP entries, which bypass the YANG endpoint
   configuration and are owned by the add/remove listener APIs.
   Startup-loaded endpoints are validated at load, not only at
   the next commit: stellerid calls
   `NetconfServer::validateStartupEndpoints()` (the commit-time
   `validateDtlsEndpoints` check) after loading the startup
   datastore and before binding listeners, logging the error and
   leaving unresolvable endpoints unbound (fail closed) while the
   UNIX socket keeps serving as the recovery path.
4. **Client transport** — `session_client_sctp.c`:
   `nc_connect_sctp_dtls()` (resolve/connect, hostname verification,
   handshake, preamble, hello) and
   `nc_connect_sctp_dtls_ex(..., outbound_streams, inbound_streams)`.
5. **Public API and build wiring** — declarations below in
   `nc_server.h` / `nc_client.h`, CMake source list entries for the
   two SCTP files under the TLS guard, PAM linkage (see the
   SSH-never section for the libpam detection hunk). The
   subtree snapshot in this tree does not carry `nc_server.h` /
   `nc_client.h`, so stelleri repeats the declarations locally
   (`src/netconf/Server.cpp`, `src/client/Netconf.cpp`); delete
   those copies when the header declarations land.

   ```c
   /* nc_server.h */
   struct nc_sctp_cert_to_name {
       const char *fingerprint; /* tls-fingerprint hex, or NULL = any cert */
       const char *map_type;    /* RFC 7407 identity name */
       const char *name;        /* specified only */
   };
   int nc_server_sctp_set_dtls_params(const char *cert_path,
           const char *key_path, const char *ca_path,
           const char *pam_service);
   int nc_server_add_sctp_listener(const char *address, uint16_t port,
           NC_TRANSPORT_IMPL ti, const char *endpt_name);
   int nc_server_add_sctp_listener_ex(const char *const *addresses,
           size_t address_count, uint16_t port, NC_TRANSPORT_IMPL ti,
           const char *endpt_name, const char *cert_path,
           const char *key_path, const char *ca_path,
           const char *pam_service,
           const struct nc_sctp_cert_to_name *maps, size_t map_count,
           uint16_t outbound_streams, uint16_t inbound_streams);
   int nc_server_remove_sctp_listener(const char *address,
           uint16_t port, NC_TRANSPORT_IMPL ti);
   /* nc_client.h */
   struct nc_session *nc_connect_sctp_dtls(const char *host,
           uint16_t port, const char *cert_path, const char *key_path,
           const char *ca_path, const char *username,
           const char *password, struct ly_ctx *ctx);
   struct nc_session *nc_connect_sctp_dtls_ex(const char *host,
           uint16_t port, const char *cert_path, const char *key_path,
           const char *ca_path, const char *username,
           const char *password, struct ly_ctx *ctx,
           uint16_t outbound_streams, uint16_t inbound_streams);
   ```
6. **Endpoint transport (not done)** — a proper
   `ietf-netconf-server` endpoint transport (the stelleri
   `stelleri-sctp-server` module) so listeners come from YANG data
   instead of `nc_server_add_sctp_listener()` registering under an
   existing endpoint name. This is the piece upstream will want
   designed, not just ported.

## Known limitations to state upstream

- Accept is synchronous: handshake + preamble + PAM run in the accept
  path, so one slow peer stalls other accepts (and, in stellerid's
  single-threaded `runOnce`, RPC processing) until the transport
  timeout. A threaded/non-blocking accept is follow-up work, and
  was deliberately not bolted on with the dispatch fix: `nc_accept()`
  is monolithic (poll, transport handshake, `<hello>`), so async
  accept means either a new libnetconf2 split accept/handshake API
  with its own session-ownership and config-pinning rules, or a
  dedicated accept thread in stellerid racing listener refresh,
  poll-session processing and `nc_server_destroy()` — neither is
  safe to land untested. The handshake/preamble/PAM waits are all
  bounded by the transport timeouts, so the stall is bounded, not
  unbounded.
- Multihoming: server listeners `sctp_bindx()` all configured
  same-family local addresses onto one socket (mixed v4+v6 sets are
  rejected; `::` accepts IPv4-mapped associations). The client still
  binds one local address; its association can use every address
  the peer advertises.
- Stream counts are negotiated as configured (INIT), but NETCONF
  traffic runs on stream 0 only; there is no multi-stream NETCONF
  mapping yet.
- No DTLS cookie exchange (HelloVerifyRequest): SCTP's own INIT/COOKIE
  handshake already proves return routability before `accept()`.
- Byte-at-a-time preamble reads leave any pipelined `<hello>` bytes in
  OpenSSL's pending buffer; the poll path must check
  `SSL_pending()` (via `nc_tls_get_num_pending_bytes_wrap()`), not only
  the fd, or a pipelined hello stalls until more data arrives. For
  DTLS that pending-bytes check must read `session->ti.dtls.session`
  (not `ti.tls.session`), and the poll branch must not fall through
  into the FD/UNIX fd-selection `else` (which would overwrite the fd
  from `nc_tls_get_fd_wrap()` with `ti.unixsock.sock` garbage and make
  the server poll the wrong fd, timing out on `<hello>`).
- The DTLS accept fail path must not do a blocking
  `SSL_shutdown`/close_notify on the server thread; destroy the session
  instead. Normal session teardown still sends close_notify.
- Test certificates must name their users/hosts: a client cert for
  user `tester` needs SAN/CN `tester`, and a server cert reached as
  `127.0.0.1` needs an iPAddress SAN for `127.0.0.1` (a CN of
  `localhost` no longer suffices).

## Before the next subtree pull

1. `git log --oneline -- 3rdparty/libnetconf2` and diff against the
   pinned upstream tag to regenerate the exact file list; update the
   counts at the top of this file.
2. Re-apply on the new tag in the order above; resolve conflicts in
   `session_p.h`/`session_crypto_openssl.c` by hand (they are the
   files upstream also touches most).
3. Build with the OpenSSL backend, run the SCTP E2E tests (they
   self-skip without the SCTP kernel module — a skip is not a pass),
   and check plain SCTP is still absent:
   `grep -RIn "NC_TI_SCTP[^_]" 3rdparty/libnetconf2/src` must be empty.
