/**
 * @file session_client_sctp.c
 * @brief libnetconf2 - DTLS-over-SCTP client transport (Stelleri patch)
 *
 * Plain SCTP does not exist in this delta and must not be re-added: the
 * only SCTP transport is DTLS-over-SCTP (RFC 6083, OpenSSL backend).
 * Inside the tunnel the client always sends two NUL-terminated lines
 * before the NETCONF <hello>: username, then password (empty when none
 * was provided), so a PAM/no-PAM mismatch cannot desynchronise the
 * stream. The server certificate must verify against the CA and name
 * the host that was connected to; the client certificate must name the
 * username (enforced by the server).
 */

#define _GNU_SOURCE /* strdup */

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/module.h>
#endif
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <libyang/libyang.h>

#include "compat.h"
#include "config.h"
#include "log_p.h"
#include "session_client.h"
#include "session_p.h"
#include "session_wrapper.h"

static int
nc_sctp_connect_sock(const char *host, uint16_t port)
{
    struct addrinfo hints = {0}, *res = NULL, *rp;
    char port_str[8];
    int sock = -1, rc, last_errno = 0;

    snprintf(port_str, sizeof port_str, "%u", (unsigned)port);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_SCTP;

#ifdef __FreeBSD__
    if (kldload("sctp") != 0 && errno != EEXIST) {
        (void)kldload("/boot/kernel/sctp.ko");
    }
#endif
    rc = getaddrinfo(host, port_str, &hints, &res);
    if (rc) {
        ERR(NULL, "Cannot resolve \"%s\": %s.", host, gai_strerror(rc));
        return -1;
    }

    for (rp = res; rp; rp = rp->ai_next) {
        struct pollfd pfd;
        struct sctp_initmsg initmsg = {0};
        int flags, err = 0, opt = 1;
        socklen_t err_len = sizeof err;
        struct timespec ts_timeout;

        sock = socket(rp->ai_family, SOCK_STREAM, IPPROTO_SCTP);
        if (sock == -1) {
            last_errno = errno;
            continue;
        }
        flags = fcntl(sock, F_GETFL);
        if ((flags == -1) || (fcntl(sock, F_SETFL, flags | O_NONBLOCK) == -1)) {
            last_errno = errno;
            close(sock);
            sock = -1;
            continue;
        }
        /* Stream 0 only (RFC 6083), no Nagle-style delay on handshake
         * flights or small NETCONF messages. Multihoming note: the
         * association itself can use every address the peer advertises
         * in its INIT, but the local side binds one address (no
         * sctp_bindx() of all local addresses); see the delta doc. */
        initmsg.sinit_num_ostreams = 1;
        initmsg.sinit_max_instreams = 1;
        if ((setsockopt(sock, IPPROTO_SCTP, SCTP_INITMSG, &initmsg, sizeof initmsg) == -1) ||
                (setsockopt(sock, IPPROTO_SCTP, SCTP_NODELAY, &opt, sizeof opt) == -1)) {
            last_errno = errno;
            close(sock);
            sock = -1;
            continue;
        }
        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == -1 && errno != EINPROGRESS) {
            last_errno = errno;
            close(sock);
            sock = -1;
            continue;
        }
        nc_timeouttime_get(&ts_timeout, 10000);
        while (1) {
            int32_t remaining = nc_timeouttime_cur_diff(&ts_timeout);

            if (remaining < 1) {
                last_errno = ETIMEDOUT;
                break;
            }
            pfd.fd = sock;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            rc = poll(&pfd, 1, remaining);
            if (rc == -1 && errno == EINTR) {
                continue;
            }
            if (rc <= 0) {
                last_errno = rc ? errno : ETIMEDOUT;
                break;
            }
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &err_len) == -1) {
                last_errno = errno;
                break;
            }
            if (err) {
                last_errno = err;
                break;
            }
            last_errno = 0;
            break;
        }
        if (last_errno) {
            close(sock);
            sock = -1;
            continue;
        }
        break;
    }
    freeaddrinfo(res);
    if (sock == -1) {
        ERR(NULL, "Unable to connect to %s:%u over SCTP (%s).", host, (unsigned)port,
                strerror(last_errno ? last_errno : EADDRNOTAVAIL));
    }
    return sock;
}


static int
nc_sctp_send_line_dtls(struct nc_session *session, const char *line)
{
    struct timespec ts_timeout;
    size_t len = strlen(line) + 1, written = 0;

    nc_timeouttime_get(&ts_timeout, NC_TRANSPORT_MSG_TIMEOUT);
    while (written < len) {
        int r = nc_tls_write_wrap(session, (const unsigned char *)line + written, len - written);
        if (r < 0) {
            return -1;
        } else if (r == 0) {
            int32_t remaining = nc_timeouttime_cur_diff(&ts_timeout);
            struct pollfd pfd = {session->ti.dtls.sock, POLLOUT, 0};

            if (remaining < 1) {
                ERR(session, "Failed to write to the DTLS session for too long.");
                return -1;
            }
            if (poll(&pfd, 1, remaining < 100 ? remaining : 100) == -1 && errno != EINTR) {
                ERR(session, "Polling the DTLS session failed (%s).", strerror(errno));
                return -1;
            }
            continue;
        }
        written += (size_t)r;
    }
    return 0;
}

static struct nc_session *
nc_sctp_finish_client(struct nc_session *session, struct ly_ctx *ctx, const char *host, uint16_t port,
        const char *username)
{
    if (nc_client_session_new_ctx(session, ctx) != EXIT_SUCCESS) {
        goto fail;
    }
    if (nc_handshake_io(session) != NC_MSG_HELLO) {
        goto fail;
    }
    /* Identity first: a monitoring thread must never observe a running
     * session with no host/username. */
    session->host = strdup(host);
    session->port = port;
    session->username = strdup(username);
    if (!session->host || !session->username) {
        ERRMEM;
        goto fail;
    }
    NC_SESSION_STATUS_SET(session, NC_STATUS_RUNNING);
    if (nc_ctx_check_and_fill(session) == -1) {
        goto fail;
    }
    if (nc_client_monitoring_session_start(session)) {
        goto fail;
    }
    return session;

fail:
    nc_session_free(session, NULL);
    return NULL;
}


#ifdef NC_ENABLED_SSH_TLS
API struct nc_session *
nc_connect_sctp_dtls(const char *host, uint16_t port, const char *cert_path, const char *key_path,
        const char *ca_path, const char *username, const char *password, struct ly_ctx *ctx)
{
    struct nc_session *session = NULL;
    void *tls_cfg = NULL, *tls_session = NULL, *cert = NULL, *pkey = NULL, *cert_store = NULL;
    struct nc_tls_ctx tls_ctx = {0};
    struct timespec ts_timeout;
    int sock, rc = -1;

    NC_CHECK_ARG_RET(NULL, host, cert_path, key_path, ca_path, username, NULL);
    if (!*host || !*username || (strlen(username) > 64)) {
        ERR(NULL, "Invalid DTLS host/username.");
        return NULL;
    }
    if (!port) {
        port = 830;
    }

    sock = nc_sctp_connect_sock(host, port);
    if (sock == -1) {
        return NULL;
    }

    tls_cfg = nc_tls_config_new_dtls_wrap(NC_CLIENT);
    if (!tls_cfg) {
        ERR(NULL, "Creating the DTLS client configuration failed (OpenSSL backend required).");
        goto fail;
    }

    cert = nc_tls_import_cert_file_wrap(cert_path);
    pkey = nc_tls_import_privkey_file_wrap(key_path);
    cert_store = nc_tls_cert_store_new_wrap();
    if (!cert || !pkey || !cert_store) {
        ERR(NULL, "Loading the DTLS client certificate/key/CA failed.");
        goto fail;
    }
    if (nc_client_tls_load_trusted_certs_wrap(cert_store, ca_path, NULL)) {
        goto fail;
    }
    if (nc_tls_init_ctx_wrap(cert, pkey, cert_store, NULL, &tls_ctx)) {
        goto fail;
    }
    cert = pkey = cert_store = NULL;

    nc_tls_set_verify_peer_wrap(tls_cfg, NC_CLIENT);
    if (nc_tls_setup_config_from_ctx_wrap(&tls_ctx, tls_cfg)) {
        goto fail;
    }

    tls_session = nc_tls_session_new_wrap(tls_cfg);
    if (!tls_session) {
        goto fail;
    }
    /* The server certificate must name the host we asked for, not merely
     * chain to the CA: otherwise any client certificate from the same CA
     * could impersonate the server. */
    if (nc_client_tls_set_hostname_wrap(tls_session, host)) {
        goto fail;
    }
    if (nc_tls_set_sctp_bio_wrap(tls_session, sock)) {
        goto fail;
    }

    session = nc_new_session(NC_CLIENT, 0);
    NC_CHECK_ERRMEM_GOTO(!session, , fail);
    NC_SESSION_STATUS_SET(session, NC_STATUS_STARTING);
    session->ti_type = NC_TI_SCTP_DTLS;
    session->ti.dtls.session = tls_session;
    session->ti.dtls.config = tls_cfg;
    session->ti.dtls.sock = sock;
    tls_session = NULL;
    tls_cfg = NULL;
    sock = -1;

    nc_timeouttime_get(&ts_timeout, NC_TRANSPORT_HANDSHAKE_TIMEOUT);
    while ((rc = nc_client_tls_handshake_step_wrap(session->ti.dtls.session, session->ti.dtls.sock)) == 0) {
        int32_t remaining = nc_timeouttime_cur_diff(&ts_timeout);
        struct pollfd pfd = {session->ti.dtls.sock, POLLIN, 0};

        if (remaining < 1) {
            ERR(session, "DTLS handshake timeout.");
            goto fail;
        }
        /* 100 ms slice re-enters SSL_connect() to drive DTLS
         * retransmission timers when a flight is lost. */
        if (poll(&pfd, 1, remaining < 100 ? remaining : 100) == -1 && errno != EINTR) {
            ERR(session, "Polling the DTLS handshake failed (%s).", strerror(errno));
            goto fail;
        }
    }
    if (rc != 1) {
        ERR(session, "DTLS handshake failed.");
        goto fail;
    }
    if (nc_tls_get_verify_result_wrap(session->ti.dtls.session) != 0) {
        ERR(session, "DTLS server certificate verification failed.");
        goto fail;
    }

    if (nc_sctp_send_line_dtls(session, username)) {
        goto fail;
    }
    /* Always send the password line, empty when there is none: the server
     * always reads it, so PAM configuration mismatch cannot desync the
     * stream into the <hello>. */
    if (nc_sctp_send_line_dtls(session, password ? password : "")) {
        goto fail;
    }

    return nc_sctp_finish_client(session, ctx, host, port, username);

fail:
    nc_session_free(session, NULL);
    if (tls_session) {
        nc_tls_session_destroy_wrap(tls_session);
    }
    nc_tls_ctx_destroy_wrap(&tls_ctx);
    nc_tls_config_destroy_wrap(tls_cfg);
    nc_tls_cert_destroy_wrap(cert);
    nc_tls_privkey_destroy_wrap(pkey);
    nc_tls_cert_store_destroy_wrap(cert_store);
    if (sock > -1) {
        close(sock);
    }
    return NULL;
}
#endif /* NC_ENABLED_SSH_TLS */
