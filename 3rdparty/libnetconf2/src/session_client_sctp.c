/**
 * @file session_client_sctp.c
 * @brief libnetconf2 - SCTP and DTLS-over-SCTP client transports (Stelleri patch)
 *
 * Plain SCTP sends a NUL-terminated username line before the NETCONF <hello>
 * (same convention as the UNIX socket transport). DTLS (RFC 6083, OpenSSL
 * backend) additionally sends an optional PAM password line inside the DTLS
 * tunnel when one is provided.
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
    int sock = -1, rc;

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
        int flags, err = 0;
        socklen_t err_len = sizeof err;

        sock = socket(rp->ai_family, SOCK_STREAM, IPPROTO_SCTP);
        if (sock == -1) {
            continue;
        }
        flags = fcntl(sock, F_GETFL);
        fcntl(sock, F_SETFL, flags | O_NONBLOCK);
        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == -1 && errno != EINPROGRESS) {
            close(sock);
            sock = -1;
            continue;
        }
        pfd.fd = sock;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        if (poll(&pfd, 1, 10000) <= 0 || getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &err_len) == -1 || err) {
            close(sock);
            sock = -1;
            continue;
        }
        break;
    }
    freeaddrinfo(res);
    if (sock == -1) {
        ERR(NULL, "Unable to connect to %s:%u over SCTP (%s).", host, (unsigned)port, strerror(errno));
    }
    return sock;
}

static int
nc_sctp_send_line_fd(struct nc_session *session, int sock, const char *line)
{
    struct timespec ts_timeout;
    size_t len = strlen(line) + 1, written = 0;

    (void)session;
    nc_timeouttime_get(&ts_timeout, NC_TRANSPORT_MSG_TIMEOUT);
    while (written < len) {
        ssize_t r = write(sock, line + written, len - written);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            usleep(NC_TIMEOUT_STEP);
            if (nc_timeouttime_cur_diff(&ts_timeout) < 1) {
                ERR(NULL, "Failed to write to the SCTP session for too long.");
                return -1;
            }
            continue;
        } else if (r <= 0) {
            ERR(NULL, "Failed to write to the SCTP session (%s).", strerror(errno));
            return -1;
        }
        written += (size_t)r;
    }
    return 0;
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
            usleep(NC_TIMEOUT_STEP);
            if (nc_timeouttime_cur_diff(&ts_timeout) < 1) {
                ERR(session, "Failed to write to the DTLS session for too long.");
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
    NC_SESSION_STATUS_SET(session, NC_STATUS_RUNNING);
    if (nc_ctx_check_and_fill(session) == -1) {
        goto fail;
    }
    if (nc_client_monitoring_session_start(session)) {
        goto fail;
    }

    session->host = strdup(host);
    session->port = port;
    session->username = strdup(username ? username : "sctp");
    if (!session->host || !session->username) {
        ERRMEM;
        goto fail;
    }
    return session;

fail:
    nc_session_free(session, NULL);
    return NULL;
}

API struct nc_session *
nc_connect_sctp(const char *host, uint16_t port, const char *username, struct ly_ctx *ctx)
{
    struct nc_session *session = NULL;
    int sock;

    NC_CHECK_ARG_RET(NULL, host, username, NULL);
    if (!port) {
        port = 830;
    }

    sock = nc_sctp_connect_sock(host, port);
    if (sock == -1) {
        return NULL;
    }

    session = nc_new_session(NC_CLIENT, 0);
    NC_CHECK_ERRMEM_GOTO(!session, , fail);
    NC_SESSION_STATUS_SET(session, NC_STATUS_STARTING);
    session->ti_type = NC_TI_SCTP;
    session->ti.sctp.sock = sock;
    sock = -1;

    if (nc_sctp_send_line_fd(session, session->ti.sctp.sock, username)) {
        goto fail;
    }

    return nc_sctp_finish_client(session, ctx, host, port, username);

fail:
    nc_session_free(session, NULL);
    if (sock > -1) {
        close(sock);
    }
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
        usleep(NC_TIMEOUT_STEP);
        if (nc_timeouttime_cur_diff(&ts_timeout) < 1) {
            ERR(session, "DTLS handshake timeout.");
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
    if (password && nc_sctp_send_line_dtls(session, password)) {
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
