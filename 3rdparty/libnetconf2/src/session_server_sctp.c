/**
 * @file session_server_sctp.c
 * @brief libnetconf2 - DTLS-over-SCTP server transport (Stelleri patch)
 *
 * Plain SCTP does not exist in this delta and must not be re-added: the
 * only SCTP transport is DTLS-over-SCTP (RFC 6083, OpenSSL backend).
 * A session requires a verified client certificate whose SAN (or CN when
 * no name SAN is present) names the username sent inside the tunnel, so
 * a certificate cannot claim another user's identity. The in-tunnel
 * preamble before the NETCONF <hello> is always two NUL-terminated
 * lines: username, then password (empty when the client has none).
 * The password line is always sent and always read, so a PAM/no-PAM
 * mismatch between client and server cannot desynchronise the stream
 * into the <hello>; a non-empty password is rejected when no PAM
 * service is configured, and PAM authentication runs when one is.
 *
 * Listeners registered with nc_server_add_sctp_listener() bypass the YANG
 * endpoint configuration: they are entered into the server bind registry
 * under an existing endpoint name and accepted by the poll-session accept
 * path. nc_server_remove_sctp_listener() unlinks one such entry and
 * closes its socket, so removing one configured endpoint unbinds it
 * without disturbing the others. Upstreaming this as a proper endpoint transport in
 * ietf-netconf-server (stelleri-sctp-server) is left to a follow-up; see
 * docs/libnetconf2-sctp-delta.md in the stelleri tree.
 */

#define _GNU_SOURCE /* strdup, explicit_bzero */

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
#include <poll.h>
#include <pthread.h>
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/module.h>
#endif
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <libyang/libyang.h>

#include "compat.h"
#include "config.h"
#include "log_p.h"
#include "session_p.h"
#include "session_server.h"
#include "session_wrapper.h"

#ifdef HAVE_LIBPAM
#include <security/pam_appl.h>
#endif

/* Bounds for the in-tunnel preamble. Usernames are login names; passwords
 * get more room but neither line may grow without limit: the peer is
 * certificate-authenticated at this point, not yet PAM-authenticated,
 * and an unbounded line was a memory-exhaustion vector. */
#define NC_SCTP_USERNAME_MAX 64
#define NC_SCTP_PASSWORD_MAX 1024

/* DTLS listener parameters (set by nc_server_sctp_set_dtls_params()).
 * Guarded by sctp_params_lock: the setter used to free the strings while
 * an accept in another thread was reading them. The SSL_CTX built from
 * them is cached and shared (up-refed per session) instead of re-reading
 * and re-parsing the cert/key/CA files on every connection, which made
 * each unauthenticated association cost disk I/O and PEM parsing. */
static pthread_mutex_t sctp_params_lock = PTHREAD_MUTEX_INITIALIZER;
static char *sctp_dtls_cert_path = NULL;
static char *sctp_dtls_key_path = NULL;
static char *sctp_dtls_ca_path = NULL;
static char *sctp_pam_service = NULL;
static void *sctp_dtls_config = NULL;

#ifdef NC_ENABLED_SSH_TLS
/* Build an SSL_CTX from cert/key/CA paths. Returns NULL on error.
 * Ownership of the imported cert/key/store moves into tls_ctx and is
 * released by nc_tls_setup_config_from_ctx_wrap() on both paths. */
static void *
nc_sctp_build_dtls_config(const char *cert_path, const char *key_path, const char *ca_path)
{
    void *tls_cfg = NULL, *cert = NULL, *pkey = NULL, *cert_store = NULL;
    struct nc_tls_ctx tls_ctx = {0};

    tls_cfg = nc_tls_config_new_dtls_wrap(NC_SERVER);
    if (!tls_cfg) {
        ERR(NULL, "Creating the DTLS server configuration failed (OpenSSL backend required).");
        return NULL;
    }
    cert = nc_tls_import_cert_file_wrap(cert_path);
    pkey = nc_tls_import_privkey_file_wrap(key_path);
    cert_store = nc_tls_cert_store_new_wrap();
    if (!cert || !pkey || !cert_store) {
        ERR(NULL, "Loading the DTLS server certificate/key/CA failed.");
        goto fail;
    }
    if (nc_client_tls_load_trusted_certs_wrap(cert_store, ca_path, NULL)) {
        goto fail;
    }
    if (nc_tls_init_ctx_wrap(cert, pkey, cert_store, NULL, &tls_ctx)) {
        goto fail;
    }
    /* ownership of cert/pkey/cert_store moved to tls_ctx */
    cert = pkey = cert_store = NULL;

    nc_tls_set_verify_peer_wrap(tls_cfg, NC_SERVER);
    if (nc_tls_setup_config_from_ctx_wrap(&tls_ctx, tls_cfg)) {
        goto fail;
    }
    return tls_cfg;

fail:
    nc_tls_config_destroy_wrap(tls_cfg);
    nc_tls_ctx_destroy_wrap(&tls_ctx);
    nc_tls_cert_destroy_wrap(cert);
    nc_tls_privkey_destroy_wrap(pkey);
    nc_tls_cert_store_destroy_wrap(cert_store);
    return NULL;
}
#endif /* NC_ENABLED_SSH_TLS */

API int
nc_server_sctp_set_dtls_params(const char *cert_path, const char *key_path, const char *ca_path,
        const char *pam_service)
{
    char *cert_copy = NULL, *key_copy = NULL, *ca_copy = NULL, *pam_copy = NULL;
    void *new_config = NULL, *old_config = NULL;

    /* All three paths, or none (clearing). A partial set used to be
     * stored happily and only failed per-connection at accept time. */
    if ((!cert_path != !key_path) || (!cert_path != !ca_path) ||
            (cert_path && (!*cert_path || !*key_path || !*ca_path))) {
        ERR(NULL, "DTLS parameters require cert, key and CA paths together.");
        return 1;
    }
    if (pam_service && !*pam_service) {
        pam_service = NULL;
    }
#ifndef HAVE_LIBPAM
    if (pam_service) {
        ERR(NULL, "PAM service configured but libnetconf2 was built without PAM.");
        return 1;
    }
#endif

    /* Duplicate first, swap under the lock: an allocation failure must
     * leave the previous parameters intact, not NULLed out. */
    cert_copy = cert_path ? strdup(cert_path) : NULL;
    key_copy = key_path ? strdup(key_path) : NULL;
    ca_copy = ca_path ? strdup(ca_path) : NULL;
    pam_copy = pam_service ? strdup(pam_service) : NULL;
    if ((cert_path && !cert_copy) || (key_path && !key_copy) || (ca_path && !ca_copy) ||
            (pam_service && !pam_copy)) {
        ERRMEM;
        goto fail;
    }

#ifdef NC_ENABLED_SSH_TLS
    if (cert_path) {
        /* Build (and thereby validate) the config now, at configuration
         * time, not on the first connection. */
        new_config = nc_sctp_build_dtls_config(cert_path, key_path, ca_path);
        if (!new_config) {
            goto fail;
        }
    }
#else
    if (cert_path) {
        ERR(NULL, "DTLS-over-SCTP requires the SSH/TLS build (ENABLE_SSH_TLS) with the OpenSSL backend.");
        goto fail;
    }
#endif

    pthread_mutex_lock(&sctp_params_lock);
    free(sctp_dtls_cert_path);
    free(sctp_dtls_key_path);
    free(sctp_dtls_ca_path);
    free(sctp_pam_service);
    sctp_dtls_cert_path = cert_copy;
    sctp_dtls_key_path = key_copy;
    sctp_dtls_ca_path = ca_copy;
    sctp_pam_service = pam_copy;
    old_config = sctp_dtls_config;
    sctp_dtls_config = new_config;
    pthread_mutex_unlock(&sctp_params_lock);
    /* Sessions hold their own up-ref, so dropping the cache reference is
     * safe even while sessions built from it are live. */
#ifdef NC_ENABLED_SSH_TLS
    nc_tls_config_destroy_wrap(old_config);
#endif
    return 0;

fail:
    free(cert_copy);
    free(key_copy);
    free(ca_copy);
    free(pam_copy);
#ifdef NC_ENABLED_SSH_TLS
    nc_tls_config_destroy_wrap(new_config);
#endif
    return 1;
}

int
nc_sock_listen_sctp(const char *address, uint16_t port)
{
    int is_ipv4, sock, opt, flags;
    struct sockaddr_storage saddr;
    socklen_t saddr_len;
    struct sctp_initmsg initmsg = {0};

    if (!address || !*address || !port) {
        ERR(NULL, "Invalid SCTP listen address/port.");
        return -1;
    }
    is_ipv4 = !strchr(address, ':');

    memset(&saddr, 0, sizeof saddr);
    if (is_ipv4) {
        struct sockaddr_in *saddr4 = (struct sockaddr_in *)&saddr;
        saddr4->sin_family = AF_INET;
        saddr4->sin_port = htons(port);
        if (inet_pton(AF_INET, address, &saddr4->sin_addr) != 1) {
            ERR(NULL, "Failed to convert IPv4 address \"%s\".", address);
            return -1;
        }
        saddr_len = sizeof(struct sockaddr_in);
    } else {
        struct sockaddr_in6 *saddr6 = (struct sockaddr_in6 *)&saddr;
        char addr_buf[INET6_ADDRSTRLEN];
        const char *zone = strchr(address, '%');
        size_t addr_len = zone ? (size_t)(zone - address) : strlen(address);

        if (addr_len >= sizeof addr_buf) {
            ERR(NULL, "IPv6 address \"%s\" is too long.", address);
            return -1;
        }
        memcpy(addr_buf, address, addr_len);
        addr_buf[addr_len] = '\0';
        saddr6->sin6_family = AF_INET6;
        saddr6->sin6_port = htons(port);
        if (inet_pton(AF_INET6, addr_buf, &saddr6->sin6_addr) != 1) {
            ERR(NULL, "Failed to convert IPv6 address \"%s\".", address);
            return -1;
        }
        if (zone) {
            /* Link-local addresses need a scope; it used to be dropped,
             * silently binding the wrong (or no) interface. Accept a
             * numeric scope or an interface name. */
            char *end = NULL;
            long scope = strtol(zone + 1, &end, 10);

            if (end && !*end && (scope > 0)) {
                saddr6->sin6_scope_id = (uint32_t)scope;
            } else {
                saddr6->sin6_scope_id = if_nametoindex(zone + 1);
                if (!saddr6->sin6_scope_id) {
                    ERR(NULL, "Unknown IPv6 zone \"%s\".", zone + 1);
                    return -1;
                }
            }
        }
        saddr_len = sizeof(struct sockaddr_in6);
    }

    sock = socket(is_ipv4 ? AF_INET : AF_INET6, SOCK_STREAM, IPPROTO_SCTP);
    if (sock == -1 && (errno == EPFNOSUPPORT || errno == EAFNOSUPPORT || errno == EPROTOTYPE || errno == EINVAL)) {
#ifdef __FreeBSD__
        /* The SCTP kernel module is not auto-loaded on this system. */
        if (kldload("sctp") == 0 || errno == EEXIST || kldload("/boot/kernel/sctp.ko") == 0 || errno == EEXIST) {
            sock = socket(is_ipv4 ? AF_INET : AF_INET6, SOCK_STREAM, IPPROTO_SCTP);
        }
#endif
    }
    if (sock == -1) {
        ERR(NULL, "Failed to create SCTP socket (%s).", strerror(errno));
        return -1;
    }

    if (((flags = fcntl(sock, F_GETFL)) == -1) || (fcntl(sock, F_SETFL, flags | O_NONBLOCK) == -1)) {
        ERR(NULL, "Fcntl failed (%s).", strerror(errno));
        goto fail;
    }

    /* No SO_REUSEADDR: on SCTP it lets a second process bind the same
     * address/port and steal associations. A closed SCTP listener has no
     * TIME_WAIT state to wait out, so it buys nothing here. */

    if (!is_ipv4) {
        /* Make the wildcard case explicit: "::" accepts IPv4-mapped
         * associations too (the daemon's default), a specific IPv6
         * address does not. The kernel default varies by sysctl. */
        const struct sockaddr_in6 *saddr6 = (const struct sockaddr_in6 *)&saddr;

        opt = IN6_IS_ADDR_UNSPECIFIED(&saddr6->sin6_addr) ? 0 : 1;
        if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof opt) == -1) {
            ERR(NULL, "Could not set IPV6_V6ONLY socket option (%s).", strerror(errno));
            goto fail;
        }
    }

    /* DTLS records are on stream 0 only (RFC 6083); do not negotiate
     * streams nobody will use, and do not let Nagle-style SCTP delay
     * hold handshake flights and small NETCONF messages. */
    initmsg.sinit_num_ostreams = 1;
    initmsg.sinit_max_instreams = 1;
    if (setsockopt(sock, IPPROTO_SCTP, SCTP_INITMSG, &initmsg, sizeof initmsg) == -1) {
        ERR(NULL, "Could not set SCTP_INITMSG socket option (%s).", strerror(errno));
        goto fail;
    }
    opt = 1;
    if (setsockopt(sock, IPPROTO_SCTP, SCTP_NODELAY, &opt, sizeof opt) == -1) {
        ERR(NULL, "Could not set SCTP_NODELAY socket option (%s).", strerror(errno));
        goto fail;
    }

    if (bind(sock, (struct sockaddr *)&saddr, saddr_len) == -1) {
        ERR(NULL, "Could not bind SCTP [%s]:%" PRIu16 " (%s).", address, port, strerror(errno));
        goto fail;
    }

    if (listen(sock, 16) == -1) {
        ERR(NULL, "Unable to start listening on SCTP \"%s\" port %u (%s).", address, (unsigned)port, strerror(errno));
        goto fail;
    }
    return sock;

fail:
    close(sock);
    return -1;
}

API int
nc_server_add_sctp_listener(const char *address, uint16_t port, NC_TRANSPORT_IMPL ti, const char *endpt_name)
{
    struct nc_bind_entry *entry;
    int sock, binds_locked = 0, ret = 1;
    size_t i;

    NC_CHECK_ARG_RET(NULL, address, endpt_name, 1);
    if (ti != NC_TI_SCTP_DTLS) {
        ERR(NULL, "Unsupported SCTP listener transport (only DTLS-over-SCTP is supported; plain SCTP does not exist).");
        return 1;
    }
#ifndef NC_ENABLED_SSH_TLS
    ERR(NULL, "DTLS-over-SCTP requires the SSH/TLS build (ENABLE_SSH_TLS) with the OpenSSL backend.");
    return 1;
#else
    pthread_mutex_lock(&sctp_params_lock);
    if (!sctp_dtls_config) {
        pthread_mutex_unlock(&sctp_params_lock);
        ERR(NULL, "DTLS listener requires cert/key/CA paths (see nc_server_sctp_set_dtls_params()).");
        return 1;
    }
    pthread_mutex_unlock(&sctp_params_lock);
#endif

    sock = nc_sock_listen_sctp(address, port);
    NC_CHECK_RET(sock == -1, 1);

    if (nc_mutex_lock(&server_opts.binds_lock, NC_BINDS_LOCK_TIMEOUT, __func__) != 1) {
        close(sock);
        return 1;
    }
    binds_locked = 1;

    /* A duplicate listener on the same address/port is a configuration
     * error, not a second socket racing the first for associations. */
    for (i = 0; i < LYA_COUNT(server_opts.binds); ++i) {
        if ((server_opts.binds[i].ti == ti) && (server_opts.binds[i].port == port) &&
                server_opts.binds[i].address && !strcmp(server_opts.binds[i].address, address)) {
            ERR(NULL, "Duplicate SCTP listener on [%s]:%" PRIu16 ".", address, port);
            goto cleanup;
        }
    }

    LYA_PREALLOC(server_opts.binds, LYA_COUNT(server_opts.binds) + 1, ERRMEM; ret = 1; goto cleanup);
    entry = &server_opts.binds[LYA_COUNT(server_opts.binds)];
    memset(entry, 0, sizeof *entry);
    entry->endpt_name = strdup(endpt_name);
    entry->address = strdup(address);
    if (!entry->endpt_name || !entry->address) {
        ERRMEM;
        free(entry->endpt_name);
        free(entry->address);
        entry->endpt_name = entry->address = NULL;
        goto cleanup;
    }
    entry->port = port;
    entry->ti = ti;
    entry->sock = sock;
    LYA_INCREMENT(server_opts.binds);
    sock = -1;
    ret = 0;

cleanup:
    if (binds_locked) {
        nc_mutex_unlock(&server_opts.binds_lock, __func__);
    }
    if (sock > -1) {
        close(sock);
    }
    return ret;
}

/* Remove one listener registered with nc_server_add_sctp_listener():
 * unlink its bind-registry entry and close the listening socket, so
 * a single removed endpoint stops accepting while other listeners
 * (and every established session, which owns its own socket) keep
 * serving. Returns 0 on success, 1 when no such listener exists or
 * the transport is not DTLS-over-SCTP. The close happens under
 * binds_lock, the same lock the accept path snapshots the registry
 * under, so no new accept can start on the closing socket; a poll
 * already holding the fd observes it closing and fails that accept. */
API int
nc_server_remove_sctp_listener(const char *address, uint16_t port, NC_TRANSPORT_IMPL ti)
{
    size_t i, count;
    int sock = -1;

    NC_CHECK_ARG_RET(NULL, address, 1);
    if (ti != NC_TI_SCTP_DTLS) {
        ERR(NULL, "Unsupported SCTP listener transport (only DTLS-over-SCTP is supported; plain SCTP does not exist).");
        return 1;
    }
    if (nc_mutex_lock(&server_opts.binds_lock, NC_BINDS_LOCK_TIMEOUT, __func__) != 1) {
        return 1;
    }
    count = LYA_COUNT(server_opts.binds);
    for (i = 0; i < count; ++i) {
        if ((server_opts.binds[i].ti == ti) && (server_opts.binds[i].port == port) &&
                server_opts.binds[i].address && !strcmp(server_opts.binds[i].address, address)) {
            break;
        }
    }
    if (i == count) {
        nc_mutex_unlock(&server_opts.binds_lock, __func__);
        ERR(NULL, "No SCTP listener on [%s]:%" PRIu16 " to remove.", address, port);
        return 1;
    }
    sock = server_opts.binds[i].sock;
    free(server_opts.binds[i].endpt_name);
    free(server_opts.binds[i].address);
    if (i + 1 < count) {
        memmove(&server_opts.binds[i], &server_opts.binds[i + 1],
            (count - i - 1) * sizeof *server_opts.binds);
    }
    LYA_DECREMENT(server_opts.binds);
    if (sock > -1) {
        /* Wake a poll blocked on this listener before closing it;
         * shutdown on a listening SCTP socket may fail, the close
         * is what unbinds the address. */
        shutdown(sock, SHUT_RDWR);
        close(sock);
    }
    nc_mutex_unlock(&server_opts.binds_lock, __func__);
    return 0;
}

/* Read one NUL-terminated line over DTLS, at most @p max_len bytes before
 * the NUL. Byte-at-a-time on purpose: a buffered read could consume bytes
 * of the following line or of the <hello> that arrived in the same DTLS
 * record, and there is nowhere to push them back to. The remainder stays
 * in OpenSSL's pending buffer. Returns 1 on success, 0 on timeout, -1 on
 * error. The buffer is zeroed before being freed on every failure path
 * (it may hold a password). */
static int
nc_sctp_read_line(struct nc_session *session, size_t max_len, char **out)
{
    struct timespec ts_timeout;
    size_t size = 64, rr = 0;
    ssize_t r;

    *out = malloc(size);
    NC_CHECK_ERRMEM_RET(!*out, -1);

    nc_timeouttime_get(&ts_timeout, NC_TRANSPORT_MSG_TIMEOUT);
    while (1) {
        if (rr > max_len) {
            ERR(session, "SCTP preamble line exceeds %zu bytes, disconnecting.", max_len);
            goto fail;
        }
        if (size == rr + 1) {
            char *grown;

            size *= 2;
            grown = nc_realloc(*out, size);
            if (!grown) {
                ERRMEM;
                goto fail;
            }
            *out = grown;
        }

        r = nc_tls_read_wrap(session, (unsigned char *)*out + rr, 1);
        if (r < 0) {
            ERR(session, "Failed to read a line from the DTLS session.");
            goto fail;
        }

        if (!r) {
            int32_t remaining = nc_timeouttime_cur_diff(&ts_timeout);
            struct pollfd pfd = {session->ti.dtls.sock, POLLIN, 0};

            if (remaining < 1) {
                ERR(session, "Failed to read a line from the DTLS session for too long, disconnecting.");
                explicit_bzero(*out, rr);
                free(*out);
                *out = NULL;
                return 0;
            }
            /* Wait for the socket instead of busy-sleeping; the slice cap
             * also covers data already pending inside OpenSSL. */
            if (poll(&pfd, 1, remaining < 100 ? remaining : 100) == -1 && errno != EINTR) {
                ERR(session, "Polling the DTLS session failed (%s).", strerror(errno));
                goto fail;
            }
        } else if ((*out)[rr] == '\0') {
            break;
        } else {
            rr += (size_t)r;
        }
    }
    (*out)[rr] = '\0';
    return 1;

fail:
    explicit_bzero(*out, rr);
    free(*out);
    *out = NULL;
    return -1;
}

/* A login name, nothing else: no whitespace, control characters, ':' or
 * '/' reaching NACM, system-group lookup or PAM. */
static int
nc_sctp_username_valid(const char *username)
{
    const unsigned char *p = (const unsigned char *)username;

    if (!*p || (strlen(username) > NC_SCTP_USERNAME_MAX)) {
        return 0;
    }
    for (; *p; ++p) {
        if (!isalnum(*p) && (*p != '_') && (*p != '-') && (*p != '.')) {
            return 0;
        }
    }
    return 1;
}

#ifdef HAVE_LIBPAM
struct nc_sctp_pam_appdata {
    const char *password;
    int used;
};

static int
nc_sctp_pam_conv(int num_msg, const struct pam_message **msg, struct pam_response **resp,
        void *appdata_ptr)
{
    struct nc_sctp_pam_appdata *appdata = (struct nc_sctp_pam_appdata *)appdata_ptr;
    struct pam_response *reply;
    int i;

    if (!msg || !resp || (num_msg <= 0)) {
        return PAM_CONV_ERR;
    }
    *resp = NULL;
    reply = calloc((size_t)num_msg, sizeof *reply);
    if (!reply) {
        return PAM_CONV_ERR;
    }
    for (i = 0; i < num_msg; ++i) {
        if (!msg[i]) {
            goto fail;
        }
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF) {
            /* The password answers exactly one prompt. Handing it to a
             * second prompt (OTP, new password, ...) leaks it to a
             * module that was never meant to see it. */
            if (appdata->used) {
                goto fail;
            }
            reply[i].resp = strdup(appdata->password ? appdata->password : "");
            appdata->used = 1;
        } else if (msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            /* Username prompts get no answer: the username is fixed by
             * the certificate and the preamble, PAM must not be talked
             * into authenticating somebody else. */
            goto fail;
        } else if ((msg[i]->msg_style == PAM_TEXT_INFO) || (msg[i]->msg_style == PAM_ERROR_MSG)) {
            reply[i].resp = NULL;
        } else {
            goto fail;
        }
        if ((msg[i]->msg_style == PAM_PROMPT_ECHO_OFF) && !reply[i].resp) {
            goto fail;
        }
    }
    *resp = reply;
    return PAM_SUCCESS;

fail:
    for (i = 0; i < num_msg; ++i) {
        if (reply[i].resp) {
            explicit_bzero(reply[i].resp, strlen(reply[i].resp));
            free(reply[i].resp);
        }
    }
    free(reply);
    return PAM_CONV_ERR;
}

static int
nc_sctp_pam_authenticate(struct nc_session *session, const char *username, const char *password,
        const char *service)
{
    pam_handle_t *pamh = NULL;
    struct nc_sctp_pam_appdata appdata = {password, 0};
    struct pam_conv conv = {nc_sctp_pam_conv, &appdata};
    int rc;

    rc = pam_start(service, username, &conv, &pamh);
    if (rc != PAM_SUCCESS) {
        ERR(session, "PAM start failed (%s).", pam_strerror(pamh, rc));
        if (pamh) {
            pam_end(pamh, rc);
        }
        return -1;
    }
    rc = pam_authenticate(pamh, 0);
    if ((rc == PAM_SUCCESS) && !appdata.used) {
        /* No module ever asked for the password (pam_permit, null-password
         * account, ...). That is not password authentication; fail closed
         * instead of silently downgrading to certificate-only. */
        ERR(session, "PAM service \"%s\" did not ask for a password, refusing.", service);
        rc = PAM_AUTH_ERR;
    }
    if (rc == PAM_SUCCESS) {
        rc = pam_acct_mgmt(pamh, 0);
    }
    if (rc != PAM_SUCCESS) {
        ERR(session, "PAM authentication failed for user \"%s\" (%s).", username, pam_strerror(pamh, rc));
    }
    pam_end(pamh, rc);
    return rc == PAM_SUCCESS ? 0 : -1;
}
#endif /* HAVE_LIBPAM */


#ifdef NC_ENABLED_SSH_TLS
int
nc_accept_dtls_session(struct nc_session *session, int sock)
{
    void *tls_cfg = NULL, *tls_session = NULL;
    char *username = NULL, *password = NULL, *pam_service = NULL;
    struct timespec ts_timeout;
    int rc = -1, opt = 1, pam_configured = 0;

    /* The fail path inspects ti.dtls; never let it see stale union data. */
    memset(&session->ti.dtls, 0, sizeof session->ti.dtls);
    session->ti.dtls.sock = -1;

    /* Snapshot the shared config (up-refed) and PAM service under the
     * lock; the setter may replace them concurrently. */
    pthread_mutex_lock(&sctp_params_lock);
    if (sctp_dtls_config && !nc_tls_config_up_ref_wrap(sctp_dtls_config)) {
        tls_cfg = sctp_dtls_config;
    }
    pam_configured = sctp_pam_service != NULL;
    pam_service = sctp_pam_service ? strdup(sctp_pam_service) : NULL;
    pthread_mutex_unlock(&sctp_params_lock);
    if (!tls_cfg || (pam_configured && !pam_service)) {
        ERR(session, "DTLS listener parameters are not configured.");
        free(pam_service);
        close(sock);
        session->ti_type = NC_TI_NONE;
        return -1;
    }
#ifndef HAVE_LIBPAM
    if (pam_service) {
        ERR(session, "PAM service configured but libnetconf2 was built without PAM.");
        goto fail;
    }
#endif

    /* Accepted sockets do not reliably inherit SCTP_NODELAY. */
    if (setsockopt(sock, IPPROTO_SCTP, SCTP_NODELAY, &opt, sizeof opt) == -1) {
        WRN(session, "Could not set SCTP_NODELAY on the accepted socket (%s).", strerror(errno));
    }

    tls_session = nc_tls_session_new_wrap(tls_cfg);
    if (!tls_session) {
        goto fail;
    }
    if (nc_tls_set_sctp_bio_wrap(tls_session, sock)) {
        goto fail;
    }

    /* fill the session before the handshake so the read/write wraps (which
     * select ti.dtls by ti_type) work for the preamble exchange below */
    session->ti_type = NC_TI_SCTP_DTLS;
    session->ti.dtls.session = tls_session;
    session->ti.dtls.config = tls_cfg;
    session->ti.dtls.sock = sock;
    tls_session = NULL;
    tls_cfg = NULL;

    nc_timeouttime_get(&ts_timeout, NC_TRANSPORT_HANDSHAKE_TIMEOUT);
    while ((rc = nc_server_tls_handshake_step_wrap(session->ti.dtls.session)) == 0) {
        int32_t remaining = nc_timeouttime_cur_diff(&ts_timeout);
        struct pollfd pfd = {sock, POLLIN, 0};

        if (remaining < 1) {
            ERR(session, "DTLS handshake timeout.");
            rc = -1;
            goto fail;
        }
        /* Wait for the next flight; the 100 ms slice re-enters
         * SSL_accept() so DTLS retransmission timers are driven even
         * when the peer's flight was lost. */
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
        ERR(session, "DTLS client certificate verification failed.");
        goto fail;
    }

    /* username and password lines, always both (see file header) */
    if (nc_sctp_read_line(session, NC_SCTP_USERNAME_MAX, &username) != 1) {
        goto fail;
    }
    if (!nc_sctp_username_valid(username)) {
        ERR(session, "Invalid username requested by a DTLS client, disconnecting.");
        goto fail;
    }
    if (nc_tls_peer_cert_matches_username_wrap(session->ti.dtls.session, username)) {
        ERR(session, "DTLS client certificate does not name user \"%s\", disconnecting.", username);
        goto fail;
    }
    if (nc_sctp_read_line(session, NC_SCTP_PASSWORD_MAX, &password) != 1) {
        goto fail;
    }

#ifdef HAVE_LIBPAM
    if (pam_service) {
        if (nc_sctp_pam_authenticate(session, username, password, pam_service)) {
            goto fail;
        }
    } else if (*password) {
        ERR(session, "DTLS client sent a password but no PAM service is configured, disconnecting.");
        goto fail;
    }
#else
    if (*password) {
        ERR(session, "DTLS client sent a password but PAM is not available, disconnecting.");
        goto fail;
    }
#endif
    explicit_bzero(password, strlen(password));
    free(password);
    password = NULL;
    free(pam_service);
    pam_service = NULL;

    free(session->username);
    session->username = username;
    username = NULL;
    sock = -1;
    return 1;

fail:
    free(username);
    if (password) {
        explicit_bzero(password, strlen(password));
        free(password);
    }
    free(pam_service);
    if (session->ti.dtls.session) {
        nc_tls_session_destroy_wrap(session->ti.dtls.session);
        session->ti.dtls.session = NULL;
    } else {
        nc_tls_session_destroy_wrap(tls_session);
    }
    if (session->ti.dtls.config) {
        nc_tls_config_destroy_wrap(session->ti.dtls.config);
        session->ti.dtls.config = NULL;
    } else {
        nc_tls_config_destroy_wrap(tls_cfg);
    }
    if (sock > -1) {
        close(sock);
    }
    session->ti.dtls.sock = -1;
    /* the session free path must not tear down a half-built DTLS session again */
    session->ti_type = NC_TI_NONE;
    return -1;
}
#endif /* NC_ENABLED_SSH_TLS */
