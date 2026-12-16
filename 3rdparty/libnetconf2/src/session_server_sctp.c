/**
 * @file session_server_sctp.c
 * @brief libnetconf2 - SCTP and DTLS-over-SCTP server transport (Stelleri patch)
 *
 * Plain SCTP sessions carry a NUL-terminated username line before the NETCONF
 * <hello> (same convention as the UNIX socket transport); there is no
 * transport security on that path. DTLS sessions (RFC 6083, OpenSSL backend)
 * require a verified client certificate and send username (and optionally a
 * PAM password) inside the DTLS tunnel before the <hello>.
 *
 * Listeners registered with nc_server_add_sctp_listener() bypass the YANG
 * endpoint configuration: they are entered into the server bind registry
 * under an existing endpoint name and accepted by the poll-session accept
 * path. Upstreaming this as a proper endpoint transport in
 * ietf-netconf-server is left to a follow-up.
 */

#define _GNU_SOURCE /* strdup */

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/sctp.h>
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

/* DTLS listener parameters (set once by nc_server_sctp_set_dtls_params()). */
static char *sctp_dtls_cert_path = NULL;
static char *sctp_dtls_key_path = NULL;
static char *sctp_dtls_ca_path = NULL;
static char *sctp_pam_service = NULL;

API int
nc_server_sctp_set_dtls_params(const char *cert_path, const char *key_path, const char *ca_path,
        const char *pam_service)
{
    free(sctp_dtls_cert_path);
    free(sctp_dtls_key_path);
    free(sctp_dtls_ca_path);
    free(sctp_pam_service);
    sctp_dtls_cert_path = cert_path ? strdup(cert_path) : NULL;
    sctp_dtls_key_path = key_path ? strdup(key_path) : NULL;
    sctp_dtls_ca_path = ca_path ? strdup(ca_path) : NULL;
    sctp_pam_service = pam_service ? strdup(pam_service) : NULL;
    return 0;
}

int
nc_sock_listen_sctp(const char *address, uint16_t port)
{
    int is_ipv4, sock, opt, flags;
    struct sockaddr_storage saddr;
    socklen_t saddr_len;

    if (!address || !strchr(address, ':')) {
        is_ipv4 = 1;
    } else {
        is_ipv4 = 0;
    }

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
        saddr6->sin6_family = AF_INET6;
        saddr6->sin6_port = htons(port);
        if (inet_pton(AF_INET6, address, &saddr6->sin6_addr) != 1) {
            ERR(NULL, "Failed to convert IPv6 address \"%s\".", address);
            return -1;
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

    opt = 1;
    if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof opt) == -1) {
        ERR(NULL, "Could not set SO_REUSEADDR socket option (%s).", strerror(errno));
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

    NC_CHECK_ARG_RET(NULL, address, endpt_name, 1);
    if ((ti != NC_TI_SCTP)
#ifdef NC_ENABLED_SSH_TLS
            && (ti != NC_TI_SCTP_DTLS)
#endif
            ) {
        ERR(NULL, "Unsupported SCTP listener transport.");
        return 1;
    }
#ifdef NC_ENABLED_SSH_TLS
    if ((ti == NC_TI_SCTP_DTLS) && (!sctp_dtls_cert_path || !sctp_dtls_key_path || !sctp_dtls_ca_path)) {
        ERR(NULL, "DTLS listener requires cert/key/CA paths (see nc_server_sctp_set_dtls_params()).");
        return 1;
    }
#endif

    sock = nc_sock_listen_sctp(address, port);
    NC_CHECK_RET(sock == -1, 1);

    if (nc_mutex_lock(&server_opts.binds_lock, NC_BINDS_LOCK_TIMEOUT, __func__) != 1) {
        close(sock);
        return 1;
    }
    binds_locked = 1;

    LYA_PREALLOC(server_opts.binds, LYA_COUNT(server_opts.binds) + 1, ERRMEM; ret = 1; goto cleanup);
    entry = &server_opts.binds[LYA_COUNT(server_opts.binds)];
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

/* Read one NUL-terminated line. Plain SCTP reads the raw fd, DTLS reads via
 * the TLS wrap. Returns 1 on success, 0 on timeout, -1 on error. */
static int
nc_sctp_read_line(struct nc_session *session, int sock, int use_dtls, char **out)
{
    struct timespec ts_timeout;
    size_t size = 64, rr = 0;
    ssize_t r;

    *out = malloc(size);
    NC_CHECK_ERRMEM_RET(!*out, -1);

    nc_timeouttime_get(&ts_timeout, NC_TRANSPORT_MSG_TIMEOUT);
    while (1) {
        if (size == rr + 1) {
            size *= 2;
            *out = nc_realloc(*out, size);
            NC_CHECK_ERRMEM_RET(!*out, -1);
        }

        if (use_dtls) {
            r = nc_tls_read_wrap(session, (unsigned char *)*out + rr, 1);
        } else {
            r = read(sock, *out + rr, 1);
            if ((r < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK) || (errno == EINTR))) {
                r = 0;
            }
        }
        if (r < 0) {
            ERR(session, "Failed to read a line from the SCTP session.");
            free(*out);
            *out = NULL;
            return -1;
        }

        if (!r) {
            usleep(NC_TIMEOUT_STEP);
            if (nc_timeouttime_cur_diff(&ts_timeout) < 1) {
                ERR(session, "Failed to read a line from the SCTP session for too long, disconnecting.");
                free(*out);
                *out = NULL;
                return 0;
            }
        } else if ((*out)[rr] == '\0') {
            break;
        } else {
            rr += r;
        }
    }
    (*out)[rr] = '\0';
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

    reply = calloc(num_msg, sizeof *reply);
    if (!reply) {
        return PAM_CONV_ERR;
    }
    for (i = 0; i < num_msg; ++i) {
        if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF) {
            reply[i].resp = strdup(appdata->password ? appdata->password : "");
            appdata->used = 1;
        } else if (msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            reply[i].resp = strdup("");
        } else if ((msg[i]->msg_style == PAM_TEXT_INFO) || (msg[i]->msg_style == PAM_ERROR_MSG)) {
            reply[i].resp = NULL;
        } else {
            free(reply);
            return PAM_CONV_ERR;
        }
    }
    *resp = reply;
    return PAM_SUCCESS;
}

static int
nc_sctp_pam_authenticate(struct nc_session *session, const char *username, const char *password)
{
    pam_handle_t *pamh = NULL;
    struct pam_conv conv = {nc_sctp_pam_conv, NULL};
    struct nc_sctp_pam_appdata appdata = {password, 0};
    const char *service = sctp_pam_service ? sctp_pam_service : "stelleri-netconf";
    int rc;

    conv.appdata_ptr = &appdata;
    rc = pam_start(service, username, &conv, &pamh);
    if (rc != PAM_SUCCESS) {
        ERR(session, "PAM start failed (%s).", pam_strerror(pamh, rc));
        return -1;
    }
    rc = pam_authenticate(pamh, 0);
    if (rc == PAM_SUCCESS) {
        rc = pam_acct_mgmt(pamh, 0);
    }
    pam_end(pamh, rc);
    if (rc != PAM_SUCCESS) {
        ERR(session, "PAM authentication failed for user \"%s\" (%s).", username, pam_strerror(NULL, rc));
        return -1;
    }
    return 0;
}
#endif /* HAVE_LIBPAM */

int
nc_accept_sctp_session(struct nc_session *session, int sock)
{
    char *username = NULL;
    int ret;

    assert(sock > -1);
    ret = nc_sctp_read_line(session, sock, 0, &username);
    if (ret != 1) {
        close(sock);
        free(username);
        return -1;
    }
    if (!username || !*username) {
        ERR(session, "Empty username requested by an SCTP client, disconnecting.");
        free(username);
        close(sock);
        return -1;
    }

    /* no transport security or credentials on the plain SCTP path; the
     * username only feeds NACM authorization. */
    session->username = username;
    session->ti_type = NC_TI_SCTP;
    session->ti.sctp.sock = sock;
    return 1;
}

#ifdef NC_ENABLED_SSH_TLS
int
nc_accept_dtls_session(struct nc_session *session, int sock)
{
    void *tls_cfg = NULL, *tls_session = NULL, *cert = NULL, *pkey = NULL, *cert_store = NULL;
    struct nc_tls_ctx tls_ctx = {0};
    char *username = NULL, *password = NULL;
    struct timespec ts_timeout;
    int rc = -1;

    tls_cfg = nc_tls_config_new_dtls_wrap(NC_SERVER);
    if (!tls_cfg) {
        ERR(session, "Creating the DTLS server configuration failed (OpenSSL backend required).");
        goto fail;
    }

    cert = nc_tls_import_cert_file_wrap(sctp_dtls_cert_path);
    pkey = nc_tls_import_privkey_file_wrap(sctp_dtls_key_path);
    cert_store = nc_tls_cert_store_new_wrap();
    if (!cert || !pkey || !cert_store) {
        ERR(session, "Loading the DTLS server certificate/key/CA failed.");
        goto fail;
    }
    if (nc_client_tls_load_trusted_certs_wrap(cert_store, sctp_dtls_ca_path, NULL)) {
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

    tls_session = nc_tls_session_new_wrap(tls_cfg);
    if (!tls_session) {
        goto fail;
    }

    if (nc_tls_set_sctp_bio_wrap(tls_session, sock)) {
        goto fail;
    }

    /* fill the session before the handshake so the read/write wraps (which
     * select ti.dtls by ti_type) work for the username exchange below */
    session->ti_type = NC_TI_SCTP_DTLS;
    session->ti.dtls.session = tls_session;
    session->ti.dtls.config = tls_cfg;
    session->ti.dtls.sock = sock;

    nc_timeouttime_get(&ts_timeout, NC_TRANSPORT_HANDSHAKE_TIMEOUT);
    while ((rc = nc_server_tls_handshake_step_wrap(tls_session)) == 0) {
        usleep(NC_TIMEOUT_STEP);
        if (nc_timeouttime_cur_diff(&ts_timeout) < 1) {
            ERR(session, "DTLS handshake timeout.");
            rc = -1;
            goto fail;
        }
    }
    if (rc != 1) {
        ERR(session, "DTLS handshake failed.");
        goto fail;
    }
    if (nc_tls_get_verify_result_wrap(tls_session) != 0) {
        ERR(session, "DTLS client certificate verification failed.");
        goto fail;
    }

    /* username, and a PAM password when a PAM service is configured */
    if (nc_sctp_read_line(session, sock, 1, &username) != 1) {
        goto fail;
    }
    if (!username || !*username) {
        ERR(session, "Empty username requested by a DTLS client, disconnecting.");
        goto fail;
    }

#ifdef HAVE_LIBPAM
    if (sctp_pam_service) {
        if (nc_sctp_read_line(session, sock, 1, &password) != 1) {
            goto fail;
        }
        if (nc_sctp_pam_authenticate(session, username, password ? password : "")) {
            goto fail;
        }
        if (password) {
            explicit_bzero(password, strlen(password));
        }
    }
#else
    if (sctp_pam_service) {
        ERR(session, "PAM service configured but libnetconf2 was built without PAM.");
        goto fail;
    }
#endif

    session->username = username;
    username = NULL;
    tls_session = NULL;
    tls_cfg = NULL;
    sock = -1;
    return 1;

fail:
    free(username);
    if (password) {
        explicit_bzero(password, strlen(password));
        free(password);
    }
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
    nc_tls_ctx_destroy_wrap(&tls_ctx);
    nc_tls_cert_destroy_wrap(cert);
    nc_tls_privkey_destroy_wrap(pkey);
    nc_tls_cert_store_destroy_wrap(cert_store);
    if (sock > -1) {
        close(sock);
    }
    /* the session free path must not tear down a half-built DTLS session again */
    session->ti_type = NC_TI_NONE;
    return -1;
}
#endif /* NC_ENABLED_SSH_TLS */
