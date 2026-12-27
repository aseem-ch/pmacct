/*  
    pmacct (Promiscuous mode IP Accounting package)
    pmacct is Copyright (C) 2003-2026 by Paolo Lucente
*/

/*
    This program is free software; you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation; either version 2 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.
*/

/* includes */
#include "pmacct.h"
#include "addr.h"
#include "bgp/bgp.h"
#include "bmp.h"
#if defined WITH_EBPF
#include "ebpf/ebpf_rp_balancer.h"
#endif

#ifdef WITH_GNUTLS
#include <gnutls/x509.h>

/* A connection stays here, and does not take up a BMP peer, until the
   remote end is authenticated */
struct bmp_tls_conn {
  int fd;
  gnutls_session_t session;
  struct sockaddr_storage client;
  char addr_str[INET6_ADDRSTRLEN];
  int parsed_proxy_header;
  int want_write;
  time_t deadline;
};

/* Global variables */
static int bmp_tls_sock;
static gnutls_certificate_credentials_t bmp_tls_cred;
static gnutls_priority_t bmp_tls_prio;
static struct bmp_tls_conn bmp_tls_conns[BMP_TLS_MAX_HANDSHAKES];
static gnutls_typed_vdata_st bmp_tls_vdata = { GNUTLS_DT_KEY_PURPOSE_OID, (unsigned char *) GNUTLS_KP_TLS_WWW_CLIENT, 0 };

/* Functions */
static time_t bmp_tls_now(void)
{
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);

  return ts.tv_sec;
}

static void bmp_tls_cred_init(char *path)
{
  char cafile[PATH_MAX], certfile[PATH_MAX], keyfile[PATH_MAX];
  int ret;

  snprintf(cafile, sizeof(cafile), "%s/%s", path, PM_GNUTLS_CAFILE);
  snprintf(certfile, sizeof(certfile), "%s/%s", path, PM_GNUTLS_CERTFILE);
  snprintf(keyfile, sizeof(keyfile), "%s/%s", path, PM_GNUTLS_KEYFILE);

  gnutls_global_init();

  ret = gnutls_certificate_allocate_credentials(&bmp_tls_cred);
  if (ret < 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [tls] credentials: %s\n", config.name, bmp_misc_db->log_str, gnutls_strerror(ret));
    exit_gracefully(1);
  }

  /* returns the number of certificates loaded */
  ret = gnutls_certificate_set_x509_trust_file(bmp_tls_cred, cafile, GNUTLS_X509_FMT_PEM);
  if (ret <= 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [tls] no CA certificates loaded from '%s': %s\n", config.name, bmp_misc_db->log_str,
	cafile, ret ? gnutls_strerror(ret) : "empty file");
    exit_gracefully(1);
  }

  ret = gnutls_certificate_set_x509_key_file(bmp_tls_cred, certfile, keyfile, GNUTLS_X509_FMT_PEM);
  if (ret < 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [tls] unable to load certificate '%s' and key '%s': %s\n", config.name, bmp_misc_db->log_str,
	certfile, keyfile, gnutls_strerror(ret));
    exit_gracefully(1);
  }

  ret = gnutls_priority_init(&bmp_tls_prio, BMP_TLS_PRIORITY, NULL);
  if (ret < 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [tls] priorities: %s\n", config.name, bmp_misc_db->log_str, gnutls_strerror(ret));
    exit_gracefully(1);
  }
}

/* 'plain' is the address the plain BMP socket is bound to: only the port differs */
void bmp_tls_init(struct sockaddr_storage *plain, socklen_t slen)
{
  struct sockaddr_storage server;
  char srv_string[INET6_ADDRSTRLEN];
  struct host_addr srv_addr;
  u_int16_t srv_port;
  int rc, yes = 1;

  if (!config.bmp_daemon_tls_path) {
    Log(LOG_ERR, "ERROR ( %s/%s ): 'bmp_daemon_tls_port' specified but missing 'bmp_daemon_tls_path'. Exiting.\n", config.name, bmp_misc_db->log_str);
    exit_gracefully(1);
  }

  /* SO_REUSEPORT would let both sockets bind the same port */
  if (config.bmp_daemon_tls_port == config.bmp_daemon_port) {
    Log(LOG_ERR, "ERROR ( %s/%s ): 'bmp_daemon_tls_port' and 'bmp_daemon_port' can't be the same. Exiting.\n", config.name, bmp_misc_db->log_str);
    exit_gracefully(1);
  }

  bmp_tls_cred_init(config.bmp_daemon_tls_path);

  memcpy(&server, plain, sizeof(server));
  if (server.ss_family == AF_INET6) ((struct sockaddr_in6 *)&server)->sin6_port = htons(config.bmp_daemon_tls_port);
  else ((struct sockaddr_in *)&server)->sin_port = htons(config.bmp_daemon_tls_port);

  bmp_tls_sock = socket(server.ss_family, SOCK_STREAM, 0);
  if (bmp_tls_sock < 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [tls] socket() failed (errno: %d).\n", config.name, bmp_misc_db->log_str, errno);
    exit_gracefully(1);
  }

  setnonblocking(bmp_tls_sock);
  setsockopt(bmp_tls_sock, SOL_SOCKET, SO_KEEPALIVE, (void *)&yes, sizeof(yes));

  if (config.bmp_daemon_ipprec) {
    int opt = config.bmp_daemon_ipprec << 5;

    rc = setsockopt(bmp_tls_sock, IPPROTO_IP, IP_TOS, &opt, (socklen_t) sizeof(opt));
    if (rc < 0) Log(LOG_ERR, "WARN ( %s/%s ): [tls] setsockopt() failed for IP_TOS (errno: %d).\n", config.name, bmp_misc_db->log_str, errno);
  }

#if (defined HAVE_SO_REUSEPORT)
  rc = setsockopt(bmp_tls_sock, SOL_SOCKET, SO_REUSEPORT, (char *)&yes, (socklen_t) sizeof(yes));
  if (rc < 0) Log(LOG_ERR, "WARN ( %s/%s ): [tls] setsockopt() failed for SO_REUSEPORT (errno: %d).\n", config.name, bmp_misc_db->log_str, errno);
#endif

#if (defined HAVE_SO_BINDTODEVICE)
  if (config.bmp_daemon_interface) {
    rc = setsockopt(bmp_tls_sock, SOL_SOCKET, SO_BINDTODEVICE, config.bmp_daemon_interface, (socklen_t) strlen(config.bmp_daemon_interface));
    if (rc < 0) Log(LOG_ERR, "WARN ( %s/%s ): [tls] setsockopt() failed for SO_BINDTODEVICE (errno: %d).\n", config.name, bmp_misc_db->log_str, errno);
  }
#endif

  rc = setsockopt(bmp_tls_sock, SOL_SOCKET, SO_REUSEADDR, (char *)&yes, (socklen_t) sizeof(yes));
  if (rc < 0) Log(LOG_ERR, "WARN ( %s/%s ): [tls] setsockopt() failed for SO_REUSEADDR (errno: %d).\n", config.name, bmp_misc_db->log_str, errno);

  if (config.bmp_daemon_ipv6_only) {
    rc = setsockopt(bmp_tls_sock, IPPROTO_IPV6, IPV6_V6ONLY, (char *) &yes, (socklen_t) sizeof(yes));
    if (rc < 0) Log(LOG_ERR, "WARN ( %s/%s ): [tls] setsockopt() failed for IPV6_V6ONLY (errno: %d).\n", config.name, bmp_misc_db->log_str, errno);
  }

  if (config.bmp_daemon_pipe_size) {
    Setsocksize(bmp_tls_sock, SOL_SOCKET, SO_RCVBUF, &config.bmp_daemon_pipe_size, (socklen_t) sizeof(config.bmp_daemon_pipe_size));
  }

  sa_to_addr((struct sockaddr *)&server, &srv_addr, &srv_port);
  addr_to_str(srv_string, &srv_addr);

  rc = bind(bmp_tls_sock, (struct sockaddr *) &server, slen);
  if (rc < 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [tls] bind() to ip=%s port=%u/tcp failed (errno: %d).\n", config.name, bmp_misc_db->log_str, srv_string, srv_port, errno);
    exit_gracefully(1);
  }

  rc = listen(bmp_tls_sock, SOCKET_LISTEN_BACKLOG);
  if (rc < 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [tls] listen() failed (errno: %d).\n", config.name, bmp_misc_db->log_str, errno);
    exit_gracefully(1);
  }

  Log(LOG_INFO, "INFO ( %s/%s ): waiting for BMP over TLS data on interface=%s ip=%s port=%u/tcp\n", config.name, bmp_misc_db->log_str,
      config.bmp_daemon_interface ? config.bmp_daemon_interface : "all", srv_string, srv_port);

#if defined WITH_EBPF
  if (config.bmp_daemon_rp_ebpf_prog) {
    attach_ebpf_reuseport_balancer(bmp_tls_sock, config.bmp_daemon_rp_ebpf_prog, config.cluster_name, "bmp_tls", config.cluster_id, TRUE);
  }
#endif
}

static void bmp_tls_conn_close(struct bmp_tls_conn *conn)
{
  bmp_tls_bye((void **) &conn->session);
  close(conn->fd);
  memset(conn, 0, sizeof(struct bmp_tls_conn));
}

/* Returns the number of BMP peers for which GnuTLS holds data already read off
   the socket, which select() can't see; optionally flags them in 'read_descs' */
int bmp_tls_buffered(fd_set *read_descs)
{
  int peers_idx, num = 0;

  for (peers_idx = 0; peers_idx < config.bmp_daemon_max_peers; peers_idx++) {
    if (bmp_peers[peers_idx].tls && gnutls_record_check_pending(bmp_peers[peers_idx].tls)) {
      if (read_descs) FD_SET(bmp_peers[peers_idx].self.fd, read_descs);
      num++;
    }
  }

  return num;
}

/* Adds listener and handshakes in progress to the select() sets, expires stalled
   handshakes and makes sure select() wakes up in time. Returns the new 'select_fd' */
int bmp_tls_pre_select(fd_set *read_descs, fd_set *write_descs, int select_fd, struct timeval *timeout, struct timeval **timeout_ptr)
{
  time_t now = bmp_tls_now(), wait = ERR;
  int idx, has_room = FALSE;

  FD_ZERO(write_descs);

  for (idx = 0; idx < BMP_TLS_MAX_HANDSHAKES; idx++) {
    struct bmp_tls_conn *conn = &bmp_tls_conns[idx];

    if (conn->fd && now >= conn->deadline) {
      Log(LOG_WARNING, "WARN ( %s/%s ): [%s] [tls] handshake timed out.\n", config.name, bmp_misc_db->log_str, conn->addr_str);
      bmp_tls_conn_close(conn);
    }

    if (!conn->fd) {
      has_room = TRUE;
      continue;
    }

    FD_SET(conn->fd, conn->want_write ? write_descs : read_descs);
    if (select_fd <= conn->fd) select_fd = conn->fd + 1;
    if (wait == ERR || wait > (conn->deadline - now)) wait = conn->deadline - now;
  }

  if (has_room) {
    FD_SET(bmp_tls_sock, read_descs);
    if (select_fd <= bmp_tls_sock) select_fd = bmp_tls_sock + 1;
  }

  if (bmp_tls_buffered(NULL)) wait = 0;

  if (wait != ERR && (!(*timeout_ptr) || wait < (*timeout_ptr)->tv_sec)) {
    timeout->tv_sec = wait;
    timeout->tv_usec = 0;
    (*timeout_ptr) = timeout;
  }

  return select_fd;
}

static void bmp_tls_accept(struct hosts_table *allow)
{
  struct bmp_tls_conn *conn = NULL;
  struct sockaddr_storage client;
  socklen_t clen = sizeof(client);
  char addr_str[INET6_ADDRSTRLEN];
  int fd, idx, ret;

  memset(&client, 0, sizeof(client));

  fd = accept(bmp_tls_sock, (struct sockaddr *) &client, &clen);
  if (fd < 0) return;

  ipv4_mapped_to_ipv4(&client);
  sa_to_str(addr_str, sizeof(addr_str), (struct sockaddr *) &client, FALSE);

  if (allow->num && !check_allow(allow, (struct sockaddr *) &client)) {
    Log(LOG_INFO, "INFO ( %s/%s ): [%s] peer '%s' not allowed. close()\n", config.name, bmp_misc_db->log_str, config.bmp_daemon_allow_file, addr_str);
    close(fd);
    return;
  }

  for (idx = 0; idx < BMP_TLS_MAX_HANDSHAKES; idx++) {
    if (!bmp_tls_conns[idx].fd) {
      conn = &bmp_tls_conns[idx];
      break;
    }
  }

  if (!conn || fd >= FD_SETSIZE) {
    close(fd);
    return;
  }

  /* No session tickets: certificates are verified at every connection */
  ret = gnutls_init(&conn->session, (GNUTLS_SERVER | GNUTLS_NONBLOCK | GNUTLS_NO_SIGNAL | GNUTLS_NO_TICKETS));
  if (ret < 0) {
    Log(LOG_ERR, "ERROR ( %s/%s ): [%s] [tls] init: %s\n", config.name, bmp_misc_db->log_str, addr_str, gnutls_strerror(ret));
    conn->session = NULL;
    close(fd);
    return;
  }

  gnutls_priority_set(conn->session, bmp_tls_prio);
  gnutls_credentials_set(conn->session, GNUTLS_CRD_CERTIFICATE, bmp_tls_cred);
  gnutls_certificate_server_set_request(conn->session, GNUTLS_CERT_REQUIRE);
  gnutls_session_set_verify_cert2(conn->session, &bmp_tls_vdata, 1, 0);
  gnutls_transport_set_int(conn->session, fd);

  setnonblocking(fd);
  conn->fd = fd;
  conn->deadline = bmp_tls_now() + BMP_TLS_TIMEOUT_HS;
  memcpy(&conn->client, &client, sizeof(client));
  strlcpy(conn->addr_str, addr_str, sizeof(conn->addr_str));
}

static void bmp_tls_log_failure(struct bmp_tls_conn *conn, int err)
{
  const char *reason = gnutls_strerror(err);
  gnutls_datum_t status = { NULL, 0 };

  if (err == GNUTLS_E_CERTIFICATE_VERIFICATION_ERROR) {
    if (!gnutls_certificate_verification_status_print(gnutls_session_get_verify_cert_status(conn->session), GNUTLS_CRT_X509, &status, 0))
      reason = (char *) status.data;
  }
  else if (err == GNUTLS_E_FATAL_ALERT_RECEIVED) {
    reason = gnutls_alert_get_name(gnutls_alert_get(conn->session));
  }

  Log(LOG_WARNING, "WARN ( %s/%s ): [%s] [tls] handshake failed: %s\n", config.name, bmp_misc_db->log_str, conn->addr_str, reason);

  if (status.data) gnutls_free(status.data);
}

static void bmp_tls_log_success(struct bmp_tls_conn *conn)
{
  const gnutls_datum_t *certs;
  gnutls_datum_t subject = { NULL, 0 };
  gnutls_x509_crt_t crt;
  unsigned int certs_num = 0;
  char *desc;

  certs = gnutls_certificate_get_peers(conn->session, &certs_num);
  if (certs && certs_num && !gnutls_x509_crt_init(&crt)) {
    if (!gnutls_x509_crt_import(crt, &certs[0], GNUTLS_X509_FMT_DER)) gnutls_x509_crt_get_dn3(crt, &subject, 0);
    gnutls_x509_crt_deinit(crt);
  }

  desc = gnutls_session_get_desc(conn->session);
  Log(LOG_INFO, "INFO ( %s/%s ): [%s] [tls] handshake: %s subject='%s'\n", config.name, bmp_misc_db->log_str, conn->addr_str,
      desc ? desc : "", subject.data ? (char *) subject.data : "");

  if (desc) gnutls_free(desc);
  if (subject.data) gnutls_free(subject.data);
}

/* Accepts at most one connection and advances at most one handshake, so to
   interleave these with established BMP peers. If a handshake is completed
   returns the TLS session and hands over 'client' and 'fd' to the caller */
void *bmp_tls_handshake(fd_set *read_descs, fd_set *write_descs, struct hosts_table *allow, struct sockaddr_storage *client, int *fd)
{
  static int idx_rr = 0;
  struct bmp_tls_conn *conn = NULL;
  void *session;
  int idx, ret;

  for (idx = 0; idx < BMP_TLS_MAX_HANDSHAKES; idx++) {
    int loc_idx = (idx + idx_rr) % BMP_TLS_MAX_HANDSHAKES;
    int loc_fd = bmp_tls_conns[loc_idx].fd;

    if (loc_fd && (FD_ISSET(loc_fd, read_descs) || FD_ISSET(loc_fd, write_descs))) {
      conn = &bmp_tls_conns[loc_idx];
      idx_rr = (loc_idx + 1) % BMP_TLS_MAX_HANDSHAKES;
      break;
    }
  }

  if (FD_ISSET(bmp_tls_sock, read_descs)) bmp_tls_accept(allow);

  if (!conn) return NULL;

  /* The proxy protocol header comes in the clear, ahead of the TLS handshake */
  if (config.bmp_daemon_parse_proxy_header && !conn->parsed_proxy_header) {
    struct host_addr addr;
    u_int16_t port;

    sa_to_addr((struct sockaddr *) &conn->client, &addr, &port);
    if (parse_proxy_header(conn->fd, &addr, &port) < 0) return NULL; /* partial header */

    addr_to_sa((struct sockaddr *) &conn->client, &addr, port);
    addr_to_str(conn->addr_str, &addr);
    conn->parsed_proxy_header = TRUE;
  }

  ret = gnutls_handshake(conn->session);

  if (ret < 0) {
    if (gnutls_error_is_fatal(ret)) {
      bmp_tls_log_failure(conn, ret);
      gnutls_alert_send_appropriate(conn->session, ret);
      bmp_tls_conn_close(conn);
    }
    else conn->want_write = gnutls_record_get_direction(conn->session);

    return NULL;
  }

  bmp_tls_log_success(conn);

  (*fd) = conn->fd;
  memcpy(client, &conn->client, sizeof(struct sockaddr_storage));
  session = conn->session;
  memset(conn, 0, sizeof(struct bmp_tls_conn));

  return session;
}

/* recv() semantics, plus BMP_TLS_AGAIN if a TLS record is yet to be fully received */
ssize_t bmp_tls_recv(struct bmp_peer *bmpp, void *buf, size_t len)
{
  ssize_t ret;

  ret = gnutls_record_recv(bmpp->tls, buf, len);

  if (ret >= 0) {
    errno = 0;
    return ret;
  }

  /* Renegotiation (TLS 1.2) is not supported */
  if (!gnutls_error_is_fatal(ret) && ret != GNUTLS_E_REHANDSHAKE) {
    errno = EAGAIN;
    return BMP_TLS_AGAIN;
  }

  Log(LOG_WARNING, "WARN ( %s/%s ): [%s] [tls] data: %s\n", config.name, bmp_misc_db->log_str, bmpp->self.addr_str, gnutls_strerror(ret));
  errno = ECONNRESET;

  return ERR;
}

/* Sends out a close_notify, best effort. Closing the socket is up to the caller */
void bmp_tls_bye(void **session)
{
  if (*session) {
    gnutls_bye(*session, GNUTLS_SHUT_WR);
    gnutls_deinit(*session);
    (*session) = NULL;
  }
}

void bmp_tls_shutdown(void)
{
  int idx;

  if (!bmp_tls_sock) return;

  for (idx = 0; idx < BMP_TLS_MAX_HANDSHAKES; idx++) {
    if (bmp_tls_conns[idx].fd) bmp_tls_conn_close(&bmp_tls_conns[idx]);
  }

  for (idx = 0; idx < config.bmp_daemon_max_peers; idx++) bmp_tls_bye(&bmp_peers[idx].tls);

  close(bmp_tls_sock);
  bmp_tls_sock = 0;
}
#else
void bmp_tls_init(struct sockaddr_storage *plain, socklen_t slen)
{
  Log(LOG_ERR, "ERROR ( %s/%s ): 'bmp_daemon_tls_port' requires compiling with --enable-gnutls. Exiting.\n", config.name, bmp_misc_db->log_str);
  exit_gracefully(1);
}

int bmp_tls_pre_select(fd_set *read_descs, fd_set *write_descs, int select_fd, struct timeval *timeout, struct timeval **timeout_ptr)
{
  return select_fd;
}

int bmp_tls_buffered(fd_set *read_descs)
{
  return FALSE;
}

void *bmp_tls_handshake(fd_set *read_descs, fd_set *write_descs, struct hosts_table *allow, struct sockaddr_storage *client, int *fd)
{
  return NULL;
}

ssize_t bmp_tls_recv(struct bmp_peer *bmpp, void *buf, size_t len)
{
  return ERR;
}

void bmp_tls_bye(void **session)
{
}

void bmp_tls_shutdown(void)
{
}
#endif
