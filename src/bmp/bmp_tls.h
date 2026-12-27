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

#ifndef BMP_TLS_H
#define BMP_TLS_H

/* BMP over TLS (BMPS), collector side: draft-hmntsharma-grow-bmp-over-tls-02 */

/* defines */
#define BMP_TLS_AGAIN		-2 /* bmp_peer_recv(): no application data yet, not an error */
#define BMP_TLS_TIMEOUT_HS	10 /* secs, from accept() to handshake completed */
#define BMP_TLS_MAX_HANDSHAKES	64 /* concurrent handshakes; more wait in the listen backlog */

/* TLS 1.3 plus TLS 1.2 restricted to forward secrecy and AEAD (RFC 9325) */
#define BMP_TLS_PRIORITY	"NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-KX-ALL:+ECDHE-ECDSA:+ECDHE-RSA:" \
				"-CIPHER-ALL:+AES-256-GCM:+CHACHA20-POLY1305:+AES-128-GCM:%SERVER_PRECEDENCE"

/* prototypes */
extern void bmp_tls_init(struct sockaddr_storage *, socklen_t);
extern int bmp_tls_pre_select(fd_set *, fd_set *, int, struct timeval *, struct timeval **);
extern int bmp_tls_buffered(fd_set *);
extern void *bmp_tls_handshake(fd_set *, fd_set *, struct hosts_table *, struct sockaddr_storage *, int *);
extern ssize_t bmp_tls_recv(struct bmp_peer *, void *, size_t);
extern void bmp_tls_bye(void **);
extern void bmp_tls_shutdown(void);

#endif //BMP_TLS_H
