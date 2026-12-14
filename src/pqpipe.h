/*
 * pqpipe.h - small TLS 1.3 client with post-quantum hybrid key exchange
 *
 * TLS 1.3 with ChaCha20-Poly1305 (preferred), AES-256-GCM-SHA384 and
 * AES-128-GCM-SHA256, and hybrid post-quantum key exchange: the initial
 * ClientHello sends an X25519MLKEM768 (0x11EC) key share, falling back
 * via HelloRetryRequest to secp384r1, x25519 or secp256r1 (or secp384r1
 * only with PQPIPE_F_STRICT_GROUPS).
 *
 * Authentication supports ECDSA P-256/SHA-256, ECDSA P-384/SHA-384, and
 * RSA-PSS (SHA-256/SHA-384) for the server's CertificateVerify, and
 * ECDSA P-256/P-384 and RSA PKCS#1 v1.5 (SHA-256/384) in the chain.
 *
 * No resumption, no 0-RTT, no client certificates, no ALPN.
 *
 * Usage:
 *   1. pqpipe_trust_new(1) for the embedded roots, optionally
 *      pqpipe_trust_add_pem_file() or pqpipe_trust_add_system() for more.
 *   2. Allocate a pqpipe_conn (about 49 KB: make it static or heap-allocated),
 *      connect a socket, call pqpipe_handshake() with read/write callbacks.
 *   3. pqpipe_write() + pqpipe_flush(), pqpipe_read(), pqpipe_close_notify().
 *
 * Not thread-safe per connection; separate connections and trust stores
 * may be used from separate threads. One trust store may be shared by
 * handshakes in several threads while nothing is added to it.
 *
 * C89. Compatible with Mac OS X 10.0+ and other POSIX systems.
 */

#ifndef PQPIPE_H
#define PQPIPE_H

#include <stddef.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQPIPE_VERSION "0.1.0-dev"

/* Error codes (all negative). */
#define PQPIPE_E_IO         (-1)      /* I/O callback failed */
#define PQPIPE_E_EOF        (-2)      /* TCP EOF without close_notify */
#define PQPIPE_E_PROTO      (-3)      /* malformed or unexpected message */
#define PQPIPE_E_MAC        (-4)      /* record failed authentication */
#define PQPIPE_E_ALGO       (-5)      /* no common version / suite / group */
#define PQPIPE_E_SIG        (-6)      /* server CertificateVerify invalid */
#define PQPIPE_E_FINISHED   (-7)      /* server Finished (transcript) mismatch */
#define PQPIPE_E_RANDOM     (-8)      /* no /dev/urandom */
#define PQPIPE_E_WANT       (-9)      /* non-blocking read: no data yet */
#define PQPIPE_E_KEYTYPE    (-10)     /* unsupported server certificate key */
#define PQPIPE_E_X509       (-16)     /* base of the certificate errors: */
#define PQPIPE_E_X509_BAD       (-17) /* malformed, unsupported, constraint */
#define PQPIPE_E_X509_EXPIRED   (-18) /* outside a validity period */
#define PQPIPE_E_X509_UNTRUSTED (-19) /* no path to a trust anchor */
#define PQPIPE_E_X509_NAME      (-20) /* host name not in the certificate */
#define PQPIPE_E_ALERT      (-256)    /* minus the alert description received */

#define PQPIPE_GROUP_X25519MLKEM768 0x11EC
#define PQPIPE_GROUP_SECP384R1      0x0018
#define PQPIPE_GROUP_X25519         0x001D
#define PQPIPE_GROUP_SECP256R1      0x0017

#define PQPIPE_CIPHER_AES_128_GCM_SHA256       0x1301
#define PQPIPE_CIPHER_AES_256_GCM_SHA384       0x1302
#define PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256 0x1303

/* Handshake flags for pqpipe_handshake_opts(). */
#define PQPIPE_F_STRICT_GROUPS  1u      /* X25519MLKEM768 and secp384r1 only */

/*
 * I/O callbacks. Return the number of bytes transferred (> 0), 0 at end of
 * stream (read only), or -1 on error. After the handshake, the read
 * callback may also return PQPIPE_WOULDBLOCK when a non-blocking socket
 * has no data; pqpipe_read() then returns PQPIPE_E_WANT and can simply be
 * called again later. The handshake itself needs blocking I/O. A write
 * callback may write less than asked; it is called again for the rest.
 */
#define PQPIPE_WOULDBLOCK   (-2)

typedef int (*pqpipe_read_fn)(void *io, unsigned char *buf, size_t len);
typedef int (*pqpipe_write_fn)(void *io, const unsigned char *buf, size_t len);

/* Trust store (opaque). */
typedef struct pqpipe_trust pqpipe_trust;

/* Sizes of the connection buffers. */
#define PQPIPE_REC_MAX  (16384 + 256)   /* largest TLSCiphertext fragment */
#define PQPIPE_HS_MAX   16384           /* largest handshake message accepted */

/*
 * Peer details, filled in by a successful handshake (pqpipe_conn.info).
 */
typedef struct {
    unsigned group;         /* key exchange group (PQPIPE_GROUP_*) */
    unsigned cipher;        /* cipher suite (PQPIPE_CIPHER_*) */
    unsigned sig_scheme;    /* CertificateVerify scheme (0x0403/0503/0804/0805) */
    unsigned leaf_bits;     /* leaf key size in bits (256, 384, or 2048..4096) */
    unsigned chain_len;     /* certificates the server sent */
    unsigned path_len;      /* of those, used up to the trust anchor */
    char anchor_cn[64];     /* trust anchor's common name ("" if none) */
} pqpipe_info;

/*
 * One connection. Cleared by pqpipe_handshake(); every field except
 * info is private.
 */
typedef struct {
    pqpipe_read_fn rd;
    pqpipe_write_fn wr;
    void *io;
    int err;                        /* first fatal error */
    int state;                      /* 0 handshake, 1 open, 2 peer closed, 3 failed */
    int wclosed;                    /* our close_notify has been sent */
    pqpipe_info info;
    unsigned char rkey[32], riv[12], wkey[32], wiv[12];
    unsigned char rsec[48], wsec[48];   /* traffic secrets (KeyUpdate) */
    unsigned long rseq[2], wseq[2];     /* 64-bit sequence numbers, 2 x 32 */
    int renc, wenc;
    unsigned ctrl_recs;             /* consecutive non-data records */
    size_t in_len;                  /* raw bytes in in[] */
    size_t rec_len;                 /* bytes of the record being consumed */
    unsigned char *app;             /* unread application data */
    size_t app_len;
    size_t out_len;                 /* plaintext waiting in out[5..] */
    size_t hs_len;
    unsigned char in[5 + PQPIPE_REC_MAX];
    unsigned char out[5 + 16384 + 1 + 16];
    unsigned char hs[PQPIPE_HS_MAX];
} pqpipe_conn;

/* ------------------------------------------------------------------ */
/* Trust store                                                         */
/* ------------------------------------------------------------------ */

/*
 * New trust store holding the embedded roots (with_embedded != 0) or
 * nothing. NULL if out of memory.
 */
pqpipe_trust *pqpipe_trust_new(int with_embedded);

/*
 * Add every usable certificate of a PEM file. CA certificates become
 * trust anchors; a non-CA certificate is trusted directly as a pinned
 * leaf (exact DER SHA-256 match). Returns the number added (> 0), or -1
 * with a message in err (err_size bytes, NUL-terminated, if err != NULL
 * and err_size > 0) if the file cannot be read or holds none.
 */
int pqpipe_trust_add_pem_file(pqpipe_trust *trust, const char *path,
                              char *err, size_t err_size);

/*
 * Add every usable certificate from the operating system's CA bundle
 * (trying standard POSIX paths). Returns the number added (> 0), or -1
 * with a message in err if no usable system CA bundle was found.
 */
int pqpipe_trust_add_system(pqpipe_trust *trust, char *err, size_t err_size);

/* Add one DER certificate. 0 or -1. */
int pqpipe_trust_add_der(pqpipe_trust *trust, const unsigned char *der,
                         size_t len);

size_t pqpipe_trust_count(const pqpipe_trust *trust);
void pqpipe_trust_free(pqpipe_trust *trust);

/* ------------------------------------------------------------------ */
/* Connection                                                          */
/* ------------------------------------------------------------------ */

/*
 * Run the handshake for host (SNI and certificate name) at time now.
 * c is cleared at entry. The trust store must outlive the call. Returns
 * 0 or a PQPIPE_E_* code (a fatal alert is sent to the server when it
 * helps).
 */
int pqpipe_handshake(pqpipe_conn *c, const char *host, pqpipe_read_fn rd,
                     pqpipe_write_fn wr, void *io, const pqpipe_trust *trust,
                     time_t now);

/* Same as pqpipe_handshake() with a bitmask of PQPIPE_F_* flags. */
int pqpipe_handshake_opts(pqpipe_conn *c, const char *host, pqpipe_read_fn rd,
                          pqpipe_write_fn wr, void *io,
                          const pqpipe_trust *trust, time_t now,
                          unsigned flags);

/* Buffered write; full 16 KB records are sent at once. 0 or PQPIPE_E_*. */
int pqpipe_write(pqpipe_conn *c, const void *data, size_t len);

/* Send whatever pqpipe_write() buffered. 0 or PQPIPE_E_*. */
int pqpipe_flush(pqpipe_conn *c);

/*
 * Read application data: > 0 bytes, 0 once the server sent close_notify,
 * PQPIPE_E_WANT (non-blocking read callback, no data yet) or PQPIPE_E_*.
 */
int pqpipe_read(pqpipe_conn *c, void *buf, size_t len);

/* Decrypted bytes ready for pqpipe_read() without any I/O. */
size_t pqpipe_pending(const pqpipe_conn *c);

/*
 * Flush, then send close_notify: no more writes, but reading continues
 * (TLS 1.3 half-close). 0 or PQPIPE_E_*.
 */
int pqpipe_close_notify(pqpipe_conn *c);

/* 1 if open with nothing buffered in either direction. */
int pqpipe_idle(const pqpipe_conn *c);

/* Wipe keys and secrets from c after the connection is finished. */
void pqpipe_zero(pqpipe_conn *c);

/* Short English description of an error code. */
const char *pqpipe_strerror(int err);

/* Name of a TLS alert description ("handshake_failure"), or "unknown". */
const char *pqpipe_alert_name(int desc);

/* Key exchange group name ("X25519MLKEM768", "secp384r1", ...), or "unknown". */
const char *pqpipe_group_name(unsigned group);

/* Cipher suite name ("TLS_CHACHA20_POLY1305_SHA256", ...), or "unknown". */
const char *pqpipe_cipher_name(unsigned cipher);

/* CertificateVerify signature scheme name, or "unknown". */
const char *pqpipe_sig_name(unsigned scheme);

#ifdef __cplusplus
}
#endif

#endif /* PQPIPE_H */
