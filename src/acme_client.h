#ifndef MF_ACME_CLIENT_H
#define MF_ACME_CLIENT_H

/* Built-in ACME (RFC 8555) HTTP-01 client, OpenSSL backend only.
 * Usage: minnow --acme-issue <directory-url> <domain> <challenge-webroot>
 *                 <cert-out> <key-out> [account-key.pem]
 * Returns 0 when a certificate was written, non-zero on failure. */
int acme_issue_main(int argc, char **argv);

#endif
