/* OpenSSL version check */

#ifndef OPENSSL_COMPAT_H
#define OPENSSL_COMPAT_H

#include <openssl/opensslv.h>

/*
 * RSA, DSA and ECDSA keys are handled through the EVP_PKEY interfaces of
 * OpenSSL 3.0; LibreSSL, which reports 2.0, lacks them.
 */
#if OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER)
# error "pam_ssh needs OpenSSL 3.0 or later"
#endif

#endif /* OPENSSL_COMPAT_H */
