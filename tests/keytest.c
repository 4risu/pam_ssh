/*
 * Drive pam_ssh's key code for the tests:
 *
 *   keytest ser KEY PASS             load KEY, print the SHA-256 of the
 *                                    private key as sent to the agent
 *   keytest verify KEY PASS SIG DATA check an SSH signature with KEY
 *   keytest blob FILE                parse a public key or certificate blob
 *   keytest add KEY PASS             load KEY the way pam_ssh does and add
 *                                    it to the agent at $SSH_AUTH_SOCK
 *
 * Failures are printed with pam_ssh's own error strings.
 */

#include "includes.h"

#include <sys/types.h>
#include <sys/stat.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "buffer.h"
#include "key.h"
#include "authfd.h"	/* after buffer.h and key.h */
#include "authfile.h"
#include "sshbuf.h"
#include "ssherr.h"
#include "sshkey.h"

int log_debug = 0;	/* pam_ssh.c's, read by pam_ssh_log.c */

static u_char *
slurp(const char *path, size_t *lenp)
{
	FILE *f;
	struct stat sb;
	u_char *b;

	if ((f = fopen(path, "rb")) == NULL || fstat(fileno(f), &sb) == -1 ||
	    (b = malloc(sb.st_size + 1)) == NULL) {
		perror(path);
		exit(2);
	}
	*lenp = fread(b, 1, sb.st_size, f);
	fclose(f);
	return b;
}

static int
ser(const char *path, const char *pass)
{
	struct sshkey *k = NULL;
	struct sshbuf *b;
	u_char md[EVP_MAX_MD_SIZE];
	u_int mdlen, i;
	int r;

	if ((r = sshkey_load_private(path, pass, &k, NULL)) != 0) {
		printf("load: %s\n", ssh_err(r));
		return 1;
	}
	if ((b = sshbuf_new()) == NULL)
		exit(2);
	if ((r = sshkey_private_serialize(k, b)) != 0) {
		printf("serialize: %s\n", ssh_err(r));
		return 1;
	}
	/* not ssh_digest_memory(): the digest code is itself under test */
	if (EVP_Digest(sshbuf_ptr(b), sshbuf_len(b), md, &mdlen,
	    EVP_sha256(), NULL) != 1)
		exit(2);
	printf("ok %s ", sshkey_ssh_name(k));
	for (i = 0; i < mdlen; i++)
		printf("%02x", md[i]);
	printf("\n");
	sshbuf_free(b);
	sshkey_free(k);
	return 0;
}

static int
verify(const char *path, const char *pass, const char *sigpath,
    const char *datapath)
{
	struct sshkey *k = NULL;
	u_char *sig, *data;
	size_t siglen, datalen;
	int r;

	if ((r = sshkey_load_private(path, pass, &k, NULL)) != 0) {
		printf("load: %s\n", ssh_err(r));
		return 1;
	}
	sig = slurp(sigpath, &siglen);
	data = slurp(datapath, &datalen);
	r = sshkey_verify(k, sig, siglen, data, datalen, 0);
	printf("verify: %s\n", r == 0 ? "ok" : ssh_err(r));
	free(sig);
	free(data);
	sshkey_free(k);
	return r == 0 ? 0 : 1;
}

static int
blob(const char *path)
{
	struct sshkey *k = NULL;
	u_char *b;
	size_t len;
	int r;

	b = slurp(path, &len);
	if ((r = sshkey_from_blob(b, len, &k)) == 0)
		printf("ok %s\n", sshkey_ssh_name(k));
	else
		printf("from_blob: %s\n", ssh_err(r));
	free(b);
	sshkey_free(k);
	return r == 0 ? 0 : 1;
}

static int
add(const char *path, const char *pass)
{
	AuthenticationConnection *ac;
	Key *k;
	int ok;

	/* as pam_ssh.c's key_load_private_maybe() and add_keys() */
	if ((k = key_load_private(path, pass, NULL)) == NULL) {
		printf("load: failed\n");
		return 1;
	}
	if ((ac = ssh_get_authentication_connection_authsocket(
	    getenv("SSH_AUTH_SOCK"))) == NULL) {
		printf("agent: no connection\n");
		return 1;
	}
	ok = ssh_add_identity_constrained(ac, k, "keytest", 0, 0);
	printf("add: %s\n", ok ? "ok" : "failed");
	ssh_close_authentication_connection(ac);
	key_free(k);
	return ok ? 0 : 1;
}

int
main(int argc, char **argv)
{
	if (argc == 4 && strcmp(argv[1], "ser") == 0)
		return ser(argv[2], argv[3]);
	if (argc == 6 && strcmp(argv[1], "verify") == 0)
		return verify(argv[2], argv[3], argv[4], argv[5]);
	if (argc == 3 && strcmp(argv[1], "blob") == 0)
		return blob(argv[2]);
	if (argc == 4 && strcmp(argv[1], "add") == 0)
		return add(argv[2], argv[3]);
	fprintf(stderr, "usage: keytest ser|add KEY PASS | "
	    "verify KEY PASS SIG DATA | blob FILE\n");
	return 2;
}
