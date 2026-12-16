/*
 * Run pam_ssh through libpam: pamtest USER CONFDIR PASSPHRASE
 * authenticates USER with service "pam_ssh-test" from CONFDIR, opens a
 * session, lists the keys of the session's agent and closes the session.
 */

#include <security/pam_appl.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *passphrase;

static int
conv(int n, const struct pam_message **msg, struct pam_response **resp,
    void *data)
{
	struct pam_response *r;
	int i;

	if ((r = calloc(n, sizeof(*r))) == NULL)
		return PAM_BUF_ERR;
	for (i = 0; i < n; i++)
		if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF)
			r[i].resp = strdup(passphrase);
	*resp = r;
	return PAM_SUCCESS;
}

int
main(int argc, char **argv)
{
	struct pam_conv c = { conv, NULL };
	pam_handle_t *h;
	const char *sock;
	char cmd[4200];
	int r;

	if (argc != 4) {
		fprintf(stderr, "usage: pamtest USER CONFDIR PASSPHRASE\n");
		return 2;
	}
	passphrase = argv[3];
	if ((r = pam_start_confdir("pam_ssh-test", argv[1], &c, argv[2],
	    &h)) != PAM_SUCCESS) {
		printf("start: %d\n", r);
		return 1;
	}
	r = pam_authenticate(h, 0);
	printf("authenticate: %s\n", pam_strerror(h, r));
	r = pam_open_session(h, 0);
	printf("open_session: %s\n", pam_strerror(h, r));
	fflush(stdout);
	if ((sock = pam_getenv(h, "SSH_AUTH_SOCK")) != NULL) {
		snprintf(cmd, sizeof(cmd),
		    "SSH_AUTH_SOCK='%s' ssh-add -L |"
		    " grep -v '^The agent has no' | cut -d' ' -f1 | sort", sock);
		if (system(cmd) == -1)
			perror("ssh-add");
	}
	r = pam_close_session(h, 0);
	printf("close_session: %s\n", pam_strerror(h, r));
	pam_end(h, r);
	return 0;
}
