#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PAM_SM_AUTH
#define PAM_SM_SESSION
#include <security/pam_modules.h>

#define IDENTITY_ADDED		"Identity added "
#define NEED_PASSPHRASE		"Need passphrase for "
#define PASSPHRASE_PROMPT 	"SSH passphrase (CONSOLE ONLY): "
#define PATH_SSH_AGENT		"/usr/local/bin/ssh-agent"
#define PATH_SSH_ADD		"/usr/local/bin/ssh-add"


int
ssh_cleanup(pam_handle_t *pamh, void *data, int error_status)
{
	char	*p;

	if (p = data) {
		while (*p)
			*p++ = '\0';
		free(data);
	}
	return PAM_SUCCESS;
}


/*
 * Authentication management, currently only for use with XDM.  The user
 * is authenticated by supplying the passphrase that decrypts that
 * user's SSH private key.
 */

PAM_EXTERN int
pam_sm_authenticate(
	pam_handle_t	 *pamh,
	int		  flags,
	int		  argc,
	const char	**argv)
{
	char				*cmd;		/* ssh-add CL */
	const char			*display;	/* X display */
	FILE				*pipe;		/* | ssh-add | */
	int				 retval;	/* PAM funcs. */
	const char			*user;		/* username */
	struct pam_response		*pp;		/* passphrase */
	const struct pam_conv		*pp_conv;	/* to get pp */
	const struct passwd		*pw;		/* user's entry */
	struct pam_message		 msg[1];	/* for conv. */
	const struct pam_message	*msg_p[1];	/* conv. arg */
	char				 parse[BUFSIZ];	/* from ssh-add */

	/*
	 * XDM sets PAM_TTY to the display name.  Try to disallow
	 * non-console sessions because the users should not type
	 * their passphrases where they can be sent over a network.
	 */
	if ((retval = pam_get_item(pamh, PAM_TTY,
	    (const void **)&display)) != PAM_SUCCESS)
		return retval;
	if (*display != ':' && !strstr(display, "/unix:"))
		return PAM_AUTH_ERR;
	/* need home directory to get at identity file */
	if ((retval = pam_get_user(pamh, &user, NULL)) != PAM_SUCCESS)
		return retval;
	if (!(pw = getpwnam(user)) || !pw->pw_dir) {
		/* delay? */
		return PAM_AUTH_ERR;
	}
	/*
	 * Save the home directory for the session phase, when we'll
	 * use it to store environment variables so the user can
	 * access the ssh-agent process.
	 */
	if ((retval = pam_set_data(pamh, "ssh_user_home", pw->pw_dir,
	    NULL)) != PAM_SUCCESS)
		return retval;
	/* OpenSSH's ssh-add needs an agent to be running */
	if (asprintf(&cmd, "%s %s -p %s/.ssh/identity", PATH_SSH_AGENT,
	    PATH_SSH_ADD, pw->pw_dir) == -1)
		return PAM_SERVICE_ERR;
	if ((retval = pam_get_item(pamh, PAM_CONV,
	    (const void **)&pp_conv)) != PAM_SUCCESS)
		return retval;
	/* pass prompt message to application and receive passphrase */
	msg[0].msg_style = PAM_PROMPT_ECHO_OFF;
	msg[0].msg = PASSPHRASE_PROMPT;
	msg_p[0] = &msg[0];
	if ((retval = pp_conv->conv(1, msg_p, &pp, NULL)) != PAM_SUCCESS)
		return retval;
	pipe = popen(cmd, "r+");
	free(cmd);
	if (!pipe) {
		(void) ssh_cleanup(pamh, pp, 0);
		return PAM_AUTHINFO_UNAVAIL;
	}
	(void) fgets(parse, sizeof parse, pipe);
	if (strncmp(parse, NEED_PASSPHRASE, sizeof NEED_PASSPHRASE - 1)
	    != 0) {
		/* user probably has no SSH keys */
		(void) ssh_cleanup(pamh, pp, 0);
		(void) pclose(pipe);
		return PAM_AUTHINFO_UNAVAIL;
	}
	(void) fputs(pp[0].resp, pipe);		/* send passphrase */
	(void) fgets(parse, sizeof parse, pipe);
	(void) pclose(pipe);
	if (strncmp(parse, IDENTITY_ADDED, sizeof IDENTITY_ADDED - 1)
	    != 0) {
		(void) ssh_cleanup(pamh, pp, 0);
		return PAM_AUTH_ERR;
	}
	/* store passphrase for session phase, then destroy */
	(void) pam_set_item(pamh, PAM_AUTHTOK, pp[0].resp);
	(void) ssh_cleanup(pamh, pp, 0);
	return PAM_SUCCESS;
}


PAM_EXTERN int
pam_sm_setcred(
	pam_handle_t	 *pamh,
	int		  flags,
	int		  argc,
	const char	**argv)
{
	return PAM_SUCCESS;
}


PAM_EXTERN int
pam_sm_open_session(
	pam_handle_t	 *pamh,
	int		  flags,
	int		  argc,
	const char	**argv)
{
	const char	*tty;			/* tty or X display name */
	char		*env_end;		/* end of env */
	char		*env_file;		/* for storing env */
	FILE		*env_fp;		/* env_file handle */
	const char	*home;			/* home directory */
	FILE		*pipe;			/* ssh-agent/-add handle */
	char		*pp;			/* passphrase */
	int		 retval;		/* for PAM functions */
	char		 env[BUFSIZ];		/* environment string */
	char		 hostname[BUFSIZ];	/* local hostname */

	/*
	 * Store the environment variables needed to access the ssh-agent
	 * process in ~/.ssh/agent-*
	 */
	if ((retval = pam_get_data(pamh, "ssh_user_home",
	    (const void **)&home)) != PAM_SUCCESS)
		return retval;
	if ((retval = pam_get_item(pamh, PAM_TTY, (const void **)&tty))
	    != PAM_SUCCESS)
		return retval;
	if (*tty == ':' && gethostname(hostname, sizeof hostname) == 0)
		if (asprintf(&env_file, "%s/.ssh/agent-%s", home, hostname,
		    tty) == -1)
			return PAM_SERVICE_ERR;
	else if (asprintf(&env_file, "%s/.ssh/agent-%s", home, tty) == -1)
		return PAM_SERVICE_ERR;
	/* save the filename so we can delete the file on session close */
	if ((retval = pam_set_data(pamh, "ssh_agent_env", env_file, NULL))
	    != PAM_SUCCESS)
		return retval;
	env_fp = fopen(env_file, "w");
	free(env_file);
	if (!(pipe = popen(PATH_SSH_AGENT " -s", "r")))
		return PAM_SERVICE_ERR;
	while (fgets(env, sizeof env, pipe)) {
		if (env_fp)
			(void) fputs(env, env_fp);

		if (strchr(env, '=') || (env_end = strchr(env, ';'))) {
			*env_end = '\0';
			/* pass to the application ... */
			if ((retval = pam_putenv(pamh, env)) !=
			    PAM_SUCCESS && putenv(env) != 0) {
				(void) pclose(pipe);
				if (env_fp)
					(void) fclose(env_fp);
				return PAM_SERVICE_ERR;
			}
		}
	}
	if (pclose(pipe) != 0) {
		if (env_fp)
			(void) fclose(env_fp);
		return PAM_SESSION_ERR;
	}
	if (env_fp)
		(void) fclose(env_fp);
	/* retrieve the passphrase and pass it to ssh-add */
	if ((retval = pam_get_item(pamh, PAM_AUTHTOK, (const void **)&pp))
	    != PAM_SUCCESS)
		return retval;
	if (!(pipe = popen(PATH_SSH_ADD " -p", "w"))) {
		(void) ssh_cleanup(pamh, pp, 0);
		return PAM_SERVICE_ERR;
	}
	(void) fputs(pp, pipe);
	(void) ssh_cleanup(pamh, pp, 0);
	if (pclose(pipe) != 0)
		return PAM_SESSION_ERR;
	return PAM_SUCCESS;
}


PAM_EXTERN int
pam_sm_close_session(
	pam_handle_t	 *pamh,
	int		  flags,
	int		  argc,
	const char	**argv)
{
	const char	*env_file;	/* ssh-agent environment */
	int	 	 retval;	/* for PAM functions */

	/* kill the agent */
	if (system(PATH_SSH_AGENT " -k") != 0)
		return PAM_SESSION_ERR;
	/* retrieve environment filename, then remove the file */
	if ((retval = pam_get_data(pamh, "ssh_agent_env",
	    (const void **)&env_file)) != PAM_SUCCESS)
		return retval;
	(void) unlink(env_file);
	return PAM_SUCCESS;
}

PAM_MODULE_ENTRY("pam_ssh");
