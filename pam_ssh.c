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
#define PATH_SSH_AGENT		"/usr/local/bin/ssh-agent"
#define PATH_SSH_ADD		"/usr/local/bin/ssh-add"


PAM_EXTERN int
pam_sm_authenticate(
	pam_handle_t	 *pamh,
	int		  flags,
	int		  argc,
	const char	**argv)
{
	int			 options;	/* PAM options */
	FILE			*pipe;		/* ssh-agent/-add */
	int			 retval;	/* from PAM funcs. */
	const char		*tty;		/* tty or display */
	const char		*user;		/* username */
	const char		*pp;		/* passphrase */
	const struct passwd	*pw;		/* user's pw entry */
	char			 parse[BUFSIZ];	/* commands output */

	options = 0;
	while (argc--)
		pam_std_option(&options, *argv++);
	if ((retval = pam_get_item(pamh, PAM_TTY,
	    (const void **)&tty)) != PAM_SUCCESS)
		return retval;
	/* need home directory to get at identity file */
	if ((retval = pam_get_user(pamh, &user, NULL)) != PAM_SUCCESS)
		return retval;
	if (!(pw = getpwnam(user)) || !pw->pw_dir) {
		/* delay? */
		return PAM_AUTH_ERR;
	}
	if (*tty == ':' && gethostname(hostname, sizeof hostname) == 0)
		if (asprintf(&env_file, "%s/.ssh/agent-%s",
		    pw->pw_dir, hostname, tty) == -1)
			return PAM_SERVICE_ERR;
	else if (asprintf(&env_file, "%s/.ssh/agent-%s", pw->pw_dir,
	    tty) == -1)
		return PAM_SERVICE_ERR;
	/* save the filename so we can delete the file on session close */
	if ((retval = pam_set_data(pamh, "ssh_agent_env", env_file, NULL))
	    != PAM_SUCCESS) {
		free(env_file);
		return retval;
	}
	if (seteuid(pw->pw_uid) != 0) {
		free(env_file);
		return PAM_AUTHINFO_UNAVAIL;
	}
	env_fp = fopen(env_file, "w");
	free(env_file);
	if (!(pipe = popen(PATH_SSH_AGENT, "r"))) {
		if (env_fp)
			(void) fclose(env_fp);
		return PAM_AUTHINFO_UNAVAIL;
	}
	while (fgets(parse, sizeof parse, pipe)) {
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
	if (env_fp)
		(void) fclose(env_fp);
	if (pclose(pipe) != 0) {
		return PAM_AUTHINFO_UNAVAIL;
	}
	if (!(pipe = popen(PATH_SSH_ADD, "r+")))
		return PAM_AUTHINFO_UNAVAIL;
	(void) fgets(parse, sizeof parse, pipe);
	if (strncmp(parse, NEED_PASSPHRASE, sizeof NEED_PASSPHRASE - 1)
	    != 0) {
		/* user probably has no SSH keys */
		(void) pclose(pipe);
		return PAM_AUTHINFO_UNAVAIL;
	}
	/* pass prompt message to application and receive passphrase */
	if ((retval = pam_get_pass(pamh, &pp, parse, options)) !=
	    PAM_SUCCESS) {
		(void) pclose(pipe);
		return retval;
	}
	(void) fputs(pp, pipe);		/* send passphrase */
	(void) fgets(parse, sizeof parse, pipe);
	if (pclose(pipe) != 0)
		return PAM_AUTHINFO_UNAVAIL;
	if (strncmp(parse, IDENTITY_ADDED, sizeof IDENTITY_ADDED - 1)
	    != 0)
		return PAM_AUTH_ERR;
	(void) seteuid(getuid());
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
