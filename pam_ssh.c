#include <sys/param.h>

#include <fcntl.h>
#include <paths.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PAM_SM_AUTH
#define PAM_SM_SESSION
#include <security/pam_modules.h>
#include <security/pam_mod_misc.h>

#define IDENTITY_ADDED		"Identity added: "
#define NEED_PASSPHRASE		"Need passphrase for "
#define PATH_SSH_AGENT		"/usr/local/bin/ssh-agent"
#define PATH_SSH_ADD		"/usr/local/bin/ssh-add"

typedef struct passwd PASSWD;

PAM_EXTERN int
pam_sm_authenticate(
	pam_handle_t	 *pamh,
	int		  flags,
	int		  argc,
	const char	**argv)
{
	char		*env_end;		/* end of env */
	char		*env_file;		/* to store env */
	FILE		*env_fp;		/* env_file handle */
	int		 options;		/* module options */
	FILE		*pipe;			/* ssh-agent/-add handle */
	int		 retval;		/* from PAM functions */
	const char	*tty;			/* tty or display name */
	const char	*user;			/* username */
	const char	*pass;			/* passphrase */
	const PASSWD	*pwent;			/* user's passwd entry */
	char		 hname[MAXHOSTNAMELEN];	/* local hostname */
	char		 parse[BUFSIZ];		/* commands output */

	options = 0;
	while (argc--)
		pam_std_option(&options, *argv++);
	if ((retval = pam_get_item(pamh, PAM_TTY,
	    (const void **)&tty)) != PAM_SUCCESS)
		return retval;
	/* need home directory to get at identity file */
	if ((retval = pam_get_user(pamh, &user, NULL)) != PAM_SUCCESS)
		return retval;
	if (!((pwent = getpwnam(user)) && pwent->pw_dir)) {
		/* delay? */
		return PAM_AUTH_ERR;
	}
	if (*tty == ':' && gethostname(hname, sizeof hname) == 0) {
		if (asprintf(&env_file, "%s/.ssh/agent-%s%s",
		    pwent->pw_dir, hname, tty) == -1)
			return PAM_SERVICE_ERR;
	} else if (asprintf(&env_file, "%s/.ssh/agent-%s", pwent->pw_dir,
	    tty) == -1)
		return PAM_SERVICE_ERR;
	/* save the filename so we can delete the file on session close */
	if ((retval = pam_set_data(pamh, "ssh_agent_env", env_file, NULL))
	    != PAM_SUCCESS) {
		free(env_file);
		return retval;
	}
	if (seteuid(pwent->pw_uid) != 0) {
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
			(void) fputs(parse, env_fp);
		if (strchr(parse, '=') && (env_end = strchr(parse, ';'))) {
			*env_end = '\0';
			/* pass to the application ... */
			if (!((retval = pam_putenv(pamh, parse)) ==
			    PAM_SUCCESS && putenv(parse) == 0)) {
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
	if (!(pipe = popen(PATH_SSH_ADD " -p 2>&1", "r+"))) {
		syslog(LOG_ERR, "%s: %m", PATH_SSH_ADD);
		return PAM_AUTHINFO_UNAVAIL;
	}
	(void) fgets(parse, sizeof parse, pipe);
	if (strncmp(parse, NEED_PASSPHRASE, sizeof NEED_PASSPHRASE - 1)
	    != 0) {
		/* user probably has no SSH keys */
		(void) pclose(pipe);
		return PAM_AUTHINFO_UNAVAIL;
	}
	/* pass prompt message to application and receive passphrase */
	if ((retval = pam_get_pass(pamh, &pass, parse, options)) !=
	    PAM_SUCCESS) {
		(void) pclose(pipe);
		return retval;
	}
	(void) fprintf(pipe, "%s\n", pass);	/* send passphrase */
	(void) fgets(parse, sizeof parse, pipe);
	(void) fgets(parse, sizeof parse, pipe);
	if (pclose(pipe) != 0)
		return PAM_AUTH_ERR;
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
