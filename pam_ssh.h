#define SSH_CLIENT_DIR		".ssh"
#define SSH_CLIENT_IDENTITY	"identity"
#define SSH_CLIENT_ID_DSA	"id_dsa"

/*
 * Compatibility with SSH2 from SSH Communications Security.
 */

#define SSH2_CLIENT_DIR		".ssh2"
#define SSH2_DSA_PREFIX		"id_dsa_"
#define SSH2_PUB_SUFFIX		".pub"
#define SSH2_RSA_PREFIX		"id_rsa_"

#define	MODULE_NAME	"pam_ssh"
#define	NEED_PASSPHRASE	"SSH passphrase: "
#define	SSH_AGENT	"ssh-agent"

#define ENV_PID_SUFFIX		"_AGENT_PID"
#define ENV_SOCKET_SUFFIX	"_AUTH_SOCK"
