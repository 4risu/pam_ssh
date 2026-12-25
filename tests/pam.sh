#!/bin/sh
# Log in through libpam with the built module. A private mount namespace
# puts a test home directory over the user's own, so ~/.ssh holds the test
# keys; the real home directory is never touched. With the right
# passphrase the login key must authenticate and the session's agent must
# hold all keys (ML-DSA too where OpenSSH supports it; where it does not,
# the agent refuses that key and must still get the others); with a wrong
# one authentication must fail.
# Skipped without pamtest (needs pam_start_confdir(), Linux-PAM 1.4),
# ssh-add, or unprivileged user and mount namespaces (unshare).

: "${srcdir:=.}" "${PAMTEST:=./tests/pamtest}" \
    "${PAM_SSH_MODULE:=$PWD/.libs/pam_ssh.so}"
fixtures=$srcdir/tests/fixtures

[ -x "$PAMTEST" ] || { echo "SKIP: no pam_start_confdir()"; exit 77; }
command -v ssh-add >/dev/null || { echo "SKIP: no ssh-add"; exit 77; }
user=$(id -un) uid=$(id -u) gid=$(id -g)
home=$(getent passwd "$user" | cut -d: -f6)
[ -d "$home" ] || { echo "SKIP: no home directory"; exit 77; }
unshare -rm sh -c "unshare -U --map-user=$uid --map-group=$gid true" \
    2>/dev/null || { echo "SKIP: no user namespaces"; exit 77; }

tmp=$(mktemp -d) || exit 99
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/home/.ssh/login-keys.d" "$tmp/conf" || exit 99
chmod 700 "$tmp/home" "$tmp/home/.ssh"
cp "$fixtures/k_ecdsa384_openssh" "$tmp/home/.ssh/id_ecdsa"
cp "$fixtures/k_rsa2048_pkcs8" "$tmp/home/.ssh/id_rsa"
chmod 600 "$tmp/home/.ssh/id_"*
ln -s ../id_ecdsa "$tmp/home/.ssh/login-keys.d/id_ecdsa"
agentkeys="ecdsa-sha2-nistp384
ssh-rsa"
for t in mldsa44-ed25519 mldsa87-p384; do
	id=$tmp/home/.ssh/id_$(echo $t | tr - _)
	cp "$fixtures/k_${t}_openssh" "$id" && chmod 600 "$id" || exit 99
	if ssh -Q key 2>/dev/null | grep -qx "ssh-$t"; then
		agentkeys="$agentkeys
ssh-$t"
	else
		echo "no ssh-$t in this OpenSSH: the agent must refuse it"
	fi
done
LC_ALL=C; export LC_ALL	# pamtest sorts the agent's keys
agentkeys=$(printf '%s\n' "$agentkeys" | sort)
printf 'auth required %s\nsession required %s\n' \
    "$PAM_SSH_MODULE" "$PAM_SSH_MODULE" > "$tmp/conf/pam_ssh-test"

# outer namespace: root, to bind-mount; inner one: back to the user, as
# whom pam_ssh runs (unprivileged, it skips its privilege switching)
login() {
	unshare -rm sh -c 'mount --bind "$1" "$2" &&
	    exec unshare -U --map-user="$3" --map-group="$4" \
	    "$5" "$6" "$7" "$8"' sh "$tmp/home" "$home" "$uid" "$gid" \
	    "$PAMTEST" "$user" "$tmp/conf" "$1" </dev/null 2>&1
}

fail=0
check() {	# description, output, expected output
	if [ "$2" = "$3" ]; then
		echo "ok $1"
	else
		printf 'FAIL %s\nexpected:\n%s\ngot:\n%s\n' "$1" "$3" "$2"
		fail=1
	fi
}
check "right passphrase" "$(login 'test pass 1')" "authenticate: Success
open_session: Success
$agentkeys
close_session: Success"
check "wrong passphrase" "$(login nope | head -1)" \
    "authenticate: Authentication failure"
exit $fail
