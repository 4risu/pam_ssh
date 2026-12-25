#!/bin/sh
# Load each key with pam_ssh's code, add it to a fresh ssh-agent, and check
# that the agent holds the right public key and can sign with it.
# Skipped without ssh-agent and ssh-add.

: "${srcdir:=.}" "${KEYTEST:=./tests/keytest}"
fixtures=$srcdir/tests/fixtures

command -v ssh-agent >/dev/null && command -v ssh-add >/dev/null || {
	echo "SKIP: no ssh-agent or ssh-add"
	exit 77
}

tmp=$(mktemp -d) || exit 99
SSH_AGENT_PID=
cleanup() {
	[ -n "$SSH_AGENT_PID" ] && kill "$SSH_AGENT_PID" 2>/dev/null
	rm -rf "$tmp"
}
trap cleanup EXIT
cp "$fixtures"/k_* "$tmp"/ && chmod 600 "$tmp"/k_* || exit 99
cd "$tmp" || exit 99

keys="k_rsa2048_openssh k_rsa2048_pem k_rsa3072_pkcs8 k_ecdsa256_openssh
    k_ecdsa384_pem k_ecdsa521_pkcs8 k_ed25519_openssh"
for t in mldsa44-ed25519 mldsa87-p384; do
	if ssh -Q key 2>/dev/null | grep -qx "ssh-$t"; then
		keys="$keys k_${t}_openssh"
	else
		echo "no ssh-$t in this OpenSSH: not testing it"
	fi
done

fail=0
for k in $keys; do
	eval "$(ssh-agent -s -a "$tmp/agent.sock")" >/dev/null || exit 99
	if "$KEYTEST" add "$k" nope >/dev/null; then
		echo "FAIL $k: loaded with the wrong passphrase"; fail=1
	fi
	out=$("$KEYTEST" add "$k" 'test pass 1')
	if [ "$out" != "add: ok" ]; then
		echo "FAIL $k: $out"; fail=1
	elif [ "$(ssh-add -L | cut -d' ' -f1,2)" != \
	    "$(cut -d' ' -f1,2 "$k.pub")" ]; then
		echo "FAIL $k: the agent holds another public key"; fail=1
	elif ! ssh-add -T "$k.pub" >/dev/null 2>&1 </dev/null; then
		echo "FAIL $k: the agent cannot sign with it"; fail=1
	else
		echo "ok $k"
	fi
	kill "$SSH_AGENT_PID"; SSH_AGENT_PID=
	rm -f "$tmp/agent.sock"
done
exit $fail
