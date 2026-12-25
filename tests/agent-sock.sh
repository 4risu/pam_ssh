#!/bin/sh
# agent_sock=PATH: log in through libpam (as tests/pam.sh does, in a
# private mount namespace with a test home over the user's own) and check
# that the keys go to an agent at a fixed socket that the test starts,
# that the session exports only SSH_AUTH_SOCK, that closing the session
# leaves that agent running, and that unsafe sockets are refused.
# Skipped like tests/pam.sh, and without systemd-socket-activate for the
# socket activation cases.

: "${srcdir:=.}" "${PAMTEST:=./tests/pamtest}" \
    "${PAM_SSH_MODULE:=$PWD/.libs/pam_ssh.so}"
fixtures=$srcdir/tests/fixtures

[ -x "$PAMTEST" ] || { echo "SKIP: no pam_start_confdir()"; exit 77; }
command -v ssh-add >/dev/null && command -v ssh-agent >/dev/null ||
    { echo "SKIP: no ssh-agent"; exit 77; }
user=$(id -un) uid=$(id -u) gid=$(id -g)
home=$(getent passwd "$user" | cut -d: -f6)
[ -d "$home" ] || { echo "SKIP: no home directory"; exit 77; }
unshare -rm sh -c "unshare -U --map-user=$uid --map-group=$gid true" \
    2>/dev/null || { echo "SKIP: no user namespaces"; exit 77; }

tmp=$(mktemp -d) || exit 99
pids=
cleanup() {
	for p in $pids; do kill "$p" 2>/dev/null; done
	rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -p "$tmp/home/.ssh/login-keys.d" "$tmp/conf" "$tmp/run" || exit 99
chmod 700 "$tmp/home" "$tmp/home/.ssh" "$tmp/run"
cp "$fixtures/k_ed25519_openssh" "$tmp/home/.ssh/id_ed25519"
cp "$fixtures/k_ecdsa384_openssh" "$tmp/home/.ssh/id_ecdsa"
chmod 600 "$tmp/home/.ssh/id_"*
ln -s ../id_ecdsa "$tmp/home/.ssh/login-keys.d/id_ecdsa"
keys="ecdsa-sha2-nistp384
ssh-ed25519"
# an agent that does not know a type refuses that key, but gets the others
for t in mldsa44-ed25519 mldsa87-p384; do
	id=$tmp/home/.ssh/id_$(echo $t | tr - _)
	cp "$fixtures/k_${t}_openssh" "$id" && chmod 600 "$id" || exit 99
	if ssh -Q key 2>/dev/null | grep -qx "ssh-$t"; then
		keys="$keys
ssh-$t"
	else
		echo "no ssh-$t in this OpenSSH: the agent must refuse it"
	fi
done
LC_ALL=C; export LC_ALL	# pamtest sorts the agent's keys
keys=$(printf '%s\n' "$keys" | sort)
sock=$tmp/home/.ssh/agent.sock	# %h/.ssh/agent.sock in the namespace

# login PASSPHRASE MODULE-ARGS...: pam_ssh as "auth optional" and
# "session optional", as in a display manager's stack, where other session
# modules succeed (a stack of nothing but ignored modules fails)
login() {
	pass=$1; shift
	printf 'auth optional %s\nsession optional %s %s\nsession required pam_permit.so\n' \
	    "$PAM_SSH_MODULE" "$PAM_SSH_MODULE" "$*" \
	    > "$tmp/conf/pam_ssh-test"
	unshare -rm sh -c 'mount --bind "$1" "$2" &&
	    exec unshare -U --map-user="$3" --map-group="$4" \
	    "$5" "$6" "$7" "$8"' sh "$tmp/home" "$home" "$uid" "$gid" \
	    "$PAMTEST" "$user" "$tmp/conf" "$pass" </dev/null 2>&1
}

# start_agent SOCKET: an ssh-agent of our own; $agent is its pid
start_agent() {
	rm -f "$1"
	ssh-agent -D -a "$1" >/dev/null 2>&1 &
	agent=$!
	pids="$pids $agent"
	i=0
	while [ ! -S "$1" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
}
stop_agent() {
	kill "$agent" 2>/dev/null
	wait "$agent" 2>/dev/null
	rm -f "$sock"
}
agent_keys() {
	SSH_AUTH_SOCK=$1 ssh-add -L 2>/dev/null | grep -v '^The agent has no' |
	    cut -d' ' -f1 | sort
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
ok_session="authenticate: Success
open_session: Success
$keys
close_session: Success"
# the socket was not used: nothing exported, no keys listed
ignored="authenticate: Success
open_session: Success
close_session: Success"

# a running agent; the session ends but the agent and its keys stay
start_agent "$sock"
check "running agent" "$(login 'test pass 1' agent_sock=%h/.ssh/agent.sock)" \
    "$ok_session"
check "running agent: agent left running" \
    "$(kill -0 "$agent" 2>&1 && echo alive)" alive
check "running agent: keys stay" "$(agent_keys "$sock")" "$keys"
check "agent-<host> files untouched" \
    "$(ls "$tmp/home/.ssh" | grep '^agent-')" ""

# the same keys again: the agent replaces them
check "keys added twice" "$(login 'test pass 1' agent_sock=%h/.ssh/agent.sock)" \
    "$ok_session"

# wrong passphrase: authentication fails, the session uses the agent
# without keys
SSH_AUTH_SOCK=$sock ssh-add -D >/dev/null 2>&1
check "wrong passphrase" "$(login nope agent_sock=%h/.ssh/agent.sock)" \
    "authenticate: Permission denied
open_session: Success
close_session: Success"
check "wrong passphrase: no keys" "$(agent_keys "$sock")" ""
stop_agent

# %u and %U
start_agent "$tmp/run/$user.$uid.sock"
check "%u and %U" "$(login 'test pass 1' "agent_sock=$tmp/run/%u.%U.sock")" \
    "$ok_session"
stop_agent

# the agent's socket shows up only after the session started
(sleep 0.25; exec ssh-agent -D -a "$sock" >/dev/null 2>&1) &
agent=$!
pids="$pids $agent"
check "socket appears late" \
    "$(login 'test pass 1' agent_sock=%h/.ssh/agent.sock)" "$ok_session"
stop_agent

# missing socket: ignored, or an agent of our own with agent_sock_fallback
check "missing socket" "$(login 'test pass 1' agent_sock=%h/.ssh/agent.sock)" \
    "$ignored"
check "missing socket, fallback" "$(login 'test pass 1' \
    agent_sock=%h/.ssh/agent.sock agent_sock_fallback)" "$ok_session"
check "fallback agent stopped" \
    "$(ls "$tmp/home/.ssh" | grep '^agent-')" ""

# unsafe: a symbolic link, a group-writable directory, another uid's
# socket, a relative path; the agent must not get the keys
start_agent "$sock"
ln -s agent.sock "$tmp/home/.ssh/link.sock"
check "symbolic link refused" \
    "$(login 'test pass 1' agent_sock=%h/.ssh/link.sock)" "$ignored"
check "symbolic link refused, fallback" "$(login 'test pass 1' \
    agent_sock=%h/.ssh/link.sock agent_sock_fallback)" "$ok_session"
mkdir "$tmp/home/shared"
chmod 770 "$tmp/home/shared"
ln "$sock" "$tmp/home/shared/agent.sock"
check "group-writable directory refused" \
    "$(login 'test pass 1' agent_sock=%h/shared/agent.sock)" "$ignored"
check "relative path refused" \
    "$(login 'test pass 1' agent_sock=.ssh/agent.sock)" "$ignored"
check "unknown token refused" \
    "$(login 'test pass 1' agent_sock=%h/.ssh/%x)" "$ignored"
check "unsafe sockets: no keys" "$(agent_keys "$sock")" ""
stop_agent
other=
for f in /run/* /run/*/* /tmp/* /tmp/*/*; do
	[ -S "$f" ] && [ ! -O "$f" ] && { other=$f; break; }
done
if [ -n "$other" ]; then
	check "another uid's socket refused" \
	    "$(login 'test pass 1' "agent_sock=$other")" "$ignored"
else
	echo "skip another uid's socket: none found"
fi

if command -v systemd-socket-activate >/dev/null; then
	# socket activation: the agent starts on the first connection
	rm -f "$sock"
	systemd-socket-activate -l "$sock" ssh-agent -D >/dev/null 2>&1 &
	agent=$!
	pids="$pids $agent"
	i=0
	while [ ! -S "$sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
	check "socket activation" \
	    "$(login 'test pass 1' agent_sock=%h/.ssh/agent.sock)" "$ok_session"
	check "socket activation: keys stay" "$(agent_keys "$sock")" "$keys"
	stop_agent

	# a listener that never answers: give up after the timeout
	systemd-socket-activate -l "$sock" sleep 600 >/dev/null 2>&1 &
	agent=$!
	pids="$pids $agent"
	i=0
	while [ ! -S "$sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
	start=$(date +%s)
	check "agent never answers" \
	    "$(login 'test pass 1' agent_sock=%h/.ssh/agent.sock)" "$ignored"
	took=$(($(date +%s) - start))
	check "agent never answers: gave up in time" \
	    "$([ "$took" -ge 9 ] && [ "$took" -le 15 ] && echo yes)" yes
	stop_agent
else
	echo "skip socket activation: no systemd-socket-activate"
fi

exit $fail
