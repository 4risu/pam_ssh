#!/bin/sh
# Run every fixture through pam_ssh's key code and compare the results
# with tests/keys.expected: keys must load (and be refused with the wrong
# passphrase) and serialize to the same bytes, signatures and certificates
# must be accepted or refused as before.

: "${srcdir:=.}" "${KEYTEST:=./tests/keytest}"
fixtures=$srcdir/tests/fixtures
expected=$srcdir/tests/keys.expected
result=tests/keys.out

tmp=$(mktemp -d) || exit 99
trap 'rm -rf "$tmp"' EXIT
# git does not keep file modes, and pam_ssh refuses readable key files
cp "$fixtures"/* "$tmp"/ && chmod 600 "$tmp"/k_* || exit 99

(
	cd "$tmp" || exit 99
	for k in k_*; do
		case $k in *.pub|*.sig|*.badsig) continue;; esac
		case $k in *_plain) pw=;; *) pw='test pass 1';; esac
		echo "ser $k: $("$KEYTEST" ser "$k" "$pw")"
		[ -n "$pw" ] && echo "wrong passphrase $k: $("$KEYTEST" ser "$k" nope)"
	done
	for s in *.sig *.badsig; do
		echo "verify $s: $("$KEYTEST" verify "${s%.*}" 'test pass 1' "$s" data)"
	done
	for b in *.blob *.badblob; do
		echo "blob $b: $("$KEYTEST" blob "$b")"
	done
) > "$result" 2>&1

if ! diff -u "$expected" "$result"; then
	echo "FAIL: results differ from $expected (see $result)"
	exit 1
fi
echo "PASS: $(wc -l < "$result") results match $expected"
