#!/bin/sh
# Smoke test for a built `filetype` binary: writes tiny fixtures into a temporary
# directory and checks output and exit codes. Usage: tools/smoke.sh target/release/filetype
set -u
bin=${1:-./filetype}
case "$bin" in /*) ;; *) bin="$PWD/$bin" ;; esac
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir" || exit 1
failures=0

expect() {
	# expect WANT_EXIT WANT_SUBSTRING ARGS...
	want_exit=$1
	want_out=$2
	shift 2
	out=$("$bin" "$@" 2>&1)
	got=$?
	if [ "$got" -ne "$want_exit" ]; then
		echo "FAIL: filetype $*: exit $got, want $want_exit"
		failures=$((failures + 1))
	fi
	case "$out" in
	*"$want_out"*) echo "ok: filetype $*" ;;
	*)
		echo "FAIL: filetype $*: output does not contain '$want_out':"
		echo "$out"
		failures=$((failures + 1))
		;;
	esac
}

printf '\211PNG\r\n\032\n\000\000\000\rIHDR' > photo.jpg
printf '\037\213\010\000\000\000\000\000' > archive.bin
printf '%%PDF-1.7\n' > doc.pdf
printf 'hello, world\n' > notes
printf '\000\001\002\003' > song.mp3
: > empty

expect 0 'photo.jpg: image/png (png, .png, magic)' photo.jpg
expect 0 '"name":"gzip"' --json archive.bin
expect 0 'doc.pdf: application/pdf (pdf, .pdf, both)' doc.pdf
expect 0 'notes: text/plain (text, .txt, fallback)' notes
expect 0 'song.mp3: audio/mpeg (mp3, .mp3, extension)' song.mp3
expect 0 'empty: application/x-empty (empty, fallback)' empty
expect 0 'docx ' list
expect 0 '"name":"png"' list --json
expect 0 'Usage:' --help
expect 1 'missing.bin: no such file' missing.bin
expect 1 'is a directory' .
expect 2 'unknown option: --bogus' --bogus notes
expect 2 'no input files' 

out=$(cat photo.jpg | "$bin" -)
if [ "$out" = "-: image/png (png, .png, magic)" ]; then echo "ok: cat photo.jpg | filetype -"; else
	echo "FAIL: stdin: $out"
	failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
	echo "$failures smoke check(s) failed"
	exit 1
fi
echo "all smoke checks passed"
