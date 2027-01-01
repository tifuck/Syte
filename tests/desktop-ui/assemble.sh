#!/bin/sh
# Mirror build.rs for LF source files. Emit one local document to stdout.
set -eu
export LC_ALL=C
here=$(dirname "$0")
ui="$here/../../crates/desktop/ui"
case "$#:${1-}" in
  0:) set -- "$ui"/*.js ;;
  1:--fixture) set -- "$here/fixture.js" "$ui"/*.js ;;
  1:--network) set -- "$here/fixture.js" "$here/observations/fixture.js" "$here/observations/network.js" "$ui"/*.js ;;
  *) echo "usage: sh $0 [--fixture|--network]" >&2; exit 2 ;;
esac

bundle() {
  for file do
    cat "$file" || exit 1
    printf '\n'
  done
  # Retain every trailing newline through command substitution.
  printf .
}

hash() {
  digest=$(printf %s "$1" | openssl dgst -sha256 -binary | openssl base64 -A)
  [ "${#digest}" -eq 44 ] || exit 1
  printf 'sha256-%s' "$digest"
}

js=$(bundle "$@")
js=${js%.}
css=$(bundle "$ui"/*.css)
css=${css%.}
scripts=$(hash "$js")
styles=$(hash "$css")
while IFS= read -r line; do
  case $line in
    '<head>')
      printf '%s\n' "<head><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'; object-src 'none'; frame-src 'none'; script-src '$scripts'; style-src '$styles'\">"
      ;;
    '<!--STYLE-->') printf '<style>%s</style>\n' "$css" ;;
    '<!--SCRIPTS-->') printf '<script>%s</script>\n' "$js" ;;
    *) printf '%s\n' "$line" ;;
  esac
done < "$ui/index.html"
