set -eu
if test "$2" = 127.0.0.1; then echo "UNVERIFIED adapter IP literal"; exit 0; fi
sh clients.sh matrix "$@"
