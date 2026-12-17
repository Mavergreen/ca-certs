set -eu
dir=$1
mkdir -p "$dir"
case "$2" in
  ubuntu-latest) suffix=linux-x86_64 ;;
  macos-26) suffix=macos-arm64 ;;
  macos-26-intel|mavericks) suffix=macos-x86_64 ;;
  *) exit 2 ;;
esac
for line in 126 127; do
  case $line in
    126) v=1.26.12-mavericks.14 ;;
    127) v=1.27.5-mavericks.14 ;;
  esac
  case "$suffix" in
    macos-x86_64) f=go$line-$v-$suffix.tar.gz ;;
    *) f=go$line-cross-$v-$suffix.tar.gz ;;
  esac
  curl -fsSL --retry 3 "https://github.com/Mavergreen/golang-$line/releases/download/$v/$f" -o "$dir/$f"
  (cd "$dir"; grep -F "  $f" ../go.sum.check |shasum -a256 -c -)
  mkdir "$dir/$line"
  tar xzf "$dir/$f" -C "$dir/$line"
done
