set -eu
fetch() {
  repo=$1 name=$2 tag=$3 hash=$4
  file="$name-$tag-macos-universal.tar.gz"
  curl -fsSL --retry 3 "https://github.com/Mavergreen/$repo/releases/download/$tag/$file" -o "$file"
  printf '%s  %s\n' "$hash" "$file" | shasum -a 256 -c -
  mkdir "$name"
  tar -xzf "$file" -C "$name" --strip-components=1
}
fetch openssl-35 openssl35 3.5.10-mavericks.15 5794602aa300c5f23e4cc86b921d433b14539ae68efd178279b908abf39a6109
fetch ca-certs ca-certs 3.135.0-mavericks.8 fefecc32b7549183dde14f3624b1b3c2896a3bdfde2a59aa92f742ee55bbbd48
