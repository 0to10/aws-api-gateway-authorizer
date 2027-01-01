#!/usr/bin/env bash
# Makes the certificates and credentials next to this script, with OpenSSL 3. They are committed,
# so this only has to run again to change them. The keys are never kept.
set -euo pipefail

cd "$(dirname "$0")"

keys="$(mktemp -d)"
trap 'rm -rf "${keys:?}"' EXIT

ca_extensions='basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign'
client_extensions='basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth'
server_extensions='basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth'

# certificate <name> <curve> <issuer, or the name itself> <days> <extensions> <subject>
certificate() {
  local name="$1" curve="$2" issuer="$3" days="$4" extensions="$5" subject="$6"
  local signer=(-CA "$issuer.crt" -CAkey "$keys/$issuer.key")

  if [[ "$issuer" == "$name" ]]; then
    signer=(-key "$keys/$name.key")
  fi

  openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -out "$keys/$name.key"
  openssl req -new -key "$keys/$name.key" -subj "$subject" -out "$keys/$name.csr"
  openssl x509 -req -in "$keys/$name.csr" "${signer[@]}" -days "$days" -sha512 \
    -extfile <(printf '%s\n' "$extensions") -out "$name.crt"
}

base64url() {
  openssl base64 -A | tr '+/' '-_' | tr -d '='
}

der() {
  openssl x509 -in "$1.crt" -outform DER | base64url
}

# credential <certificate name> <file name> [intermediate name]
credential() {
  local name="$1" file="$2" intermediate="${3:-}"
  local header='{"alg":"ES512","typ":"ID","iat":1893456000,"nbf":1893456000,"exp":1893456300}'
  local text='ES512_ID_1893456000_1893456000_1893456300_GET_https_api.example.com_/items/1'

  {
    printf '%s' "$header" | base64url
    printf '.'
    der "$name"
    if [[ -n "$intermediate" ]]; then
      printf '.'
      der "$intermediate"
    fi
    printf '.'
    printf '%s' "$text" | openssl dgst -sha512 -sign "$keys/$name.key" | base64url
  } > "$file.txt"
}

user='/CN=Example User/UID=example-user'

certificate ca P-521 ca 36500 "$ca_extensions" '/CN=Example CA'
certificate other-ca P-521 other-ca 36500 "$ca_extensions" '/CN=Other Example CA'
certificate intermediate P-521 ca 36500 "$ca_extensions" '/CN=Example Intermediate CA'

certificate user-p521 P-521 intermediate 36500 "$client_extensions" "$user"
certificate user-p256 P-256 intermediate 36500 "$client_extensions" "$user"
certificate user-expired P-256 intermediate 1 "$client_extensions" "$user"
certificate user-server-only P-256 intermediate 36500 "$server_extensions" "$user"
certificate user-other-ca P-256 other-ca 36500 "$client_extensions" "$user"
certificate user-no-uid P-256 intermediate 36500 "$client_extensions" '/CN=Example User'
# OpenSSL leaves out an empty UID, so these have a blank one.
certificate user-empty-uid P-256 intermediate 36500 "$client_extensions" '/CN=Example User/UID= '
certificate user-blank-first-uid P-256 intermediate 36500 "$client_extensions" \
  '/CN=Example User/UID= /UID=example-user'

for name in user-p521 user-p256 user-expired user-server-only user-other-ca user-no-uid \
  user-empty-uid user-blank-first-uid; do
  credential "$name" "$name"
done

credential user-p521 user-p521-with-intermediate intermediate
