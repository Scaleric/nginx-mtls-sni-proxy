#!/usr/bin/env bash
# Generate a private CA and per-device client certificates (ECDSA P-256).
#
# Usage: ./make-certs.sh [output-dir] [device ...]
#   ./make-certs.sh ./pki laptop phone
#
# Outputs in <output-dir>: ca.crt/ca.key, <device>.crt/<device>.key, and
# prints each device certificate's SHA1 fingerprint in the exact format
# Nginx $ssl_client_fingerprint uses (lowercase hex, no colons) for the
# allowlist map in server/nginx-mtls.conf.
#
# Refuses to overwrite any existing file. Private keys are chmod 600.
# The cover site's public certificate is NOT generated here; use your
# existing Let's Encrypt certificate for the cover domain.
set -euo pipefail
umask 077

OUT="${1:-./pki}"
shift || true
DEVICES=("$@")
if [ "${#DEVICES[@]}" -eq 0 ]; then
    DEVICES=(laptop)
fi

mkdir -p "$OUT"

# Refuse to overwrite anything, checked up front so we never half-create.
for f in "$OUT/ca.key" "$OUT/ca.crt"; do
    if [ -e "$f" ]; then
        echo "refusing to overwrite $f" >&2
        exit 1
    fi
done
for dev in "${DEVICES[@]}"; do
    case "$dev" in
        *[!A-Za-z0-9._-]*|"")
            echo "bad device name: $dev" >&2
            exit 1
            ;;
    esac
    for f in "$OUT/$dev.key" "$OUT/$dev.crt" "$OUT/$dev.csr"; do
        if [ -e "$f" ]; then
            echo "refusing to overwrite $f" >&2
            exit 1
        fi
    done
done

# Private CA (ECDSA P-256, 10 years).
openssl ecparam -genkey -name prime256v1 -noout -out "$OUT/ca.key"
openssl req -x509 -new -key "$OUT/ca.key" -sha256 -days 3650 \
    -subj "/CN=mtls-sni private CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$OUT/ca.crt"

for dev in "${DEVICES[@]}"; do
    openssl ecparam -genkey -name prime256v1 -noout -out "$OUT/$dev.key"
    openssl req -new -key "$OUT/$dev.key" -subj "/CN=$dev" \
        -out "$OUT/$dev.csr"
    openssl x509 -req -in "$OUT/$dev.csr" \
        -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
        -set_serial "0x$(openssl rand -hex 8)" \
        -sha256 -days 825 \
        -extfile <(printf '%s\n' \
            "basicConstraints=critical,CA:FALSE" \
            "keyUsage=critical,digitalSignature" \
            "extendedKeyUsage=clientAuth") \
        -out "$OUT/$dev.crt"
    rm -f "$OUT/$dev.csr"
done

chmod 600 "$OUT"/*.key
chmod 644 "$OUT"/*.crt

echo "CA:        $OUT/ca.crt  (install on server as ssl_trusted_certificate)"
echo "CA key:    $OUT/ca.key  (keep offline / chmod 600; only needed to issue)"
echo
echo "Device fingerprints for the Nginx allowlist map"
echo "(format: \"SUCCESS:<fingerprint>\" 127.0.0.1:8444;)"
for dev in "${DEVICES[@]}"; do
    fp="$(openssl x509 -in "$OUT/$dev.crt" -noout -fingerprint -sha1 \
        | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]')"
    echo "    \"SUCCESS:$fp\" 127.0.0.1:8444;  # $dev"
done
