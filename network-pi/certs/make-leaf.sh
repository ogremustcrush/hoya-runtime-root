#!/bin/sh
# Re-mint the served leaf AND its private key under the cross-signed
# intermediate that stays committed in dl-aaa-served-chain.pem.
#
# Why this exists: the leaf's private key is deliberately not in this repo
# (private keys do not belong in public repos), and a fresh key alone could
# never pair with the committed certificate - the certificate embeds its key
# pair's public half. So the key is restored by re-minting the pair, exactly
# as the original was minted: locally, under the eMudhra intermediate whose
# private key this project recovered from the public d=156 weakness.
#
# That intermediate private key is ALSO not in this repo - pass your copy:
#   ./make-leaf.sh /path/to/emudhra-g3b-key.pem     (or CA_KEY=/path ...)
# The recovered pair plus the mint procedure live upstream in
# hoya-jailbreak (data/2026-10-31-emudhra/, tools/forge-leaf.py).
#
# Reproduces the original leaf's semantics exactly: EC P-256, CN and the six
# DNS SANs, EKU serverAuth, KeyUsage digitalSignature+keyEncipherment,
# CA:FALSE, signed ECDSA-with-SHA256 by the same intermediate (measured from
# the previous leaf's extension block). The chain file is rewritten as
# new leaf + the old file's remaining certificates, verbatim.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
chain="$here/dl-aaa-served-chain.pem"
keyfile=${1:-${CA_KEY:-}}

if [ -z "$keyfile" ] || [ ! -e "$keyfile" ]; then
    echo "usage: $0 /path/to/emudhra-intermediate-key.pem   (the recovered CA key;" >&2
    echo "       it is deliberately not in this repo - see this README)" >&2
    exit 2
fi
[ -e "$chain" ] || { echo "missing $chain" >&2; exit 1; }

w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT

# The trust tail = every certificate after the first (currently the one
# AAA-cross-signed G3B intermediate). Kept verbatim; it is public.
awk '/-----BEGIN CERT/{c++} c>=2' "$chain" > "$w/tail.pem"
awk '/-----BEGIN CERT/{c++} c==2' "$chain" > "$w/ca.pem"

# Sanity: the CA key passed must be the one matching that intermediate.
want=$(openssl x509 -in "$w/ca.pem" -pubkey -noout | \
       openssl pkey -pubin -outform DER | openssl dgst -sha256 | cut -d' ' -f2)
got=$(openssl pkey -in "$keyfile" -pubout -outform DER | \
      openssl dgst -sha256 | cut -d' ' -f2)
[ "$want" = "$got" ] || { echo "$keyfile is NOT the private key of $(openssl x509 -in "$w/ca.pem" -noout -subject)" >&2; exit 1; }

openssl ecparam -name prime256v1 -genkey -noout -out "$w/leaf-key.pem"
openssl req -new -key "$w/leaf-key.pem" \
    -subj '/CN=appstore-tv-prod-na.amazon.com' -out "$w/leaf.csr"

cat > "$w/leaf.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:appstore-tv-prod-na.amazon.com, DNS:arcus-uswest.amazon.com, DNS:mas-sdk.amazon.com, DNS:mas-ext.amazon.com, DNS:d28ws1vi9sggu8.cloudfront.net, DNS:*.cloudfront.net
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

openssl x509 -req -in "$w/leaf.csr" -sha256 -days 3650 \
    -extfile "$w/leaf.ext" \
    -CA "$w/ca.pem" -CAkey "$keyfile" \
    -CAcreateserial -CAserial "$w/ca.srl" \
    -out "$w/leaf.pem" 2>/dev/null

# Verify the fresh pair against the intermediate BEFORE replacing anything
# (partial_chain: the intermediate is itself cross-signed, not a trust anchor).
openssl verify -partial_chain -trusted "$w/ca.pem" "$w/leaf.pem" >/dev/null

cp "$w/leaf-key.pem" "$here/serve-leaf-key.pem"
cat "$w/leaf.pem" "$w/tail.pem" > "$chain.new"
mv "$chain.new" "$chain"
echo "minted a fresh leaf + key (valid 3650 days):"
openssl x509 -in "$chain" -noout -subject -enddate -ext subjectAltName
