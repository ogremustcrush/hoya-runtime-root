#!/bin/sh
# Re-mint the served leaf AND its private key under the cross-signed
# intermediate that stays committed in dl-aaa-served-chain.pem.
#
# Why this exists: the LEAF's private key is deliberately not in this repo
# (a genuinely random key we minted; private keys do not belong in public
# repos), and a fresh key alone could never pair with the committed
# certificate - the certificate embeds its key pair's public half. So the key
# is restored by re-minting the pair, exactly as the original was minted:
# locally, under the eMudhra intermediate (EM DV TLS CA - G3B).
#
# That intermediate's private key IS in this repo (emudhra-g3b-key.pem), and
# that is not a contradiction: its private value is literally 156 (measured:
# openssl ec -text shows priv 0x9c on a P-384 key), derivable by anyone from
# the public certificate by scalar search. It carries no secrecy - which is
# precisely why this project can mint trusted chains at all. See certs/README.md
# for the exhibit note; pass another CA key (arg / CA_KEY=) only if you keep
# your own copy.
#
# Reproduces the original leaf's semantics exactly: EC P-256, CN and the six
# DNS SANs, EKU serverAuth, KeyUsage digitalSignature+keyEncipherment,
# CA:FALSE, signed ECDSA-with-SHA256 by the same intermediate (measured from
# the previous leaf's extension block). The chain file is rewritten as
# new leaf + the old file's remaining certificates, verbatim.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
chain="$here/dl-aaa-served-chain.pem"
keyfile=${1:-${CA_KEY:-$here/emudhra-g3b-key.pem}}

if [ ! -e "$keyfile" ]; then
    echo "usage: $0 [/path/to/emudhra-intermediate-key.pem]  (default: $here/emudhra-g3b-key.pem, which ships here; or CA_KEY=...)" >&2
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
