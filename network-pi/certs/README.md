# certs/ — the chain served for the pointed hosts

- `dl-aaa-served-chain.pem` — the leaf (CN/SAN `appstore-tv-prod-na.amazon.com`,
  SAN also covering `arcus-uswest`, `mas-sdk`, `mas-ext`, the
  `d28ws1vi9sggu8.cloudfront.net` download host and `*.cloudfront.net`) + the
  **AAA cross-signed** `EM DV TLS CA - G3B`. Served to the store client because
  its platform trust store holds `AAA Certificate Services` and no eMudhra root
  (hoya-jailbreak README, twenty-eighth pass).
- `serve-leaf-key.pem` — that leaf's private key. **NOT committed**: it is a
  genuinely random key we minted, and a private key of that kind does not
  belong in a public repo. It also cannot be bolted onto the committed
  certificate after the fact — the certificate embeds its key pair's public
  half — so the pair is restored by re-minting: `make-leaf.sh` produces a new
  leaf + key reproducing the original's CN, SANs, key usage and signer exactly,
  verifies them against the committed intermediate before replacing anything,
  and rewrites the chain file in place. setup.sh and every round call it
  automatically when the key is absent or the leaf is within 30 days of
  expiry; no configuration needed. The manual command (`./make-leaf.sh`) is
  here for wanting a fresh pair now.
- `emudhra-g3b-key.pem` — the private key of `EM DV TLS CA - G3B` (the
  intermediate that signs the leaf), which `make-leaf.sh` signs with. **This
  private key IS committed**, and that is not a contradiction: its private
  value is literally 156 — measured, `openssl ec -in emudhra-g3b-key.pem
  -text` shows `priv … 00:9c` on a P-384 curve — so anyone can derive it from
  the public certificate by scalar search. It carries no secrecy whatsoever:
  the whole point of this channel is that *anyone* can mint a leaf under this
  intermediate and have it path-build to the AAA root the device already
  trusts. Committed as the exhibit it is; no security anywhere depends on it.
  `CA_KEY` in `netpi.env` overrides its path only if you keep your own copy.

`dl-aaa-served-chain.pem` is copied verbatim from
`hoya-jailbreak/data/2026-11-11-firmware/` (2.3 KB — included so the directory
is self-contained; certificates are public).

Measured validity (this host, `openssl x509 -noout -enddate
-ext subjectAltName`): **notAfter = May 3 00:00:00 2029 GMT**. Two real limits
to know:

1. It only works **for the names in its SAN**. A pointed host outside that
   list (e.g. the store hands out a different CDN host, or you point a new
   name) verifies as `certificate_unknown` and the client drops the connection
   — this is the known boundary of the channel, not a bug in this packaging.
2. Like any locally-minted chain it inherits the recovered-CA caveat recorded
   in the hoya-jailbreak notes: it exists because the eMudhra intermediate's
   private key was found weak/recoverable; it is a lab instrument.
