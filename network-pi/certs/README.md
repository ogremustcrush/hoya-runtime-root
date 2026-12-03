# certs/ — the chain served for the pointed hosts

- `dl-aaa-served-chain.pem` — the leaf (CN/SAN `appstore-tv-prod-na.amazon.com`,
  SAN also covering `arcus-uswest`, `mas-sdk`, `mas-ext`, the
  `d28ws1vi9sggu8.cloudfront.net` download host and `*.cloudfront.net`) + the
  **AAA cross-signed** `EM DV TLS CA - G3B`. Served to the store client because
  its platform trust store holds `AAA Certificate Services` and no eMudhra root
  (hoya-jailbreak README, twenty-eighth pass).
- `serve-leaf-key.pem` — that leaf's private key. **NOT committed** (a private
  key, even a lab one, does not belong in a public repo), and a fresh key
  cannot be paired into the committed certificate — the certificate embeds its
  key pair's public half. So `make-leaf.sh` re-mints BOTH: run
  `./make-leaf.sh /path/to/emudhra-intermediate-key.pem` once (that recovered
  CA private key is likewise not in the repo; upstream it lives in
  `hoya-jailbreak/data/2026-10-31-emudhra/`). The script reproduces the
  original leaf's CN, SANs, key usage and signer exactly, verifies the new
  pair against the committed intermediate, and rewrites the chain file in
  place. setup.sh and every round call this automatically when the key is
  absent or the leaf is within 30 days of expiry — they need only the `CA_KEY`
  path in `netpi.env`; the manual command is here for wanting a fresh pair now.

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
