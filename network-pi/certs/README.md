# certs/ — the chain served for the pointed hosts

- `dl-aaa-served-chain.pem` — the leaf (CN/SAN `appstore-tv-prod-na.amazon.com`,
  SAN also covering `arcus-uswest`, `mas-sdk`, `mas-ext`, the
  `d28ws1vi9sggu8.cloudfront.net` download host and `*.cloudfront.net`) + the
  **AAA cross-signed** `EM DV TLS CA - G3B`. Served to the store client because
  its platform trust store holds `AAA Certificate Services` and no eMudhra root
  (hoya-jailbreak README, twenty-eighth pass).
- `serve-leaf-key.pem` — that leaf's private key. **NOT committed** (a private
  key, even a lab one, does not belong in a public repo): place your own here
  before starting a round. It is regenerable by design — the leaf was minted
  locally from the recovered d=156 eMudhra incident key, so any holder of that
  CA key can re-derive the pair (see the hoya-jailbreak notes; upstream tool:
  `tools/forge-leaf.py`).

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
