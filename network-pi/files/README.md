# files/ — what to drop here

| file | what it is | required? |
|---|---|---|
| `candidate.apk` | the APK the unit will download and install. It must be **v1 (JAR) signed** — the store client reads `META-INF/*.RSA` to check the `signature` field (a v2-only APK fails with the store's own 20005 code; see the main README). | yes, unless you supply a precomputed `apk-identity.env` naming another file |
| `apk-identity.env` | optional. `APK_FILE`/`APK_MD5_B64`/`APK_SIZE`/`APK_SIG_B64` — the three fields the store checks our bytes against, plus which file in this dir is served. `round.sh start` **computes this itself** from `candidate.apk` (via `tools/apk-identity.sh`) into the round's log dir when this copy is absent; supply it only to pin values without the file present. | no |
| `appbundle.json` | the answer to the store client's `POST /` (its `getAppBundle` service call — same path as a browser GET, hence the method-scoped `--respond POST:/=...`). A body the client cannot parse makes it retry the call ten times (`findings.md` pass 31), so it must be parseable JSON of that shape. | yes |
| `configuration.json` | the answer to the Arcus `POST /configuration` (`RemoteConfigurationDistributionService.QueryConfiguration`; required fields `updatedConfigurationAvailable` + `entityTag`). | yes |
| `page.html` | what `GET /` answers, so a browser read proves the certificate path. | yes (shipped) |

**Provenance of the shipped copies.** `appbundle.json` and `configuration.json`
are copies of this project's proven minimal bodies (`hoya-jailbreak/tools/
appbundle.json` — the minimal `GetAppBundleResponse` gson parse:
`appBundleProducts: []` + the four strings of `appBundleScreenMetadata`;
`hoya-jailbreak/tools/configuration.json`), both verified live against the
unit's shipped trust store (README "store installed our APK" section, passes
31–32). They answer "empty store page / no config change" — enough to walk the
install flow, not to show real catalog content.

**To capture the device's own real bodies instead** (what our project did):
run one plain round with `files/appbundle.json` unmodified, have the device
open the store, then read `logs/<stamp>/requests.log` — the round logs the
full request bodies it sees, and the device's own `getAppBundle` request names
the `screenId` it actually asks with. Build the answer body for that screen
from the service's real answer captured the same way in a relay (the `mas-ext`
relay logs every real server body verbatim, up to 8000 bytes per line).
