# mirror

Mirrors app and runtime builds that vendors host outside GitHub onto GitHub
releases, with SHA-256 sums, a manifest and signature checks for every file.

A daily workflow ([`.github/workflows/mirror.yml`](.github/workflows/mirror.yml))
checks each vendor's own feed. When a new upstream build appears it downloads
every platform's file, verifies it, and publishes one release per product:

| product | tag | upstream source |
|---|---|---|
| Hermes Agent Desktop (NousResearch) | `hermes-YYMMDD` | `hermes-assets.nousresearch.com/releases/stable/index.html` and the channel feeds beside it |
| Claude Desktop (Anthropic) | `claude-desktop-YYMMDD` | `api.anthropic.com/api/desktop/<platform>/<arch>/<format>/latest` (macOS, Windows) and the signed apt repo `downloads.claude.ai/claude-desktop/apt/stable` (Linux) |
| Berry Runtime (turing-machines/berry) | `berry-YYMMDD` | Berry's own installer endpoint `pkg.strawberry.ai/install?target=<target>` for `linux-x64`, `darwin-arm64` and `win32-x64`, which redirects to the immutable `/v1/packages/cli/<build>/<target>/files/berry.tar.gz.sha256` of the latest build |
| Tern (stencil-hq/tern) | `tern-YYMMDD` | Stencil's build service `build.stencil.so`: `/api/products/tern/latest/linux-x86_64?channel=stable` names the newest stable version and lists every file of that build, and `/web/tern/<version>/tern-build-manifest.txt` (+ `.sig`) is the signed list of their SHA-256 sums. Files download from `build.stencil.so/d/tern/<build>/<file>`, which redirects to `dl.stencil.so`. Mirrored: the archives and installers for macOS (arm64, x86_64), Windows (x86_64, arm64), Linux glibc and musl (x86_64, arm64), Android (arm64, x86_64), and the offline web client (`tern-web-<version>.tar.gz` + `SHA256SUMS.txt`); debug symbols are left out |
| Codex / ChatGPT Desktop (OpenAI) | `codex-desktop-YYMMDD` | Sparkle appcast `persistent.oaistatic.com/codex-app-prod/appcast.xml`, the `latest` DMG/MSIX/deb/rpm links on the same host, and the signed Arch repo there |

`YYMMDD` is the UTC date of the run. A second new build on the same day gets
`-2`, `-3`, … appended.

A release is created only when the vendor publishes a **new version number**.
Every release records its upstream version (in `manifest.json` and as a hidden
`<!-- mirror-upstream-version: … -->` line in the notes); if today's version is
already among them, nothing is released, even if the vendor re-uploaded files
under the same version. Many days will produce no release at all, and
re-running the workflow is always safe. `force` overrides this.

Each release contains the vendor files (renamed to include version, platform
and arch where the upstream name does not), any detached `.sig` files,
`SHA256SUMS`, and `manifest.json` with the source URL, version, size, SHA-256,
SHA-512, fetch time and every verification result per file.

For open-source products (Hermes) the release also carries
`<name>-<tag>-source.tar.gz`: a `git archive` of the matching upstream git tag
(`rc.1-v1.0.6` → `v1.0.6`), fetched from github.com with hooks disabled and no
checkout, and checked against the commit the remote advertises for that tag.
The commit SHA is recorded in `manifest.json`. If a release for the current
version exists without a source archive, the next run adds it to that release
instead of cutting a new one. Claude Desktop and Codex Desktop are closed
source, so they have no source archive.

Berry has no git tags, so its source archive is `berry-<build>-source.tar.gz`:
a `git archive` of the commit named in the bundle's own `build.json`. The
workflow first checks with the GitHub API that this commit is in
`turing-machines/berry@main` history (GitHub serves any commit of a fork
network by SHA, so a fetch alone would not prove that). The `berry-ui`
submodule is not included.

Berry builds from a private trunk and publishes a rewritten public history, so
the commit in `build.json` is usually not on GitHub. Then the archive is
`berry-main-<commit>-source.tar.gz`, the public `main` head at mirror time, and
`manifest.json` marks it `"matches_bundle": false` with the bundle's own commit
beside it. It is a source snapshot, not proof of what the build was made from.

If the GitHub repo itself cannot be read (the API answers 404, as it has since
late December 2026), Berry releases are published without a source archive.
The release notes say so, `manifest.json` carries a `source_unavailable`
record, and both point to `berry-261223`, the last release with public source.
Source archives come back on their own once the repo is readable again.

Tern's source archive is `tern-v<version>-source.tar.gz`, a `git archive` of
the upstream tag `v<version>`, and it is kept only if that tag points at the
commit the signed build manifest names (`source stencil-hq/tern@<commit>`).
If the tag has moved or is missing, the archive is made from that signed
commit instead (`tern-<version>-<commit>-source.tar.gz`), after the GitHub
API confirms the commit is in `stencil-hq/tern@main` history. Either way
`manifest.json` records the commit and `"matches_bundle": true`. Each Tern
release also carries the vendor's own `tern-build-manifest.txt` and
`tern-build-manifest.txt.sig`, so the build can be re-checked later with
`openssl dgst -sha256 -verify <key> -signature tern-build-manifest.txt.sig`
over `stencil.build-manifest.v1\n` followed by the manifest, and
`tern-web-<version>.tar.gz` (plus `SHA256SUMS.txt` covering the tarball and
every file inside `tern-web-<version>/`) for offline `tern web serve --assets`:
it combines the signed `tern-build-manifest.txt` + `.sig` at the root, the web
shell files extracted byte-exact from the verified source archive (`index.html`,
`manifest.webmanifest`, `bootstrap.js`, `bootstrap.json`, icons), and the signed
`pkg/stencil_tern_web.js` + `pkg/stencil_tern_web_bg.wasm` downloaded from
`build.stencil.so/web/tern/<version>/`. If a release for the current version
exists without `tern-web-<version>.tar.gz`, the next run adds it to that
release instead of cutting a new one.

## What gets verified

Nothing downloaded is ever executed. A product's release is only created when
every file passes; any failure stops that product (fail closed) without
affecting the others, and the run goes red.

| check | where |
|---|---|
| https only, host must be in `allowed_hosts` on every redirect hop | all downloads |
| size equals the vendor-declared size (appcast, apt `Packages`, updater feed) | where declared |
| SHA-256 from the GPG-signed apt `InRelease` → `Packages` chain, signing key pinned by fingerprint `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE` (published in Anthropic's docs) | Claude `.deb` |
| GPG detached signature, key pinned by fingerprint `3BFA0E4AE8B8CC16A2D9BA684A3B4A566C4660E4` (from OpenAI's own `install-arch.sh`) | Codex Arch packages |
| Sparkle EdDSA signature (`sparkle:edSignature`) against the app's `SUPublicEDKey` | Codex macOS update zip |
| SHA-512 from the electron-updater channel feed, when the feed exists | Hermes |
| SHA-256 from Berry's `berry.tar.gz.sha256` (the same check Berry's `install.sh` / `install.ps1` make), then the bundle's `build.json` build must equal the build in the feed URL and every target of one build must name the same source commit | Berry bundles |
| the TUF trust root inside each Berry bundle (`repository.json`) is pinned by SHA-256 like a signer; a change fails the run until accepted | Berry bundles |
| Stencil's signed build manifest: RSA/SHA-256 signature over `stencil.build-manifest.v1\n` + manifest with the release key Tern itself pins (SPKI SHA-256 `180505705a13dba0720635eca51042e9c266734d6a060a3b36732fb2d5e97ad2`, from `app/tern/src/signed.rs` and `install.sh` upstream); product, version and stable channel must match; then each file's SHA-256 and size must equal its line in the manifest (the same check Tern's `install.sh` / `install.ps1` and updater make). The manifest is fetched again at publish time and must be byte-identical to the one planned from | Tern |
| `codesign --verify --deep --strict`, notarization (`--check-notarization -R=notarized`), Team ID, on a macOS runner | every `.dmg` / `.zip` |
| `Get-AuthenticodeSignature` (falls back to `signtool verify /pa` for MSIX), signer subject, on a Windows runner | every `.exe` / `.msix` / `.msixbundle` |
| the bytes published are the same bytes the macOS/Windows runner verified (SHA-256 match) | darwin / win32 files |
| signer pinning: Apple Team ID, Windows signer subject and Sparkle key must match the previous release's `manifest.json` (or explicit pins in `config.json`); first release records them | darwin / win32 files |

Codex's direct `.deb` and `.rpm` downloads have no vendor checksum or detached
signature, so they are published with `"result": "unverified"` in the manifest
(allowed by `allow_unverified_kinds` in the config). The same goes for Hermes'
Linux AppImages: the stable channel publishes no updater feed or checksum for
them. Remove `appimage` / the `latest_files` entries from the config if you'd
rather not carry unverified files.

If a vendor changes its signing identity on purpose, the run fails at the
signer-pin check. After checking the change, re-run with
`accept_signer_change` ticked, or set the new value under `pins` in
`mirror/config.json`.

## Workflow security

- No third-party actions at all. Each job fetches this repo at `GITHUB_SHA`
  with plain `git` and the job token, so there is nothing to pin or replace.
- `permissions: {}` at the top; only `contents: read` for planning and
  verification, and `contents: write` only in the publish job.
- No secrets besides the built-in `GITHUB_TOKEN`.
- Inputs and job outputs reach shell steps only through environment
  variables, never by `${{ }}` interpolation into scripts.
- Releases are created as drafts and only made public after every file has
  uploaded; a failed upload deletes the draft.
- Recommended repo settings: turn on **immutable releases** (Settings →
  General → Releases) so published assets can't be swapped later, and keep
  Actions allowed to run only workflows from this repo.

## Licensing and public repos

- **Hermes**: MIT licensed (`NousResearch/hermes-agent`), so a public mirror
  is fine (keep the license and attribution).
- **Tern**: MIT licensed (`stencil-hq/tern`, Stencil Labs, Inc.); its builds
  also include third-party components under their own licenses
  (`THIRD-PARTY-NOTICES.txt` upstream).
- **Claude Desktop**: proprietary. Anthropic's terms grant use rights only
  and no right to redistribute the app.
- **Codex / ChatGPT Desktop**: proprietary. OpenAI's Terms of Use say users
  may not "modify, copy, lease, sell or distribute any of our Services".

Because of that, `claude-desktop` and `codex-desktop` are marked
`"redistribution": "proprietary"` in `mirror/config.json`, and the workflow
refuses to publish them while this repository is public. To mirror them,
either make the repo private, or set `"allow_public_redistribution": true`
for that product if you've decided that's acceptable.

## Running it

- Scheduled daily at 06:17 UTC.
- Manually: Actions → mirror → Run workflow. Options: `products`
  (comma-separated), `force` (publish even if the version is already mirrored), `dry_run`
  (download and verify, no release), `accept_signer_change`.
- Offline tests: `python3 -I tests/test_mirror.py` (needs `gpg` and `openssl`).

Runner cost per new upstream build: one Linux job to plan, one macOS job and
one Windows job to verify signatures, and one Linux publish job per product.
Days with no new build use only the short planning job.

## Adding a product

Add an entry under `products` in `mirror/config.json`, add its download hosts
to `allowed_hosts`, and, if its feed format is new, a resolver in
`mirror/mirror.py` that returns the list of files with whatever
vendor-declared sizes, hashes or signatures it can find.

## pi-kit offline dependencies (`pi-kit-YYMMDD`)

A second workflow, `.github/workflows/pi-kit-deps.yml` (daily at 06:47 UTC),
bundles everything `pnpm install` needs for
[soverius-ai/pi-kit](https://github.com/soverius-ai/pi-kit) so it can be
installed and built offline. It is a pnpm store, not `node_modules`.

- **What it covers:** pi-kit's `main` and its newest `vX.Y.Z` tag. A release
  is made only when one of their `pnpm-lock.yaml` files is not already covered
  by an earlier `pi-kit-*` release.
- **Release assets:** `pi-kit-deps-YYMMDD.tar.gz` (the pnpm store for every
  lockfile package on Linux, macOS and Windows, x64 and arm64; the pnpm release
  pi-kit pins; the Node headers node-pty compiles against; `install-offline.sh`),
  Electron's runtime zips (only needed for `pnpm run dev`), `manifest.json`,
  a CycloneDX SBOM (`sbom.cdx.json`) and `SHA256SUMS`.
- **Checks:** every lockfile package's sha512 must match the npm registry's
  and carry a valid registry signature by a key pinned in
  `mirror/pikit/npm-registry-keys.json`. pnpm then fills the store from the
  lockfile only, with install scripts off, and verifies each tarball against
  the lockfile. Electron zips are checked against `checksums.json` inside the
  verified `electron` package; Node headers against nodejs.org's SHASUMS256.
  Finally the archive is installed and `pnpm build` is run as an unprivileged
  user with networking cut, before anything is published.
- **To use it offline** (Node 24; on Linux also python3, make and g++):

  ```sh
  sha256sum -c SHA256SUMS --ignore-missing
  tar -xzf pi-kit-deps-YYMMDD.tar.gz
  ./pi-kit-deps/install-offline.sh /path/to/pi-kit
  export PATH="$PWD/pi-kit-deps/bin:$PATH"
  cd /path/to/pi-kit && pnpm build
  ```

  The script refuses a checkout whose `pnpm-lock.yaml` the bundle doesn't
  cover (`manifest.json` lists the covered commits). For `pnpm run dev`, put
  your platform's `electron-v*.zip` from the release into
  `pi-kit-deps/electron/` before running it.
- **Tests:** `python3 -I tests/test_pikit_deps.py` (offline; needs `node`).

## OpenBot offline dependencies (`openbot-YYMMDD`)

`.github/workflows/openbot-deps.yml` (daily at 07:17 UTC) does the same for
[CopilotKit/OpenBot](https://github.com/CopilotKit/OpenBot)'s root bun
workspace (`app`, `shared`, `extension`, `management-agent`, `tokens`), so
`bun install` and `bun run build` work offline. It is bun's package cache, not
`node_modules`. OpenBot's desktop app, mobile app, Python agents and examples
have their own lockfiles and are not covered.

- **What it covers:** OpenBot's `main` and its newest `vX.Y.Z` tag. A release
  is made only when one of their `bun.lock` files is not already covered by an
  earlier `openbot-*` release.
- **Release assets:** `openbot-deps-YYMMDD.tar.gz` (bun's cache for every
  lockfile package on Linux glibc, macOS and Windows, x64 and arm64, plus
  `install-offline.sh` and checksums of every cache file), the bun release
  OpenBot pins as `bun-<version>-<target>.tgz` for six targets (take only
  yours), `manifest.json`, a CycloneDX SBOM (`sbom.cdx.json`) and `SHA256SUMS`.
  Linux musl, wasm and rare-CPU variants are left out (bun does not fetch them).
- **Checks:** every lockfile package's sha512 must match the npm registry's
  and carry a valid registry signature by a key pinned in
  `mirror/pikit/npm-registry-keys.json`; the bun downloads are the
  `@oven/bun-*` npm packages, checked the same way. bun then fills its cache
  from the lockfile only, with lifecycle scripts off and the registry forced to
  npmjs, and checks each tarball against the lockfile. Finally the archive is
  installed and `bun run build` is run as an unprivileged user with networking
  off, before anything is published.
- **To use it offline** (Linux or macOS):

  ```sh
  sha256sum -c SHA256SUMS --ignore-missing
  tar -xzf openbot-deps-YYMMDD.tar.gz
  ./openbot-deps/install-offline.sh --bun . /path/to/OpenBot   # dir holding your bun-*.tgz
  export PATH="$PWD/openbot-deps/bin:$PATH"
  cd /path/to/OpenBot && cp -n .env.example .env && bun run build
  ```

  The script checks the bundle's files and the cache, refuses a checkout whose
  `bun.lock` the bundle doesn't cover, and uses a bun of the pinned version
  already on `PATH` if no bun tgz is given. On Windows, set
  `BUN_INSTALL_CACHE_DIR` to `openbot-deps\cache` and run
  `bun install --offline --frozen-lockfile` in the checkout.
- **Tests:** `python3 -I tests/test_openbot_deps.py` (offline; needs `node`).

## Software Factory offline dependencies (`software-factory-YYMMDD`)

`.github/workflows/software-factory-deps.yml` (daily at 07:37 UTC) does the same
for [agentrail-co/software-factory](https://github.com/agentrail-co/software-factory)
(Apache-2.0), covering what its quickstart needs: the root bun workspace (every
package under `packages/`, `apps/` and `spikes/`), the Go modules in
`go/factory-net`, `go/cel-wasm` and `spikes/cel/suite`, and the gitleaks
scanner its local gates use. With the bundle, `bun install`,
`bun run web:build`, `factory validate`, `factory simulate` and `go build` work
offline.

- **What it covers:** Software Factory's `main` and its newest `vX.Y.Z` tag. A
  release is made only when their inputs (`bun.lock`, each Go module's `go.mod`
  and `go.sum`, and the gitleaks version and checksums pinned in
  `scripts/ci/install-gitleaks.sh`) are not already covered by an earlier
  `software-factory-*` release.
- **Release assets:** `software-factory-deps-YYMMDD.tar.gz` (bun's cache for
  every lockfile package on Linux glibc, macOS and Windows, x64 and arm64; a Go
  module download cache for the Go modules; `install-offline.sh` and checksums
  of every cache file), the bun release it pins as `bun-<version>-<target>.tgz`
  and the Go toolchain its `go.mod` files ask for as `go<version>-<target>.zip`,
  six targets each, gitleaks as `gitleaks_<version>_<target>.tar.gz` for the
  platforms upstream pins (Linux x64, macOS arm64), `manifest.json`, a
  CycloneDX SBOM (`sbom.cdx.json`) and `SHA256SUMS`. Take only your platform's
  files.
- **Checks:** npm packages and bun as for OpenBot (registry signatures by
  pinned keys, lifecycle scripts off, registry forced to npmjs). Go modules and
  the Go toolchains come from `proxy.golang.org` and are checked against
  `go.sum` and the Go checksum database. gitleaks must match the sha256 that
  upstream's installer pins. The archive is then installed, the web UI built,
  `factory validate` and `factory simulate` run, and each Go module built and
  its tests compiled with the bundled toolchain, as an unprivileged user with
  networking off, before anything is published.
- **To use it offline** (Linux or macOS; Node.js 24 and a Go 1.21+ `go` command
  are not included):

  ```sh
  sha256sum -c SHA256SUMS --ignore-missing
  tar -xzf software-factory-deps-YYMMDD.tar.gz
  ./software-factory-deps/install-offline.sh --assets . /path/to/software-factory   # dir holding your bun, go and gitleaks files
  . ./software-factory-deps/env.sh
  cd /path/to/software-factory && bun run web:build
  ```

  The script checks the bundle's files and caches, refuses a checkout whose
  `bun.lock` or `go.sum` files the bundle doesn't cover, unpacks bun and
  gitleaks, adds your platform's Go toolchain to the Go cache, and writes
  `env.sh`, which sets `BUN_INSTALL_CACHE_DIR`, `GOPROXY` (to the bundled Go
  cache, with `GOSUMDB=off` since `go.sum` is complete), `GOTOOLCHAIN=auto` and
  `FACTORY_GITLEAKS_PATH`. Not covered: Node.js itself, the macOS app's native
  build (electrobun) and the iOS app's native toolchain, Docker runner images,
  the npm lockfile under `spikes/cel`, and musl or wasm package variants.
- **Tests:** `python3 -I tests/test_factory_deps.py` (offline).

## zeroshot releases and offline dependencies (`zeroshot-YYMMDD`)

`.github/workflows/zeroshot-deps.yml` (daily at 07:57 UTC) mirrors each release
of [the-open-engine/zeroshot](https://github.com/the-open-engine/zeroshot) (MIT)
with what it ships and what its source needs to build, for personal offline use.

- **What it covers:** zeroshot's newest `vX.Y.Z` tag. A release is made once per
  zeroshot version, and only after upstream has finished publishing all of it
  (GitHub release, npm package, Python wheels, Helm chart); until then the
  workflow logs what is still missing and tries again the next day.
- **Release assets:**
  - the native archives (`zeroshot` and its `restic` sidecar) for Linux musl
    x64/arm64, macOS x64/arm64 and Windows x64, the four managed skill files,
    and upstream's own checksum list as `zeroshot-vX.Y.Z-SHA256SUMS`;
  - the Python SDK wheels for the same five platforms, and the npm package
    `@the-open-engine-company/zeroshot` as `the-open-engine-company-zeroshot-X.Y.Z.tgz`;
  - the target Helm chart, `zeroshot-target-X.Y.Z.tgz`;
  - `zeroshot-vX.Y.Z-source.tar.gz`, a `git archive` of the tag;
  - `zeroshot-deps-YYMMDD.tar.gz`: the Rust crates the release's `Cargo.lock`
    needs (`cargo vendor`, all platforms, including its one git dependency) and
    an npm cache for its `package-lock.json` and `ui/package-lock.json` (every
    platform's optional packages included), with `install-offline.sh`;
  - `manifest.json`, a CycloneDX SBOM (`sbom.cdx.json`) and `SHA256SUMS`.
- **The container image** (`ghcr.io/the-open-engine/zeroshot-target`, about
  1.2 GB) is built into a tar that is both an OCI image layout and a
  `docker save` archive (`zeroshot-target-X.Y.Z-linux-amd64.oci.tar`, for
  `docker load -i`). It is **left out while this repository is public**: the
  image ships Claude Code, GitHub Copilot CLI and the Antigravity CLI, whose
  licences give no right to redistribute them. It is included when the
  repository is private, or when `"allow_public_redistribution": true` is set
  under `image` in `mirror/zeroshot/config.json`. Dry runs always build and test
  it, and publish nothing.
- **Checks:** the native archives and skills must match upstream's
  `SHA256SUMS`; each wheel must match PyPI's sha256 (or come from upstream's
  `zeroshot-python-vX.Y.Z_1` release when PyPI does not have it) and carry
  byte-identical `zeroshot` and `restic` executables to the native archive for
  its platform; the npm package and every npm lockfile package must carry a
  valid npm registry signature by a key pinned in
  `mirror/pikit/npm-registry-keys.json`; the chart and image are fetched by
  digest, every blob is checked against its digest, and their labels must name
  the release version and the tag's commit; cargo checks every crate against
  `Cargo.lock`, and every npm tarball in the cache must match its lockfile
  integrity. Then, as an unprivileged user with networking off, the bundle is
  installed, the native, npm and wheel executables must report the release
  version, and the web UI and the zeroshot CLI are built from the source with
  `cargo build --offline --locked`. The chart is rendered with `helm template`,
  and the image (when bundled) is loaded and run with networking off.
- **To use it offline** (Linux or macOS; download the files you need,
  `install-offline.sh` and `SHA256SUMS` into one directory):

  ```sh
  sha256sum -c SHA256SUMS --ignore-missing
  tar -xzf zeroshot-deps-YYMMDD.tar.gz
  ./zeroshot-deps/install-offline.sh --assets . [--npm-prefix ~/.local] [/path/to/zeroshot-source]
  . ./zeroshot-deps/env.sh
  zeroshot --version
  ```

  The script checks the bundle and the files it uses, unpacks your platform's
  native archive into `zeroshot-deps/bin`, and writes `env.sh` (zeroshot on
  `PATH`, npm's cache set to the bundled one). `--npm-prefix` also installs the
  npm package there, with the native executables and the agent skills, as
  `npm install --global` would. Given the release's source (the tag checkout, or
  `zeroshot-vX.Y.Z-source.tar.gz` unpacked), it refuses lockfiles the bundle
  doesn't cover and writes `.cargo/config.toml` there to use the bundled
  crates; then `npm --prefix ui ci --ignore-scripts`, `npm --prefix ui run build`
  and `cargo build --offline --locked -p zeroshot --features ui` work offline.
  Python: `pip install --no-index <wheel>`. Helm: `helm install <name>
  zeroshot-target-X.Y.Z.tgz`, with the image loaded into a registry the cluster
  can pull from. Not covered: the Rust toolchain and Node.js themselves, the
  `world/` app and its own lockfiles, the docs site's Python requirements, test
  fixtures' lockfiles, and the image for arm64 (upstream publishes amd64 only).
- **Tests:** `python3 -I tests/test_zeroshot_deps.py` (offline; needs `node`).

## Running it in your own fork

Every workflow here runs unchanged in a fork or copy: they name no owner or
repository (they use `GITHUB_REPOSITORY`), need no secrets besides the built-in
`GITHUB_TOKEN`, and publish releases to the repository they run in.

1. Fork the repository, then open the fork's **Actions** tab and enable
   workflows. GitHub keeps scheduled workflows off in a new fork until you do,
   and turns them off again in a public repository after 60 days without
   activity.
2. Under **Settings → Actions → General**, allow Actions to run (the workflows
   ask for `contents: write` themselves; an organization policy that caps the
   token at read-only stops them from publishing).
3. To run only some of them, disable the others in the Actions tab.
4. The first run of each workflow finds no earlier releases, so it publishes
   the current upstream version (the dependency bundles are 1 to 2 GB each).
   Start with `dry_run` from **Run workflow** if you want to see a run first.

Forks of a public repository are public, so the products and assets that are
only published from a private repository (Claude Desktop, Codex Desktop, the
zeroshot container image) stay off in a fork. To carry them, use a private
copy (for example, a clone pushed into a new private
repository), or set `allow_public_redistribution` in the config if you have
decided that's acceptable. Turning on **immutable releases** (Settings →
General → Releases) is recommended in a fork too.
