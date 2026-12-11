# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Java runtimes: `java` on `PATH` is checked against its vendor's support
  lifecycle (Eclipse Temurin, Amazon Corretto, Azul Zulu, Oracle JDK,
  Microsoft Build of OpenJDK, Red Hat build of OpenJDK), so a Java 8 or 11
  past end of support is reported like any other runtime. Builds without
  one published lifecycle (distro packages, Homebrew, jdk.java.net, GraalVM)
  are not reported, and Java gets no patch-level finding, since vendors
  number their builds differently from `java -version`.
- Workflow lint: [zizmor](https://docs.zizmor.sh) audits the GitHub Actions
  workflows on every change under `.github/` and weekly
  (`workflow-lint.yml`), fails the pull request on a finding and reports to
  code scanning. Its first run found what it is for: the `test` job
  restored a build cache on release-tag runs as well; a tag's checks now
  build from the locked tree alone.
- `cargo doc` runs in CI with warnings as errors, private items included,
  and [typos](https://github.com/crate-ci/typos) checks the spelling of
  source, docs and comments (`_typos.toml`).
- Weekly fuzzing keeps its corpus between runs (GitHub's cache), so each
  run starts where the last one stopped instead of from the seeds.
- The fuzz job first checks that `fuzz/Cargo.lock` matches `fuzz/Cargo.toml`
  (`cargo metadata --locked`; cargo-fuzz has no `--locked`), so a stale lock
  fails the run instead of being re-resolved on the runner.
- `cargo deny check advisories` runs on a schedule (`advisories.yml`), twice
  a week, so a new RustSec advisory is seen without waiting for a push.
- Linux aarch64 release archive (`patchscope-<version>-linux-aarch64.tar.gz`,
  glibc 2.35+: Ubuntu 22.04+, Debian 12+, Raspberry Pi OS 12+), built on
  GitHub's Arm runner with its own SBOMs and checksums; the packaged CLI is
  run on an Arm runner before a release is published. Not yet covered by the
  end-to-end lifecycle test, which stays x86_64.
- Each release also attaches the CycloneDX SBOMs of `patchscope` and
  `patchscope-gui` for every platform as files of their own
  (`patchscope-<version>-<platform>-<crate>.cdx.json`), listed in the
  platform's `SHA256SUMS` and covered by the build provenance attestation.
- `BUILD-INFO.txt` in every archive: repository, tag, commit, platform,
  runner image, `rustc -vV`, cargo version and the SHA-256 of the
  `Cargo.lock` the build used.
- Release notes are the version's CHANGELOG section, followed by the
  verification instructions.
- Before a release is published, the packaged CLI is also run where it was
  not built: the x86_64 slice of the universal binary on an Intel Mac, a
  newer glibc (Ubuntu 26.04), Arm Linux and Windows Server 2022.

### Changed

- Desktop app: egui/eframe 0.37 (egui_kittest 0.37 for the GUI tests).
  egui 0.37 stopped bundling glyphs for "⚠" and "→". The app bundles egui's
  monochrome emoji fonts again, so warning signs draw as before, and shows
  "→" as "->" (in the desktop app only; the CLI and exported reports keep
  the arrow). Also `serde_json` 1.0.154 and `ureq` 3.5.1: timeouts now bound
  the TLS handshake, and connection reuse and transfer encoding are fixed.
- CI cancels a pull request's superseded run when the branch is pushed
  again; runs on `main` and on tags are never cancelled.
- Dependabot groups minor and patch Cargo bumps into one weekly pull request
  (a major bump still gets its own), groups the Actions bumps, and keeps the
  hash-pinned PyPI tools CI installs current
  (`.github/workflow-tools/requirements.txt`).

### Fixed

- Three doc comments in `patchscope-core` linked to private items; rustdoc
  now builds without warnings.

### Security

- rustls 0.23.46 (from 0.23.45) for RUSTSEC-2026-0346, -0347, -0348 and
  -0349. Little of it reaches patchscope's client: it enables no `brotli`
  certificate compression and no ECH, and never prints session values.
  -0349 lets a forged ServerHello push later connections to classical key
  exchange; patchscope offers X25519 first, so only a server that asks for
  ML-KEM is affected. The bump also clears the scheduled advisory check.
- rustls-webpki 0.103.16 (from 0.103.15) for RUSTSEC-2026-0382 and
  webpki-root-certs 1.0.10 (from 1.0.9) for RUSTSEC-2026-0383: certificate
  chains through the distrusted emSign intermediates are now rejected. On
  macOS and Windows the operating system verifies patchscope's certificates
  and webpki-root-certs is not built, so this matters on Linux, where
  rustls-webpki builds the chain against the system roots.
- clipboard-win 5.4.3 (from 5.4.1, which was yanked). The Windows desktop
  app's clipboard goes through it (eframe, arboard), and 5.4.3 bounds-checks
  an HTML clipboard fragment instead of copying past the end of a malformed
  one. Other platforms do not build it.
- tokio 1.53.3 (from 1.53.2) for RUSTSEC-2026-0386, an unsound `AsyncFd`
  constructor. Neither patchscope nor any of its dependencies calls it; the
  bump clears the scheduled advisory check.
- async-executor 1.14.1 (from 1.14.0, which was yanked). 1.14.0 could free
  the executor's state while a task's waker was still firing as the
  executor shut down (a use-after-free, smol-rs/async-executor#164), and
  1.14.1 reverts that change. Only the Linux GUI builds it, through its
  accessibility support (accesskit, zbus).
- url 2.5.9 (from 2.5.8) for RUSTSEC-2026-0592, with form_urlencoded 1.2.3,
  which it requires. `Url::origin()` recursed once per nested `blob:` prefix,
  so a crafted URL could overflow the stack. Only the desktop app builds url
  (patchscope-gui, through eframe's link opener `webbrowser`), and nothing in that
  path calls `origin()`; the bump clears the scheduled advisory check.

## [0.1.2] - 2026-10-07

### Added

- CI reports test coverage (lines, regions, functions; cargo-llvm-cov) on
  every change and weekly, and Dependabot keeps the fuzz targets'
  lockfile current.

### Changed

- `scan` and `plan` also exit with 4 when an installed package manager
  could not be fully queried (its listing failed or timed out), not only
  when a research source failed: such a scan never saw that manager's
  updates. `--allow-partial` accepts it; a manager that is not installed,
  disabled by policy or skipped with `--skip-manager` does not count. The
  notice reads "Scan incomplete: …" and names the managers.

### Security

- The desktop app shows text patchscope did not write with control,
  invisible and bidirectional characters escaped, as the terminal and
  reports already do, including in the install confirmation.
- Windows: Chocolatey and Windows PowerShell are run by absolute path
  (`%ProgramData%\chocolatey\bin\choco.exe`,
  `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`) instead
  of being found on `PATH` while patchscope runs as Administrator.

## [0.1.1] - 2026-10-04

### Added

- Fuzzing: four cargo-fuzz targets (package-manager output, research and
  discovery parsers, the analyse → plan → report pipeline with its safety
  invariants, policy and text utilities), run on every change and weekly.
- Optional Developer ID signing and notarisation of the macOS binaries in
  the release pipeline, behind an approval-gated environment
  (docs/code-signing.md), switched on with one command:
  `scripts/enable-macos-signing.sh <DeveloperID.p12> <AuthKey.p8>`.
- Each release attaches its build provenance attestation as a Sigstore
  bundle (`patchscope-<version>-provenance.sigstore.json`), for
  `gh attestation verify --bundle`.

### Changed

- The end-to-end tests' deliberately vulnerable npm package is checked
  against a pinned integrity hash before it is planted.
- `scan` and `plan` exit with 4 when a research source could not be
  queried (`--allow-partial` accepts that). Each such source is an Info
  finding, and every output says the research was incomplete.

### Fixed

- APT packages of a foreign architecture get their own key (`name:arch`).
- The run lock is an operating-system file lock: an interrupted apply no
  longer blocks the next one for six hours, and a long apply's lock cannot
  be taken over.
- An apply refuses to start if it cannot write its audit log, an existing
  log is made owner-only, and write failures are reported.
- Windows: elevation is read from the process token (`whoami /groups`)
  instead of `net session`, which fails when the Server service is off.
- OSV.dev results beyond the first page are read.
- Advisory records that could not be fetched mark OSV.dev as incomplete
  instead of becoming Medium-severity stubs; the 400-record limit is shared
  across packages.
- winget errors are reported instead of reading as "no updates".
- Flatpak runtimes are listed and updated, not only apps.
- Offline scans say how old their cached data is, and the EPSS limit says
  how many CVEs it left out (the oldest).

### Security

- `apply --from` re-checks a saved scan against this machine. The scan must
  come from this OS (name, version, kernel, build), and each selected update
  must still be offered by its package manager, which supplies the version,
  kind and restart flag that get planned. A crafted or edited scan could
  previously install a package spec of its choosing through npm, remove a
  package through APT (a trailing `-`), make Homebrew tap an arbitrary
  repository, or slip an update past the policy.
- Package identifiers follow each manager's own grammar (APT, DNF, pacman,
  Snap, Flatpak, Chocolatey, rustup), npm versions must be plain versions,
  and `apt-get` runs with `--no-remove`.
- pacman's full-system upgrade is planned only when every pending pacman
  package is selected and allowed by the policy.
- Elevated commands name their program by absolute path, so sudo, pkexec
  and the macOS administrator prompt no longer find it through `PATH`.
- The desktop app blocks installing while the policy file has an error
  (dry runs still work) instead of falling back to the default policy.
- Text patchscope did not write (package names, advisory text, saved-scan
  fields, tool output) is shown with control, invisible and bidirectional
  characters escaped, in the terminal and in Markdown and HTML reports, so
  it cannot hide or reorder what is shown before confirmation. Markdown
  reports also escape links, images, HTML and code spans.

## [0.1.0] - 2026-10-03

### Added

- Discovery on Windows, macOS and Linux: OS identity and build, model,
  firmware, CPU, memory, disks, GPUs, battery, temperatures, network
  interfaces, language runtimes (Python, Node.js, Go, Ruby, PHP).
- Package-source adapters: macOS Software Update, Homebrew, Mac App Store
  (`mas`), Windows Update, winget, Chocolatey, APT, DNF, pacman, Flatpak,
  Snap, npm (global), rustup. All are queried in parallel, every command
  is time-bounded, and a timed-out tool is killed along with its helpers.
- Research: OSV.dev (Debian, Ubuntu, Rocky, Alma, npm), CISA Known
  Exploited Vulnerabilities, FIRST EPSS, endoflife.date (OS and runtime
  lifecycles), with a 12-hour on-disk cache and an offline mode.
- Ranked findings with a documented severity rubric, a 0–100 risk score
  and a plain-language rationale for each finding.
- Policy file (`patchscope.toml`): protected packages (Xcode and its
  Command Line Tools always, unless explicitly turned off),
  major OS upgrades off by default, security-only mode, minimum severity,
  action cap, disabled managers. Strict parsing.
- Planning and applying: exact commands shown before anything runs,
  confirmation, elevation via sudo / sudo -n / pkexec / the macOS
  administrator prompt, post-install verification, JSONL audit log, run
  lock, restart reporting (never restarts).
- `patchscope` CLI: `scan`, `discover`, `plan`, `apply`, `refresh`,
  `managers`, `policy`; text, JSON, Markdown and HTML output; saved scans
  (`--save` / `--from`); meaningful exit codes.
- Desktop app: overview, findings, update selection with confirmation,
  live activity, hardware, software and settings (including a policy
  editor); HTML/Markdown/JSON export.
- Tests: unit, pipeline, GUI (egui_kittest), live research, and
  end-to-end on Windows, macOS, Ubuntu, Debian, Fedora and Arch.
- CI: fmt, clippy, tests on three OSes, MSRV, cargo-deny, cargo-vet,
  CodeQL, OpenSSF Scorecard, dependency review, SBOMs, packaging smoke
  tests, attested releases from signed tags.

[Unreleased]: https://github.com/RobS96/patchscope/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/RobS96/patchscope/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/RobS96/patchscope/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/RobS96/patchscope/releases/tag/v0.1.0
