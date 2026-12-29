# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog], and this project follows [Semantic
Versioning]. Prereleases use npm's `beta` distribution tag.

## [Unreleased]

## [1.0.1] - 2026-12-29

### Fixed

- Decode decimal and hexadecimal XML character references once using the supported
  fast-xml-parser 5.12.2 decoder API. Reject undeclared named entities and null references
  with the existing `MALFORMED_PLIST` error.

### Security

- Update the documentation, linting and test dependency trees to remove vulnerable
  cross-spawn, minimatch, semver, postcss-selector-parser, css-what and domutils versions.
- Refresh the pinned GitHub Actions for Node.js, Pages and CodeQL.

## [1.0.0] - 2026-11-23

### Changed

- Publish the first stable Profile Service API with semantic-versioning guarantees.
- Update documentation, installation examples and supported-scope descriptions for 1.0.0.
- Refresh runtime and development dependencies and pinned security tooling.

### Security

- Remove vulnerable minimatch from the TypeDoc dependency tree using the compatible 6.2.3
  release and brace-expansion 2.1.8. TypeDoc still requires the `matchOne` API removed in
  minimatch 11; this scoped override avoids GHSA-g3hv-75wg-m249 without breaking API generation.
- Refresh the consumer smoke-test lockfile from the current package artifact, including
  fast-xml-parser 5.12.1 to resolve GHSA-474x-hrwr-fgx4.

## [0.1.0-beta.13] - 2026-10-29

### Fixed

- Restore PKCS#12 SHA-1/RC2-40 and SHA-1/RC2-128 input compatibility for certificate safe
  contents and private-key bags, including the certificate encryption used by macOS LibreSSL
  exports. Keep MAC verification, resource limits, sanitized failures, and RSA/SHA-256 signing.

### Security

- Update development-only transitive Zod and Undici packages to patched releases without
  changing direct dependency pins or runtime dependencies.

## [0.1.0-beta.12] - 2026-10-22

### Changed

- Updated pinned GitHub Actions used by security analysis and OpenSSF Scorecard workflows.

### Fixed

- Accept password-encrypted PKCS#12 certificate safe contents and private-key bags produced with
  SHA-1/3DES PBE or PBES2 using PBKDF2 and AES-CBC, while preserving fail-closed parsing.

### Security

- Bound PKCS#12 MAC and encryption KDF iteration counts before key derivation, and reject unknown
  KDF, PRF, cipher, salt-source, IV, and key-length parameters with sanitized errors.
- Updated the development-only Vitest and Markdown-it toolchain to patched releases, resolving
  audit advisories without changing runtime dependencies.

## [0.1.0-beta.11] - 2026-10-17

### Security

- Overrode the development-only `postcss-selector-parser` dependency with patched version 7.1.6,
  resolving GHSA-rj75-hqrm-r3gf in the documentation toolchain. Runtime dependencies and the
  public API are unchanged from `0.1.0-beta.10`.

## [0.1.0-beta.10] - 2026-10-17

### Changed

- Refreshed the verified documentation and development toolchain. The public API, runtime
  dependencies, and supported Profile Service feature set are unchanged from `0.1.0-beta.9`.
- Updated pinned GitHub Actions used by CI, security analysis, release publishing, Pages, and
  OpenSSF Scorecard workflows.

## [0.1.0-beta.9] - 2026-10-08

### Changed

- Updated `fast-xml-parser` to 5.11.2 and refreshed the verified documentation and development
  toolchain. The public API and supported Profile Service feature set are unchanged from
  `0.1.0-beta.8`.

### Security

- Updated vulnerable transitive documentation dependencies, including `http-cache-semantics`,
  `sharp`, `smol-toml`, and `source-map-js`, to patched releases.

## [0.1.0-beta.8] - 2026-10-03

### Changed

- Replaced the vulnerable `node-forge` runtime path with Node.js crypto and PKI.js while
  preserving the documented PKCS#12/RSA/SHA-256 signing scope.
- Added bounded ASN.1 preflight checks before every PKCS#12 parsing layer and expanded hostile
  PKCS#12 compatibility coverage.

### Security

- Updated the pinned `brace-expansion`, `fast-uri`, and `markdown-it` dependency versions and
  removed `node-forge` from the runtime and lockfiles.

## [0.1.0-beta.7] - 2026-09-28

### Changed

- Updated the verified runtime, documentation, test, and GitHub Actions dependencies. The public
  API and supported Profile Service feature set are unchanged from `0.1.0-beta.6`.

### Security

- Refreshed the temporary packed-consumer lockfile from the exact release tarball and the
  repository's locked runtime dependency tree before its offline `npm ci` smoke test.
- Published the portable provenance bundle with the release assets and documented the OpenSSF
  Best Practices self-attestation.

## [0.1.0-beta.6] - 2026-09-23

### Security

- Updated the transitive documentation dependency `devalue` to 5.9.4, resolving
  GHSA-9rgm-9g3h-6x36. Runtime dependencies and the public API are unchanged.
- Pinned the clean-consumer smoke-test dependency tree with a dedicated lockfile and `npm ci`
  in both CI and the release workflow.

## [0.1.0-beta.5] - 2026-09-21

### Changed

- Refreshed the verified documentation and test toolchain with Starlight 0.42.1, Astro 7.3.3,
  `fast-check` 4.10.1, and Prettier 3.9.8. The runtime API and runtime dependencies are unchanged
  from `0.1.0-beta.4`.

### Security

- Updated the pinned Codecov Action to 7.1.1 and the pinned CodeQL Action to 4.38.1.

## [0.1.0-beta.4] - 2026-09-14

### Changed

- Refreshed the verified documentation toolchain with Astro 7.3.2,
  `typedoc-plugin-frontmatter` 1.3.2, and `typescript-eslint` 8.70.0. The runtime API and runtime
  dependencies are unchanged from `0.1.0-beta.3`.

### Security

- Updated the pinned CodeQL Action to 4.38.0 and its default CodeQL bundle to 2.27.0.
- Adopted Astro 7.3.2's stricter escaping for dynamic MDX `<script>` and `<style>` content.

## [0.1.0-beta.3] - 2026-09-13

### Changed

- Updated the runtime XML parser to `fast-xml-parser` 5.11.1 and refreshed the verified
  documentation toolchain.
- Improved the documentation layout and standardized live npm, CI, security, coverage,
  deployment, OpenSSF, and license badges.

### Security

- Added a second human CODEOWNER and conventional commit and pull-request title enforcement.
- Added keyless Sigstore signatures and verification bundles for every GitHub Release asset, in
  addition to the existing checksum, CycloneDX SBOM, GitHub artifact attestation, and npm
  provenance.

## [0.1.0-beta.2] - 2026-08-24

### Fixed

- Accept valid RSA/SHA-1 CMS responses produced by Apple Profile Service clients
  while continuing to verify every signature and configured trust chain (#12).

## [0.1.0-beta.1] - 2026-08-22

### Added

- Initial TypeScript API for generating signed and unsigned Apple Profile
  Service profiles.
- PKCS#12 RSA/SHA-256 signing with caller-provided certificate chains.
- CMS response parsing, signature verification, optional trust validation, and
  lossless plist data.
- Result-based errors, warnings, configurable resource limits, and throwing
  convenience APIs.
- UDID Tools-branded documentation site, examples, tests, community health
  files, author metadata, and hardened CI and release automation.

[keep a changelog]: https://keepachangelog.com/en/1.1.0/
[semantic versioning]: https://semver.org/spec/v2.0.0.html
[unreleased]: https://github.com/udid-tools/core/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/udid-tools/core/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/udid-tools/core/compare/v0.1.0-beta.13...v1.0.0
[0.1.0-beta.13]: https://github.com/udid-tools/core/compare/v0.1.0-beta.12...v0.1.0-beta.13
[0.1.0-beta.12]: https://github.com/udid-tools/core/compare/v0.1.0-beta.11...v0.1.0-beta.12
[0.1.0-beta.11]: https://github.com/udid-tools/core/compare/v0.1.0-beta.10...v0.1.0-beta.11
[0.1.0-beta.10]: https://github.com/udid-tools/core/compare/v0.1.0-beta.9...v0.1.0-beta.10
[0.1.0-beta.9]: https://github.com/udid-tools/core/compare/v0.1.0-beta.8...v0.1.0-beta.9
[0.1.0-beta.8]: https://github.com/udid-tools/core/compare/v0.1.0-beta.7...v0.1.0-beta.8
[0.1.0-beta.7]: https://github.com/udid-tools/core/compare/v0.1.0-beta.6...v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/udid-tools/core/compare/v0.1.0-beta.5...v0.1.0-beta.6
[0.1.0-beta.5]: https://github.com/udid-tools/core/compare/v0.1.0-beta.4...v0.1.0-beta.5
[0.1.0-beta.4]: https://github.com/udid-tools/core/compare/v0.1.0-beta.3...v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/udid-tools/core/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/udid-tools/core/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/udid-tools/core/releases/tag/v0.1.0-beta.1
