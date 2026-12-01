# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased

### Added

- `pocketid_oidc_client`: OIDC clients (callback and logout URLs, public or confidential, PKCE, reauthentication, launch URL, allowed user groups). Import by client ID never touches secrets. A secret Pocket ID auto-creates for a new confidential client is revoked immediately.
- `pocketid_oidc_client_secret`: one client secret with a write-only value (never in plans or state); rotation via `value_wo_version` with create-before-destroy.
- Minimal standard-library API client: X-API-Key auth, https only (http for loopback), redirects refused, bounded responses, the key never appears in errors.
- Reproducible release builds for Linux, macOS and Windows (amd64, arm64) with GPG-signed checksums. Checked against Pocket ID 2.19.3.
- Licensed under MPL-2.0.
