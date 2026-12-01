# eShok License Client SDK

Reusable Dart client for the eShok App Manager license authority.

This package is intentionally independent of Flutter and of any individual eShok
application. It can be consumed by Flutter, Dart desktop, or other Dart clients.
The host application supplies a secure implementation of
`LicenseKeyValueStore`; the SDK never stores activation secrets in plain files.

## Scope

- Generate a random UUID v4 installation ID without reading hardware identifiers.
- Activate with the App Manager activation code.
- Verify the signed license document and signed offline validation receipt using
  Ed25519 and canonical JSON.
- Require a product-pinned public key. A key sent by the server is only accepted
  when it exactly matches the key embedded in the product.
- Validate online and evaluate cached authorization offline.
- Enforce product identity, installation binding, required permissions, license
  dates, offline grace deadline, revocation/suspension state, and clock rollback.
- Keep activation token and signed artifacts in the host-provided secure store.
  The activation code is never persisted.

## Run checks

From this directory:

```sh
dart pub get
dart format --output=none --set-exit-if-changed lib test
dart analyze
dart test
```

## Protocol

Default local authority: `http://127.0.0.1:8787`.

The client calls:

- `POST /api/v1/licenses/{license_id}/activate`
- `POST /api/v1/licenses/{license_id}/validate`

Activation sends `activation_code`, `installation_id`, and optional
`device_label`. Validation sends the stored `activation_token`.

The response contains a signed license document and a signed validation receipt.
Both signatures must pass before the SDK accepts authorization. The SDK also
requires the server's public key to match the key pinned in the product.

## Transport security

`IoLicenseTransport` allows HTTP only for loopback development/testing. Remote
hosts must use HTTPS with normal platform certificate validation. Redirects are
rejected. App Manager currently binds only to loopback, so a phone cannot reach
the PC service yet. Do not change the bind host or open the firewall to work
around this. LAN/phone access belongs to a later phase with HTTPS and hardened
network access.

## Host storage

The SDK defines `LicenseKeyValueStore`. Production hosts must implement it with
OS-backed secure storage (Android Keystore, Apple Keychain, or a protected
desktop credential store). Do not implement it using plaintext preferences,
SQLite, ordinary JSON files, or logs.

## Current phase boundary

This is the client SDK and its protocol test suite, not the eShokFix integration.
No mobile UI or Android-PC connection is included here. eShokFix integration
starts only after the SDK passes the App Manager protocol tests.
