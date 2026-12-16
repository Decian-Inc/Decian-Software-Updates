# Signed grant import

This repository accepts a public-only transfer from Decian-License-Control.
`import-update-grant.yml` uses only this repository's built-in GITHUB_TOKEN.
It never receives a private signing key, license record, enrollment receipt or
private issuance ledger. Existing POC content is unchanged.

The reviewed production public pin is `config/update-signing-public-key.pem`.
SPKI DER SHA-256: `baa88c3eb5a53eef5cd0ea19782efbdfb8f0b736c7b1d7e08d9ddb85760934ee`.
Key ID: `rsa-sha256:baa88c3eb5a53eef5cd0ea19782efbdf`.

Manually dispatch the workflow on main with `bundle_base64` from a successful
private preparation checkpoint and confirmation `IMPORT INITIAL GRANT`.
The importer accepts a signed active sequence-1 grant for the selected product.
Secure Access allows `dev`, `beta` and `stable`. 365II allows only `dev`.
The grant must be currently valid, use opaque identifiers and the exact grant
and signature fields, and span at most 365 days. Check the [license term and
client compatibility](docs/LICENSE-ALIGNED-GRANTS.md) before issuance.
The importer performs a single non-forced Git commit for the pair followed
by exact-byte readback. Matching retries do not rewrite it.
Partial or conflicting publication fails closed.

The operator must then run the private LCC completion workflow. Public publication
does not independently establish current private license authority and is not
permission to install software. The private completion step rechecks that authority.
Branch protections and organization workflow permissions remain enforced.

Tests use disposable keys and no live credentials. Secure Access imports use
hosted Linux. 365II imports use the designated one-job public import device.
See [the dispatch guide](docs/LICENSE-ALIGNED-GRANTS.md#365ii-dispatch-on-the-public-import-device).
