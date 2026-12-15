# License-aligned grant imports

Initial grants and same-key renewals may last at most 365 days from their
signed start time. The private authority must cap expiration at the earlier
of that limit and the current signed license expiration. For example, a machine
with 36 days of license time left can receive at most 36 days of grant coverage,
even if 90 days were requested. Public distribution verifies the signature
and grant interval. Only the private authority can check the signed license
before issuance and again at completion.

Renewal imports accept exact sequence N to N+1, preserving product, channel,
handle and installation key. Historical predecessors are signature-verified at
issuance time solely for provenance; the successor must be currently valid.
Both predecessor files must match current main exactly, or both successor files
must already match for an idempotent retry. Partial/conflicting pairs stop.

Deploy this importer before publishing the first annual or sequence-3 grant.
Use the existing import-grant-renewal workflow with the public-only bundle from
Decian-License-Control. No license, private key, approval receipt, or private
ledger belongs in this repository. This change does not issue a live grant.

## 365II client compatibility

The 365II grant channel remains `dev`. Roll out the importer first. Confirm
that the private authority and the installed signed client both support the
requested term before issuing a grant. Continue to use fresh enrollment
proof within seven days. A longer grant does not renew a license.

- For new enrollments on a client that caps sequence 1 at seven days, issue
  at most seven days and have the analyst enable updates under the original
  Windows account before any renewal. The original 0.8.14 bridge and its
  0.8.15 and 0.8.16 targets use this cap. A 90-day first grant requires a
  client qualified for longer initial grants.
- For an existing enrollment, keep the original handle and installation key.
  Use the same-key renewal workflow. Older clients that also limit renewals
  to seven days need a compatible signed bridge before a longer renewal.
  Never replace an existing grant with a new sequence-1 pair.
- Keep each offer and its handoff within seven days and within the active
  grant. Confirm the signed public pair, private completion and client grant
  verification separately. No import changes the installed version.

## 365II dispatch on the public import device

After the dispatch workflows are merged to `main`, use **Import signed initial update grant** for initial issuance or **Import signed same-key grant renewal** for renewal. Select `m365-incident-investigator`, supply the private authority's signed **public-only** grant bundle and the exact confirmation shown by that workflow. Each operation runs the existing importer and must read back the exact public pair before the authority records completion.

Use the existing one-job `decian-public-update-import` registration in **Decian-Software-Updates**. Confirm the intended protected-main dispatch is queued and the operator-controlled public lane can serve it. The Windows device is `DESKTOP-EPCJMH2` under `NT AUTHORITY\NETWORK SERVICE` with its qualified Python 3.13 and OpenSSL. A private LCC or 365II runner registration cannot serve this public job. While the registration exists, the operator must restrict it to the approved workflow or ensure it is the only eligible queued job. The runner label alone cannot select a particular run. Verify the assigned job and resulting public commit, then let the registration retire. Record the grant sequence and exact pair hashes. A queued run does not advance the grant.

Secure Access retains its existing default hosted import. Public pull-request verification stays on the read-only Linux test workflow.
