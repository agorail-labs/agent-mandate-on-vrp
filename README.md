# Linking an agent payment mandate to a VRP consent: an illustrative case study

This worked example explores whether bank-defined supplementary
data in UK Open Banking Variable Recurring Payments resources
could carry cryptographic commitments to externally evaluated
agent payment mandates. It uses the Agent Payments Protocol SDK
and published UK Open Banking schemas, with simulated parties
and an explicitly assumed bank-specific extension. It examines
retrospective evidence correspondence. It does not define an
interoperability profile, propose changes to either standard,
establish regulatory compliance, or demonstrate support by any
deployed bank.

Version 0.3.2, 9 December 2026. Arjun Garg.

**What the overall result means.** The checker shows that the
presented artifacts correspond to one another. It does not show
that the agent held or presented a valid mandate when the
payment was made. The fixtures' credential presentations are
generated when the program runs and are later than the payments
they are attached to. Credentials are verified as of the time
the checker runs.

**First-use assumption.** The example evaluates a single payment
as the mandate's first use. For the mandate's cumulative budget,
single-payment feasibility is evaluated assuming no prior spend;
actual cumulative compliance is not established without the
complete payment history — a checker seeing one payment cannot
evaluate it, and no case here turns on it.

## What is checked, and what is not

A checker outside the payment — holding the customer's open
mandate, the mandate chain presented for a payment, the bank's
signed consent and payment responses, the bank's public key and
the customer's public key — derives six propositions, each
reported as **established**, **contradicted** or **not
established**. A proposition is established or contradicted only
on authenticated evidence: if a record it depends on has no
valid signature, is ambiguous, is not valid against the schema,
or a credential it depends on does not verify, the proposition
is not established.

- **(a) Credential authenticity:** the mandate and the chain
  verify with the AP2 SDK, and the chain's open mandate is the
  mandate supplied (by the identity rule below). A verified
  chain that belongs to a different issued mandate is
  contradicted; a mandate or chain that cannot be verified —
  including one that has expired when the checker runs — is not
  established.
- **(b) Consent commitment:** the bank's signature on the consent
  verifies, and the consent commits to this open mandate.
- **(c) Payment commitment:** the bank's signatures on both
  the payment and the consent verify — the payment names the
  consent by an identifier read from the consent record, so
  neither record is read unauthenticated — the chain has
  verified, the payment names that consent, and it commits to
  this chain presentation. If either record's signature does
  not verify, (c) is not established, with a reason naming
  the record that failed.
- **(d) Payment correspondence:** the bank-recorded amount and
  currency equal the closed mandate's; the bank's payment
  creation time, taken as the reference event, falls inside the
  mandate's date constraint; the closed mandate is within the
  open mandate's amount range; and the SDK's own verification
  of the chain reports no violation — every violation it
  reports contradicts (d), including a payee that is not in the
  open mandate's allowed list. (The SDK is run under the
  first-use assumption above: a zero usage context is supplied,
  without which it reports a missing-context violation for every
  chain.) The example is in GBP only: mandate and bank record in
  different currencies is contradicted; both in the same
  currency that is not GBP is not established, "outside the
  example's scope"; a zero amount is not established. If the
  chain's disclosed payload shows an element of the
  allowed-payee list present only as a digest reference, the
  payee constraint is not disclosed and (d) is not established
  (see docs/SOURCES.md for how this is detectable). Two things
  are kept apart here: whether the closed mandate's payee is one
  the open mandate allows is checked by the SDK within the
  credentials, and is part of (d); whether that merchant is the
  bank account that was paid is **not established** — see "What
  is not checked" — and stays outside the finding.
- **(e) Selected payment and consent consistency checks:**
  evaluated only from the two bank records — the payment's
  debtor and creditor accounts equal the consent's, where the
  consent names them (if the consent names no creditor account,
  which the standard permits for non-sweeping consents, the
  checker reports "creditor not named in the consent" and does
  not contradict (e) on that ground); every field of the
  consent's Initiation and Risk sections must appear with the
  same value in the payment's — any difference, or a field the
  consent carries and the payment omits, contradicts (e); the
  payment may carry more; the instruction's creditor account
  must also equal the creditor account in the payment's own
  Initiation, where present; the instructed amount does not
  exceed the consent's MaximumIndividualAmount, in the same
  currency; the payment's creation time is not earlier than the
  consent's, and falls within the consent's validity dates
  where present; and a single payment must not exceed the
  amount of any periodic limit in the consent in the same
  currency (a consent carrying periodic limits but none in the
  payment's currency contradicts (e) on that ground too). For
  periodic limits, as for the budget, single-payment
  feasibility is evaluated assuming no prior spend; actual
  cumulative compliance is not established without the complete
  payment history. What (e) does not check: the consent type,
  the interaction type and the authentication method. Which
  fields of the two records the result is sensitive to — and
  which it is not, and why — is enumerated field by field in
  `docs/FIELD-SENSITIVITY.md` and tested by the run.
- **(f) The consent was authorised when the payment was made:**
  from the authenticated consent record and the time its
  signature was made. The payment's creation time is read
  from the payment record, so the bank's signature on the
  payment must verify too: both records must be
  authenticated before (f) can be established or
  contradicted, and if either record's signature does not
  verify, (f) is not established, with a reason naming the
  record that failed. If the consent response was signed
  earlier than the payment's creation time, (f) is not
  established, "the consent record predates the payment". If
  the consent's StatusUpdateDateTime is earlier than its
  CreationDateTime, (f) is not established, "inconsistent
  record". If StatusUpdateDateTime is later than the payment's
  creation time, (f) is not established, "the consent's status
  changed after the payment was made". Otherwise the status
  now is the status then: authorised is established; any other
  status is contradicted, naming the status. By convention, a
  status update at the same instant as the payment is treated
  as in effect. This follows uk-standing-consent-evidence
  (pair B): a consent record shows its present state and when
  that state was last updated, not its state at the time of an
  earlier payment — the signing time is what lets the checker
  tell a current record from an old snapshot.

The overall result is **contradicted** if any proposition is
contradicted; otherwise **correspondence established** if all
six are established; otherwise **not established**.
Proposition (e) compares the bank's own two records with each
other: a contradiction of (e) shows the bank recorded a payment
outside the consent, which is a matter between the bank's
records, and not evidence about the agent's mandate.

The checker applies its gates in a fixed order. Inputs of the
wrong type (a token that is not a string, a body that is not
bytes) give "not established" and never raise. If an
unexpected exception occurs anywhere inside the checker,
every proposition is reported not established with the reason
"checker-error" and the exception's type; a meta-test in the
run asserts that this reason appears in no case. A signed body
that begins with a byte-order mark gives "not established:
record not in the expected encoding". The authenticated bytes
are parsed with a parser that refuses an object containing
the same key twice, at any depth: such a body is ambiguous
and the propositions that depend on it are not established.
After the signatures are verified and before any field is
read, both bodies are validated against the published schema,
with date-time format checking: an invalid record likewise
leaves the dependent propositions not established. A payment
the bank recorded as rejected (status `RJCT`, one of the
twelve statuses a payment resource may carry) contradicts
(d): the bank recorded the instruction as rejected.

**What is not checked.** That the bank or the agent honoured the
mandate. The link shows the bank received a digest, not that the
bank or the agent honoured the mandate: the bank never sees the
mandate and checks only its own control parameters. **Payee
correspondence is not established: no authenticated mapping.**
The SDK identifies a merchant; the bank record identifies an
account; nothing in this example authenticates a mapping between
them. (Whether a payment reached the account an approval named
is a different question — see the destination-binding-verifier
package.) The relationship between the mandate issuer and the
bank-account holder is assumed in the simulated case, not
established by the checker. Checkout binding, transaction
uniqueness, nonce freshness and reuse of a presentation are
not evaluated. Nothing here shows what the customer saw: the
provider submits the digest at consent creation, and the example
does not show that the customer saw or approved the mandate at
the bank. The customer's dashboards do not show the element. An
outside party needs the mandate itself and the bank's public
key; a digest alone establishes nothing.

Placing an opaque commitment under control parameters, which the
bank must enforce, is this example's assumption and is not
established by the standard: the standard leaves the structure of
SupplementaryData to each bank, requires a bank to reject what
it cannot process, and does not say the element is returned
unchanged. This example assumes a bank whose documented structure
returns it unchanged.

## The construction

- **Mandate identity, one rule used everywhere:** the SHA-256 of
  the issuer-signed JWT component of the mandate token — the
  part that is identical across every valid presentation of one
  issued mandate (a presentation may withhold disclosures; the
  issuer-signed component does not change). The consent commits
  to that digest. The chain's open mandate is the same mandate
  only if that digest matches; payloads are not compared. The
  payment commits to the exact chain presentation token, digest
  over its full bytes: that identifies a presentation, not a
  credential — the same mandate can be presented again with
  different bytes.
- **The link.** In the consent:
  `Data.ControlParameters.SupplementaryData =
  {"AgentMandate": {"Format": "ap2/sd-jwt",
  "DigestAlgorithm": "sha-256", "Digest": "..."}}`; in the
  payment: `Data.Instruction.SupplementaryData =
  {"AgentPaymentMandate": {...same shape...}}`. These names are
  this example's own. The link element is validated against an
  explicit schema (object and field types, the supported format,
  the digest algorithm, exactly 64 hexadecimal characters,
  required fields, no unexpected ones); malformed input is
  rejected without an exception, by the bank and by the checker.
- **Mandates.** Produced and verified with the AP2 SDK (vendored
  at commit e1ea56db72a6385bce3e5c1112b3a56ce60acb43). The open
  mandate uses the SDK's own constraint types for payee and
  amount, plus its execution-date and budget constraints. One SDK
  constraint type, `payment.agent_recurrence`, is not used: the
  SDK cannot issue a mandate carrying it (the serialisation
  fails), a defect still present on the SDK's current main and
  reported upstream as AP2 issue #354. The closed mandate's
  `transaction_id` is a synthetic fixture value: the field is
  defined as a hash of a checkout artifact (`checkout_jwt`) that
  the SDK consumes but does not issue, so no value derivable in
  this example follows that definition, and none is claimed to.
- **Consent and payment records.** Valid against the UK
  publisher's OpenAPI schema for variable recurring payments at
  release v4.0.1, pinned by commit and SHA-256 in docs/SOURCES.md
  and bundled under `spec/` with the publisher's licence text.
  Every record is validated, with date-time format checking. The
  consent is created in its initial status (`AWAU`) and then
  authorised (`AUTH`); the checker uses the authorised resource.
  The payment is recorded with status `RCVD` at creation, one of
  the statuses the standard allows a successfully created
  payment to have. Throughout, the record is described as a
  bank-recorded payment instruction, not a settled payment.
- **The bank's signatures** are simulated detached PS256
  signatures illustrating body integrity, not a complete
  implementation of the UK Open Banking message-signing profile.
  Verification validates the protected header explicitly,
  before any use of its members and before the signature is
  checked. The header must be a JSON object in which:

  - `alg` is the string "PS256";
  - `kid` is the string for the known key;
  - `b64` is the boolean false;
  - `crit` is a JSON array of exactly two strings, "b64" and
    the profile's signing-time claim
    (`http://openbanking.org.uk/iat`), each once;
  - the signing-time claim is an integer that is not a
    boolean, not negative, and not later than
    9999-12-31T23:59:59Z;
  - `typ`, if present, is the string "JOSE";
  - and no other member is present.

  Anything else is header-rejected. The signing-time claim
  is implemented in simulated form, and the profile's other
  claims are not: `iss` and `tan`, the Trust Anchor key
  lookup and the issuer checks that go with them. The
  protected header is decoded strictly and parsed with the
  same duplicate-key refusal as the bodies.
- **Time.** All date-times in the records are read by one
  parser accepting any valid RFC 3339 form, normalised to UTC;
  the mandate's date-only execution window is evaluated in UTC.
  The SDK's chain verification takes its clock from the
  verifier's wall clock unless a reference time is supplied, so
  the fixtures' mandate presentation times are generated at run
  time (each chain's key-binding hop is stamped when the program
  runs). The bank records in the fixtures carry fixed study
  times; proposition (d) evaluates the mandate's date constraint
  against the bank-recorded creation time, taken as the
  reference event. (The SDK's own execution-date evaluator
  instead compares a date the closed mandate itself carries, and
  returns no violation when it carries none.)

## Cases

Forty-seven cases, each asserted; the run exits non-zero on
any mismatch. Cases 1–8 are the original set, corrected to this
checker; 9–17 were added at review; 18–23 in 0.2.1; 24–27 in
0.2.2; 28–33 in 0.2.3; 34–36 in 0.2.4; 37–41 in 0.2.5; 42–47 in
0.3.0. The main command also runs an adversarial suite
(`tests/adversarial.py`, 272 further assertions) covering the
same ground from independently built fixtures, including amount
spellings ("40", "40.0", "40.000" correspondence established;
"40.001" contradicted), a chain made by a key the mandate does
not name (not established, since 0.3.0), an old authorised
consent snapshot, the payee withheld from the chain, a
different bank public key, and headers claiming `alg: none`,
carrying an extra critical parameter, or carrying a duplicate
key. The 0.3.1 additions assert the authentication guards
(docs/DEPENDENCIES.md): for every proposition, each record it
depends on with its signature removed, or its body altered in
a field the proposition reads with the old signature kept,
leaves that proposition not established. The 0.3.2 additions
substitute each member of the genuine signature header, for
both records, with null, true, false, 0, 1, -1, 1.5, 10**30,
"", "x", [], [1], [null, "b64"] and {} — plus, for `crit`, an
object with the two expected names as keys — 170 substitutions
in all, the one substituted value that is in fact valid
(`b64` false, the genuine value) excepted; and malformed
headers and signature strings (a header that is an array, a
string, a number or null, not JSON, or not valid base64url; a
signature with no separator or two, or of the wrong type).
Each must leave the record's propositions not established,
without an exception.

| case | construction | expected |
|---|---|---|
| 1 | everything linked and valid | correspondence established |
| 2 | no link: two histories, same records, narrow vs broad mandate | records byte-identical; not distinguished |
| 3 | a different mandate presented afterwards | contradicted |
| 4 | consent body altered after signing | not established |
| 5 | body kept, signature not kept | not established |
| 6 | a bank that has not defined the structure | consent request rejected |
| 7 | payment whose chain is built on a different open mandate | contradicted |
| 8 | the closed mandate itself exceeds the open mandate | contradicted |
| 9 | closed mandate valid; the bank records a different amount | contradicted |
| 10 | mandate in GBP; the bank records the payment in EUR | contradicted |
| 11 | consent signature invalid, payment signature valid | not established ((d) established) |
| 12 | valid chain; the consent carries no commitment | not established |
| 13 | the same issued mandate in a different valid presentation (merchant disclosure withheld) | same mandate; correspondence established |
| 14 | a newly issued mandate with identical terms | a different mandate; contradicted |
| 15 | payment recorded outside the mandate's date window | contradicted |
| 16 | link element malformed (wrong type, short digest, null, extra field) | rejected without an exception |
| 17 | signature header declares another algorithm, or an unknown critical parameter | rejected; not established |
| 18 | the bank recorded the payment instruction as rejected | contradicted |
| 19 | a payment status not in the standard's list | not established |
| 20 | a signed payment body carrying the amount key twice | not established: ambiguous record |
| 21 | a signed payment with the amount written "4e1" | not established: record not valid against the published schema |
| 22 | both mandate tokens absent; a body that is not bytes | not established, no exception |
| 23 | a cancelled consent whose status time is after the payment, otherwise fully linked | not established: the consent's status changed after the payment was made |
| 24 | the payment's creditor account differs from the consent's | contradicted ((e) contradicted) |
| 25 | a payment of 150.00 under a consent capped at 100.00, the mandate allowing it | contradicted ((e) contradicted, (d) established) |
| 26 | a payment created before the consent's creation time | contradicted ((e) contradicted) |
| 27 | a consent that names no creditor account, with a payment that does | correspondence established ((e) established, with the note) |
| 28 | a closed mandate naming a payee the open mandate does not allow | contradicted ((d) contradicted, on the SDK's own violation) |
| 29 | the payment's Initiation names a different creditor account | contradicted ((e) contradicted) |
| 30 | the payment's Initiation names a different debtor account | contradicted ((e) contradicted) |
| 31 | the payment's Initiation names the same account under a different scheme name | contradicted ((e) contradicted) |
| 32 | the payment's Initiation omits an account the consent names | contradicted ((e) contradicted) |
| 33 | a signed consent body beginning with a byte-order mark | not established: record not in the expected encoding |
| 34 | the consent's status updated after the payment was made | not established: the consent's status changed after the payment was made ((f) not established) |
| 35 | the payment's Risk section differs from the consent's | contradicted ((e) contradicted) |
| 36 | a payment of 40.00 under a monthly periodic limit of 30.00 | contradicted ((e) contradicted, (d) established) |
| 37 | a consent cancelled, its status updated before the payment | contradicted: the consent was not authorised when the payment was made (CANC) |
| 38 | a consent cancelled, its status updated after the payment | not established: the consent's status changed after the payment was made |
| 39 | a consent expired, its status updated before the payment | contradicted: the consent was not authorised when the payment was made (EXPD) |
| 40 | a consent authorised, its status updated at the same instant as the payment | correspondence established |
| 41 | a payment created after the consent was created and before it was authorised | not established: the consent's status changed after the payment was made |
| 42 | the payee disclosure withheld from the chain itself | not established: the payee constraint is not disclosed |
| 43 | a payment creation time with fractional seconds | correspondence established |
| 44 | the same creation instant written with a UTC offset | correspondence established |
| 45 | mandate and bank record both in EUR, under a consent with EUR limits | not established: outside the example's scope |
| 46 | a payment of 0.00 under a mandate for 0.00 | not established: amounts must be greater than zero |
| 47 | a consent signature whose protected header carries the same key twice | not established: the header is rejected |

The two-history construction in case 2 follows the method of Zhao
et al., arXiv:2610.07459: two histories that agree on the records
and differ on the fact under examination show that the records do
not decide that fact.

## Running

```
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python src/simulate.py
```

Each run clears `build/` first, then writes each case's records
beside the simulated public keys needed to verify them. No
private key is written; the run asserts that. The vendored SDK
appends to `vendor/.logs/mandate_operations.log` while it runs
and imports leave compiled files; each run ends by deleting
both and asserting neither remains in the package (a
`.gitignore` covers both). The committed `build-output.txt` is
the output of a verified run.

## Layout

- `src/simulate.py` — the whole example: mandates, the simulated
  bank, the checker, the forty-seven cases, the tests.
- `docs/FIELD-SENSITIVITY.md` — every leaf field of the case-1
  consent and payment bodies: whether changing it alone changes
  the overall result, and why; the run tests every row.
- `docs/DEPENDENCIES.md` — for each proposition, which of the
  four inputs it reads, and which reads are gated on that
  input's authentication (derived from the checker code).
- `tests/adversarial.py` — the adversarial suite, run by the
  main command.
- `spec/` — the publisher's VRP OpenAPI file at the pinned
  release, and the publisher's licence text (`LICENCE`).
- `vendor/ap2-sdk/` — the AP2 SDK, vendored (source unmodified;
  compiled files and logs removed), with its `VENDOR.md`,
  `LICENSE` and `NOTICE`.
- `docs/SOURCES.md` — the review readings R1–R5 and one row for
  every statement about the standard or the SDK, with document,
  version, section, address and the quoted sentence.
- `EXPECTED-OUTCOMES.md` — the cases and findings, written first.
- `CHANGELOG.md` — what each release changed, and what 0.3.0
  did wrong.
- `THIRD-PARTY-NOTICES.md` — licences of the bundled material.

## Licence

Original code: Apache-2.0 (LICENSE). Bundled material keeps its
own licences; see THIRD-PARTY-NOTICES.md.
