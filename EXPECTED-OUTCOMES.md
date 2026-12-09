# Expected outcomes — written before the code (version 0.2.0)

Package: agent-mandate-on-vrp, version 0.2.0. This file replaces
the 0.1.0 expected-outcomes file in full. It is written after the
review readings R1–R5 (recorded in docs/SOURCES.md) and before the
0.2.0 program. A 0.2.1 addendum is appended at the end; every
0.2.0 case keeps its result.

## What the readings settled (summary; quotations in the report)

- R1. An AP2 mandate token is an issuer-signed JWT, a set of
  disclosures, and — in a chain — key-binding hops joined by `~~`,
  each hop signed with the key the previous token's `cnf` names
  and carrying `sd_hash` (of the preceding token as presented) or
  `issuer_jwt_hash`. The part identical across every valid
  presentation of one issued mandate is the issuer-signed JWT:
  measured byte-identical in the issued token, in a presentation
  with a disclosure withheld, and as the first hop of a chain.
  The SDK's verifier accepts a presentation with a disclosure
  withheld (the withheld payee resolves to an empty list).
- R2. `PaymentMandate.transaction_id` is defined as a hash of a
  `checkout_jwt`. The SDK consumes a `checkout_jwt` supplied by
  the caller; it does not issue one. So this example's
  transaction_id is a synthetic fixture value, labelled as such,
  and `PaymentMandateChain.verify`'s `expected_transaction_id`
  check (a plain string comparison) is not used.
- R3. Chain verification takes its clock from the verifier's wall
  clock unless a reference time is supplied
  (`current_time`, default `int(time.time())`). The fixtures'
  chain presentations are therefore generated at run time. The
  SDK's execution-date evaluator compares the *closed mandate's*
  `execution_date` string and returns no violations when the
  closed mandate carries no date; this example instead evaluates
  the mandate's date constraint against the bank's payment
  creation time, as the reference event (proposition d).
- R4. A VRP consent is created with status `AWAU` ("The consent
  resource is awaiting PSU authorisation"); on authorisation the
  status becomes `AUTH`. A successfully created payment must have
  one of `RCVD`, `PDNG`, `ACTC`, `RJCT`; this example's bank
  records `RCVD` at creation. The message-signing profile's JOSE
  header must contain `alg` (PS256), `kid`, and the private
  claims `http://openbanking.org.uk/iat`, `.../iss`, `.../tan`,
  with `crit` listing exactly those three.
- R5. On the SDK's current main, issuing a mandate with
  `payment.agent_recurrence` still fails (the serialisation line
  is unchanged); the failure is reported upstream as AP2 issue
  #354 (open). The vendored SDK is at commit
  e1ea56db72a6385bce3e5c1112b3a56ce60acb43.

## Fixed inputs

- Study times (UTC): consent created 2026-12-07T09:00:00Z;
  authorised 2026-12-07T09:05:00Z; the payment instruction
  recorded 2026-12-07T10:05:00Z (except case 15).
- The customer's open mandate (AP2 SDK, `mandate.payment.open.1`):
  allowed payees: the merchant only; amount range GBP maximum
  5000 minor units (£50.00); budget 120.00 GBP (not evaluated —
  see below); execution-date window 2026-12-01 to 2026-12-31.
  `cnf` binds the agent's key.
- The closed mandate (`mandate.payment.1`) for the standard
  payment: payee the merchant, £40.00 GBP. Its `transaction_id`
  is a synthetic fixture value (R2).
- The bank's control parameters are wider than the mandate:
  MaximumIndividualAmount £100.00; PeriodicLimits £300.00 per
  Calendar month; consent validity 2026-12-01 to 2027-11-30.
- The link (this example's own names and structure):
  consent `Data.ControlParameters.SupplementaryData` =
  `{"AgentMandate": {"Format": "ap2/sd-jwt",
  "DigestAlgorithm": "sha-256", "Digest": <identity digest>}}`;
  payment `Data.Instruction.SupplementaryData` =
  `{"AgentPaymentMandate": {same shape}}` with the digest of the
  exact chain presentation token.
- **Mandate identity (one rule everywhere):** the SHA-256, hex,
  of the issuer-signed JWT component of a mandate token — the
  part R1 found identical across presentations. The consent
  commits to that digest. A chain's open mandate is the same
  mandate only if that digest matches. Payloads are not compared.
  The payment's digest is of the exact chain presentation: it
  identifies a presentation, not a credential.
- The bank's signatures: simulated detached PS256 signatures
  (RFC 7797 unencoded payload, `b64` marked critical), made with
  a simulated RSA key. Verification validates the protected
  header: `alg` is PS256, `kid` is the known key identifier,
  `b64` is present and false and is the only critical parameter.
- The cumulative budget is **not evaluated**: a single checker
  call sees one payment, and the budget needs the complete
  payment history under the consent. The example evaluates a
  single payment as the mandate's first use.
- Payee correspondence is reported separately, always: **not
  established: no authenticated mapping** (the SDK identifies a
  merchant; the bank record identifies an account; nothing in
  this example authenticates a mapping between them).

## The checker

One entry point. It takes only: the open mandate token; the
mandate chain token; the consent response as raw bytes, with its
signature; the payment response as raw bytes, with its
signature; the bank's public key; the customer's public key. It
accepts no parsed object. It verifies each signature, then
parses and evaluates those exact bytes. It reports four
propositions:

- **(a) Credential authenticity:** the open mandate verifies
  with the SDK under the customer's key; the chain verifies
  with the SDK; the chain's open hop has the same identity
  digest as the open mandate supplied.
- **(b) Consent commitment:** the bank's signature on the
  consent verifies (header valid); the consent is the authorised
  resource (status `AUTH`); its link element is well-formed
  under the link schema; its digest equals the open mandate's
  identity digest.
- **(c) Payment commitment:** the bank's signature on the
  payment verifies (header valid); the payment names the
  consent (`Data.ConsentId`); its link element is well-formed;
  its digest equals the SHA-256 of the exact chain presentation
  token supplied.
- **(d) Payment correspondence:** the bank-recorded amount, in
  exact decimal arithmetic converted to minor units, and the
  currency equal the closed mandate's; the bank's payment
  creation time, taken as the reference event, falls inside the
  open mandate's execution-date window; the closed mandate's
  amount is within the open mandate's amount range.

Overall: **bound** only if all four hold. If any signature is
absent, invalid or header-rejected, the overall result is **no
finding**, never bound. If a commitment is absent (no link
element), the overall result is **no finding**. Otherwise a
failed proposition gives **contradicted**. The link schema:
the element is an object with exactly one key (the link name);
its value is an object with exactly `Format`,
`DigestAlgorithm`, `Digest`; Format is `ap2/sd-jwt`;
DigestAlgorithm is `sha-256`; Digest is a string of exactly 64
lowercase hexadecimal characters. Malformed input is rejected
without an exception, by the bank and by the checker alike.

## The bank model

- Consent lifecycle: created with status `AWAU`; then authorised
  — a new signed record with status `AUTH`. The checker is given
  the authorised record. The provider submits the digest at
  creation; the example does not show that the customer saw or
  approved the mandate at the bank.
- Payment: created only under an `AUTH` consent; the bank checks
  the control-parameter amounts and records the instruction with
  status `RCVD` at creation. Throughout, the record is a
  bank-recorded payment instruction, not a settled payment.
- A bank that has not defined the SupplementaryData structure
  rejects a request carrying one it cannot process (case 6), and
  any bank rejects a malformed link element (case 16).

## Cases

The original eight, corrected to this checker, plus nine more.
Each is asserted; the run exits non-zero on any mismatch.

1. Everything linked and valid → **bound** (a–d all hold).
2. No link. Two histories, the same consent and payment
   instruction with no SupplementaryData; the agent's mandate is
   narrow in one, broad in the other → the bank's records are
   byte-identical; **not distinguished**.
3. A different mandate presented afterwards → **contradicted**
   ((b): its identity digest is not the consent's).
4. The consent body altered after signing → **no finding**
   (signature invalid).
5. Only the body kept, not the signature → **no finding**.
6. A bank that has not defined the structure → the consent
   request is **rejected**.
7. A payment whose mandate chain is built on a different open
   mandate → **contradicted** ((a): the chain's open hop is not
   the consent's mandate).
8. The closed mandate itself exceeds the open mandate (closed
   £75.00 against a £50.00 range; the bank records £75.00, within
   its own parameters and accepting the instruction) →
   **contradicted** ((d): closed mandate outside the open
   mandate's amount range).
9. The closed mandate is valid (£40.00) and the bank records
   £75.00 → **contradicted** ((d): bank-recorded amount differs
   from the closed mandate's).
10. The mandate is in GBP; the bank records the payment in EUR →
    **contradicted** ((d): currency differs).
11. The consent signature is invalid and the payment signature
    is valid → **no finding** overall; (c) and (d) hold, (b)
    fails.
12. A valid chain, and a consent carrying no commitment →
    **no finding** ((b): no link element).
13. The same issued mandate in a different valid presentation
    (a presentation with the merchant disclosure withheld, which
    the SDK's verifier accepts) → **same mandate**: its identity
    digest equals the issued token's; the check is **bound**,
    with the payee disclosure withheld (payee correspondence
    remains not established, as in every case).
14. A newly issued mandate with identical terms → **a different
    mandate**: its identity digest differs; presented against
    case 1's consent → **contradicted**.
15. The payment instruction is recorded at 2027-01-15, outside
    the mandate's execution-date window (to 2026-12-31) but
    within the consent's validity → **contradicted** ((d)).
16. The link element malformed, four variants — digest of the
    wrong type; a 63-character digest; a null element; an extra
    field → the bank **rejects** each consent request, without
    an exception; and the checker, given a signed record
    carrying a malformed link, returns a result without raising.
17. A signature whose protected header declares another
    algorithm (RS256), and one declaring an unknown critical
    parameter → both **rejected** by the checker's header
    validation; overall **no finding** in each sub-case.

## Run rules

Each run clears `build/` first, then writes each case's records
beside the simulated public keys needed to verify them (the
bank's public key as PEM, the customer's as a JWK). No private
key is written anywhere; the run asserts that no file under
`build/` contains a private key. Every VRP record is validated
against the pinned v4.0.1 schemas with date-time format
checking. Tests retained: a changed byte in a signed body fails
verification; a record missing a mandatory field is rejected by
schema validation.

## Addendum for version 0.2.1 — written first

Every 0.2.0 case keeps its result. The checker gains five gates,
applied in this order after the input-type guard: signatures;
duplicate-key (ambiguous) parsing; schema validation of the
authenticated bodies; the payment-status rules; the
consent-status-at-retrieval rules; then the four propositions.

- **Payment status.** The statuses a payment resource may carry
  (VRPs page, GET /domestic-vrps/{DomesticVRPId}, the
  ExternalPaymentTransactionStatus1Code list; the response
  schema's code set is the same twelve): RCVD, PDNG, ACTC, ACCP,
  ACFC, ACSP, ACWC, ACSC, ACWP, ACCC, BLCK, RJCT. A payment the
  bank recorded as rejected (RJCT) gives **contradicted: the
  bank recorded the instruction as rejected**. A status not in
  the list gives **no finding** — in practice the schema gate
  fires first, the schema's Status enum being the same list.
- **Ambiguous bodies.** The authenticated bytes are parsed with
  a parser that refuses an object containing the same key twice,
  at any depth. Such a body gives **no finding: ambiguous
  record**.
- **Schema gate.** After verifying a signature and before
  reading any field, the authenticated consent and payment
  bodies are validated against the published schema, with
  date-time format checking. An invalid record gives **no
  finding: record not valid against the published schema**.
- **Inputs.** A token that is not a string, or a body that is
  not bytes, gives **no finding** and never raises.
- **Consent status at retrieval.** AUTH: as in 0.2.0. AWAU or
  RJCT: **contradicted**. CANC or EXPD: proposition (b) is
  evaluated as usual and may hold, but the overall result is
  **no finding: the consent is not authorised at retrieval, and
  the record does not show its state when the payment was
  made**. (This follows uk-standing-consent-evidence, Pair B:
  a later status does not show the state at the payment.)

New cases in the main run:

18. The bank recorded the payment instruction as rejected
    (status RJCT) → **contradicted**, with the reason above.
19. A payment status not in the standard's list ("PAID") →
    **no finding**.
20. A bank-signed payment body carrying the amount key twice,
    75.00 then 40.00 → **no finding: ambiguous record**.
21. A bank-signed payment whose amount is written "4e1" →
    **no finding: record not valid against the published
    schema** (the schema's amount pattern admits only digits
    with an optional decimal part).
22. Both mandate tokens absent (None), and separately a body
    that is not bytes → **no finding**, no exception.
23. A cancelled consent (status CANC) at retrieval, otherwise
    fully linked → (b) holds; overall **no finding**, with the
    retrieval reason above.

Adversarial suite (tests/adversarial.py, run by the main
command): every case above, plus — each asserted — a valid
40.00 mandate with a bank record of 75.00 (contradicted);
consent signature absent (no finding); consent bytes altered
(no finding); payment bytes altered (no finding); another
currency (contradicted); a payment outside the date window
(contradicted); a reissued mandate with identical terms
(contradicted); the same mandate in a different presentation
(bound); a chain made by a key the mandate does not name
(contradicted, (a) fails); a different bank public key (no
finding); a header claiming alg none (header-rejected, no
finding); a header with an extra critical parameter
(header-rejected, no finding); a link element that is null, a
string, a short digest, or carries an extra field (checker
returns without raising, never bound); bank amounts "40",
"40.0" and "40.000" (bound) and "40.001" (contradicted).

**Deviation, recorded before the code:** the brief lists the
bank amount "-40.00" as contradicted. It cannot be: the
published schema's amount pattern
(`^\d{1,13}$|^\d{1,13}\.\d{1,5}$`) admits no minus sign, so a
record carrying "-40.00" is not valid against the published
schema and the schema gate gives **no finding: record not
valid against the published schema** before any field is read.
The adversarial suite asserts that outcome for "-40.00" and the
deviation is reported with the results. "40.001" is
schema-valid (up to five decimal places) and is contradicted
under (d), as specified.

Run hygiene: the vendored SDK appends to
`vendor/.logs/mandate_operations.log` at run time (path set in
`ap2/sdk/mandate.py`: `_SDK_ROOT = pathlib.Path(__file__).resolve().parents[3]`;
`LOG_FILE_PATH = str(_SDK_ROOT / '.logs' / 'mandate_operations.log')`).
Each run ends by deleting `vendor/.logs` and every compiled
file under the package, then asserting that no file exists
under `vendor/.logs` and that the package contains no compiled
file. A `.gitignore` covers both. The zip is built after that
check and its listing is verified to contain neither.

## Addendum for version 0.2.2 — written first

Every 0.2.0/0.2.1 case and adversarial test keeps its overall
result. The checker gains a fifth proposition:

- **(e) Payment–consent consistency**, evaluated only from the
  two authenticated bank records: the payment's debtor account
  and creditor account equal the consent's, where the consent
  names them — if the consent names no creditor account, which
  the standard permits for non-sweeping consents (VRP Profile,
  "Deferred specification of CreditorAccount and
  CreditorAgent"), the checker reports "creditor not named in
  the consent" and does not fail (e) on that ground; the
  instructed amount does not exceed the consent's
  MaximumIndividualAmount, in the same currency; the payment's
  creation time is not earlier than the consent's creation
  time, and falls within the consent's validity dates where
  they are present. Periodic limits are reported "not
  evaluated: needs the complete payment history under the
  consent", like the budget.
- "Bound" overall only if (a) to (e) all hold. A failure of
  (e) gives **contradicted: the bank's payment record is not
  consistent with the consent it names**.
- Existing cases: the proposition vector gains (e). In case 10
  the payment's currency (EUR) also differs from the consent's
  MaximumIndividualAmount currency (GBP), so (e) fails there
  too; the overall result (contradicted) is unchanged. In every
  other existing case (e) holds wherever it is computable.

New cases in the main run:

24. A bank-signed payment whose creditor account differs from
    the consent's → **contradicted**, (e) fails, with the
    reason above.
25. A bank-signed payment of 150.00 under a consent with a
    MaximumIndividualAmount of 100.00, with a mandate that
    allows it (closed mandate 150.00, open range 200.00) →
    **contradicted**, (e) fails, (d) holds.
26. A bank-signed payment created before the consent's
    creation time → **contradicted**, (e) fails.
27. A consent that names no creditor account, with a payment
    that does → (e) holds, overall **bound**, with the note
    "creditor not named in the consent".

All four are also added to tests/adversarial.py. The
clean-environment run, the end-of-run hygiene check and the
zip listing check are as in 0.2.1.

## Addendum for version 0.2.3 — written first

Every existing case and adversarial test keeps its overall
result. Four changes:

- **(d) and the SDK's own verdicts.** The checker already
  parses the verified chain with the SDK but never calls the
  SDK's constraint verification — `PaymentMandateChain.verify`,
  whose docstring reads "Verifies the constraints of the
  payment mandate chain" and which returns "A list of strings
  describing any violations found" — so a violation the SDK
  reports, such as the payee evaluator's "Payee {name} not in
  allowed list" (`ap2/sdk/constraints.py`), is dropped. From
  0.2.3, every violation the SDK reports fails (d). The SDK is
  run under the package's stated first-use assumption: a zero
  `MandateContext` is supplied, without which the SDK reports
  "Missing mandate context required to evaluate budget" for
  every chain. The cumulative budget remains reported "not
  evaluated" as before. Case 25's wide mandate budget rises to
  200.00 so that the SDK's budget check also allows the
  150.00 payment (the brief's "a mandate that allows it");
  case 25's result is unchanged.
- **(e) and the Initiation blocks.** The payment's Initiation
  block is compared with the consent's, field by field, for
  every field the consent's carries: any difference, or a
  field the consent carries and the payment omits, fails (e).
  The instruction's creditor account must also equal the
  creditor account in the payment's own Initiation, where
  present (in addition to equalling the consent's).
- **Encoding.** A signed body that begins with a byte-order
  mark gives **no finding: record not in the expected
  encoding**.
- **Field sensitivity.** docs/FIELD-SENSITIVITY.md enumerates
  every leaf field of the case-1 consent and payment bodies
  (31 + 28), states for each whether changing it alone (and
  re-signing) must change the overall result, and why. A test
  performs every stated change and asserts the stated
  expectation; the test also asserts the enumeration is
  complete against the bodies themselves.

New cases in the main run:

28. A closed mandate naming a merchant the open mandate does
    not allow (payee Other Merchant Ltd; the bank records
    40.00 to the consent's creditor) → **contradicted**, (d)
    fails on the SDK's payee violation alone.
29. The payment's Initiation names a different creditor
    account → **contradicted**, (e) fails.
30. The payment's Initiation names a different debtor account
    → **contradicted**, (e) fails.
31. The payment's Initiation names the same account number
    under a different scheme name → **contradicted**, (e)
    fails.
32. The payment's Initiation omits the creditor account the
    consent names → **contradicted**, (e) fails.
33. A bank-signed consent body beginning with a byte-order
    mark → **no finding: record not in the expected
    encoding**.

All new cases are also added to tests/adversarial.py. The
clean-environment run, the end-of-run hygiene check and the
zip listing check are as before.

## Addendum for version 0.2.4 — written first

Every existing case, adversarial test and field-sensitivity
row keeps its result, except the five field-sensitivity rows
named in item 4 of the brief (the consent's
StatusUpdateDateTime, the Risk field in each record, and the
periodic limit's amount and currency), which change as
specified there. Three changes:

- **Consent status time.** If the consent's
  StatusUpdateDateTime is later than the payment's
  CreationDateTime, the overall result is **no finding: the
  consent's status changed after the payment was made, and
  the record does not show its state at that time**, whatever
  the status now is; propositions (a) to (e) are still
  reported. Where the consent is cancelled or expired at
  retrieval, the 0.2.1 retrieval wording stands (case 23
  unchanged: there the cancellation is itself the latest
  state, and both wordings give "no finding"). This follows
  uk-standing-consent-evidence, pair B.
- **(e) and Risk.** Proposition (e) also compares the
  payment's Risk section with the consent's, field by field
  for every field the consent's carries, as the standard's
  sentence requires ("The TPP must ensure that the `Initiation`
  and `Risk` section matches the values specified in the
  consent"). A difference fails (e).
- **(e) and periodic limits, single payment.** A single
  payment whose amount exceeds the amount of any periodic
  limit in the consent, in the same currency, fails (e). A
  periodic limit denominated in a currency in which the
  consent sets no limit for the payment's currency cannot be
  applied to the payment: if the consent carries periodic
  limits but none in the payment's currency, (e) fails on
  that ground too (this is what makes the limit's currency
  field outcome-relevant, as item 4 requires). Cumulative
  use of a periodic limit stays "not evaluated: needs the
  complete payment history under the consent".

New cases in the main run:

34. A consent, otherwise case 1's, whose StatusUpdateDateTime
    (11:00) is later than the payment's CreationDateTime
    (10:05) → **no finding** with the status-time wording;
    (a) to (e) all hold.
35. A payment whose Risk section differs from the consent's
    → **contradicted**, (e) fails.
36. One payment of 40.00 under a consent with a monthly
    periodic limit of 30.00 → **contradicted**, (e) fails,
    (d) holds.

All three are also added to tests/adversarial.py.
docs/FIELD-SENSITIVITY.md and its test are updated: the five
rows named above now change the result, with the consent's
StatusUpdateDateTime tested at 2026-12-07T11:00:00Z (after
the payment; an update still before the payment would not
change the result) and the periodic limit's amount tested at
30.00 (below the payment). Every field still marked as not
changing the result carries its reason in one sentence. The
clean-environment run, the end-of-run hygiene check and the
zip listing check are as before.

Amendment noted during the 0.2.4 build: the status-time rule
does not apply where the payment predates the consent's own
creation (case 26's fixture: payment 08:00, consent created
09:00, status updated 09:05). There the record does show the
state at the payment's time — the consent did not yet exist —
and (e)'s contradiction stands, so case 26 (and its
adversarial mirror) keeps its result, as the brief requires
of every case not named. Under the rule read literally,
case 26 would instead become "no finding"; the narrowing is
the reading that keeps both instructions, and it is flagged
in the delivery report.

## Addendum for version 0.2.5 — written first

The two consent-status rules (the 0.2.1 retrieval rule and
the 0.2.4 status-time rule) are replaced by one, applied
after the existing rule that a payment created before the
consent's creation time is contradicted under (e):

- If the consent's StatusUpdateDateTime is later than the
  payment's CreationDateTime: overall **no finding: the
  consent's status changed after the payment was made, and
  the record does not show its state at that time**, whatever
  the status now is.
- Otherwise the status now is the status when the payment
  was made. Authorised: proceed. Any other status: overall
  **contradicted: the consent was not authorised when the
  payment was made**, naming the status.

Propositions (a) to (e) are still reported in every case;
proposition (b) is again only the commitment (the bank's
signature verifies and the consent commits to this open
mandate) — authorisation at the time of the payment is
judged by the single rule above, not inside (b).

Consequences for existing fixtures, stated in advance:

- Case 23 (cancelled consent): its StatusUpdateDateTime is
  2026-12-07T11:00:00Z, which **is** after the payment's
  CreationDateTime (10:05), so it keeps "no finding" — now
  with the status-time wording instead of the retired
  retrieval wording. No fixture change is needed.
- Adversarial A6 (cancelled consent) also carries a status
  time of 11:00, after its payment, so it likewise keeps
  "no finding", with the status-time wording.
- The field-sensitivity rows for the consent's Status and
  StatusUpdateDateTime keep "changes the result"; their
  reasons are rewritten for the single rule.

New cases in the main run:

37. Cancelled, status updated before the payment (09:30) →
    **contradicted: the consent was not authorised when the
    payment was made**, naming CANC; (a) to (e) all hold.
38. Cancelled, status updated after the payment (11:30) →
    **no finding** with the status-time wording.
39. Expired, status updated before the payment (09:30) →
    **contradicted**, naming EXPD.
40. Authorised, status updated at the same instant as the
    payment (10:05) → **bound**.
41. A payment created after the consent was created (09:00)
    and before it was authorised (09:05): payment created
    09:02 → **no finding** with the status-time wording;
    (a) to (e) all hold.

All five are also added to tests/adversarial.py. The
clean-environment run, the end-of-run hygiene check and the
zip listing check are as before.

## Pre-code analysis for version 0.3.0 — written before any code

NOTE: the 0.3.0 brief as received ends mid-sentence in its
rule 2 ("Replace 'bound' ever…"). This analysis covers rule 1
only, as received; no code has been changed. Two readings
taken below are flagged for the remainder of the brief to
confirm or override.

Rule 1 as received: three outcomes for each proposition and
overall — "established", "contradicted", "not established".
A proposition is established or contradicted only on
authenticated evidence; if a record it depends on has no
valid signature, is ambiguous, is not valid against the
schema, or a credential it depends on does not verify, the
proposition is "not established". Overall: "contradicted"
if any proposition is contradicted; otherwise
"correspondence established" if all five are established;
otherwise "not established". A verified chain that belongs
to a different issued mandate is "contradicted". A mandate
or chain that cannot be verified, including one that has
expired when the checker runs, is "not established".

Readings taken (flagged): (i) the consent-status rule of
0.2.5 is a contradiction source at the overall level — in
cases 37/39 all five propositions are established yet the
overall is "contradicted", so either the status rule counts
as a contradiction outside the five propositions, or
authorisation-at-payment-time folds into (b), making (b)
contradicted in 37/39 and not established in 23/38/41; the
overall results below are the same under either reading.
(ii) A bank-recorded rejected payment (case 18) makes (d)
contradicted: the authenticated record shows the instruction
was rejected, so there is no corresponding payment. (iii)
Case 2 remains a construction case: under the new rules the
checker would report (b) and (c) not established in both
histories — the records still do not distinguish them.
(iv) No existing case exercises an expired mandate; the
fixtures' mandates expire 2027-11-30, after any present run.

Expected overall outcomes, main cases (0.2.5 → 0.3.0):

| case | 0.2.5 | 0.3.0 expected | change |
|---|---|---|---|
| 1 | bound | correspondence established | rename only |
| 2 | not distinguished (construction) | not distinguished; (b),(c) not established in both histories | none |
| 3 | contradicted | contradicted — (a) and (b) contradicted | none |
| 4 | no finding | not established | rename; proposition change: (e) |
| 5 | no finding | not established | rename; proposition change: (e) |
| 6 | rejected (construction) | rejected (construction) | none |
| 7 | contradicted | contradicted — (a) contradicted | none |
| 8 | contradicted | contradicted — (d) | none |
| 9 | contradicted | contradicted — (d) | none |
| 10 | contradicted | contradicted — (d), (e) | none |
| 11 | no finding | not established | rename; proposition change: (e) |
| 12 | no finding | not established — (b) not established | rename only |
| 13 | bound | correspondence established | rename only |
| 14 | contradicted | contradicted — (a), (b) | none |
| 15 | contradicted | contradicted — (d) | none |
| 16 | rejected (construction) | rejected (construction) | none |
| 17 | no finding | not established | rename; proposition change: (e) |
| 18 | contradicted | contradicted — (d) (recorded rejected) | none |
| 19 | no finding | not established — (b)–(e) not established (schema) | rename; proposition kind |
| 20 | no finding | not established — (b)–(e) not established (ambiguous) | rename; proposition kind |
| 21 | no finding | not established — (b)–(e) not established (schema) | rename; proposition kind |
| 22 | no finding | not established — all not established (inputs) | rename only |
| 23 | no finding | not established (status rule) | rename only |
| 24 | contradicted | contradicted — (e) | none |
| 25 | contradicted | contradicted — (e) | none |
| 26 | contradicted | contradicted — (e) | none |
| 27 | bound | correspondence established | rename only |
| 28 | contradicted | contradicted — (d) (SDK payee violation) | none |
| 29–32 | contradicted | contradicted — (e) | none |
| 33 | no finding | not established (encoding) | rename only |
| 34 | no finding | not established (status rule) | rename only |
| 35 | contradicted | contradicted — (e) | none |
| 36 | contradicted | contradicted — (e) | none |
| 37 | contradicted | contradicted (status rule; see reading (i)) | none |
| 38 | no finding | not established (status rule) | rename only |
| 39 | contradicted | contradicted (status rule; see reading (i)) | none |
| 40 | bound | correspondence established | rename only |
| 41 | no finding | not established (status rule) | rename only |

Proposition-level changes behind the renames in 4, 5, 11, 17:
(e) was reported as holding although the consent record it
depends on was unauthenticated (signature invalid, absent or
header-rejected); under rule 1 (e) is "not established" in
those cases. In 19–21, (b)–(e) were reported as failed
(false); under rule 1 they are "not established", because the
record they depend on is not valid against the schema or is
ambiguous.

Adversarial suite: one substantive change —

- **A15** (a chain made by a key the mandate does not name):
  0.2.5 "contradicted" → 0.3.0 **"not established"**. Rule:
  a chain that cannot be verified is "not established", and
  (d), which depends on that chain, is "not established";
  no proposition is contradicted, so the overall is "not
  established". This is the only adversarial change of
  substance; A8, A9, A10, A16, A17, A18 keep "not
  established" (renamed from "no finding") with the same
  proposition-level dependency changes as cases 4/5/17, and
  every other adversarial result is unchanged in substance.

Field sensitivity: no row flips — every mutation that changed
the overall category still changes it (to "contradicted" or
to "not established"), and every mutation that did not still
does not.

Summary: exactly one substantive overall change across the
main cases and the adversarial suite (A15), explained by
rule 1's unverifiable-credential sentence. Every other
change is the renaming of "bound" → "correspondence
established" and "no finding" → "not established", or a
proposition-level change of the kind listed. No change is
unexplained by rule 1. The build waits for the remainder of
the brief (rule 2 onwards).

## Addendum for version 0.3.0 — the rest of the brief, written first

Rulings received: proposition (f), "the consent was
authorised when the payment was made", is added; (b) stays
the commitment only; the overall needs (a) to (f). Cases 37
and 39: (f) contradicted. Cases 23, 38, 41: (f) not
established. Case 18: (d) contradicted.

(f), from the authenticated consent record, using the
profile's signing-time header claim (implemented in
simulated form; the verifier requires it, listed as
critical): consent signed earlier than the payment's
creation → not established, "the consent record predates
the payment"; StatusUpdateDateTime earlier than the
consent's CreationDateTime → not established, "inconsistent
record"; StatusUpdateDateTime later than the payment's
creation → not established, "the consent's status changed
after the payment was made"; otherwise the status now is
the status then — authorised is established, any other
status is contradicted naming it. A status update at the
same instant as the payment is in effect (convention).

Further expected outcomes under the brief:

- "bound" is replaced everywhere in the README and the
  output by "correspondence established"; the README opens
  with the brief's statement of what the result means.
- Disclosure (item 4): the finding of the SDK/library
  experiment decides the branch; the case and the rule are
  written after the experiment, below.
- One RFC 3339 parser, normalised to UTC; date-only windows
  evaluated in UTC. New cases: fractional-seconds creation
  time and the same instant with an offset — both
  "correspondence established".
- Currency: mandate and bank record in different currencies
  is contradicted (case 10, unchanged); both in the same
  non-GBP currency is not established, "outside the
  example's scope" (new case); a zero amount is not
  established (new case).
- The protected header is parsed with duplicate-key refusal
  and strict decoding; a duplicate key in it is a new case,
  overall not established.
- Adversarial additions: an old authorised snapshot followed
  by a later cancellation ((f) not established: the record
  predates the payment); a status update earlier than
  creation ((f) not established: inconsistent record); the
  payee withheld from the chain; an invalid payment
  signature with a matching amount; the two timestamp forms;
  a non-GBP pair; a zero amount; a duplicate key in the
  protected header.

Item 4 finding (experiment run before the build): a chain
built from a presentation with the payee disclosure withheld
**verifies**, and the SDK reports "Payee Example Groceries
Ltd not in allowed list" because the resolved list is empty.
But the withheld element **can be detected**: the disclosed
delegate_payload itself carries the allowed array as
[{"...": "<digest>"}] — an element present only as a digest
reference (the sd-jwt library's SD_LIST_PREFIX = "..."),
where a genuinely empty list shows []. Withholding the
whole payload disclosure instead breaks verification ("Previous
token missing cnf.jwk"). So the first branch applies: when
the chain's disclosed payload shows an undisclosed element
in the allowed-payee list, (d) is **not established**, "the
payee constraint is not disclosed". New main case 42 on
exactly that chain: (a) established, (d) not established,
overall not established.

## Addendum for version 0.3.1 — written first

A patch release. The dependency analysis behind it is in
docs/DEPENDENCIES.md, derived from the checker code: for each
proposition, which of the four inputs it reads, and which of
those reads 0.3.0 used without requiring that input's
authentication. Four unguarded reads were found:

- (c) read the consent record's `Data.ConsentId` without
  requiring the consent signature to verify.
- (c) took the chain digest over the chain token as presented
  without requiring the chain to have verified.
- (f) read the payment record's `Data.CreationDateTime`
  without requiring the payment signature to verify.
- (b) took the mandate identity over the open mandate token
  as presented without requiring the open mandate to have
  verified.

Measured on 0.3.0, from the valid case 1 (probe run before
this addendum): consent signature removed left (c)
established; consent identifier altered with the old
signature kept reported (c) contradicted and the overall
result contradicted; payment signature removed, or payment
creation time altered with the old signature kept, left (f)
established. Each contradicts the stated rule that a
proposition is established or contradicted only on
authenticated evidence.

Expected in 0.3.1: (c) and (f) each require a valid signature
on both the consent record and the payment record before
they can be established or contradicted; otherwise not
established, with a reason naming the record that failed
(`consent-signature-<state>` / `payment-signature-<state>`).
The same guard is applied to the two token reads: (b)
requires the open mandate to have verified
(`mandate-not-verified`), and (c) requires the chain to have
verified (`chain-not-verified`, the reason (d) already uses).

Expected changes to existing cases — proposition outcomes
only; no existing case's overall result changes:

- Main case 11 (consent signature invalid, payment signature
  valid): (c) established → not established. The consent's
  identifier may no longer be read on an unauthenticated
  consent. (b), (e), (f) already not established; (d) stays
  established; overall stays not established. The case-11
  assertion in the program is updated to this expectation.
- Main cases 4, 5, 17 and 47 (consent body altered after
  signing; signature not kept; header rejected; duplicate
  header key): (c) established → not established, same
  reason. Overall stays not established in each.
- Adversarial A8 and A9 (the same two consent constructions):
  (c) established → not established; overall unchanged.
- Adversarial A15 (chain made by a key the mandate does not
  name): (c) established → not established, because the
  chain does not verify. Overall stays not established.
- No other existing case changes any proposition outcome.
  In particular the field-sensitivity mutations are
  re-signed, so their outcomes are unchanged, and no case
  has (f) established or contradicted on an unauthenticated
  payment record, or (b) on an unverified open mandate.

New adversarial tests, each asserted, from the valid case 1
fixtures: for every proposition and every record it depends
on — (b): consent; (c): consent and payment; (d): payment;
(e): consent and payment; (f): consent and payment — the
record's signature removed, and the record's body altered in
a field the proposition reads with the old signature kept.
Expected each time: that proposition is not established and
the overall result is not established. Plus, by name: both
records authenticated and naming different consents → (c)
contradicted; both records authenticated, consent
authorised, times in order → (f) established.

## Addendum for version 0.3.2 — written first

A patch release. It fixes the protected-header validation in
`verify_bank_signature`, which 0.3.1 performed with operations
that can raise and with an integer test that admits booleans,
although the README says the checker never raises.

Measured on the published 0.3.1, before this addendum (probe
run; every mutated header re-signed with the bank key, so the
signature itself is valid for the header as presented and
acceptance means the header validation passed it):

- `crit` = 1 → **TypeError** raised out of
  `verify_bank_signature` (`'int' object is not iterable`),
  and out of `check_link` itself.
- `crit` = true → **TypeError** (`'bool' object is not
  iterable`).
- `crit` = [1, "b64"] → **TypeError** (`'<' not supported
  between instances of 'str' and 'int'`).
- `crit` = [null, "b64"] → **TypeError** (`'<' not supported
  between instances of 'str' and 'NoneType'`).
- `crit` = a JSON object with the two expected names as keys
  → accepted, signature state `ok` (the old code compared
  `sorted(crit)`, and sorting an object compares its keys).
- The signing-time claim on the payment signature = true,
  false, -1 or 10\*\*30 → each accepted, state `ok` (the old
  code tested `isinstance(claim, int)`, which booleans pass,
  and applied no range check). On the consent signature,
  true and false were likewise accepted: booleans were
  treated as integers anywhere.

Expected in 0.3.2:

1. The protected header is validated explicitly, before any
   use of its members and before the signature is checked,
   for both the consent and the payment signature. The
   header must be a JSON object in which: `alg` is the
   string "PS256"; `kid` is the string for the known key;
   `b64` is the boolean false; `crit` is a JSON array of
   exactly two strings, the `b64` parameter name and the
   signing-time claim name
   (`http://openbanking.org.uk/iat`), each once; the
   signing-time claim is an integer that is not a boolean,
   not negative, and not later than 9999-12-31T23:59:59Z
   (epoch 253402300799); `typ`, if present, is the string
   "JOSE"; and no other member is present. Anything else is
   `header-rejected`. Every test in the validation is total
   over JSON values: no operation in it can raise.
2. No exception escapes `check_link`. If one occurs
   anywhere inside, every proposition is not established
   with the reason `checker-error` and the exception's
   type. A meta-test asserts that the reason `checker-error`
   appears in no main case and no adversarial test, so any
   use of the catch-all fails the suite.
3. New adversarial tests, each asserted, for the consent
   signature and for the payment signature in turn. For
   each header member (`alg`, `kid`, `b64`, `crit`, the
   signing-time claim, `typ`), each of these values is
   substituted into the genuine case-1 header, keeping the
   genuine signature part: null, true, false, 0, 1, -1,
   1.5, 10\*\*30, "", "x", [], [1], [null, "b64"], {}; and
   for `crit` also an object with the two expected names as
   keys. That is 85 substitutions per signature, 170 in
   total. Expected each time: no exception; the signature
   state is `header-rejected` (the validation rejects the
   header before the signature is checked) or `invalid`
   (the substituted signing-time claim 0 or 1 satisfies the
   header rule but is not the value that was signed, so the
   signature does not verify); every proposition that reads
   that record is not established; the overall result is
   not established.
   Excluded from that expectation, as substitutions that
   are in fact the valid value — identical to the genuine
   case-1 header, determined from the actual headers
   (consent and payment alike: `alg` "PS256", `kid`
   "bank-sim-key-1", `b64` false, `crit`
   ["b64", "http://openbanking.org.uk/iat"], the
   signing-time claim an epoch integer, `typ` "JOSE") —
   exactly one per signature: **`b64` = false**, which
   reproduces the genuine header exactly. For it the
   expectation is instead that the run behaves exactly as
   unmodified case 1 for that signature: state `ok` and
   correspondence established. No other substituted value
   equals its genuine value.
   Also, for each signature in turn: a protected header
   that is a JSON array, a string, a number and null
   (state `header-rejected`); a protected header that is
   not JSON, and one that is not valid base64url (state
   `invalid`); a signature string with no separator and
   with two separators (state `invalid`); and a signature
   that is an integer, a list and bytes (state `invalid`
   from `verify_bank_signature` directly; through
   `check_link` the input gate answers, all propositions
   not established, no exception). Eleven malformed items
   per signature, 22 in total. Expected each time: no
   exception, every proposition that reads that record not
   established, the overall result not established.
4. No existing case or test changes its result. The full
   run output of unmodified 0.3.1 (162/162 main assertions,
   73/73 adversarial, 31 records validated, exit 0) is the
   baseline; the 0.3.2 run must reproduce every baseline
   assertion line and every per-case proposition row
   unchanged, with only the new assertions and the counts
   they move added.
