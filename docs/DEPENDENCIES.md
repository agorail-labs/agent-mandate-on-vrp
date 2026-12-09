# Dependencies of the six propositions

Derived from the checker code (`check_link` in
`src/simulate.py`), not from the README. The checker takes
four inputs besides the two public keys: the **open mandate
token**, the **chain token**, the **consent record** (body
bytes and its detached signature) and the **payment record**
(body bytes and its detached signature).

Before any proposition is evaluated, both record signatures
are verified (the states are recorded as
`consent-signature` / `payment-signature`: `ok`, `absent`,
`invalid` or `header-rejected`), both bodies are parsed with
a parser that refuses duplicate keys, and both bodies are
validated against the published schema. A parse or schema
failure returns at once with propositions (b) to (f) not
established; (a), which reads no bank record, is still
reported, so no proposition that reads a record is ever
evaluated on an unparseable or schema-invalid body. What the gates do not
do is require either signature to be `ok`: which
propositions may still be evaluated on a record whose
signature failed is decided proposition by proposition,
below.

## The table

| proposition | open mandate token | chain token | consent record | payment record |
|---|---|---|---|---|
| (a) credential authenticity | read — verified with the SDK as part of the evaluation | read — verified with the SDK as part of the evaluation | — | — |
| (b) consent commitment | read — identity digest (`mandate_identity`) taken over the token as presented | — | read — `Data.ControlParameters.SupplementaryData.AgentMandate.Digest` | — |
| (c) payment commitment | — | read — SHA-256 taken over the token as presented | read — `Data.ConsentId` | read — `Data.ConsentId`; `Data.Instruction.SupplementaryData.AgentPaymentMandate.Digest` |
| (d) payment correspondence | — (reached only inside the verified chain's payloads) | read — the verified payloads (closed mandate, open mandate constraints); the presented token's payee disclosure | — | read — `Data.Instruction.InstructedAmount`, `Data.CreationDateTime`, `Data.Status` |
| (e) selected payment and consent consistency | — | — | read — `Data.DebtorAccount`, `Data.Initiation`, `Risk`, `Data.ControlParameters` (maximum amount, periodic limits, validity dates), `Data.CreationDateTime` | read — `Data.DebtorAccount`, `Data.Initiation`, `Data.Instruction`, `Risk`, `Data.CreationDateTime` |
| (f) the consent was authorised when the payment was made | — | — | read — the signature header's signing-time claim; `Data.Status`, `Data.CreationDateTime`, `Data.StatusUpdateDateTime` | read — `Data.CreationDateTime` |

## Which reads 0.3.0 required to be authenticated

- (a): both tokens are verified by the SDK inside the
  evaluation; a token that does not verify leaves (a) not
  established.
- (b): the consent record is read only if the consent
  signature state is `ok`; otherwise (b) is not established,
  `signature-<state>`.
- (c): the payment record is read only if the payment
  signature state is `ok`; otherwise (c) is not
  established, `signature-<state>`.
- (d): the payment record is read only if the payment
  signature state is `ok`; the chain is read only through
  payloads that exist only if the chain verified
  (`chain-not-verified` otherwise).
- (e): both records are read only if both signature states
  are `ok`; otherwise (e) is not established,
  `record-not-authenticated`.
- (f): the consent record is read only if the consent
  signature state is `ok` and its header is present;
  otherwise (f) is not established, `signature-<state>`.

## Unguarded dependencies in 0.3.0

Every dependency that a proposition read without requiring
that input's authentication:

1. **(c) read the consent record** (`Data.ConsentId`, the
   identifier the payment's identifier is compared against)
   with no requirement that the consent signature verify.
   Measured on 0.3.0 from the valid case 1: with the
   consent signature removed, (c) was reported established;
   with the consent identifier altered and the old
   signature kept, (c) was reported contradicted and the
   overall result contradicted — a contradiction resting on
   a record that did not authenticate.
2. **(c) read the chain token** (the SHA-256 it compares
   against the payment's link digest) with no requirement
   that the chain have verified. Measured on 0.3.0: with a
   chain made by a key the mandate does not name — a chain
   that does not verify, so (a) is not established — (c)
   was still reported established.
3. **(f) read the payment record**
   (`Data.CreationDateTime`, the time the consent's signing
   and status times are compared against) with no
   requirement that the payment signature verify. Measured
   on 0.3.0 from the valid case 1: with the payment
   signature removed, or the payment creation time altered
   with the old signature kept, (f) was reported
   established.
4. **(b) read the open mandate token** (the identity
   digest the consent's link digest is compared against)
   with no requirement that the open mandate have verified;
   its verification is (a)'s separate evaluation, and (b)
   did not depend on it.

## The 0.3.1 rule

A proposition is established or contradicted only on
authenticated evidence — now enforced for every read in
the table: (c) and (f) each require a valid signature on
both records, with a reason naming the record that failed
(`consent-signature-<state>` / `payment-signature-<state>`);
(b) requires the open mandate to have verified
(`mandate-not-verified`); (c) requires the chain to have
verified (`chain-not-verified`). Propositions (a), (d) and
(e) already met the rule and are unchanged.
