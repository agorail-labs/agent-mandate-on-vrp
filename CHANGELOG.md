# Changelog

## 0.3.2 — 9 December 2026

A patch release. It fixes the protected-header validation
in `verify_bank_signature`, which 0.3.1 performed with a
comparison that can raise and an integer test that admits
booleans, and it makes the checker's never-raises property
structural: an exception anywhere inside `check_link` is
now caught and reported, never propagated.

What 0.3.1 did wrong, measured on the published release
(every mutated header re-signed with the bank key, so the
signature itself was valid for the header as presented):

- `verify_bank_signature` raised **TypeError** when the
  header's `crit` was 1, true, [1, "b64"] or
  [null, "b64"] — the validation compared `sorted(crit)`,
  which raises on a non-array and on an array of mixed
  types. The TypeError escaped `check_link` itself,
  although the README says the checker never raises.
- It **accepted** a header whose `crit` was a JSON object
  with the two expected names as keys: sorting an object
  compares its keys, which matched the expected list.
- It **accepted** a signing-time claim of true, false, -1
  or 10**30 on the payment signature, and treated true and
  false as integers anywhere: the test was
  `isinstance(claim, int)`, which booleans pass, and no
  range check was applied.

In 0.3.2 the protected header is validated explicitly,
before any use of its members and before the signature is
checked, for both records: the header must be a JSON
object in which `alg` is the string "PS256"; `kid` is the
string for the known key; `b64` is the boolean false;
`crit` is a JSON array of exactly two strings, "b64" and
the signing-time claim name, each once; the signing-time
claim is an integer that is not a boolean, not negative
and not later than 9999-12-31T23:59:59Z; `typ`, if
present, is the string "JOSE"; and no other member is
present. Anything else is header-rejected, and every test
in the validation is total over JSON values, so none of
them can raise. And no exception escapes `check_link`: if
one occurs anywhere inside, every proposition is not
established with the reason `checker-error` and the
exception's type; a meta-test asserts that this reason
appears in no main case and no adversarial test, so any
use of the catch-all fails the suite.

199 adversarial assertions are added: for both signatures,
each header member substituted with null, true, false, 0,
1, -1, 1.5, 10**30, "", "x", [], [1], [null, "b64"] and {}
— plus, for `crit`, an object with the two expected names
as keys (170 substitutions; the one that is in fact the
valid value, `b64` false, is asserted to behave exactly as
the genuine header) — and the malformed-header and
malformed-signature set. No existing case or test changes
its result: the full 0.3.1 run output is reproduced line
for line apart from the added assertions and the counts
they move.

## 0.3.1 — 9 December 2026

A patch release. It fixes propositions (c) and (f) being
established or contradicted on records that had not
authenticated, contrary to the rule stated in the README
throughout: a proposition is established or contradicted
only on authenticated evidence.

What 0.3.0 did wrong, measured on the published release
starting from the valid case 1:

- Removing the consent record's signature left (c) reported
  **established**: (c) compared the payment's consent
  identifier against the consent record's without requiring
  the consent signature to verify.
- Altering the consent identifier with the old signature
  kept reported (c) **contradicted** and the overall result
  **contradicted** — a contradiction resting on a record
  that did not authenticate.
- Removing the payment record's signature, or altering the
  payment creation time with the old signature kept, left
  (f) reported **established**: (f) compared the consent's
  signing and status times against a creation time read from
  a payment record whose signature it never required.

The dependency analysis is in docs/DEPENDENCIES.md, derived
from the checker code. It found two further reads of the
same kind: (c) took the chain digest over the chain token as
presented without requiring the chain to have verified, and
(b) took the mandate identity over the open mandate token
as presented without requiring the open mandate to have
verified.

In 0.3.1: (c) and (f) each require a valid signature on
both the consent record and the payment record before they
can be established or contradicted; otherwise the
proposition is not established, with a reason naming the
record that failed (`consent-signature-<state>` /
`payment-signature-<state>`). (c) also requires the chain
to have verified (`chain-not-verified`), and (b) requires
the open mandate to have verified (`mandate-not-verified`).

Changed outcomes in the existing cases — proposition
outcomes only; no existing case's overall result changes:
main cases 4, 5, 11, 17 and 47 and adversarial A8 and A9
report (c) not established where 0.3.0 reported it
established (the consent signature does not verify in
each), and adversarial A15 reports (c) not established
where 0.3.0 reported it established (the chain does not
verify). Eighteen adversarial assertions are added,
asserting the guards for every proposition and every
record it depends on.
