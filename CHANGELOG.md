# Changelog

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
