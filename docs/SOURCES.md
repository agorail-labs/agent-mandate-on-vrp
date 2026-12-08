# Sources

The review readings R1–R5 first, then one row for every other
statement this package makes about the UK Open Banking Standard
or the Agent Payments Protocol SDK: document, version, section,
address, and the quoted sentence. Standard pages and the SDK's
current main were read 8 December 2026. The vendored SDK is
google-agentic-commerce/AP2, `code/sdk/python`, at commit
e1ea56db72a6385bce3e5c1112b3a56ce60acb43 ("fix: remove uvlock
(#246)", 29 April 2026); repository address:
https://github.com/google-agentic-commerce/AP2. File citations
below are to the vendored copy under `vendor/ap2-sdk/` unless a
row says "current main".

## R1 — the SDK's mandate token, and binding between mandates

| point | source | quotation / observation |
|---|---|---|
| A chain hop is a key-binding SD-JWT: two variants, no separate trailing key-binding JWT. | `ap2/sdk/sdjwt/kb_sd_jwt.py`, module docstring | "Both variants carry ``iat``/``aud``/``nonce`` and one of ``sd_hash`` / ``issuer_jwt_hash``. No separate trailing KB-JWT is used in the AP2 flow." |
| How a hop binds to the token before it: signature under the previous token's `cnf` key, and exactly one binding hash, which must match the hash of the previous token. | same file, `verify` docstring ("Checks:") | "Signature verifies under the preceding hop's ``cnf.jwk``." / "Exactly one of ``sd_hash`` / ``issuer_jwt_hash`` is present and ``matches the hash of ``prev_token``." (emphasis as in source) |
| The two hashes the SDK defines over a token: over the SD-JWT including disclosures, and over the issuer-signed JWT only. | `ap2/sdk/sdjwt/common.py`, `compute_sd_hash` / `compute_issuer_jwt_hash` docstrings | "Hash an SD-JWT including disclosures, excluding a trailing KB-JWT." / "Hash only the issuer-signed JWT portion of an SD-JWT." |
| Binding is enforced, not advisory. | same file, `verify_binding` | "KB-SD-JWT payload must contain exactly one of 'sd_hash' or 'issuer_jwt_hash'" — and a `ValueError` on mismatch ("sd_hash mismatch: expected '...', got '...'"). |
| Which part is identical across presentations. | Measured with the vendored SDK, 8 December 2026 | The issuer-signed JWT (the segment before the first `~`) of the issued open mandate was byte-identical (i) in the issued token, (ii) in a presentation with the merchant disclosure withheld, and (iii) as the first hop of a chain produced by `MandateClient.present`. The chain's first hop otherwise differs from the issued token only in serialization (the trailing `~` is dropped). |
| Can the SDK produce two different valid presentations of one issued mandate? | Measured, same date | Yes. A presentation withholding the merchant disclosure was accepted by `MandateClient.verify` (the withheld payee resolves to an empty list). Chain presentations also differ from each other: each carries a fresh key-binding hop. The mandate's own claims sit in a single disclose-all `delegate_payload` disclosure, so disclosure selection operates on the array-element disclosures (here, the merchant) rather than claim by claim. |

## R2 — `transaction_id` and the checkout artifact

| point | source | quotation / observation |
|---|---|---|
| The field's definition: a hash of a `checkout_jwt`. | `ap2/sdk/generated/payment_mandate.py`, field `transaction_id` | "base64url-encoded hash of the checkout_jwt field value, uniquely identifying the checkout associated with this. The hash algorithm used MUST be the same as the sd_hash field for this sd-jwt, or sha256 if absent." |
| The SDK consumes a checkout JWT; it does not issue one. | `ap2/sdk/checkout_mandate_chain.py`, `CheckoutMandateChain.verify` docstring and body | "checkout_jwt: The JWT containing the checkout details, required for verifying open mandate constraints." / "checkout_jwt is required to verify checkout constraints." No function in the SDK creates or signs a `checkout_jwt`; the chain code only parses one supplied by the caller (`extract_parsed_checkout_object`). |
| What `PaymentMandateChain.verify` does with `expected_transaction_id`. | `ap2/sdk/payment_mandate_chain.py`, `verify` | It string-compares the argument with the closed mandate's field and appends a violation: "Payment transaction_id mismatch: expected {expected}, got {actual}". Nothing else. This example does not use it, and labels its `transaction_id` a synthetic fixture value. |

## R3 — how the SDK evaluates time

| point | source | quotation / observation |
|---|---|---|
| The clock chain verification uses; a reference time can be supplied. | `ap2/sdk/sdjwt/chain.py`, `verify_chain` | `now = current_time if current_time is not None else int(time.time())` — the verifier's wall clock by default; `current_time` is an optional parameter, also exposed by `MandateClient.verify`, with `exp`/`iat` checked against it in `_check_time_claims` (default clock skew 300 seconds there). |
| What the execution-date evaluator does when the closed mandate carries no date. | `ap2/sdk/constraints.py`, `ExecutionDateEvaluator.evaluate` | `exec_date = closed_mandate.execution_date` — `if not exec_date: return []` — no violations: the constraint is not applied. The evaluator compares the closed mandate's own date string against the window; it takes no external event time. This example's proposition (d) instead evaluates the window against the bank's payment creation time. |

## R4 — UK Open Banking v4.0.1: statuses and signature headers

The OpenAPI file is bundled at `spec/vrp-openapi.json` ("OBL VRP
Profile", version 4.0.1, from OpenBankingUK/read-write-api-specs,
tag `v4.0.1-Update-1`, commit
484a1795680d9852600247878b9fd2bfe584c0aa; SHA-256
aad3a137f671e2d0cef7c4a8925992da80347f51092129d08a95dd8e3fb0a4e6).

| point | document, section | address | quotation |
|---|---|---|---|
| A consent's status when created, and when authorised. | Domestic VRP consents, v4.0, Status | https://openbankinguk.github.io/read-write-api-site3/v4.0/resources-and-data-models/vrp/domestic-vrp-consents.html | "All `domestic-vrp-consents` start off with a Status of `AWAU`" / "Once the PSU authorises the resource - the Status will be set to `AUTH`." Definitions: AWAU — "The consent resource is awaiting PSU authorisation."; AUTH — "The consent resource has been successfully authorised." The OpenAPI description adds: "Only AWAU and RJCT can be returned on initial submission." |
| The statuses a payment may have at creation. | Domestic VRPs, v4.0, POST /domestic-vrps, Status | https://openbankinguk.github.io/read-write-api-site3/v4.0/resources-and-data-models/vrp/domestic-vrps.html | "The `domestic-vrps` resource that is created successfully must have one of the following `PaymentStatusCode` values": `RCVD`, `PDNG`, `ACTC`, `RJCT`. (The response schema's code set, `ExternalPaymentTransactionStatus5Code`, is wider; the creation list is the four above. This example's bank records `RCVD`.) |
| The protected-header claims the message-signing profile requires. | Open Banking Read-Write API Profile, v4.0.1, Message Signing, "Process for Signing a Payload", Step 2 (JOSE header table) | https://openbankinguk.github.io/read-write-api-site3/v4.0.1/profiles/read-write-data-api-profile.html | `alg`: "This value must be `PS256`". `kid`: "This is a mandatory claim." `http://openbanking.org.uk/iat`: "This **must** be a JSON number representing the number of seconds from 1970-01-01T0:0:0Z as measured in GMT until the date/time." `http://openbanking.org.uk/iss`: "This **must** be a string that identifies the PSP." `http://openbanking.org.uk/tan`: "This **must** be a string that consists of a domain name that is registered to and identifies the Trust Anchor that hosts the public counter-part of the key used for signing." `crit`: "This **must** be a string array consisting of the values `http://openbanking.org.uk/iat`, `http://openbanking.org.uk/iss`, `http://openbanking.org.uk/tan`". |
| The verifier's side of those claims. | same profile, "Process for Verifying a Signature", Step 2 | same | "The verifier **must** ensure that the `crit` claim does not contain additional critical elements." / "The verifier **must** ensure that the `http://openbanking.org.uk/iat` claim has a date-time value set in the past." — This example's signatures implement none of the three private claims; see the README's list of what is not implemented. |

## R5 — the recurrence defect on the SDK's current main

| point | source | quotation / observation |
|---|---|---|
| Issuing a mandate with `payment.agent_recurrence` still fails on current main. | `code/sdk/python/ap2/sdk/sdjwt/common.py` on the `main` branch, fetched 8 December 2026, `delegate_claims_from_model` | The line is unchanged from the vendored commit: `return payload.model_dump(by_alias=True, exclude_none=True)` — Python-mode serialization, so the `Frequency` enum reaches `json.dumps` and raises `TypeError: Object of type Frequency is not JSON serializable` (the failure measured at the vendored commit in 0.1.0). |
| It is reported upstream. | AP2 issue #354, https://github.com/google-agentic-commerce/AP2/issues/354 | Title: "[Bug]: An OpenPaymentMandate carrying AgentRecurrence cannot be signed (TypeError: Frequency not JSON serializable)". Opened 10 September 2026; state open (last updated 25 November 2026) when read on 8 December 2026. The report locates the same line at the same commit and suggests the `mode="json"` fix. |

## Addendum for 0.2.1 — payment statuses, retrieval, the SDK's log

| statement | document, version, section | address | quotation |
|---|---|---|---|
| The statuses a payment resource may carry: the twelve below. (The response schema's code set, `ExternalPaymentTransactionStatus5Code`, is the same twelve.) | Domestic VRPs, v4.0, GET /domestic-vrps/{DomesticVRPId}, Status | https://openbankinguk.github.io/read-write-api-site3/v4.0/resources-and-data-models/vrp/domestic-vrps.html | "The `domestic-vrp` resource must have one of the following `ExternalPaymentTransactionStatus1Code` code-set enumerations": `PDNG`, `ACTC`, `ACCP`, `ACFC`, `ACSP`, `ACWC`, `ACSC`, `ACWP`, `ACCC`, `BLCK`, `RJCT`, `RCVD`. |
| The checker's consent-at-retrieval rule follows the two-history result that a consent's later status does not show its state at the payment. | uk-standing-consent-evidence, Pair B (this author's companion package) | https://github.com/agorail-labs/uk-standing-consent-evidence | Methodological attribution: in Pair B the final consent record is byte-identical across two histories that differ on whether the consent stood revoked when the payment was created. |
| The SDK appends to a log file inside the vendored tree at run time; the path is set in the SDK's own code, relative to a root three parents above the module. | vendored SDK, `ap2/sdk/mandate.py`, lines 40–41 and `_log_event` | `vendor/ap2-sdk/ap2/sdk/mandate.py` | `_SDK_ROOT = pathlib.Path(__file__).resolve().parents[3]` / `LOG_FILE_PATH = str(_SDK_ROOT / '.logs' / 'mandate_operations.log')` — with the vendored layout, `vendor/.logs/mandate_operations.log`. `_log_event`: "Append a structured event to the mandate operations log file." Each run of this package deletes the file at the end and asserts it is gone. |
| The published schema's amount pattern admits no minus sign and at most five decimal places — so "-40.00" is not a valid record, while "40.001" is valid and is decided by correspondence. | bundled `spec/vrp-openapi.json`, `OBActiveCurrencyAndAmount_SimpleType` | `spec/vrp-openapi.json` | pattern `^\d{1,13}$|^\d{1,13}\.\d{1,5}$` (verified by validating records against the bundled schema, 8 December 2026). |

## Addendum for 0.2.2 — proposition (e), payment–consent consistency

| statement | document, version, section | address | quotation |
|---|---|---|---|
| The payment's Initiation must match the consent's values. | Domestic VRPs, v4.0, POST /domestic-vrps | https://openbankinguk.github.io/read-write-api-site3/v4.0/resources-and-data-models/vrp/domestic-vrps.html | "The TPP **must** ensure that the `Initiation` and `Risk` section matches the values specified in the consent." The Initiation is defined as: "The parameters of the VRP consent that should remain unchanged for each payment under this VRP". |
| The bank must ensure the payment adheres to the consent's control parameters (the adherence and `U014` sentences are also in the table below). | Domestic VRPs, v4.0, POST /domestic-vrps | same | "The ASPSP **must** ensure that the payment instruction adheres to the limitations set by the corresponding VRP consent's `ControlParameters`." |
| For non-sweeping VRPs a consent may name no creditor account; the account is then provided at payment time — the ground for proposition (e)'s "creditor not named in the consent" note. | Variable Recurring Payments API Profile, v4.0.1, "Deferred specification of CreditorAccount and CreditorAgent" | https://openbankinguk.github.io/read-write-api-site3/v4.0.1/profiles/vrp-profile.html | "Similarly, for non-sweeping VRPs a PISP may create a `vrp-consent` without specifying the `CreditorAccount` and `CreditorAgent` for the VRP Consent." / "The PISP subsequently provides this information when initiating a VRP Payment based on the VRP Consent." (Read 8 December 2026.) This package's consent fixtures use `VRPType` `UK.OBIE.VRPType.Other`, the non-sweeping kind. |

## Addendum for 0.2.3 — the SDK's violations, and where they were dropped

| statement | source | quotation |
|---|---|---|
| The SDK's chain object verifies constraints and returns violations as strings. | vendored SDK, `ap2/sdk/payment_mandate_chain.py`, `PaymentMandateChain.verify` docstring | "Verifies the constraints of the payment mandate chain." / "Returns: A list of strings describing any violations found." The violations come from `check_payment_constraints` (`ap2/sdk/constraints.py`): "Verify the closed payment satisfies open mandate constraints." |
| The payee violation, verbatim. | same file, `AllowedPayeesEvaluator.evaluate` | `return [f'Payee {payee.name} not in allowed list']` — measured: a chain whose closed mandate names Other Merchant Ltd against an open mandate allowing only Example Groceries Ltd returns exactly `['Payee Other Merchant Ltd not in allowed list']`. |
| Without a usage context the SDK reports a violation for every chain — the reason the checker supplies the zero (first-use) context. | same file, `BudgetEvaluator.evaluate` | `return ['Missing mandate context required to evaluate budget']` — measured on case 1's chain when no context is passed; with `MandateContext()` (all zero) the same chain returns no violations. |
| Where the violation was dropped in this package (until 0.2.2): the checker verified the chain cryptographically and parsed it, but never called `verify`. | `src/simulate.py` at 0.2.2, in the checker's proposition (a) | The line was `PaymentMandateChain.parse(payloads)` and nothing more. From 0.2.3 the parsed chain's `verify(mandate_context=MandateContext())` is called and every reported violation fails proposition (d). |

## The standard — the link element and the bank's duties

| statement | document, version, section | address | quotation |
|---|---|---|---|
| The consent has a SupplementaryData element in its control parameters, a free object for information the structured fields cannot capture. | Domestic VRP consents, v4.0, Data Dictionary, `OBDomesticVRPControlParameters` | consents page above | "Additional information that can not be captured in the structured fields and/or any other specific block" |
| A bank must reject a consent request whose ControlParameters SupplementaryData it cannot process. | Domestic VRP consents, v4.0, Endpoints, POST /domestic-vrp-consents | same | "The ASPSP **must** reject a consent request that has `Data.ControlParameters.SupplementaryData` that it cannot process." |
| The payment has a SupplementaryData element in its instruction, with the same definition; a bank must reject a payment whose Instruction SupplementaryData it cannot process. | Domestic VRPs, v4.0, Data Dictionary, `OBDomesticVRPInstruction`; Endpoints, POST /domestic-vrps | vrps page above | "Additional information that can not be captured in the structured fields and/or any other specific block" / "The ASPSP **must** reject a payment that has `Data.Instruction.SupplementaryData` that it cannot process." |
| Supplementary Data is an empty JSON object in the specification; each bank defines and documents its own structure; it must not be used where a standard element exists. | Read-Write API Profile, v4.0.1, Supplementary Data | profile address above | "The Supplementary Data section is defined as an empty JSON object in the specification." / "Wherever used, an ASPSP **must** define and document (on their developer portal) their own structure, usage and (mandatory/optional) requirements for Supplementary Data." / "An ASPSP **must not** use Supplementary Data if an element already exists in the OBL standard that fulfils the requirement." |
| A bank must process a Conditional field a TPP provides, or respond with an error. | Read-Write API Profile, v4.0.1, Design Principles, Conditional | same | "An ASPSP **must** process a Conditional field when provided by the TPP in an API request, and **must** respond with an error if it cannot support a particular value of a Conditional field." |
| Consent and payment responses are signed responses; the bank must sign the body of each response that requires signing. | Resource endpoint tables (Message Signing column); Read-Write API Profile, v4.0.1, Message Signing | resource pages and profile above | "Signed Request Signed Response" (both POSTs); "Signed Response" (GETs) / "The ASPSP **must** sign the HTTP body of each API response that requires message signing." |
| The bank must ensure a payment adheres to the consent's control parameters, and name the field on breach. | Domestic VRPs, v4.0, POST /domestic-vrps | vrps page above | "The ASPSP **must** ensure that the payment instruction adheres to the limitations set by the corresponding VRP consent's `ControlParameters`." / "When a payment would breach a limitation set by one or more `ControlParameters`, the ASPSP **must** return an error with code `U014` and pass in the control parameter field that caused the error in the `Field` field of the error message." |
| A payment can only be created under a consent whose status is AUTH. | Domestic VRPs, v4.0, POST /domestic-vrps, Status | same | "A `domestic-vrps` can only be created if its corresponding `domestic-vrp-consents` resource has the Status of `AUTH`." |
| The customer dashboards' history views carry a cancellation date and no time. | Customer Experience Guidelines, v4.0.1 (pages published 18 Mar 2026): "PIS VRP Access Dashboard" (Access History, checklist 10d) and "PIS VRP Consent Dashboard" (Consent history, checklist 9d) | https://standards.openbanking.org.uk/customer-experience-guidelines/ | The history detail set in both checklists includes "Consent expired/cancelled date"; no time-of-revocation item appears in either checklist. |

## The SDK — mandate types and checks

| statement | source | quotation |
|---|---|---|
| An open Payment Mandate is the agreement authorizing future payment actions. | `ap2/sdk/generated/open_payment_mandate.py`, class `OpenPaymentMandate` (type `mandate.payment.open.1`) | "Agreement between a user and an agent (or chain of agents) to authorize future payment actions." |
| The SDK's own constraint types include a set of possible payees and a valid range for the payment amount. | same file, classes `AllowedPayees` and `AmountRange` | "Defines the set of possible payees." / "Defines the valid range for the payment amount" |
| A (closed) Payment Mandate authorizes a particular payment action. | `ap2/sdk/generated/payment_mandate.py`, class `PaymentMandate` (type `mandate.payment.1`) | "Agreement from a User or an Agent to authorize a particular Payment action." |
| The budget check requires a usage context the caller supplies. | `ap2/sdk/constraints.py`, `MandateContext`; `ap2/sdk/payment_mandate_chain.py` | `MandateContext`: "Aggregated usage context for a mandate." Without one, verification reports "Missing mandate context required to evaluate budget". This example does not evaluate the budget at all; see the README. |

## The two-history method

| statement | document | address | note |
|---|---|---|---|
| Case 2's construction — two histories that agree on the records and differ on the fact under examination — follows this paper's method. | Zhao et al., arXiv:2610.07459 | https://arxiv.org/abs/2610.07459 | Attribution, as required; the paper's own claims are not relied on for any statement about the Standard or the SDK. |

## Addendum for 0.3.0 — the signing-time claim, disclosure detection, the one parser

**The signing-time header claim.** Read/Write API Profile
v4.0.1, message signing (see R4): the JOSE header "must
contain" `http://openbanking.org.uk/iat`, and `crit` "must be
a string array consisting of the values
`http://openbanking.org.uk/iat`,
`http://openbanking.org.uk/iss`,
`http://openbanking.org.uk/tan`". The example implements the
iat claim in simulated form (an epoch integer, listed in
`crit` alongside the RFC 7797 `b64` parameter the example's
own construction uses) and the verifier requires it; the
profile's iss and tan claims, its Trust Anchor lookup and its
issuer checks are not implemented. Proposition (f) reads the
signing time from the verified header.

**Withheld payee elements are detectable.** In the SDK's
issuance, the delegate payload is one disclose-all disclosure
and its array elements are individually disclosable
(`ap2/sdk/sdjwt/common.py`, `selectively_disclosable_claims`:
"'delegate_payload': [delegate_claims]" with
"'all_array_children'"). The sd-jwt library marks an array
element that is present only as a digest with the prefix
`SD_LIST_PREFIX = "..."` (`sd_jwt/common.py` line 16). The
disclosed payload of a chain whose payee element is withheld
therefore shows the allowed list as `[{"...": "<digest>"}]`,
where a genuinely empty list shows `[]`; the checker compares
each such digest against the disclosures actually present in
the chain's first hop. Resolution silently leaves an
unresolved digest unresolved (`ap2/sdk/sdjwt/chain.py`,
`_inline_sd_claims`: "Resolve ``_sd`` digests in ``item`` in
place from token disclosures" — a digest with no matching
disclosure simply never resolves), which is why the SDK
reports "Payee Example Groceries Ltd not in allowed list"
(`ap2/sdk/constraints.py` line 137) for such a chain: the
resolved list is empty. Measured on 8 December 2026: the
withheld chain verifies; the placeholder is visible in its
disclosed payload. Withholding the whole payload disclosure
instead breaks verification ("Previous token missing
cnf.jwk").

**One parser.** All record date-times are parsed by a single
function accepting any valid RFC 3339 form (fractional
seconds, numeric offsets), normalised to UTC; offset-less
and date-only values are rejected for record fields (the
schema's date-time format checking rejects them first in any
record). The mandate's execution-date constraint is
date-only; it is evaluated against the payment instant's
date in UTC.
