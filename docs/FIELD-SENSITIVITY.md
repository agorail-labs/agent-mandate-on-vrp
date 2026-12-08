# Field sensitivity — case 1

Every leaf field of the authenticated consent body and payment
body used in case 1 (31 + 28 fields, enumerated mechanically
from the bodies). For each field: the tested change, whether
changing that field alone — the body re-signed with the
simulated bank key, everything else exactly as in case 1 —
must change the overall result (case 1 is "correspondence
established"), and why. The table shows sensitivity to single
changes, not completeness against combined changes.

The test in `src/simulate.py` performs every change below,
asserts the stated expectation, and asserts this enumeration
is complete: its field set is derived from the bodies
themselves and must equal the table's.

## Consent body

| field | tested change | changes the result? | why |
|---|---|---|---|
| Data.ConsentId | "consent-999" | yes | (c) compares the payment's ConsentId with the consent's; the payment would name another consent. |
| Data.CreationDateTime | 2026-12-07T11:00:00Z | yes | (e): the payment (10:05) would predate the consent's creation. A different earlier time would not change the result. |
| Data.Status | "CANC" | yes | (f): the status update (09:05) precedes the payment (10:05), so the status now is the status when the payment was made — cancelled is not authorised, so (f) is contradicted, naming CANC. |
| Data.StatusUpdateDateTime | 2026-12-07T11:00:00Z | yes | (f): a status update later than the payment's creation makes (f) not established — "the consent's status changed after the payment was made". (An update still before the payment, e.g. 09:06, would not change the result.) |
| Data.ControlParameters.VRPType | ["UK.OBIE.VRPType.Sweeping"] | no | Never read: no proposition turns on the consent kind. |
| Data.ControlParameters.PSUAuthenticationMethods | ["UK.OBIE.SCA"] | no | Never read: how the customer authenticated is not part of any proposition. |
| Data.ControlParameters.PSUInteractionTypes | ["InSession"] | no | Never read, for the same reason. |
| Data.ControlParameters.ValidFromDateTime | 2026-12-08T00:00:00Z | yes | (e): the payment (7 December) would fall before the consent's validity. |
| Data.ControlParameters.ValidToDateTime | 2026-12-06T00:00:00Z | yes | (e): the payment would fall after the consent's validity. |
| Data.ControlParameters.MaximumIndividualAmount.Amount | "30.00" | yes | (e): the payment (40.00) would exceed the consent's cap. Raising the cap instead would not change the result. |
| Data.ControlParameters.MaximumIndividualAmount.Currency | "EUR" | yes | (e): the payment's currency would differ from the cap's. |
| Data.ControlParameters.PeriodicLimits[0].PeriodType | "Week" | no | The single-payment check does not use the period: it compares this one payment with the limit's amount, whatever the period. |
| Data.ControlParameters.PeriodicLimits[0].PeriodAlignment | "Consent" | no | The single-payment check does not use the alignment, for the same reason. |
| Data.ControlParameters.PeriodicLimits[0].Amount | "30.00" | yes | (e): the payment (40.00) would exceed the periodic limit's amount for a single payment. (Cumulative use of the limit stays not evaluated.) |
| Data.ControlParameters.PeriodicLimits[0].Currency | "EUR" | yes | (e): the consent would carry a periodic limit but none in the payment's currency (GBP), so no limit in the same currency covers the payment. |
| Data.ControlParameters.SupplementaryData.AgentMandate.Format | "ap2/other" | yes | (b): the link element would be malformed — (b) is not established. |
| Data.ControlParameters.SupplementaryData.AgentMandate.DigestAlgorithm | "sha-512" | yes | (b): malformed link — (b) is not established. |
| Data.ControlParameters.SupplementaryData.AgentMandate.Digest | 64 zeros | yes | (b): the digest would not equal the mandate's identity digest — "contradicted". |
| Data.Initiation.DebtorAccount.SchemeName | "UK.OBIE.IBAN" | yes | (e): the payment's Initiation would differ from the consent's, field by field. |
| Data.Initiation.DebtorAccount.Identification | "99999999999999" | yes | (e), same. |
| Data.Initiation.DebtorAccount.Name | "Other Name" | yes | (e), same. |
| Data.Initiation.CreditorAccount.SchemeName | "UK.OBIE.IBAN" | yes | (e), same. |
| Data.Initiation.CreditorAccount.Identification | "99999999999999" | yes | (e), same. |
| Data.Initiation.CreditorAccount.Name | "Other Name" | yes | (e), same. |
| Data.Initiation.RemittanceInformation.Unstructured | ["Other"] | yes | (e), same — the Initiation comparison covers every field the consent's Initiation carries. |
| Data.DebtorAccount.SchemeName | "UK.OBIE.IBAN" | yes | (e): the payment's debtor account would differ from the consent's. |
| Data.DebtorAccount.Identification | "99999999999999" | yes | (e), same. |
| Data.DebtorAccount.Name | "Other Name" | yes | (e), same. |
| Data.ReadRefundAccount | "Yes" | no | Never read. |
| Risk.PaymentContextCode | "TransferToSelf" | yes | (e): the payment's Risk would differ from the consent's, field by field — the comparison the standard's matching sentence requires. |
| Links.Self | "https://bank.example/other" | no | Never read: the checker is given the bodies, not the links. |

## Payment body

| field | tested change | changes the result? | why |
|---|---|---|---|
| Data.DomesticVRPId | "vrp-999" | no | Never read: the payment is identified by its ConsentId and its link, not its own id. |
| Data.ConsentId | "consent-999" | yes | (c): the payment would name another consent. |
| Data.CreationDateTime | 2027-01-15T10:05:00Z | yes | (d): the creation time, taken as the reference event, would fall outside the mandate's date window. |
| Data.Status | "RJCT" | yes | (d): a payment the bank recorded as rejected is contradicted — there is no corresponding payment. |
| Data.StatusUpdateDateTime | 2026-12-07T10:06:00Z | no | Never read. |
| Data.Initiation.DebtorAccount.SchemeName | "UK.OBIE.IBAN" | yes | (e): the Initiation blocks would differ. |
| Data.Initiation.DebtorAccount.Identification | "99999999999999" | yes | (e), same. |
| Data.Initiation.DebtorAccount.Name | "Other Name" | yes | (e), same. |
| Data.Initiation.CreditorAccount.SchemeName | "UK.OBIE.IBAN" | yes | (e), same. |
| Data.Initiation.CreditorAccount.Identification | "99999999999999" | yes | (e), same. |
| Data.Initiation.CreditorAccount.Name | "Other Name" | yes | (e), same. |
| Data.Initiation.RemittanceInformation.Unstructured | ["Other"] | yes | (e), same. |
| Data.Instruction.InstructionIdentification | "instruction-999" | no | Never read. |
| Data.Instruction.EndToEndIdentification | "e2e-999" | no | Never read. |
| Data.Instruction.InstructedAmount.Amount | "75.00" | yes | (d): the bank-recorded amount would differ from the closed mandate's; (e) is unaffected (75.00 is within the consent's cap). |
| Data.Instruction.InstructedAmount.Currency | "EUR" | yes | (d): the currency would differ from the closed mandate's; (e) would also fail against the consent's GBP cap. |
| Data.Instruction.CreditorAccount.SchemeName | "UK.OBIE.IBAN" | yes | (e): the instruction's creditor would differ from the consent's. |
| Data.Instruction.CreditorAccount.Identification | "99999999999999" | yes | (e), same. |
| Data.Instruction.CreditorAccount.Name | "Other Name" | yes | (e), same. |
| Data.Instruction.RemittanceInformation.Unstructured | ["Other"] | no | Never read: the instruction's remittance information is not compared with anything. |
| Data.Instruction.SupplementaryData.AgentPaymentMandate.Format | "ap2/other" | yes | (c): malformed link — (c) is not established. |
| Data.Instruction.SupplementaryData.AgentPaymentMandate.DigestAlgorithm | "sha-512" | yes | (c): malformed link — (c) is not established. |
| Data.Instruction.SupplementaryData.AgentPaymentMandate.Digest | 64 zeros | yes | (c): the digest would not equal the chain presentation's digest — "contradicted". |
| Data.DebtorAccount.SchemeName | "UK.OBIE.IBAN" | yes | (e): the debtor account would differ from the consent's. |
| Data.DebtorAccount.Identification | "99999999999999" | yes | (e), same. |
| Data.DebtorAccount.Name | "Other Name" | yes | (e), same. |
| Risk.PaymentContextCode | "TransferToSelf" | yes | (e): the Risk sections would differ, field by field. |
| Links.Self | "https://bank.example/other" | no | Never read. |
