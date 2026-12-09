#!/usr/bin/env python3
"""Adversarial suite for agent-mandate-on-vrp.

Run by the main command (src/simulate.py), which relays this
output and folds the exit code into its own. Each case is
asserted against the same checker entry point the main cases
use, with independently built fixtures. Exits non-zero on any
mismatch.
"""

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from jwcrypto.jwk import JWK

import simulate as sim

RESULTS = []


def check(label, ok):
    RESULTS.append((label, bool(ok)))
    print(("PASS " if ok else "FAIL ") + "adv: " + label)
    return ok


def main():
    user_key = sim.make_ec_key("user-key-1")
    agent_key = sim.make_ec_key("agent-key-1")
    user_pub = JWK.from_json(user_key.export_public())
    bank = sim.Bank(defined_structure=True)
    narrow = sim.open_mandate(user_key, agent_key, [sim.MERCHANT],
                              5000, 120.0)
    link = sim.make_link(sim.mandate_identity(narrow), "AgentMandate")
    bank.create_consent(sim.consent_request(link))
    consent = bank.authorise_consent()
    chain = sim.chain_for(agent_key, narrow, sim.MERCHANT, 4000)

    def pay(amount, ch=chain, currency="GBP", time=sim.PAYMENT_TIME):
        return bank.create_payment(sim.payment_request(
            amount, sim.make_link(sim.sha256_hex(ch.encode()),
                                  "AgentPaymentMandate"), currency),
            time=time)

    payment = pay("40.00")

    def run(open_tok=narrow, chain_tok=chain, crec=consent,
            prec=payment, pem=None):
        return sim.check_link(
            open_tok, chain_tok, crec["body_bytes"],
            crec.get("signature"), prec["body_bytes"],
            prec.get("signature"), pem or bank.public_key_pem(),
            user_pub.export_public())

    def signed_variant(base_body, mutate):
        body = copy.deepcopy(base_body)
        mutate(body)
        return bank._record(body)

    # A1: the bank recorded the instruction as rejected
    rec = signed_variant(payment["body"],
                         lambda b: b["Data"].update(Status="RJCT"))
    r = run(prec=rec)
    check("payment recorded RJCT -> contradicted, (d) "
          "contradicted, with the reason",
          r["overall"] == "contradicted" and r["d"] == sim.CON
          and r["overall_detail"] == sim.REJECTED_DETAIL)

    # A2: a payment status not in the standard's list
    rec = signed_variant(payment["body"],
                         lambda b: b["Data"].update(Status="PAID"))
    r = run(prec=rec)
    check("payment status 'PAID' -> not established",
          r["overall"] == sim.NE)

    # A3: a payment body carrying the amount key twice
    text = payment["body_bytes"].decode()
    needle = '"InstructedAmount":{"Amount":"40.00","Currency":"GBP"}'
    dup = text.replace(
        needle, '"InstructedAmount":{"Amount":"75.00",'
                '"Amount":"40.00","Currency":"GBP"}').encode()
    rec = {"body_bytes": dup,
           "signature": sim.jws_sign(dup, bank.key)}
    r = run(prec=rec)
    check("amount key twice -> not established: ambiguous "
          "record", r["overall"] == sim.NE
          and r["overall_detail"] == sim.AMBIGUOUS_DETAIL)

    # A4: a bank-signed payment with the amount written "4e1"
    rec = signed_variant(
        payment["body"],
        lambda b: b["Data"]["Instruction"]["InstructedAmount"]
        .update(Amount="4e1"))
    r = run(prec=rec)
    check("amount '4e1' -> not established: record not valid "
          "against the published schema",
          r["overall"] == sim.NE
          and r["overall_detail"] == sim.SCHEMA_DETAIL)

    # A5: inputs of the wrong type; both tokens absent
    try:
        r = sim.check_link(None, None, consent["body_bytes"],
                           consent["signature"],
                           payment["body_bytes"],
                           payment["signature"],
                           bank.public_key_pem(),
                           user_pub.export_public())
        ok = r["overall"] == sim.NE
    except Exception:
        ok = False
    check("both tokens absent -> not established, no exception", ok)
    try:
        r = sim.check_link(narrow, chain, "not-bytes", None,
                           payment["body_bytes"],
                           payment["signature"],
                           bank.public_key_pem(),
                           user_pub.export_public())
        ok = r["overall"] == sim.NE
    except Exception:
        ok = False
    check("a body that is not bytes -> not established, "
          "no exception", ok)

    # A6: a cancelled consent whose status time is after the
    # payment — (f) is not established
    rec = signed_variant(consent["body"], lambda b: b["Data"].update(
        Status="CANC", StatusUpdateDateTime="2026-12-07T11:00:00Z"))
    r = run(crec=rec)
    check("cancelled consent, status updated after the payment "
          "-> (b) established, (f) not established, overall not "
          "established",
          r["b"] == sim.EST and r["f"] == sim.NE
          and r["overall"] == sim.NE
          and r["overall_detail"] == sim.F_CHANGED)

    # A7: a valid 40.00 mandate with a bank record of 75.00
    r = run(prec=pay("75.00"))
    check("bank record 75.00 against a 40.00 mandate -> "
          "contradicted", r["overall"] == "contradicted")

    # A8: consent signature absent
    r = run(crec={"body_bytes": consent["body_bytes"],
                  "signature": None})
    check("consent signature absent -> not established",
          r["overall"] == sim.NE)

    # A9: consent bytes altered
    body = copy.deepcopy(consent["body"])
    body["Data"]["ControlParameters"]["MaximumIndividualAmount"] = \
        {"Amount": "900.00", "Currency": "GBP"}
    r = run(crec={"body_bytes": sim.canonical(body),
                  "signature": consent["signature"]})
    check("consent bytes altered -> not established",
          r["overall"] == sim.NE)

    # A10: payment bytes altered
    tampered = bytearray(payment["body_bytes"])
    tampered[len(tampered) // 2] ^= 0x01
    r = run(prec={"body_bytes": bytes(tampered),
                  "signature": payment["signature"]})
    check("payment bytes altered -> not established",
          r["overall"] == sim.NE)

    # A11: another currency
    r = run(prec=pay("40.00", currency="EUR"))
    check("bank record in EUR -> contradicted",
          r["overall"] == "contradicted")

    # A12: a payment outside the date window
    r = run(prec=pay("40.00", time="2027-01-15T10:05:00Z"))
    check("payment outside the date window -> contradicted",
          r["overall"] == "contradicted")

    # A13: a reissued mandate with identical terms
    reissued = sim.open_mandate(user_key, agent_key, [sim.MERCHANT],
                                5000, 120.0)
    r = run(open_tok=reissued)
    check("reissued mandate, identical terms -> contradicted",
          r["overall"] == "contradicted")

    # A14: the same mandate in a different presentation
    reduced = sim.reduced_presentation(narrow, sim.MERCHANT.id)
    r = run(open_tok=reduced)
    check("same mandate, different presentation -> "
          "correspondence established",
          r["overall"] == "correspondence established")

    # A15: a chain made by a key the mandate does not name
    stranger = sim.make_ec_key("stranger-key")
    bad_chain = sim.chain_for(stranger, narrow, sim.MERCHANT, 4000)
    r = run(chain_tok=bad_chain, prec=pay("40.00", ch=bad_chain))
    check("chain made by an unnamed key -> not established, "
          "(a) not established (the chain cannot be verified)",
          r["overall"] == sim.NE and r["a"] == sim.NE
          and r["d"] == sim.NE)

    # A16: a different bank public key
    other_bank = sim.Bank(defined_structure=True)
    r = run(pem=other_bank.public_key_pem())
    check("a different bank public key -> not established",
          r["overall"] == sim.NE)

    # A17: a header claiming alg none
    head = sim.b64u(sim.canonical(
        {"alg": "none", "typ": "JOSE", "kid": sim.BANK_KID,
         "b64": False, "crit": ["b64"]}))
    none_sig = head + ".." + sim.b64u(b"")
    state = sim.verify_bank_signature(consent["body_bytes"], none_sig,
                                      bank.public_key())[0]
    r = run(crec={"body_bytes": consent["body_bytes"],
                  "signature": none_sig})
    check("header claiming alg none -> header-rejected, "
          "not established",
          state == "header-rejected" and r["overall"] == sim.NE)

    # A18: a header with an extra critical parameter
    sig = sim.jws_sign(consent["body_bytes"], bank.key,
                       header_overrides={"crit": ["b64", "x-unknown"],
                                         "x-unknown": 1})
    state = sim.verify_bank_signature(consent["body_bytes"], sig,
                                      bank.public_key())[0]
    r = run(crec={"body_bytes": consent["body_bytes"],
                  "signature": sig})
    check("header with an extra critical parameter -> "
          "header-rejected, not established",
          state == "header-rejected" and r["overall"] == sim.NE)

    # A19: link element variants, checker side
    good = link["AgentMandate"]
    variants = {
        "null": None,
        "a string": "not-an-object",
        "short digest": {"AgentMandate": {**good,
                                          "Digest": good["Digest"][:63]}},
        "extra field": {"AgentMandate": {**good, "Extra": "x"}},
    }
    for name, supp in variants.items():
        def set_supp(b, supp=supp):
            b["Data"]["ControlParameters"]["SupplementaryData"] = supp
        rec = signed_variant(consent["body"], set_supp)
        try:
            r = run(crec=rec)
            ok = r["overall"] != "correspondence established"
        except Exception:
            ok = False
        check(f"link element {name} -> checker returns without "
              "raising, never correspondence established", ok)

    # A21: the payment's creditor differs from the consent's
    rec = signed_variant(
        payment["body"],
        lambda b: b["Data"]["Instruction"].update(CreditorAccount={
            "SchemeName": "UK.OBIE.SortCodeAccountNumber",
            "Identification": "65432187654321",
            "Name": "Someone Else"}))
    r = run(prec=rec)
    check("creditor differs from the consent's -> contradicted, "
          "(e) contradicted", r["overall"] == "contradicted"
          and r["e"] == sim.CON
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)

    # A22: 150.00 under a 100.00 consent cap, mandate allows it
    wide = sim.open_mandate(user_key, agent_key, [sim.MERCHANT],
                            20000, 200.0)
    bank.create_consent(sim.consent_request(sim.make_link(
        sim.mandate_identity(wide), "AgentMandate")))
    consent_w = bank.authorise_consent()
    chain_w = sim.chain_for(agent_key, wide, sim.MERCHANT, 15000)
    pay_w = bank.create_payment(sim.payment_request(
        "40.00", sim.make_link(sim.sha256_hex(chain_w.encode()),
                               "AgentPaymentMandate")))
    big = copy.deepcopy(pay_w["body"])
    big["Data"]["Initiation"]["InstructedAmount"] = \
        {"Amount": "150.00", "Currency": "GBP"}
    big["Data"]["Instruction"]["InstructedAmount"] = \
        {"Amount": "150.00", "Currency": "GBP"}
    r = run(open_tok=wide, chain_tok=chain_w, crec=consent_w,
            prec=bank._record(big))
    check("150.00 under a 100.00 cap, mandate allows -> "
          "contradicted, (e) contradicted, (d) established",
          r["overall"] == "contradicted" and r["e"] == sim.CON
          and r["d"] == sim.EST
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)

    # A23: a payment created before the consent
    rec = signed_variant(payment["body"], lambda b: b["Data"].update(
        CreationDateTime="2026-12-07T08:00:00Z",
        StatusUpdateDateTime="2026-12-07T08:00:00Z"))
    r = run(prec=rec)
    check("payment created before the consent -> contradicted, "
          "(e) contradicted", r["overall"] == "contradicted"
          and r["e"] == sim.CON
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)

    # A24: a consent that names no creditor account
    req = sim.consent_request(sim.make_link(
        sim.mandate_identity(narrow), "AgentMandate"))
    req["Data"]["Initiation"] = {
        k: v for k, v in req["Data"]["Initiation"].items()
        if k != "CreditorAccount"}
    bank.create_consent(req)
    consent_nc = bank.authorise_consent()
    pay_nc = bank.create_payment(sim.payment_request(
        "40.00", sim.make_link(sim.sha256_hex(chain.encode()),
                               "AgentPaymentMandate")))
    r = run(crec=consent_nc, prec=pay_nc)
    check("consent names no creditor -> (e) established with "
          "the note, correspondence established",
          r["overall"] == "correspondence established"
          and r["e"] == sim.EST
          and r["e_note"] == "creditor not named in the consent")

    # Restore the bank's consent to the base shape (A22/A24 left
    # other consents current; payments are built under the
    # bank's current consent, and (e) compares Initiations).
    bank.create_consent(sim.consent_request(sim.make_link(
        sim.mandate_identity(narrow), "AgentMandate")))
    bank.authorise_consent()

    # A20: bank amount spellings
    for amount, expected in (
            ("40", "correspondence established"),
            ("40.0", "correspondence established"),
            ("40.000", "correspondence established"),
            ("40.001", "contradicted")):
        r = run(prec=pay(amount))
        check(f"bank amount '{amount}' -> {expected}",
              r["overall"] == expected)
    # "-40.00" cannot appear in a record valid against the
    # published schema (its amount pattern admits no minus sign),
    # so the schema gate answers before correspondence is read.
    # Deviation from the brief, recorded in EXPECTED-OUTCOMES.md.
    rec = signed_variant(
        payment["body"],
        lambda b: b["Data"]["Instruction"]["InstructedAmount"]
        .update(Amount="-40.00"))
    r = run(prec=rec)
    check("bank amount '-40.00' -> not established: record not "
          "valid against the published schema (deviation, "
          "recorded)", r["overall"] == sim.NE
          and r["overall_detail"] == sim.SCHEMA_DETAIL)

    # A25: a closed mandate naming a payee the open mandate does
    # not allow — the SDK reports it; (d) fails
    bad_payee_chain = sim.chain_for(agent_key, narrow,
                                    sim.MERCHANT2, 4000)
    r = run(chain_tok=bad_payee_chain,
            prec=pay("40.00", ch=bad_payee_chain))
    check("payee not in the open mandate's allowed list -> "
          "contradicted, (d) contradicted on the SDK violation",
          r["overall"] == "contradicted" and r["d"] == sim.CON
          and any("not in allowed list" in v
                  for v in r.get("sdk_violations", [])))

    # A26-A29: the payment's Initiation against the consent's
    OTHER = {"SchemeName": "UK.OBIE.SortCodeAccountNumber",
             "Identification": "65432187654321",
             "Name": "Someone Else"}
    rec = signed_variant(payment["body"], lambda b: b["Data"]
                         ["Initiation"].update(CreditorAccount=OTHER))
    r = run(prec=rec)
    check("Initiation creditor differs -> contradicted, "
          "(e) contradicted",
          r["overall"] == "contradicted" and r["e"] == sim.CON
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)
    rec = signed_variant(payment["body"], lambda b: b["Data"]
                         ["Initiation"].update(DebtorAccount=OTHER))
    r = run(prec=rec)
    check("Initiation debtor differs -> contradicted, "
          "(e) contradicted",
          r["overall"] == "contradicted" and r["e"] == sim.CON
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)
    rec = signed_variant(payment["body"], lambda b: b["Data"]
                         ["Initiation"].update(CreditorAccount={
                             **sim.CREDITOR,
                             "SchemeName": "UK.OBIE.IBAN"}))
    r = run(prec=rec)
    check("same account, different scheme name -> contradicted, "
          "(e) contradicted", r["overall"] == "contradicted"
          and r["e"] == sim.CON
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)
    def drop_creditor(b):
        b["Data"]["Initiation"].pop("CreditorAccount")
    rec = signed_variant(payment["body"], drop_creditor)
    r = run(prec=rec)
    check("Initiation omits the creditor -> contradicted, "
          "(e) contradicted", r["overall"] == "contradicted"
          and r["e"] == sim.CON
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)

    # A31: the consent's status changed after the payment
    rec = signed_variant(consent["body"], lambda b: b["Data"].update(
        StatusUpdateDateTime="2026-12-07T11:00:00Z"))
    r = run(crec=rec)
    check("status changed after the payment -> (f) not "
          "established, overall not established, (a)-(e) "
          "established",
          r["overall"] == sim.NE
          and r["overall_detail"] == sim.F_CHANGED
          and all(r[k] == sim.EST for k in "abcde")
          and r["f"] == sim.NE)

    # A32: the payment's Risk differs from the consent's
    rec = signed_variant(payment["body"], lambda b: b["Risk"].update(
        PaymentContextCode="TransferToSelf"))
    r = run(prec=rec)
    check("Risk differs -> contradicted, (e) contradicted",
          r["overall"] == "contradicted" and r["e"] == sim.CON
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)

    # A33: 40.00 under a monthly periodic limit of 30.00
    rec = signed_variant(consent["body"], lambda b: b["Data"]
                         ["ControlParameters"]["PeriodicLimits"][0]
                         .update(Amount="30.00"))
    r = run(crec=rec)
    check("single payment over the periodic limit -> "
          "contradicted, (e) contradicted, (d) established",
          r["overall"] == "contradicted" and r["e"] == sim.CON
          and r["d"] == sim.EST
          and r["overall_detail"] == sim.CONSISTENCY_DETAIL)

    # A34-A38: the single consent-status rule
    def status_rec(status, sudt):
        return signed_variant(consent["body"], lambda b: b["Data"]
                              .update(Status=status,
                                      StatusUpdateDateTime=sudt))
    r = run(crec=status_rec("CANC", "2026-12-07T09:30:00Z"))
    check("cancelled, updated before the payment -> "
          "contradicted, (f) contradicted naming CANC",
          r["overall"] == "contradicted"
          and "CANC" in r["overall_detail"]
          and all(r[k] == sim.EST for k in "abcde")
          and r["f"] == sim.CON)
    r = run(crec=status_rec("CANC", "2026-12-07T11:30:00Z"))
    check("cancelled, updated after the payment -> not "
          "established", r["overall"] == sim.NE
          and r["overall_detail"] == sim.F_CHANGED
          and r["f"] == sim.NE)
    r = run(crec=status_rec("EXPD", "2026-12-07T09:30:00Z"))
    check("expired, updated before the payment -> contradicted, "
          "(f) contradicted naming EXPD",
          r["overall"] == "contradicted"
          and "EXPD" in r["overall_detail"]
          and r["f"] == sim.CON)
    r = run(crec=status_rec("AUTH", "2026-12-07T10:05:00Z"))
    check("authorised, updated at the payment instant -> "
          "correspondence established",
          r["overall"] == "correspondence established"
          and r["f"] == sim.EST)
    rec = signed_variant(payment["body"], lambda b: b["Data"].update(
        CreationDateTime="2026-12-07T09:02:00Z",
        StatusUpdateDateTime="2026-12-07T09:02:00Z"))
    r = run(prec=rec)
    check("payment created before authorisation -> not "
          "established",
          r["overall"] == sim.NE
          and r["overall_detail"] == sim.F_CHANGED
          and all(r[k] == sim.EST for k in "abcde")
          and r["f"] == sim.NE)

    # A30: a signed body beginning with a byte-order mark
    bom = b"\xef\xbb\xbf" + consent["body_bytes"]
    r = run(crec={"body_bytes": bom,
                  "signature": sim.jws_sign(bom, bank.key)})
    check("byte-order mark -> not established: record not in "
          "the expected encoding",
          r["overall"] == sim.NE
          and r["overall_detail"] == sim.ENCODING_DETAIL)

    # A39: an old authorised consent snapshot, signed at
    # authorisation time, where the bank's consent was later
    # cancelled — the snapshot predates the payment
    snapshot = bank._record(copy.deepcopy(consent["body"]),
                            signed_at=sim.AUTH_TIME)
    r = run(crec=snapshot)
    check("authorised snapshot signed before the payment -> "
          "(f) not established: the consent record predates "
          "the payment",
          r["overall"] == sim.NE and r["f"] == sim.NE
          and r["overall_detail"] == sim.F_PREDATES)

    # A40: a status update earlier than the consent's creation
    rec = signed_variant(consent["body"], lambda b: b["Data"].update(
        StatusUpdateDateTime="2026-12-07T08:00:00Z"))
    r = run(crec=rec)
    check("status update earlier than creation -> (f) not "
          "established: inconsistent record",
          r["overall"] == sim.NE and r["f"] == sim.NE
          and r["overall_detail"] == sim.F_INCONSISTENT)

    # A41: the payee disclosure withheld from the chain itself
    withheld_chain = sim.chain_for(agent_key, reduced, sim.MERCHANT,
                                   4000)
    r = run(chain_tok=withheld_chain,
            prec=pay("40.00", ch=withheld_chain))
    check("payee withheld from the chain -> (d) not "
          "established: the payee constraint is not disclosed",
          r["overall"] == sim.NE and r["d"] == sim.NE
          and r["reasons"].get("d")
          == "the payee constraint is not disclosed")

    # A42: an invalid payment signature with a matching amount
    bad_sig_body = copy.deepcopy(payment["body"])
    bad_sig_body["Links"]["Self"] = "https://bank.example/other"
    r = run(prec={"body_bytes": sim.canonical(bad_sig_body),
                  "signature": payment["signature"]})
    check("invalid payment signature, amount matching -> not "
          "established", r["overall"] == sim.NE
          and r["d"] == sim.NE and r["c"] == sim.NE)

    # A43/A44: the two timestamp forms
    rec = signed_variant(payment["body"], lambda b: b["Data"].update(
        CreationDateTime="2026-12-07T10:05:00.250Z",
        StatusUpdateDateTime="2026-12-07T10:05:00.250Z"))
    r = run(prec=rec)
    check("fractional-seconds creation time -> correspondence "
          "established",
          r["overall"] == "correspondence established")
    rec = signed_variant(payment["body"], lambda b: b["Data"].update(
        CreationDateTime="2026-12-07T15:35:00+05:30",
        StatusUpdateDateTime="2026-12-07T15:35:00+05:30"))
    r = run(prec=rec)
    check("the same instant with an offset -> correspondence "
          "established",
          r["overall"] == "correspondence established")

    # A45: a non-GBP pair (mandate and bank record both EUR,
    # under a consent with EUR limits)
    eur_open = sim.open_mandate(user_key, agent_key, [sim.MERCHANT],
                                5000, 120.0, currency="EUR")
    eur_chain = sim.chain_for(agent_key, eur_open, sim.MERCHANT,
                              4000, currency="EUR")
    bank_e = sim.Bank(defined_structure=True)
    req_e = sim.consent_request(sim.make_link(
        sim.mandate_identity(eur_open), "AgentMandate"))
    req_e["Data"]["ControlParameters"][
        "MaximumIndividualAmount"] = {"Amount": "100.00",
                                      "Currency": "EUR"}
    req_e["Data"]["ControlParameters"]["PeriodicLimits"] = [
        {"PeriodType": "Month", "PeriodAlignment": "Calendar",
         "Amount": "300.00", "Currency": "EUR"}]
    bank_e.create_consent(req_e)
    consent_e = bank_e.authorise_consent()
    pay_e = bank_e.create_payment(sim.payment_request(
        "40.00", sim.make_link(sim.sha256_hex(eur_chain.encode()),
                               "AgentPaymentMandate"),
        currency="EUR"))
    r = sim.check_link(eur_open, eur_chain, consent_e["body_bytes"],
                       consent_e["signature"], pay_e["body_bytes"],
                       pay_e["signature"],
                       bank_e.public_key_pem(),
                       user_pub.export_public())
    check("non-GBP pair -> not established: outside the "
          "example's scope",
          r["overall"] == sim.NE and r["d"] == sim.NE
          and r["reasons"].get("d") == "outside the example's scope")

    # A46: a zero amount
    zero_chain = sim.chain_for(agent_key, narrow, sim.MERCHANT, 0)
    r = run(chain_tok=zero_chain, prec=pay("0.00", ch=zero_chain))
    check("zero amount -> not established",
          r["overall"] == sim.NE and r["d"] == sim.NE
          and r["reasons"].get("d") == "amount-not-positive")

    # A47: a duplicate key in the protected header
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes
    dup_header = (
        b'{"alg":"PS256","alg":"PS256","typ":"JOSE","kid":"'
        + sim.BANK_KID.encode()
        + b'","b64":false,"crit":["b64","' + sim.OB_IAT.encode()
        + b'"],"' + sim.OB_IAT.encode() + b'":1797000000}')
    head = sim.b64u(dup_header)
    sig = bank.key.sign(
        head.encode() + b"." + consent["body_bytes"],
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=32), hashes.SHA256())
    r = run(crec={"body_bytes": consent["body_bytes"],
                  "signature": head + ".." + sim.b64u(sig)})
    check("duplicate key in the protected header -> "
          "header-rejected, not established",
          r["overall"] == sim.NE
          and r["reasons"].get("consent-signature")
          == "header-rejected")

    # A48-A65: authentication guards (0.3.1). For every
    # proposition and every record it depends on (see
    # docs/DEPENDENCIES.md), from the valid case above: the
    # record's signature removed, and the record's body
    # altered in a field the proposition reads with the old
    # signature kept. Expected each time: that proposition is
    # not established and the overall result is not
    # established.
    def unsigned(rec):
        return {"body_bytes": rec["body_bytes"], "signature": None}

    def altered_old_sig(rec, mutate):
        body = copy.deepcopy(rec["body"])
        mutate(body)
        return {"body_bytes": sim.canonical(body),
                "signature": rec["signature"]}

    OTHER_ACCT = {"SchemeName": "UK.OBIE.SortCodeAccountNumber",
                  "Identification": "65432187654321",
                  "Name": "Someone Else"}

    # (b) depends on the consent record
    r = run(crec=unsigned(consent))
    check("consent signature removed -> (b) not established, "
          "overall not established",
          r["b"] == sim.NE and r["overall"] == sim.NE)
    r = run(crec=altered_old_sig(
        consent,
        lambda b: b["Data"]["ControlParameters"]
        ["SupplementaryData"]["AgentMandate"]
        .update(Digest="0" * 64)))
    check("consent link digest altered, old signature kept -> "
          "(b) not established, overall not established",
          r["b"] == sim.NE and r["overall"] == sim.NE)

    # (c) depends on the consent record and the payment record
    r = run(crec=unsigned(consent))
    check("consent signature removed -> (c) not established, "
          "with the reason naming the consent record, overall "
          "not established",
          r["c"] == sim.NE and r["overall"] == sim.NE
          and r["reasons"].get("c") == "consent-signature-absent")
    r = run(crec=altered_old_sig(
        consent, lambda b: b["Data"].update(ConsentId="consent-999")))
    check("consent identifier altered, old signature kept -> "
          "(c) not established, overall not established",
          r["c"] == sim.NE and r["overall"] == sim.NE)
    r = run(prec=unsigned(payment))
    check("payment signature removed -> (c) not established, "
          "overall not established",
          r["c"] == sim.NE and r["overall"] == sim.NE)
    r = run(prec=altered_old_sig(
        payment, lambda b: b["Data"].update(ConsentId="consent-999")))
    check("payment consent identifier altered, old signature "
          "kept -> (c) not established, overall not established",
          r["c"] == sim.NE and r["overall"] == sim.NE)

    # (d) depends on the payment record
    r = run(prec=unsigned(payment))
    check("payment signature removed -> (d) not established, "
          "overall not established",
          r["d"] == sim.NE and r["overall"] == sim.NE)
    r = run(prec=altered_old_sig(
        payment,
        lambda b: b["Data"]["Instruction"]["InstructedAmount"]
        .update(Amount="75.00")))
    check("payment amount altered, old signature kept -> (d) "
          "not established, overall not established",
          r["d"] == sim.NE and r["overall"] == sim.NE)

    # (e) depends on the consent record and the payment record
    r = run(crec=unsigned(consent))
    check("consent signature removed -> (e) not established, "
          "overall not established",
          r["e"] == sim.NE and r["overall"] == sim.NE)
    r = run(crec=altered_old_sig(
        consent,
        lambda b: b["Data"]["Initiation"]
        .update(CreditorAccount=OTHER_ACCT)))
    check("consent Initiation creditor altered, old signature "
          "kept -> (e) not established, overall not established",
          r["e"] == sim.NE and r["overall"] == sim.NE)
    r = run(prec=unsigned(payment))
    check("payment signature removed -> (e) not established, "
          "overall not established",
          r["e"] == sim.NE and r["overall"] == sim.NE)
    r = run(prec=altered_old_sig(
        payment,
        lambda b: b["Data"]["Instruction"]
        .update(CreditorAccount=OTHER_ACCT)))
    check("payment Instruction creditor altered, old "
          "signature kept -> (e) not established, overall not "
          "established",
          r["e"] == sim.NE and r["overall"] == sim.NE)

    # (f) depends on the consent record and the payment record
    r = run(crec=unsigned(consent))
    check("consent signature removed -> (f) not established, "
          "overall not established",
          r["f"] == sim.NE and r["overall"] == sim.NE)
    r = run(crec=altered_old_sig(
        consent, lambda b: b["Data"].update(Status="CANC")))
    check("consent status altered, old signature kept -> (f) "
          "not established, overall not established",
          r["f"] == sim.NE and r["overall"] == sim.NE)
    r = run(prec=unsigned(payment))
    check("payment signature removed -> (f) not established, "
          "with the reason naming the payment record, overall "
          "not established",
          r["f"] == sim.NE and r["overall"] == sim.NE
          and r["reasons"].get("f") == "payment-signature-absent")
    r = run(prec=altered_old_sig(
        payment,
        lambda b: b["Data"].update(
            CreationDateTime="2026-12-07T10:06:00Z")))
    check("payment creation time altered, old signature kept "
          "-> (f) not established, overall not established",
          r["f"] == sim.NE and r["overall"] == sim.NE)

    # A66: both records authenticated and naming different
    # consents -> (c) contradicted
    rec = signed_variant(
        payment["body"],
        lambda b: b["Data"].update(ConsentId="consent-999"))
    r = run(prec=rec)
    check("both records authenticated, payment names another "
          "consent -> (c) contradicted",
          r["c"] == sim.CON
          and r["reasons"].get("c")
          == "payment-names-another-consent")

    # A67: both records authenticated, consent authorised,
    # times in order -> (f) established
    r = run()
    check("both records authenticated, consent authorised, "
          "times in order -> (f) established",
          r["f"] == sim.EST
          and r["overall"] == "correspondence established")

    # A68 onwards: protected-header validation (0.3.2). For
    # the consent signature and for the payment signature in
    # turn, each member of the genuine header is replaced in
    # turn by each value in SUBSTITUTIONS — and, for crit,
    # also by an object with the two expected names as keys —
    # keeping the genuine signature part, so a substituted
    # header the rule admits fails the signature check
    # instead. 85 substitutions per signature, 170 in total.
    # Expected each time: no exception; the signature state
    # as labelled ("header-rejected": the validation rejects
    # the header before the signature is checked; "invalid":
    # the substituted signing-time claim 0 or 1 satisfies the
    # header rule but is not the value that was signed, so
    # the signature does not verify); every proposition that
    # reads that record is not established; the overall
    # result is not established.
    #
    # EXCLUDED substitution, listed explicitly: b64 = false,
    # once per signature. It is in fact the valid value —
    # identical to the genuine header of the case above
    # (both genuine headers carry alg "PS256", kid
    # sim.BANK_KID, b64 false, crit ["b64", sim.OB_IAT], the
    # signing-time claim an epoch integer and typ "JOSE") —
    # so it reproduces the genuine header exactly, and for
    # it the expectation is instead state "ok" and the
    # unmodified result, correspondence established. No
    # other substituted value equals its genuine value.
    import json as _json

    SUBSTITUTIONS = [None, True, False, 0, 1, -1, 1.5,
                     10 ** 30, "", "x", [], [1], [None, "b64"],
                     {}]
    MEMBERS = ["alg", "kid", "b64", "crit", sim.OB_IAT, "typ"]
    READS = {"consent": "bcef", "payment": "cdef"}

    def genuine_header(rec):
        head = rec["signature"].split("..")[0]
        return _json.loads(sim.b64u_decode(head))

    def with_header(rec, header):
        return (sim.b64u(sim.canonical(header)) + ".."
                + rec["signature"].split("..")[1])

    for which, base_rec in (("consent", consent),
                            ("payment", payment)):
        genuine = genuine_header(base_rec)
        for member in MEMBERS:
            values = list(SUBSTITUTIONS)
            if member == "crit":
                values.append({"b64": True, sim.OB_IAT: True})
            for value in values:
                header = dict(genuine)
                header[member] = value
                jws = with_header(base_rec, header)
                label = (f"header substitution: {which} "
                         f"{member} = {_json.dumps(value)}")
                try:
                    state = sim.verify_bank_signature(
                        base_rec["body_bytes"], jws,
                        bank.public_key())[0]
                    if which == "consent":
                        r = run(crec={
                            "body_bytes": base_rec["body_bytes"],
                            "signature": jws})
                    else:
                        r = run(prec={
                            "body_bytes": base_rec["body_bytes"],
                            "signature": jws})
                except Exception:
                    check(label + " -> no exception", False)
                    continue
                if member == "b64" and value is False:
                    check(label + " -> the valid value: state "
                          "ok, correspondence established",
                          state == "ok"
                          and r["overall"]
                          == "correspondence established")
                    continue
                expected_state = (
                    "invalid" if member == sim.OB_IAT
                    and type(value) is int and value in (0, 1)
                    else "header-rejected")
                check(label + f" -> {expected_state}, the "
                      "record's propositions not established, "
                      "overall not established",
                      state == expected_state
                      and all(r[k] == sim.NE
                              for k in READS[which])
                      and r["overall"] == sim.NE)

    # Malformed headers and signature strings (0.3.2). For
    # each signature in turn: a protected header that is a
    # JSON array, a string, a number and null; one that is
    # not JSON; one that is not valid base64url; a signature
    # string with no separator and with two separators; and
    # a signature that is an integer, a list and bytes.
    # Eleven malformed items per signature, 22 in total.
    # Expected each time: no exception; the state as
    # labelled; every proposition that reads that record not
    # established; the overall result not established. (A
    # signature of the wrong type is answered "invalid" by
    # verify_bank_signature directly; through check_link the
    # input gate answers, with every proposition not
    # established.)
    for which, base_rec in (("consent", consent),
                            ("payment", payment)):
        body = base_rec["body_bytes"]
        sig_part = base_rec["signature"].split("..")[1]

        def run_with(jws, which=which, body=body):
            rec = {"body_bytes": body, "signature": jws}
            if which == "consent":
                return run(crec=rec)
            return run(prec=rec)

        malformed = [
            ("a JSON array",
             sim.b64u(sim.canonical(["b64", sim.OB_IAT]))
             + ".." + sig_part, "header-rejected"),
            ("a string", sim.b64u(sim.canonical("x"))
             + ".." + sig_part, "header-rejected"),
            ("a number", sim.b64u(b"123") + ".." + sig_part,
             "header-rejected"),
            ("null", sim.b64u(b"null") + ".." + sig_part,
             "header-rejected"),
            ("not JSON",
             sim.b64u(b"not json") + ".." + sig_part,
             "invalid"),
            ("not valid base64url", "###" + ".." + sig_part,
             "invalid"),
            ("no separator",
             base_rec["signature"].split("..")[0], "invalid"),
            ("two separators",
             base_rec["signature"] + "..x", "invalid"),
        ]
        for name, jws, expected_state in malformed:
            label = (f"malformed signature: {which} header "
                     f"is {name}")
            try:
                state = sim.verify_bank_signature(
                    body, jws, bank.public_key())[0]
                r = run_with(jws)
                ok = state == expected_state \
                    and all(r[k] == sim.NE
                            for k in READS[which]) \
                    and r["overall"] == sim.NE
            except Exception:
                ok = False
            check(label + f" -> {expected_state}, the "
                  "record's propositions not established, "
                  "overall not established", ok)

        for name, bad_sig in (("an integer", 123),
                              ("a list", ["x"]),
                              ("bytes", b"x..y")):
            label = (f"malformed signature: {which} "
                     f"signature is {name}")
            try:
                state = sim.verify_bank_signature(
                    body, bad_sig, bank.public_key())[0]
                ok_state = state == "invalid"
            except Exception:
                ok_state = False
            check(label + " -> invalid from "
                  "verify_bank_signature, no exception",
                  ok_state)
            try:
                r = run_with(bad_sig)
                ok = all(r[k] == sim.NE for k in "abcdef") \
                    and r["overall"] == sim.NE
            except Exception:
                ok = False
            check(label + " -> check_link: not established, "
                  "no exception", ok)

    # Meta-test (0.3.2): the checker-error catch-all in
    # check_link must never have fired, in any adversarial
    # test above.
    check("meta: no adversarial result carries the "
          "checker-error reason",
          not any("checker-error" in str(r.get("reasons", {}))
                  for r in sim.CHECK_LINK_RESULTS))

    failed = [label for label, ok in RESULTS if not ok]
    print(f"adversarial: {len(RESULTS) - len(failed)}/"
          f"{len(RESULTS)} assertions passed")
    if failed:
        print("adversarial FAILED:", failed)
        return 1
    print("adversarial RESULT: all expected results asserted and "
          "matched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
