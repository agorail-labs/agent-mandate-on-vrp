#!/usr/bin/env python3
"""agent-mandate-on-vrp 0.3.2 — an illustrative case study.

Linking an agent payment mandate to a VRP consent: whether
bank-defined supplementary data in UK Open Banking Variable
Recurring Payments resources could carry cryptographic
commitments to externally evaluated agent payment mandates.

The checker takes only raw inputs — the open mandate token, the
mandate chain token, the consent and payment responses as raw
bytes with their signatures, the bank's public key and the
customer's public key — verifies each signature, then parses and
evaluates those exact bytes. It reports six propositions
separately, each as established, contradicted or not
established.

Parties, keys and the bank are simulated. Expected outcomes are
in EXPECTED-OUTCOMES.md; every one is asserted here and the
program exits non-zero on a mismatch.

Run:  python src/simulate.py     (from the package root)
"""

import base64
import copy
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "vendor" / "ap2-sdk"))

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from jsonschema import Draft7Validator, FormatChecker, RefResolver
from jwcrypto.jwk import JWK

from ap2.sdk.generated.open_payment_mandate import (
    AllowedPayees, AmountRange, Budget, ExecutionDate, OpenPaymentMandate)
from ap2.sdk.generated.payment_mandate import PaymentMandate
from ap2.sdk.generated.types.amount import Amount
from ap2.sdk.generated.types.merchant import Merchant
from ap2.sdk.generated.types.payment_instrument import PaymentInstrument
from ap2.sdk.mandate import MandateClient
from ap2.sdk.constraints import MandateContext
from ap2.sdk.payment_mandate_chain import PaymentMandateChain

BUILD = ROOT / "build"
SPEC = json.loads((ROOT / "spec" / "vrp-openapi.json").read_text())

CONSENT_TIME = "2026-12-07T09:00:00Z"
AUTH_TIME = "2026-12-07T09:05:00Z"
PAYMENT_TIME = "2026-12-07T10:05:00Z"
CONSENT_ID = "consent-001"
PAYMENT_ID = "vrp-001"
CHECK_AUD = "checker"
CHECK_NONCE = "checker-nonce"
BANK_KID = "bank-sim-key-1"
# the UK profile's signing-time header claim (Read/Write API
# Profile v4.0.1, message signing): the header must contain
# http://openbanking.org.uk/iat and crit must list it
OB_IAT = "http://openbanking.org.uk/iat"
# presented records are signed when the bank issues the
# response; a consent record presented to the checker is the
# retrieval response, signed at this time (after the payments
# in the fixtures). A record signed earlier is a snapshot —
# see proposition (f).
RETRIEVAL_TIME = "2026-12-07T12:00:00Z"
# the three proposition outcomes (0.3.0)
EST = "established"
CON = "contradicted"
NE = "not established"
# The statuses a payment resource may carry (UK Open Banking
# v4.0.1, Domestic VRPs, GET /domestic-vrps/{DomesticVRPId}: the
# ExternalPaymentTransactionStatus1Code list; the response
# schema's code set is the same twelve).
PAYMENT_STATUSES = {"RCVD", "PDNG", "ACTC", "ACCP", "ACFC", "ACSP",
                    "ACWC", "ACSC", "ACWP", "ACCC", "BLCK", "RJCT"}
REJECTED_DETAIL = "the bank recorded the instruction as rejected"
AMBIGUOUS_DETAIL = "ambiguous record"
SCHEMA_DETAIL = "record not valid against the published schema"
CONSISTENCY_DETAIL = ("the bank's payment record is not "
                      "consistent with the consent it names")
ENCODING_DETAIL = "record not in the expected encoding"
F_PREDATES = "the consent record predates the payment"
F_INCONSISTENT = "inconsistent record"
F_CHANGED = ("the consent's status changed after the payment "
             "was made")
# Synthetic fixture value. The SDK does not issue the checkout
# artifact PaymentMandate.transaction_id is defined over (see
# docs/SOURCES.md, R2), so no value derivable here follows that
# definition; this string is a fixture label, nothing more.
SYNTHETIC_TXID = "synthetic-fixture-0001"

MERCHANT = Merchant(id="merchant-001", name="Example Groceries Ltd")
MERCHANT2 = Merchant(id="merchant-002", name="Other Merchant Ltd")

RESULTS = []
FIXTURES = 0


def check(label, ok):
    RESULTS.append((label, bool(ok)))
    print(("PASS " if ok else "FAIL ") + label)
    return ok


def canonical(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64u_decode_strict(text: str) -> bytes:
    """Strict base64url: only the URL-safe alphabet, correct
    padding, no ignored characters."""
    if not isinstance(text, str) or not text:
        raise ValueError("not a base64url segment")
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
           "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        raise ValueError("character outside the base64url alphabet")
    return base64.b64decode(text + "=" * (-len(text) % 4),
                            altchars=b"-_", validate=True)


def parse_rfc3339(text):
    """The one date-time parser: any valid RFC 3339 form,
    normalised to UTC. Offset-less and date-only values are
    rejected. Date-only windows (the mandate's execution-date
    constraint) are evaluated in UTC — see proposition (d)."""
    if not isinstance(text, str):
        raise ValueError("not a string")
    t = text.strip()
    if t.endswith(("Z", "z")):
        t = t[:-1] + "+00:00"
    dt = datetime.fromisoformat(t)
    if dt.tzinfo is None:
        raise ValueError("offset-less date-time")
    return dt.astimezone(timezone.utc)


def mandate_identity(token: str) -> str:
    """The one identity rule: SHA-256 of the issuer-signed JWT
    component — the part identical across every valid presentation
    of one issued mandate (R1)."""
    return sha256_hex(token.split("~")[0].encode())


def chain_open_identity(chain_token: str) -> str:
    first_hop = chain_token.split("~~")[0]
    return sha256_hex(first_hop.split("~")[0].encode())


# ---------------------------------------------------------------- schema

def schema_errors(schema_name, obj):
    resolver = RefResolver.from_schema(SPEC)
    validator = Draft7Validator(
        {"$ref": f"#/components/schemas/{schema_name}"},
        resolver=resolver, format_checker=FormatChecker())
    return sorted(validator.iter_errors(obj), key=lambda e: e.json_path)


def assert_valid(schema_name, obj, label):
    global FIXTURES
    FIXTURES += 1
    errors = schema_errors(schema_name, obj)
    if errors:
        print("  schema errors:", [e.message for e in errors][:3])
    return check(f"valid against {schema_name}: {label}", not errors)


# ------------------------------------------------------------- link schema

HEXCHARS = set("0123456789abcdef")


def validate_link(element, key_name) -> bool:
    """The explicit link schema, enforced by the bank and by the
    checker. Never raises: malformed input returns False."""
    try:
        if not isinstance(element, dict) or set(element) != {key_name}:
            return False
        inner = element[key_name]
        if not isinstance(inner, dict):
            return False
        if set(inner) != {"Format", "DigestAlgorithm", "Digest"}:
            return False
        if inner["Format"] != "ap2/sd-jwt":
            return False
        if inner["DigestAlgorithm"] != "sha-256":
            return False
        digest = inner["Digest"]
        if not isinstance(digest, str) or len(digest) != 64:
            return False
        return all(c in HEXCHARS for c in digest)
    except Exception:
        return False


def make_link(digest_hex: str, key_name: str) -> dict:
    return {key_name: {"Format": "ap2/sd-jwt",
                       "DigestAlgorithm": "sha-256",
                       "Digest": digest_hex}}


# ---------------------------------------------------------------- keys

def make_ec_key(kid):
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = JWK.from_pyca(key)
    d = json.loads(jwk.export())
    d["kid"] = kid
    return JWK.from_json(json.dumps(d))


def make_cnf(key):
    return {"jwk": json.loads(key.export_public())}


# ------------------------------------------------------- bank signatures

def _epoch(iso_text):
    return int(parse_rfc3339(iso_text).timestamp())


def jws_sign(body: bytes, rsa_key, header_overrides=None,
             pkcs1v15=False, signed_at=None) -> str:
    if signed_at is None:
        signed_at = _epoch(RETRIEVAL_TIME)
    header = {"alg": "PS256", "typ": "JOSE", "kid": BANK_KID,
              "b64": False, "crit": ["b64", OB_IAT],
              OB_IAT: signed_at}
    if header_overrides:
        header.update(header_overrides)
    head = b64u(canonical(header))
    signing_input = head.encode() + b"." + body
    if pkcs1v15:
        signature = rsa_key.sign(signing_input, padding.PKCS1v15(),
                                 hashes.SHA256())
    else:
        signature = rsa_key.sign(
            signing_input,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=32), hashes.SHA256())
    return head + ".." + b64u(signature)


def _no_dupes(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise DuplicateKeyError(k)
        obj[k] = v
    return obj


# the latest signing time the header rule admits:
# 9999-12-31T23:59:59Z
MAX_SIGNING_TIME = 253402300799

_HEADER_MEMBERS = {"alg", "typ", "kid", "b64", "crit", OB_IAT}


def _validate_protected_header(header) -> bool:
    """The explicit protected-header rule, applied before any
    use of the header's members and before the signature is
    checked. Every test is total over JSON values: no
    operation here can raise, whatever the header contains.
    The header must be a JSON object in which: alg is the
    string "PS256"; kid is the string for the known key; b64
    is the boolean false; crit is a JSON array of exactly two
    strings, the b64 parameter name and the signing-time
    claim name, each once; the signing-time claim is an
    integer that is not a boolean, not negative and not
    later than 9999-12-31T23:59:59Z; typ, if present, is the
    string "JOSE"; and no other member is present."""
    if not isinstance(header, dict):
        return False
    if not set(header) <= _HEADER_MEMBERS:
        return False
    if not isinstance(header.get("alg"), str) \
            or header["alg"] != "PS256":
        return False
    if not isinstance(header.get("kid"), str) \
            or header["kid"] != BANK_KID:
        return False
    if header.get("b64") is not False:
        return False
    crit = header.get("crit")
    if not isinstance(crit, list) or len(crit) != 2 \
            or not all(isinstance(name, str) for name in crit) \
            or set(crit) != {"b64", OB_IAT}:
        return False
    signed_at = header.get(OB_IAT)
    if not isinstance(signed_at, int) \
            or isinstance(signed_at, bool) \
            or signed_at < 0 or signed_at > MAX_SIGNING_TIME:
        return False
    if "typ" in header and (not isinstance(header["typ"], str)
                            or header["typ"] != "JOSE"):
        return False
    return True


def verify_bank_signature(body: bytes, jws, bank_pub):
    """Returns (state, header): state is 'ok', 'absent',
    'invalid' or 'header-rejected'; header is the parsed
    protected header when the signature verifies, else None.
    The protected header is decoded strictly and parsed with
    the same duplicate-key refusal as the bodies, and is
    validated explicitly (see _validate_protected_header)
    before the signature is checked: anything the rule does
    not admit is 'header-rejected'; a signature that does
    not verify over a header the rule admits is 'invalid'."""
    if jws is None:
        return "absent", None
    try:
        head, sig = jws.split("..")
        header = json.loads(b64u_decode_strict(head),
                            object_pairs_hook=_no_dupes)
    except DuplicateKeyError:
        return "header-rejected", None
    except Exception:
        return "invalid", None
    if not _validate_protected_header(header):
        return "header-rejected", None
    try:
        signature = b64u_decode_strict(sig)
        bank_pub.verify(signature, head.encode() + b"." + body,
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                    salt_length=32), hashes.SHA256())
        return "ok", header
    except Exception:
        return "invalid", None


# ---------------------------------------------------------------- mandates

MC = MandateClient()


def open_mandate(user_key, agent_key, payees, amount_max, budget_max,
                 currency="GBP"):
    return MC.create(payloads=[OpenPaymentMandate(
        constraints=[
            AllowedPayees(allowed=payees),
            AmountRange(currency=currency, max=amount_max),
            ExecutionDate(not_before="2026-12-01",
                          not_after="2026-12-31"),
            Budget(max=budget_max, currency=currency)],
        cnf=make_cnf(agent_key), iat=1796083200, exp=1827532800)],
        issuer_key=user_key)


def chain_for(agent_key, open_tok, merchant, amount_minor,
              currency="GBP"):
    closed = PaymentMandate(
        transaction_id=SYNTHETIC_TXID, payee=merchant,
        payment_amount=Amount(amount=amount_minor,
                              currency=currency),
        payment_instrument=PaymentInstrument(id="pi-1", type="credit"))
    return MC.present(agent_key, open_tok, [closed],
                      aud=CHECK_AUD, nonce=CHECK_NONCE)


def reduced_presentation(token: str, merchant_id: str) -> str:
    """A different valid presentation of the same issued mandate:
    the merchant disclosure withheld (holder-side disclosure
    selection, the SD-JWT presentation mechanism)."""
    parts = token.split("~")
    jwt, discs = parts[0], [p for p in parts[1:] if p]

    def claim(d):
        return json.loads(b64u_decode(d))

    keep = [d for d in discs
            if not (isinstance(claim(d)[1], dict)
                    and claim(d)[1].get("id") == merchant_id)]
    return jwt + "~" + "~".join(keep) + "~"


def payee_fully_disclosed(chain_token: str) -> bool:
    """Whether the chain's disclosed delegate_payload shows the
    allowed-payee list in full. An element present only as a
    digest reference ({"...": digest}, the sd-jwt library's
    SD_LIST_PREFIX) is an undisclosed element: it can be told
    apart from a genuinely empty list, which shows []. If the
    payload disclosure itself is withheld the chain does not
    verify at all, and this function is not reached."""
    try:
        hop1 = chain_token.split("~~")[0]
        parts = [p for p in hop1.split("~")[1:] if p]
        present = {b64u(hashlib.sha256(p.encode()).digest())
                   for p in parts}
        for part in parts:
            arr = json.loads(b64u_decode(part))
            value = arr[1] if len(arr) == 2 else arr[2]
            if isinstance(value, dict) and "constraints" in value:
                for constraint in value["constraints"]:
                    if constraint.get("type") == \
                            "payment.allowed_payees":
                        return not any(
                            isinstance(el, dict)
                            and el.get("...") not in present
                            for el in constraint.get("allowed", []))
    except Exception:
        pass
    return True


# ---------------------------------------------------------------- records

DEBTOR = {"SchemeName": "UK.OBIE.SortCodeAccountNumber",
          "Identification": "12345612345678", "Name": "A Customer"}
CREDITOR = {"SchemeName": "UK.OBIE.SortCodeAccountNumber",
            "Identification": "87654387654321",
            "Name": "Example Groceries Ltd"}
INITIATION = {"DebtorAccount": DEBTOR, "CreditorAccount": CREDITOR,
              "RemittanceInformation": {"Unstructured": ["Groceries"]}}
RISK = {"PaymentContextCode": "EcommerceMerchantInitiatedPayment"}
CONTROL_PARAMETERS = {
    "ValidFromDateTime": "2026-12-01T00:00:00Z",
    "ValidToDateTime": "2027-11-30T23:59:59Z",
    "MaximumIndividualAmount": {"Amount": "100.00", "Currency": "GBP"},
    "PeriodicLimits": [{"PeriodType": "Month",
                        "PeriodAlignment": "Calendar",
                        "Amount": "300.00", "Currency": "GBP"}],
    "VRPType": ["UK.OBIE.VRPType.Other"],
    "PSUAuthenticationMethods": ["UK.OBIE.SCANotRequired"],
    "PSUInteractionTypes": ["OffSession"]}

REJECT_SENTENCE = ("The ASPSP must reject a consent request that has "
                   "`Data.ControlParameters.SupplementaryData` that it "
                   "cannot process.")
REJECT_SENTENCE_PAYMENT = ("The ASPSP must reject a payment that has "
                           "`Data.Instruction.SupplementaryData` that "
                           "it cannot process.")


class _Absent:
    pass


_ABSENT = _Absent()


class Bank:
    """Simulated ASPSP. defined_structure: whether this bank has
    defined and documented a SupplementaryData structure (the one
    this example uses). Consent lifecycle per the standard:
    created AWAU, then authorised (AUTH). Payments are recorded
    with status RCVD at creation."""

    def __init__(self, defined_structure=True):
        self.defined_structure = defined_structure
        self.key = rsa.generate_private_key(65537, 2048)
        self.consents = {}

    def public_key_pem(self):
        return self.key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    def public_key(self):
        return serialization.load_pem_public_key(
            self.public_key_pem().encode())

    def _record(self, obj, signed_at=None):
        body = canonical(obj)
        if signed_at is None:
            # a consent record presented to a checker is the
            # retrieval response, signed at retrieval; a payment
            # record is signed at its creation
            if "ControlParameters" in obj.get("Data", {}):
                signed_at = RETRIEVAL_TIME
            else:
                signed_at = obj["Data"]["CreationDateTime"]
        return {"body": obj, "body_bytes": body,
                "signature": jws_sign(body, self.key,
                                      signed_at=_epoch(signed_at))}

    def _supp_rejection(self, supp, key_name, sentence):
        if supp is _ABSENT:
            return None
        if not self.defined_structure or not validate_link(supp,
                                                           key_name):
            return {"rejected": True,
                    "reason": "cannot process SupplementaryData",
                    "requirement": sentence}
        return None

    def create_consent(self, request):
        cp = request["Data"]["ControlParameters"]
        supp = cp.get("SupplementaryData", _ABSENT)
        rejection = self._supp_rejection(supp, "AgentMandate",
                                         REJECT_SENTENCE)
        if rejection:
            return rejection
        if schema_errors("OBDomesticVRPConsentRequest", request):
            return {"rejected": True, "reason": "schema-invalid request"}
        response = {
            "Data": {"ConsentId": CONSENT_ID,
                     "CreationDateTime": CONSENT_TIME,
                     "Status": "AWAU",
                     "StatusUpdateDateTime": CONSENT_TIME,
                     "ControlParameters": copy.deepcopy(cp),
                     "Initiation": copy.deepcopy(
                         request["Data"]["Initiation"]),
                     "DebtorAccount": copy.deepcopy(DEBTOR),
                     "ReadRefundAccount": "No"},
            "Risk": copy.deepcopy(request["Risk"]),
            "Links": {"Self": "https://bank.example/open-banking/v4.0/"
                              f"pisp/domestic-vrp-consents/{CONSENT_ID}"},
            "Meta": {}}
        record = self._record(response)
        self.consents[CONSENT_ID] = record
        return record

    def authorise_consent(self, consent_id=CONSENT_ID):
        created = self.consents[consent_id]
        obj = copy.deepcopy(created["body"])
        obj["Data"]["Status"] = "AUTH"
        obj["Data"]["StatusUpdateDateTime"] = AUTH_TIME
        record = self._record(obj)
        self.consents[consent_id] = record
        return record

    def create_payment(self, request, time=PAYMENT_TIME):
        instr = request["Data"]["Instruction"]
        supp = instr.get("SupplementaryData", _ABSENT)
        rejection = self._supp_rejection(supp, "AgentPaymentMandate",
                                         REJECT_SENTENCE_PAYMENT)
        if rejection:
            return rejection
        if schema_errors("OBDomesticVRPRequest", request):
            return {"rejected": True, "reason": "schema-invalid request"}
        consent = self.consents[request["Data"]["ConsentId"]]["body"]
        if consent["Data"]["Status"] != "AUTH":
            return {"rejected": True, "reason": "consent not AUTH"}
        amount = Decimal(instr["InstructedAmount"]["Amount"])
        cp = consent["Data"]["ControlParameters"]
        if amount > Decimal(cp["MaximumIndividualAmount"]["Amount"]):
            return {"rejected": True,
                    "reason": "U014 MaximumIndividualAmount"}
        if amount > Decimal(cp["PeriodicLimits"][0]["Amount"]):
            return {"rejected": True, "reason": "U014 PeriodicLimits"}
        response = {
            "Data": {"DomesticVRPId": PAYMENT_ID,
                     "ConsentId": CONSENT_ID,
                     "CreationDateTime": time,
                     "Status": "RCVD",
                     "StatusUpdateDateTime": time,
                     "Initiation": copy.deepcopy(
                         request["Data"]["Initiation"]),
                     "Instruction": copy.deepcopy(instr),
                     "DebtorAccount": copy.deepcopy(DEBTOR)},
            "Risk": copy.deepcopy(request["Risk"]),
            "Links": {"Self": "https://bank.example/open-banking/v4.0/"
                              f"pisp/domestic-vrps/{PAYMENT_ID}"},
            "Meta": {}}
        return self._record(response)


def consent_request(supp=_ABSENT):
    cp = copy.deepcopy(CONTROL_PARAMETERS)
    if supp is not _ABSENT:
        cp["SupplementaryData"] = supp
    return {"Data": {"ControlParameters": cp,
                     "Initiation": copy.deepcopy(INITIATION),
                     "ReadRefundAccount": "No"},
            "Risk": copy.deepcopy(RISK)}


def payment_request(amount_str, supp=_ABSENT, currency="GBP"):
    instr = {"InstructionIdentification": "instr-001",
             "EndToEndIdentification": "e2e-001",
             "InstructedAmount": {"Amount": amount_str,
                                  "Currency": currency},
             "CreditorAccount": copy.deepcopy(CREDITOR),
             "RemittanceInformation": {"Unstructured": ["Groceries"]}}
    if supp is not _ABSENT:
        instr["SupplementaryData"] = supp
    return {"Data": {"ConsentId": CONSENT_ID,
                     "PSUAuthenticationMethod": "UK.OBIE.SCANotRequired",
                     "PSUInteractionType": "OffSession",
                     "VRPType": "UK.OBIE.VRPType.Other",
                     "Initiation": copy.deepcopy(INITIATION),
                     "Instruction": instr},
            "Risk": copy.deepcopy(RISK)}


# ---------------------------------------------------------------- checker

class DuplicateKeyError(ValueError):
    pass


def _check_link_impl(open_token, chain_token,
                     consent_body: bytes, consent_sig,
                     payment_body: bytes, payment_sig,
                     bank_pub_pem: str, customer_pub_jwk: str) -> dict:
    """The checker implementation. check_link (below) is the
    one entry point: it calls this and adds the never-raises
    guarantee. Takes only raw inputs; verifies each
    signature, then parses and evaluates those exact bytes.
    Reports propositions (a)-(f) separately, each as
    "established", "contradicted" or "not established": a
    proposition is established or contradicted only on
    authenticated evidence."""
    out = {k: NE for k in "abcdef"}
    out.update({
        "e_note": "", "reasons": {}, "overall": NE,
        "overall_detail": "",
        "payee": "not established: no authenticated mapping",
        "budget": "single-payment feasibility is evaluated "
                  "assuming no prior spend; actual cumulative "
                  "compliance is not established without the "
                  "complete payment history",
        "periodic": "single-payment feasibility is evaluated "
                    "assuming no prior spend; actual cumulative "
                    "compliance is not established without the "
                    "complete payment history"})
    if not isinstance(open_token, str) \
            or not isinstance(chain_token, str) \
            or not isinstance(consent_body, bytes) \
            or not isinstance(payment_body, bytes) \
            or not (consent_sig is None
                    or isinstance(consent_sig, str)) \
            or not (payment_sig is None
                    or isinstance(payment_sig, str)) \
            or not isinstance(bank_pub_pem, str) \
            or not isinstance(customer_pub_jwk, str):
        out["reasons"]["inputs"] = "invalid-input-types"
        return out
    try:
        bank_pub = serialization.load_pem_public_key(
            bank_pub_pem.encode())
        customer_pub = JWK.from_json(customer_pub_jwk)
    except Exception:
        out["reasons"]["inputs"] = "unparseable-key"
        return out

    # a body that begins with a byte-order mark is not in the
    # expected encoding
    if consent_body.startswith(b"\xef\xbb\xbf") \
            or payment_body.startswith(b"\xef\xbb\xbf"):
        out["overall_detail"] = ENCODING_DETAIL
        out["reasons"]["encoding"] = "byte-order-mark"
        return out

    consent_sig_state, consent_header = verify_bank_signature(
        consent_body, consent_sig, bank_pub)
    payment_sig_state, _ = verify_bank_signature(
        payment_body, payment_sig, bank_pub)
    out["reasons"]["consent-signature"] = consent_sig_state
    out["reasons"]["payment-signature"] = payment_sig_state

    # (a) credential authenticity. The SDK's own constraint
    # verification is also run here and its violations kept for
    # (d). A verified chain that belongs to a different issued
    # mandate is contradicted; a mandate or chain that cannot
    # be verified — including one expired when the checker
    # runs — is not established.
    payloads = None
    sdk_violations = None
    open_verified = False
    chain_verified = False
    try:
        MC.verify(open_token, customer_pub,
                  payload_type=OpenPaymentMandate)
        open_verified = True
        payloads = MC.verify(
            chain_token, key_or_provider=lambda _t: customer_pub,
            expected_aud=CHECK_AUD, expected_nonce=CHECK_NONCE)
        chain_verified = True
        sdk_violations = PaymentMandateChain.parse(payloads).verify(
            mandate_context=MandateContext())
        out["sdk_violations"] = sdk_violations
        if chain_open_identity(chain_token) \
                == mandate_identity(open_token):
            out["a"] = EST
        else:
            out["a"] = CON
            out["reasons"]["a"] = "chain-belongs-to-another-mandate"
    except Exception as e:
        out["reasons"]["a"] = ("mandate-verification-failed: "
                               + type(e).__name__)

    # parse the authenticated bytes with a parser that refuses an
    # object containing the same key twice, at any depth
    try:
        consent = json.loads(consent_body,
                             object_pairs_hook=_no_dupes)
        payment = json.loads(payment_body,
                             object_pairs_hook=_no_dupes)
    except DuplicateKeyError:
        out["overall_detail"] = AMBIGUOUS_DETAIL
        out["reasons"]["parse"] = "duplicate-key"
        return out
    except Exception:
        out["reasons"]["parse"] = "unparseable body"
        return out

    # schema gate: after verifying the signatures and before
    # reading any field, validate the authenticated bodies against
    # the published schema, with date-time format checking
    if schema_errors("OBDomesticVRPConsentResponse", consent) \
            or schema_errors("OBDomesticVRPResponse", payment):
        out["overall_detail"] = SCHEMA_DETAIL
        out["reasons"]["schema"] = "invalid-record"
        return out

    consent_status = consent["Data"].get("Status")
    payment_status = payment["Data"].get("Status")

    # (b) consent commitment: the bank's signature verifies and
    # the consent commits to this open mandate (link + digest).
    # The identity digest is taken over the open mandate token
    # as presented, so the mandate must have verified (under
    # (a)) before the comparison is made.
    if consent_sig_state != "ok":
        out["reasons"]["b"] = f"signature-{consent_sig_state}"
    elif not open_verified:
        out["reasons"]["b"] = "mandate-not-verified"
    else:
        supp = consent["Data"]["ControlParameters"].get(
            "SupplementaryData")
        if supp is None:
            out["reasons"]["b"] = "no-link-element"
        elif not validate_link(supp, "AgentMandate"):
            out["reasons"]["b"] = "malformed-link"
        elif supp["AgentMandate"]["Digest"] != mandate_identity(
                open_token):
            out["b"] = CON
            out["reasons"]["b"] = "digest-mismatch"
        else:
            out["b"] = EST

    # (c) payment commitment. Both records must be
    # authenticated before either is read: the consent's
    # identifier is compared against the payment's, and the
    # chain digest is taken over the chain token as presented,
    # so the chain must have verified (under (a)) as well.
    if payment_sig_state != "ok":
        out["reasons"]["c"] = f"signature-{payment_sig_state}"
    elif consent_sig_state != "ok":
        out["reasons"]["c"] = \
            f"consent-signature-{consent_sig_state}"
    elif not chain_verified:
        out["reasons"]["c"] = "chain-not-verified"
    elif payment["Data"].get("ConsentId") != consent["Data"].get(
            "ConsentId"):
        out["c"] = CON
        out["reasons"]["c"] = "payment-names-another-consent"
    else:
        supp = payment["Data"]["Instruction"].get(
            "SupplementaryData")
        if supp is None:
            out["reasons"]["c"] = "no-link-element"
        elif not validate_link(supp, "AgentPaymentMandate"):
            out["reasons"]["c"] = "malformed-link"
        elif supp["AgentPaymentMandate"]["Digest"] != sha256_hex(
                chain_token.encode()):
            out["c"] = CON
            out["reasons"]["c"] = "digest-mismatch"
        else:
            out["c"] = EST

    # (d) payment correspondence
    if payment_sig_state != "ok":
        out["reasons"]["d"] = f"signature-{payment_sig_state}"
    elif payloads is None:
        out["reasons"]["d"] = "chain-not-verified"
    elif not payee_fully_disclosed(chain_token):
        out["reasons"]["d"] = "the payee constraint is not disclosed"
    else:
        try:
            chain = PaymentMandateChain.parse(payloads)
            closed = chain.closed_mandate
            instr = payment["Data"]["Instruction"]
            bank_amount = Decimal(instr["InstructedAmount"]["Amount"])
            minor = bank_amount * 100
            bank_ccy = instr["InstructedAmount"]["Currency"]
            closed_ccy = closed.payment_amount.currency
            if closed.payment_amount.amount == 0 \
                    or bank_amount == 0:
                out["reasons"]["d"] = "amount-not-positive"
            elif bank_ccy != closed_ccy:
                out["d"] = CON
                out["reasons"]["d"] = "currency-mismatch"
            elif bank_ccy != "GBP":
                out["reasons"]["d"] = "outside the example's scope"
            else:
                amount_ok = (
                    minor == minor.to_integral_value()
                    and int(minor) == closed.payment_amount.amount)
                # the mandate's date-only window, evaluated in UTC
                created = parse_rfc3339(
                    payment["Data"]["CreationDateTime"]
                ).date().isoformat()
                time_ok = True
                range_ok = True
                for constraint in chain.open_mandate.constraints:
                    if isinstance(constraint, ExecutionDate):
                        if constraint.not_before and created < \
                                constraint.not_before:
                            time_ok = False
                        if constraint.not_after and created > \
                                constraint.not_after:
                            time_ok = False
                    if isinstance(constraint, AmountRange):
                        if closed_ccy != constraint.currency:
                            range_ok = False
                        if closed.payment_amount.amount \
                                > constraint.max:
                            range_ok = False
                        if constraint.min is not None and \
                                closed.payment_amount.amount \
                                < constraint.min:
                            range_ok = False
                if payment_status == "RJCT":
                    out["d"] = CON
                    out["reasons"]["d"] = "bank-recorded-rejected"
                elif amount_ok and time_ok and range_ok \
                        and not sdk_violations:
                    out["d"] = EST
                else:
                    out["d"] = CON
                    out["reasons"]["d"] = (
                        f"amount={'ok' if amount_ok else 'mismatch'}, "
                        f"time={'ok' if time_ok else 'outside-window'}, "
                        f"range={'ok' if range_ok else 'outside-range'}, "
                        f"sdk_violations={sdk_violations or 'none'}")
        except Exception as e:
            out["reasons"]["d"] = ("evaluation-failed: "
                                   + type(e).__name__)

    # (e) selected payment and consent consistency checks —
    # evaluated only from the two authenticated bank records
    if consent_sig_state != "ok" or payment_sig_state != "ok":
        out["reasons"]["e"] = "record-not-authenticated"
    else:
        e_fail = []
        c_data, p_data = consent["Data"], payment["Data"]
        c_init = c_data.get("Initiation") or {}
        p_instr = p_data.get("Instruction") or {}

        def _acct(a):
            return json.dumps(a, sort_keys=True) \
                if isinstance(a, dict) else None

        if c_data.get("DebtorAccount") is not None and \
                _acct(c_data.get("DebtorAccount")) != \
                _acct(p_data.get("DebtorAccount")):
            e_fail.append("debtor-account-differs")
        c_cred = c_init.get("CreditorAccount")
        if c_cred is None:
            out["e_note"] = "creditor not named in the consent"
        elif _acct(c_cred) != _acct(p_instr.get("CreditorAccount")):
            e_fail.append("creditor-account-differs")
        # every field of the consent's Initiation must appear
        # with the same value in the payment's; the payment may
        # carry more
        p_init = p_data.get("Initiation") or {}
        for field, c_val in c_init.items():
            if field not in p_init:
                e_fail.append(f"initiation-field-omitted:{field}")
            elif json.dumps(c_val, sort_keys=True) != \
                    json.dumps(p_init[field], sort_keys=True):
                e_fail.append(f"initiation-field-differs:{field}")
        # the instruction's creditor must also equal the creditor
        # in the payment's own Initiation, where present
        if p_init.get("CreditorAccount") is not None and \
                _acct(p_init.get("CreditorAccount")) != \
                _acct(p_instr.get("CreditorAccount")):
            e_fail.append(
                "instruction-creditor-differs-from-initiation")
        # the Risk sections, the same way
        c_risk = consent.get("Risk") or {}
        p_risk = payment.get("Risk") or {}
        for field, c_val in c_risk.items():
            if field not in p_risk:
                e_fail.append(f"risk-field-omitted:{field}")
            elif json.dumps(c_val, sort_keys=True) != \
                    json.dumps(p_risk[field], sort_keys=True):
                e_fail.append(f"risk-field-differs:{field}")
        cp = c_data["ControlParameters"]
        max_amt = cp["MaximumIndividualAmount"]
        p_amt = p_instr.get("InstructedAmount") or {}
        if p_amt.get("Currency") != max_amt.get("Currency"):
            e_fail.append("amount-currency-differs-from-consent")
        elif Decimal(p_amt.get("Amount", "0")) > \
                Decimal(max_amt["Amount"]):
            e_fail.append("amount-exceeds-consent-maximum")
        # periodic limits, this single payment only (cumulative
        # use is not established without the payment history)
        limits = cp.get("PeriodicLimits") or []
        if limits:
            same_currency = [lim for lim in limits
                             if lim.get("Currency")
                             == p_amt.get("Currency")]
            if not same_currency:
                e_fail.append("periodic-limit-currency-not-covered")
            elif any(Decimal(p_amt.get("Amount", "0"))
                     > Decimal(lim["Amount"])
                     for lim in same_currency):
                e_fail.append("periodic-limit-exceeded")
        try:
            c_time = parse_rfc3339(c_data["CreationDateTime"])
            p_time = parse_rfc3339(p_data["CreationDateTime"])
            if p_time < c_time:
                e_fail.append("payment-created-before-consent")
            if cp.get("ValidFromDateTime") \
                    and p_time < parse_rfc3339(
                        cp["ValidFromDateTime"]):
                e_fail.append("payment-before-consent-valid-from")
            if cp.get("ValidToDateTime") \
                    and p_time > parse_rfc3339(
                        cp["ValidToDateTime"]):
                e_fail.append("payment-after-consent-valid-to")
        except Exception:
            e_fail.append("unparseable-time")
        if e_fail:
            out["e"] = CON
            out["reasons"]["e"] = ";".join(e_fail)
        else:
            out["e"] = EST

    # (f) the consent was authorised when the payment was made —
    # from the authenticated consent record and its signing
    # time. The payment's creation time is read from the
    # payment record, so that record must be authenticated
    # too before the comparison is made.
    if consent_sig_state != "ok" or consent_header is None:
        out["reasons"]["f"] = f"signature-{consent_sig_state}"
    elif payment_sig_state != "ok":
        out["reasons"]["f"] = \
            f"payment-signature-{payment_sig_state}"
    else:
        try:
            signed_at = datetime.fromtimestamp(
                consent_header[OB_IAT], tz=timezone.utc)
            p_created = parse_rfc3339(
                payment["Data"]["CreationDateTime"])
            c_created = parse_rfc3339(
                consent["Data"]["CreationDateTime"])
            sudt_raw = consent["Data"].get("StatusUpdateDateTime")
            if signed_at < p_created:
                out["reasons"]["f"] = F_PREDATES
            elif sudt_raw is None:
                out["reasons"]["f"] = "no-status-update-time"
            elif parse_rfc3339(sudt_raw) < c_created:
                out["reasons"]["f"] = F_INCONSISTENT
            elif parse_rfc3339(sudt_raw) > p_created:
                out["reasons"]["f"] = F_CHANGED
            elif consent_status == "AUTH":
                out["f"] = EST
            else:
                out["f"] = CON
                out["reasons"]["f"] = (
                    "the consent was not authorised when the "
                    f"payment was made (status: {consent_status})")
        except Exception as e:
            out["reasons"]["f"] = ("evaluation-failed: "
                                   + type(e).__name__)

    # overall: contradicted if any proposition is contradicted;
    # otherwise correspondence established if all six are
    # established; otherwise not established
    states = [out[k] for k in "abcdef"]
    if CON in states:
        out["overall"] = "contradicted"
    elif all(s == EST for s in states):
        out["overall"] = "correspondence established"
    else:
        out["overall"] = NE
    if out["f"] == CON:
        out["overall_detail"] = out["reasons"]["f"]
    elif out["reasons"].get("d") == "bank-recorded-rejected":
        out["overall_detail"] = REJECTED_DETAIL
    elif out["e"] == CON:
        out["overall_detail"] = CONSISTENCY_DETAIL
    elif out["reasons"].get("f") in (F_PREDATES, F_INCONSISTENT,
                                     F_CHANGED):
        out["overall_detail"] = out["reasons"]["f"]
    return out


# Every result check_link returns, in order. The meta-tests
# (in the main run and in the adversarial suite) assert that
# the checker-error reason appears in none of them.
CHECK_LINK_RESULTS = []


def check_link(open_token, chain_token,
               consent_body: bytes, consent_sig,
               payment_body: bytes, payment_sig,
               bank_pub_pem: str, customer_pub_jwk: str) -> dict:
    """The one entry point. Takes only raw inputs; verifies
    each signature, then parses and evaluates those exact
    bytes (see _check_link_impl). Never raises: if an
    unexpected exception occurs anywhere inside, every
    proposition is reported not established with the reason
    "checker-error" and the exception's type."""
    try:
        result = _check_link_impl(
            open_token, chain_token, consent_body, consent_sig,
            payment_body, payment_sig, bank_pub_pem,
            customer_pub_jwk)
    except Exception as e:
        result = {k: NE for k in "abcdef"}
        result.update({
            "e_note": "",
            "reasons": {k: f"checker-error: {type(e).__name__}"
                        for k in "abcdef"},
            "overall": NE,
            "overall_detail": "",
            "payee": "not established: no authenticated mapping",
            "budget": "single-payment feasibility is evaluated "
                      "assuming no prior spend; actual cumulative "
                      "compliance is not established without the "
                      "complete payment history",
            "periodic": "single-payment feasibility is evaluated "
                        "assuming no prior spend; actual cumulative "
                        "compliance is not established without "
                        "the complete payment history"})
    CHECK_LINK_RESULTS.append(result)
    return result


# ---------------------------------------------------------------- fixtures

def write_case(case_dir, bank, user_pub, consent_rec=None,
               payment_rec=None, extra=None):
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "bank-public-key.pem").write_text(bank.public_key_pem())
    (case_dir / "customer-public-key.json").write_text(
        user_pub.export_public())
    for name, rec in (("consent", consent_rec), ("payment", payment_rec)):
        if rec is not None:
            (case_dir / f"{name}-response.body.json").write_bytes(
                rec["body_bytes"])
            if rec.get("signature") is not None:
                (case_dir / f"{name}-response.jws").write_text(
                    rec["signature"])
    for name, text in (extra or {}).items():
        (case_dir / name).write_text(text)


def run_checker(user_pub, bank, open_tok, chain_tok, consent_rec,
                payment_rec):
    return check_link(
        open_tok, chain_tok,
        consent_rec["body_bytes"], consent_rec.get("signature"),
        payment_rec["body_bytes"], payment_rec.get("signature"),
        bank.public_key_pem(), user_pub.export_public())


# ---------------------------------------------------------------- main

def main():
    if BUILD.exists():
        shutil.rmtree(BUILD)
    BUILD.mkdir(parents=True)
    user_key = make_ec_key("user-key-1")
    agent_key = make_ec_key("agent-key-1")
    user_pub = JWK.from_json(user_key.export_public())
    bank = Bank(defined_structure=True)

    narrow = open_mandate(user_key, agent_key, [MERCHANT], 5000, 120.0)
    broad = open_mandate(user_key, agent_key, [MERCHANT, MERCHANT2],
                         50000, 1200.0)
    other_open = open_mandate(user_key, agent_key, [MERCHANT2], 5000,
                              120.0)
    narrow_link = make_link(mandate_identity(narrow), "AgentMandate")

    def payment_with(amount, chain_tok, currency="GBP",
                     time=PAYMENT_TIME, on_bank=None):
        req = payment_request(
            amount, make_link(sha256_hex(chain_tok.encode()),
                              "AgentPaymentMandate"), currency)
        return (on_bank or bank).create_payment(req, time=time)

    table = []

    # ---- Case 1: everything linked and valid -> bound
    creq = consent_request(narrow_link)
    assert_valid("OBDomesticVRPConsentRequest", creq, "case 1 request")
    created1 = bank.create_consent(creq)
    check("case 1: consent created with status AWAU",
          created1["body"]["Data"]["Status"] == "AWAU")
    consent1 = bank.authorise_consent()
    check("case 1: authorised consent has status AUTH",
          consent1["body"]["Data"]["Status"] == "AUTH")
    assert_valid("OBDomesticVRPConsentResponse", consent1["body"],
                 "case 1 consent")
    chain1 = chain_for(agent_key, narrow, MERCHANT, 4000)
    preq = payment_request("40.00", make_link(
        sha256_hex(chain1.encode()), "AgentPaymentMandate"))
    assert_valid("OBDomesticVRPRequest", preq, "case 1 payment request")
    payment1 = bank.create_payment(preq)
    check("case 1: payment recorded with status RCVD",
          payment1["body"]["Data"]["Status"] == "RCVD")
    assert_valid("OBDomesticVRPResponse", payment1["body"],
                 "case 1 payment")
    write_case(BUILD / "case-1", bank, user_pub, consent1, payment1,
               {"consent-created.body.json":
                created1["body_bytes"].decode(),
                "open-mandate.txt": narrow, "mandate-chain.txt": chain1})
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment1)
    check("case 1: correspondence established (a-f all "
          "established)",
          r["overall"] == "correspondence established"
          and all(r[k] == EST for k in "abcdef"))
    table.append(("1", "correspondence established", r))

    # ---- Case 2: no link; two histories -> not distinguished
    bank2 = Bank(defined_structure=True)
    bank2.create_consent(consent_request())
    consent2 = bank2.authorise_consent()
    payment2 = bank2.create_payment(payment_request("40.00"))
    assert_valid("OBDomesticVRPConsentResponse", consent2["body"],
                 "case 2 consent")
    assert_valid("OBDomesticVRPResponse", payment2["body"],
                 "case 2 payment")
    for history, token in (("narrow", narrow), ("broad", broad)):
        write_case(BUILD / "case-2" / f"history-{history}", bank2,
                   user_pub, consent2, payment2,
                   {"open-mandate.txt": token})
    same = all(
        (BUILD / "case-2" / "history-narrow" / f).read_bytes()
        == (BUILD / "case-2" / "history-broad" / f).read_bytes()
        for f in ("consent-response.body.json",
                  "payment-response.body.json"))
    check("case 2: bank records byte-identical across histories", same)
    check("case 2: the two mandates differ", narrow != broad)
    table.append(("2", "not distinguished", None))

    # ---- Case 3: a different mandate presented afterwards
    r = run_checker(user_pub, bank, broad, chain1, consent1, payment1)
    check("case 3: contradicted (a and b: the chain belongs "
          "to another mandate; the consent commits to another)",
          r["overall"] == "contradicted" and r["a"] == CON
          and r["b"] == CON
          and r["reasons"].get("b") == "digest-mismatch")
    table.append(("3", "contradicted", r))

    # ---- Case 4: consent body altered after signing
    altered_body = copy.deepcopy(consent1["body"])
    altered_body["Data"]["ControlParameters"][
        "MaximumIndividualAmount"] = {"Amount": "900.00",
                                      "Currency": "GBP"}
    altered = {"body_bytes": canonical(altered_body),
               "signature": consent1["signature"]}
    assert_valid("OBDomesticVRPConsentResponse",
                 json.loads(altered["body_bytes"]),
                 "case 4 altered consent (still schema-valid)")
    write_case(BUILD / "case-4", bank, user_pub, altered, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, altered, payment1)
    check("case 4: not established (signature invalid)",
          r["overall"] == NE)
    table.append(("4", "not established", r))

    # ---- Case 5: body kept, signature not kept
    unsigned = {"body_bytes": consent1["body_bytes"], "signature": None}
    write_case(BUILD / "case-5", bank, user_pub, unsigned, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, unsigned, payment1)
    check("case 5: not established (signature absent)",
          r["overall"] == NE)
    table.append(("5", "not established", r))

    # ---- Case 6: a bank that has not defined the structure
    bank6 = Bank(defined_structure=False)
    rejected = bank6.create_consent(consent_request(narrow_link))
    check("case 6: consent request rejected",
          rejected.get("rejected") is True)
    check("case 6: rejection carries the standard's requirement",
          rejected.get("requirement") == REJECT_SENTENCE)
    write_case(BUILD / "case-6", bank6, user_pub,
               extra={"rejection.json": json.dumps(rejected, indent=2)})
    table.append(("6", "rejected", None))

    # ---- Case 7: chain built on a different open mandate
    chain7 = chain_for(agent_key, other_open, MERCHANT2, 4000)
    payment7 = payment_with("40.00", chain7)
    assert_valid("OBDomesticVRPResponse", payment7["body"],
                 "case 7 payment")
    write_case(BUILD / "case-7", bank, user_pub, consent1, payment7,
               {"mandate-chain.txt": chain7})
    r = run_checker(user_pub, bank, narrow, chain7, consent1, payment7)
    check("case 7: contradicted (a: the chain belongs to "
          "another issued mandate)",
          r["overall"] == "contradicted" and r["a"] == CON)
    table.append(("7", "contradicted", r))

    # ---- Case 8: the closed mandate itself exceeds the open mandate
    chain8 = chain_for(agent_key, narrow, MERCHANT, 7500)
    payment8 = payment_with("75.00", chain8)
    assert_valid("OBDomesticVRPResponse", payment8["body"],
                 "case 8 payment")
    write_case(BUILD / "case-8", bank, user_pub, consent1, payment8,
               {"mandate-chain.txt": chain8})
    r = run_checker(user_pub, bank, narrow, chain8, consent1, payment8)
    check("case 8: contradicted (d: closed mandate outside the "
          "open mandate's amount range)",
          r["overall"] == "contradicted" and r["d"] == CON
          and "outside-range" in r["reasons"].get("d", ""))
    table.append(("8", "contradicted", r))

    # ---- Case 9: closed mandate valid, bank records a different amount
    payment9 = payment_with("75.00", chain1)
    assert_valid("OBDomesticVRPResponse", payment9["body"],
                 "case 9 payment")
    write_case(BUILD / "case-9", bank, user_pub, consent1, payment9)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment9)
    check("case 9: contradicted (d: bank-recorded amount differs)",
          r["overall"] == "contradicted" and r["d"] == CON
          and "amount=mismatch" in r["reasons"].get("d", ""))
    table.append(("9", "contradicted", r))

    # ---- Case 10: bank records the payment in another currency
    payment10 = payment_with("40.00", chain1, currency="EUR")
    assert_valid("OBDomesticVRPResponse", payment10["body"],
                 "case 10 payment")
    write_case(BUILD / "case-10", bank, user_pub, consent1, payment10)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment10)
    check("case 10: contradicted (d: currency differs)",
          r["overall"] == "contradicted" and r["d"] == CON)
    table.append(("10", "contradicted", r))

    # ---- Case 11: consent signature invalid, payment signature valid
    r = run_checker(user_pub, bank, narrow, chain1, altered, payment1)
    check("case 11: not established overall; (d) established, "
          "(b), (c), (e) and (f) not established",
          r["overall"] == NE and r["b"] == NE and r["c"] == NE
          and r["d"] == EST and r["e"] == NE and r["f"] == NE)
    table.append(("11", "not established", r))

    # ---- Case 12: valid chain, consent carries no commitment
    bank12 = Bank(defined_structure=True)
    bank12.create_consent(consent_request())
    consent12 = bank12.authorise_consent()
    payment12 = bank12.create_payment(payment_request(
        "40.00", make_link(sha256_hex(chain1.encode()),
                           "AgentPaymentMandate")))
    assert_valid("OBDomesticVRPConsentResponse", consent12["body"],
                 "case 12 consent")
    write_case(BUILD / "case-12", bank12, user_pub, consent12, payment12)
    r = run_checker(user_pub, bank12, narrow, chain1, consent12,
                    payment12)
    check("case 12: not established (b: no link element)",
          r["overall"] == NE and r["b"] == NE
          and r["reasons"].get("b") == "no-link-element")
    table.append(("12", "not established", r))

    # ---- Case 13: the same issued mandate, a different presentation
    reduced = reduced_presentation(narrow, MERCHANT.id)
    check("case 13: the presentation differs from the issued token",
          reduced != narrow)
    check("case 13: identity digest is the same (same mandate)",
          mandate_identity(reduced) == mandate_identity(narrow))
    write_case(BUILD / "case-13", bank, user_pub, consent1, payment1,
               {"open-mandate-presentation.txt": reduced})
    r = run_checker(user_pub, bank, reduced, chain1, consent1, payment1)
    check("case 13: correspondence established — the same "
          "mandate in another presentation",
          r["overall"] == "correspondence established")
    table.append(("13", "correspondence established (same mandate)", r))

    # ---- Case 14: a newly issued mandate with identical terms
    reissued = open_mandate(user_key, agent_key, [MERCHANT], 5000, 120.0)
    check("case 14: identical terms, different identity digest",
          mandate_identity(reissued) != mandate_identity(narrow))
    write_case(BUILD / "case-14", bank, user_pub, consent1, payment1,
               {"open-mandate-reissued.txt": reissued})
    r = run_checker(user_pub, bank, reissued, chain1, consent1, payment1)
    check("case 14: contradicted (a different mandate)",
          r["overall"] == "contradicted" and r["b"] == CON
          and r["a"] == CON)
    table.append(("14", "contradicted", r))

    # ---- Case 15: payment recorded outside the mandate's window
    payment15 = payment_with("40.00", chain1,
                             time="2027-01-15T10:05:00Z")
    assert_valid("OBDomesticVRPResponse", payment15["body"],
                 "case 15 payment")
    write_case(BUILD / "case-15", bank, user_pub, consent1, payment15)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment15)
    check("case 15: contradicted (d: creation time outside the "
          "mandate's window)",
          r["overall"] == "contradicted" and r["d"] == CON
          and "outside-window" in r["reasons"].get("d", ""))
    table.append(("15", "contradicted", r))

    # ---- Case 16: malformed link elements -> rejected, no exception
    good = narrow_link["AgentMandate"]
    variants = {
        "digest-wrong-type": {"AgentMandate": {**good, "Digest": 123}},
        "digest-short": {"AgentMandate": {**good,
                                          "Digest": good["Digest"][:63]}},
        "element-null": None,
        "extra-field": {"AgentMandate": {**good, "Extra": "x"}},
    }
    for name, supp in variants.items():
        try:
            res = bank.create_consent(consent_request(supp))
            ok = res.get("rejected") is True
        except Exception:
            ok = False
        check(f"case 16: bank rejects malformed link ({name}) "
              "without an exception", ok)
    bad_body = copy.deepcopy(consent1["body"])
    bad_body["Data"]["ControlParameters"]["SupplementaryData"] = \
        variants["digest-short"]
    bad_bytes = canonical(bad_body)
    bad_rec = {"body_bytes": bad_bytes,
               "signature": jws_sign(bad_bytes, bank.key)}
    try:
        r16 = run_checker(user_pub, bank, narrow, chain1, bad_rec,
                          payment1)
        ok16 = r16["overall"] != "correspondence established"
    except Exception:
        ok16 = False
    check("case 16: checker returns a result on a malformed link "
          "without raising", ok16)
    table.append(("16", "rejected (no exception)", None))

    # ---- Case 17: signature headers rejected
    body = consent1["body_bytes"]
    bank_pub = bank.public_key()
    sig_rs = jws_sign(body, bank.key,
                      header_overrides={"alg": "RS256"}, pkcs1v15=True)
    state = verify_bank_signature(body, sig_rs, bank_pub)[0]
    check("case 17: a signature declaring RS256 is header-rejected",
          state == "header-rejected")
    rec_rs = {"body_bytes": body, "signature": sig_rs}
    r = run_checker(user_pub, bank, narrow, chain1, rec_rs, payment1)
    check("case 17: RS256 header -> not established",
          r["overall"] == NE)
    sig_crit = jws_sign(body, bank.key, header_overrides={
        "crit": ["b64", "x-unknown"], "x-unknown": 1})
    state = verify_bank_signature(body, sig_crit, bank_pub)[0]
    check("case 17: an unknown critical parameter is header-rejected",
          state == "header-rejected")
    rec_crit = {"body_bytes": body, "signature": sig_crit}
    r = run_checker(user_pub, bank, narrow, chain1, rec_crit, payment1)
    check("case 17: unknown crit -> not established",
          r["overall"] == NE)
    write_case(BUILD / "case-17", bank, user_pub, rec_rs, payment1)
    table.append(("17", "not established (header rejected)", r))

    # ---- Case 18: the bank recorded the instruction as rejected
    rjct_body = copy.deepcopy(payment1["body"])
    rjct_body["Data"]["Status"] = "RJCT"
    rjct_body["Data"]["StatusUpdateDateTime"] = PAYMENT_TIME
    payment18 = bank._record(rjct_body)
    assert_valid("OBDomesticVRPResponse", payment18["body"],
                 "case 18 payment (RJCT)")
    write_case(BUILD / "case-18", bank, user_pub, consent1, payment18)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment18)
    check("case 18: contradicted — the bank recorded the "
          "instruction as rejected",
          r["overall"] == "contradicted"
          and r["overall_detail"] == REJECTED_DETAIL
          and r["d"] == CON)
    table.append(("18", "contradicted (recorded rejected)", r))

    # ---- Case 19: a payment status not in the standard's list
    paid_body = copy.deepcopy(payment1["body"])
    paid_body["Data"]["Status"] = "PAID"
    payment19 = bank._record(paid_body)
    write_case(BUILD / "case-19", bank, user_pub, consent1, payment19)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment19)
    check("case 19: not established (the record is not valid "
          "against the schema — the status is outside its list)",
          r["overall"] == NE)
    table.append(("19", "not established (unknown status)", r))

    # ---- Case 20: the amount key twice in a signed payment body
    text = payment1["body_bytes"].decode()
    needle = '"InstructedAmount":{"Amount":"40.00","Currency":"GBP"}'
    assert needle in text
    dup_text = text.replace(
        needle,
        '"InstructedAmount":{"Amount":"75.00","Amount":"40.00",'
        '"Currency":"GBP"}')
    dup_bytes = dup_text.encode()
    payment20 = {"body_bytes": dup_bytes,
                 "signature": jws_sign(dup_bytes, bank.key)}
    write_case(BUILD / "case-20", bank, user_pub, consent1, payment20)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment20)
    check("case 20: not established — ambiguous record",
          r["overall"] == NE
          and r["overall_detail"] == AMBIGUOUS_DETAIL)
    table.append(("20", "not established (ambiguous record)", r))

    # ---- Case 21: a bank-signed payment with the amount "4e1"
    e_body = copy.deepcopy(payment1["body"])
    e_body["Data"]["Instruction"]["InstructedAmount"]["Amount"] = "4e1"
    payment21 = bank._record(e_body)
    write_case(BUILD / "case-21", bank, user_pub, consent1, payment21)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment21)
    check("case 21: not established — record not valid against "
          "the published schema",
          r["overall"] == NE
          and r["overall_detail"] == SCHEMA_DETAIL)
    table.append(("21", "not established (schema)", r))

    # ---- Case 22: inputs of the wrong type; tokens absent
    try:
        r = check_link(None, None, consent1["body_bytes"],
                       consent1["signature"], payment1["body_bytes"],
                       payment1["signature"], bank.public_key_pem(),
                       user_pub.export_public())
        ok22a = r["overall"] == NE
    except Exception:
        ok22a = False
    check("case 22: both tokens absent -> not established, "
          "no exception", ok22a)
    try:
        r = check_link(narrow, chain1, consent1["body_bytes"],
                       consent1["signature"], "not-bytes",
                       payment1["signature"], bank.public_key_pem(),
                       user_pub.export_public())
        ok22b = r["overall"] == NE
    except Exception:
        ok22b = False
    check("case 22: a body that is not bytes -> not "
          "established, no exception", ok22b)
    table.append(("22", "not established (inputs)", r))

    # ---- Case 23: a cancelled consent at retrieval
    canc_body = copy.deepcopy(consent1["body"])
    canc_body["Data"]["Status"] = "CANC"
    canc_body["Data"]["StatusUpdateDateTime"] = "2026-12-07T11:00:00Z"
    consent23 = bank._record(canc_body)
    assert_valid("OBDomesticVRPConsentResponse", consent23["body"],
                 "case 23 consent (CANC)")
    write_case(BUILD / "case-23", bank, user_pub, consent23, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent23, payment1)
    check("case 23: (b) established but (f) not established — "
          "the cancelled consent's status time (11:00) is after "
          "the payment",
          r["b"] == EST and r["f"] == NE
          and r["overall"] == NE
          and r["overall_detail"] == F_CHANGED)
    table.append(("23", "not established (cancelled after)", r))

    # ---- Case 24: the payment's creditor differs from the consent's
    cred_body = copy.deepcopy(payment1["body"])
    cred_body["Data"]["Instruction"]["CreditorAccount"] = {
        "SchemeName": "UK.OBIE.SortCodeAccountNumber",
        "Identification": "65432187654321", "Name": "Someone Else"}
    payment24 = bank._record(cred_body)
    assert_valid("OBDomesticVRPResponse", payment24["body"],
                 "case 24 payment")
    write_case(BUILD / "case-24", bank, user_pub, consent1, payment24)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment24)
    check("case 24: contradicted — (e) contradicted (creditor "
          "differs), (d) established",
          r["overall"] == "contradicted" and r["e"] == CON
          and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("24", "contradicted ((e): creditor)", r))

    # ---- Case 25: 150.00 under a 100.00 consent cap, mandate allows
    wide = open_mandate(user_key, agent_key, [MERCHANT], 20000, 200.0)
    bank.create_consent(consent_request(
        make_link(mandate_identity(wide), "AgentMandate")))
    consent25 = bank.authorise_consent()
    chain25 = chain_for(agent_key, wide, MERCHANT, 15000)
    payment25 = bank.create_payment(payment_request(
        "40.00", make_link(sha256_hex(chain25.encode()),
                           "AgentPaymentMandate")))
    big_body = copy.deepcopy(payment25["body"])
    big_body["Data"]["Initiation"]["InstructedAmount"] = \
        {"Amount": "150.00", "Currency": "GBP"}
    big_body["Data"]["Instruction"]["InstructedAmount"] = \
        {"Amount": "150.00", "Currency": "GBP"}
    payment25 = bank._record(big_body)
    assert_valid("OBDomesticVRPResponse", payment25["body"],
                 "case 25 payment")
    write_case(BUILD / "case-25", bank, user_pub, consent25, payment25)
    r = run_checker(user_pub, bank, wide, chain25, consent25, payment25)
    check("case 25: contradicted — (e) contradicted (over the "
          "consent cap), (d) established",
          r["overall"] == "contradicted" and r["e"] == CON
          and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("25", "contradicted ((e): amount cap)", r))

    # ---- Case 26: a payment created before the consent
    early_body = copy.deepcopy(payment1["body"])
    early_body["Data"]["CreationDateTime"] = "2026-12-07T08:00:00Z"
    early_body["Data"]["StatusUpdateDateTime"] = "2026-12-07T08:00:00Z"
    payment26 = bank._record(early_body)
    assert_valid("OBDomesticVRPResponse", payment26["body"],
                 "case 26 payment")
    write_case(BUILD / "case-26", bank, user_pub, consent1, payment26)
    r = run_checker(user_pub, bank, narrow, chain1, consent1, payment26)
    check("case 26: contradicted — (e) contradicted (payment "
          "before consent)", r["overall"] == "contradicted"
          and r["e"] == CON and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("26", "contradicted ((e): time)", r))

    # ---- Case 27: a consent that names no creditor account
    req27 = consent_request(
        make_link(mandate_identity(narrow), "AgentMandate"))
    req27["Data"]["Initiation"] = {
        k: v for k, v in req27["Data"]["Initiation"].items()
        if k != "CreditorAccount"}
    bank.create_consent(req27)
    consent27 = bank.authorise_consent()
    payment27 = bank.create_payment(payment_request(
        "40.00", make_link(sha256_hex(chain1.encode()),
                           "AgentPaymentMandate")))
    write_case(BUILD / "case-27", bank, user_pub, consent27, payment27)
    r = run_checker(user_pub, bank, narrow, chain1, consent27,
                    payment27)
    check("case 27: correspondence established — (e) "
          "established, creditor not named in the consent",
          r["overall"] == "correspondence established"
          and r["e"] == EST
          and r["e_note"] == "creditor not named in the consent")
    table.append(("27", "correspondence established (no creditor)", r))

    # ---- Case 28: a closed mandate naming a payee the open
    # mandate does not allow — the SDK reports it; (d) fails.
    # (The bank's current consent is case 27's; restore case 1's
    # consent shape first so the payment is built under it.)
    bank.create_consent(consent_request(
        make_link(mandate_identity(narrow), "AgentMandate")))
    consent28 = bank.authorise_consent()
    chain28 = chain_for(agent_key, narrow, MERCHANT2, 4000)
    payment28 = bank.create_payment(payment_request(
        "40.00", make_link(sha256_hex(chain28.encode()),
                           "AgentPaymentMandate")))
    write_case(BUILD / "case-28", bank, user_pub, consent28, payment28)
    r = run_checker(user_pub, bank, narrow, chain28, consent28,
                    payment28)
    check("case 28: contradicted — (d) contradicted on the "
          "SDK's payee violation", r["overall"] == "contradicted"
          and r["d"] == CON
          and all(r[k] == EST for k in "abcef")
          and any("not in allowed list" in v
                  for v in r.get("sdk_violations", [])))
    table.append(("28", "contradicted ((d): SDK payee)", r))

    # ---- Cases 29-32: the payment's Initiation vs the consent's
    OTHER_ACCT = {"SchemeName": "UK.OBIE.SortCodeAccountNumber",
                  "Identification": "65432187654321",
                  "Name": "Someone Else"}

    def initiation_variant(mutate):
        body = copy.deepcopy(payment1["body"])
        mutate(body["Data"]["Initiation"])
        return bank._record(body)

    payment29 = initiation_variant(
        lambda init: init.update(CreditorAccount=OTHER_ACCT))
    write_case(BUILD / "case-29", bank, user_pub, consent1, payment29)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment29)
    check("case 29: contradicted — (e) contradicted (Initiation "
          "creditor differs)", r["overall"] == "contradicted"
          and r["e"] == CON and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("29", "contradicted ((e): init. creditor)", r))

    payment30 = initiation_variant(
        lambda init: init.update(DebtorAccount=OTHER_ACCT))
    write_case(BUILD / "case-30", bank, user_pub, consent1, payment30)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment30)
    check("case 30: contradicted — (e) contradicted (Initiation "
          "debtor differs)", r["overall"] == "contradicted"
          and r["e"] == CON and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("30", "contradicted ((e): init. debtor)", r))

    payment31 = initiation_variant(lambda init: init.update(
        CreditorAccount={**CREDITOR, "SchemeName": "UK.OBIE.IBAN"}))
    write_case(BUILD / "case-31", bank, user_pub, consent1, payment31)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment31)
    check("case 31: contradicted — (e) contradicted (same "
          "account, different scheme name)",
          r["overall"] == "contradicted" and r["e"] == CON
          and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("31", "contradicted ((e): scheme name)", r))

    payment32 = initiation_variant(
        lambda init: init.pop("CreditorAccount"))
    write_case(BUILD / "case-32", bank, user_pub, consent1, payment32)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment32)
    check("case 32: contradicted — (e) contradicted "
          "(Initiation omits the creditor)",
          r["overall"] == "contradicted" and r["e"] == CON
          and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("32", "contradicted ((e): init. omission)", r))

    # ---- Case 33: a signed body beginning with a byte-order mark
    bom_bytes = b"\xef\xbb\xbf" + consent1["body_bytes"]
    consent33 = {"body_bytes": bom_bytes,
                 "signature": jws_sign(bom_bytes, bank.key)}
    write_case(BUILD / "case-33", bank, user_pub, consent33, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent33,
                    payment1)
    check("case 33: not established — record not in the "
          "expected encoding", r["overall"] == NE
          and r["overall_detail"] == ENCODING_DETAIL)
    table.append(("33", "not established (byte-order mark)", r))

    # ---- Case 34: the consent's status changed after the payment
    late_body = copy.deepcopy(consent1["body"])
    late_body["Data"]["StatusUpdateDateTime"] = "2026-12-07T11:00:00Z"
    consent34 = bank._record(late_body)
    assert_valid("OBDomesticVRPConsentResponse", consent34["body"],
                 "case 34 consent")
    write_case(BUILD / "case-34", bank, user_pub, consent34, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent34,
                    payment1)
    check("case 34: not established — (f): the consent's "
          "status changed after the payment; (a)-(e) established",
          r["overall"] == NE
          and r["overall_detail"] == F_CHANGED
          and all(r[k] == EST for k in "abcde")
          and r["f"] == NE)
    table.append(("34", "not established (status changed later)", r))

    # ---- Case 35: the payment's Risk differs from the consent's
    risk_body = copy.deepcopy(payment1["body"])
    risk_body["Risk"]["PaymentContextCode"] = "TransferToSelf"
    payment35 = bank._record(risk_body)
    assert_valid("OBDomesticVRPResponse", payment35["body"],
                 "case 35 payment")
    write_case(BUILD / "case-35", bank, user_pub, consent1, payment35)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment35)
    check("case 35: contradicted — (e) contradicted (Risk "
          "differs)", r["overall"] == "contradicted"
          and r["e"] == CON and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("35", "contradicted ((e): Risk)", r))

    # ---- Case 36: 40.00 under a monthly periodic limit of 30.00
    limit_body = copy.deepcopy(consent1["body"])
    limit_body["Data"]["ControlParameters"]["PeriodicLimits"][0][
        "Amount"] = "30.00"
    consent36 = bank._record(limit_body)
    assert_valid("OBDomesticVRPConsentResponse", consent36["body"],
                 "case 36 consent")
    write_case(BUILD / "case-36", bank, user_pub, consent36, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent36,
                    payment1)
    check("case 36: contradicted — (e) contradicted (single "
          "payment over the periodic limit), (d) established",
          r["overall"] == "contradicted" and r["e"] == CON
          and r["d"] == EST
          and r["overall_detail"] == CONSISTENCY_DETAIL)
    table.append(("36", "contradicted ((e): periodic limit)", r))

    # ---- Cases 37-41: the single consent-status rule
    def status_variant(status, sudt):
        body = copy.deepcopy(consent1["body"])
        body["Data"]["Status"] = status
        body["Data"]["StatusUpdateDateTime"] = sudt
        rec = bank._record(body)
        assert_valid("OBDomesticVRPConsentResponse", rec["body"],
                     f"status-variant consent ({status})")
        return rec

    consent37 = status_variant("CANC", "2026-12-07T09:30:00Z")
    write_case(BUILD / "case-37", bank, user_pub, consent37, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent37,
                    payment1)
    check("case 37: contradicted — (f) contradicted, cancelled "
          "before the payment, naming CANC; (a)-(e) established",
          r["overall"] == "contradicted"
          and "CANC" in r["overall_detail"]
          and "not authorised when the payment was made"
          in r["overall_detail"]
          and all(r[k] == EST for k in "abcde")
          and r["f"] == CON)
    table.append(("37", "contradicted (cancelled before)", r))

    consent38 = status_variant("CANC", "2026-12-07T11:30:00Z")
    write_case(BUILD / "case-38", bank, user_pub, consent38, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent38,
                    payment1)
    check("case 38: not established — (f): cancelled after "
          "the payment", r["overall"] == NE
          and r["overall_detail"] == F_CHANGED and r["f"] == NE)
    table.append(("38", "not established (cancelled after)", r))

    consent39 = status_variant("EXPD", "2026-12-07T09:30:00Z")
    write_case(BUILD / "case-39", bank, user_pub, consent39, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent39,
                    payment1)
    check("case 39: contradicted — (f) contradicted, expired "
          "before the payment, naming EXPD",
          r["overall"] == "contradicted"
          and "EXPD" in r["overall_detail"]
          and all(r[k] == EST for k in "abcde")
          and r["f"] == CON)
    table.append(("39", "contradicted (expired before)", r))

    consent40 = status_variant("AUTH", "2026-12-07T10:05:00Z")
    write_case(BUILD / "case-40", bank, user_pub, consent40, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent40,
                    payment1)
    check("case 40: correspondence established — authorised, "
          "status updated at the same instant as the payment",
          r["overall"] == "correspondence established"
          and r["f"] == EST)
    table.append(("40", "correspondence established (same instant)", r))

    early_body = copy.deepcopy(payment1["body"])
    early_body["Data"]["CreationDateTime"] = "2026-12-07T09:02:00Z"
    early_body["Data"]["StatusUpdateDateTime"] = "2026-12-07T09:02:00Z"
    payment41 = bank._record(early_body)
    assert_valid("OBDomesticVRPResponse", payment41["body"],
                 "case 41 payment")
    write_case(BUILD / "case-41", bank, user_pub, consent1, payment41)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment41)
    check("case 41: not established — (f): the payment was "
          "created before the consent was authorised; (a)-(e) "
          "established", r["overall"] == NE
          and r["overall_detail"] == F_CHANGED
          and all(r[k] == EST for k in "abcde")
          and r["f"] == NE)
    table.append(("41", "not established (pre-authorisation)", r))

    # ---- Case 42: the payee disclosure withheld from the chain
    chain42 = chain_for(agent_key, reduced, MERCHANT, 4000)
    payment42 = payment_with("40.00", chain42)
    assert_valid("OBDomesticVRPResponse", payment42["body"],
                 "case 42 payment")
    write_case(BUILD / "case-42", bank, user_pub, consent1, payment42,
               {"mandate-chain.txt": chain42})
    r = run_checker(user_pub, bank, narrow, chain42, consent1,
                    payment42)
    check("case 42: not established — (d): the payee constraint "
          "is not disclosed",
          r["overall"] == NE and r["d"] == NE
          and r["reasons"].get("d")
          == "the payee constraint is not disclosed"
          and r["a"] == EST)
    table.append(("42", "not established ((d): payee withheld)", r))

    # ---- Case 43: a creation time with fractional seconds
    frac_body = copy.deepcopy(payment1["body"])
    frac_body["Data"]["CreationDateTime"] = "2026-12-07T10:05:00.250Z"
    frac_body["Data"]["StatusUpdateDateTime"] = \
        "2026-12-07T10:05:00.250Z"
    payment43 = bank._record(frac_body)
    assert_valid("OBDomesticVRPResponse", payment43["body"],
                 "case 43 payment")
    write_case(BUILD / "case-43", bank, user_pub, consent1, payment43)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment43)
    check("case 43: correspondence established — fractional "
          "seconds parse as the same instant",
          r["overall"] == "correspondence established")
    table.append(("43", "correspondence established (fractional)", r))

    # ---- Case 44: the same instant written with an offset
    off_body = copy.deepcopy(payment1["body"])
    off_body["Data"]["CreationDateTime"] = "2026-12-07T15:35:00+05:30"
    off_body["Data"]["StatusUpdateDateTime"] = \
        "2026-12-07T15:35:00+05:30"
    payment44 = bank._record(off_body)
    assert_valid("OBDomesticVRPResponse", payment44["body"],
                 "case 44 payment")
    write_case(BUILD / "case-44", bank, user_pub, consent1, payment44)
    r = run_checker(user_pub, bank, narrow, chain1, consent1,
                    payment44)
    check("case 44: correspondence established — the offset "
          "form is the same instant in UTC",
          r["overall"] == "correspondence established")
    table.append(("44", "correspondence established (offset)", r))

    # ---- Case 45: mandate and bank record both in EUR
    eur_open = open_mandate(user_key, agent_key, [MERCHANT], 5000,
                            120.0, currency="EUR")
    eur_chain = chain_for(agent_key, eur_open, MERCHANT, 4000,
                          currency="EUR")
    bank45 = Bank(defined_structure=True)
    req45 = consent_request(make_link(mandate_identity(eur_open),
                                      "AgentMandate"))
    req45["Data"]["ControlParameters"]["MaximumIndividualAmount"] = \
        {"Amount": "100.00", "Currency": "EUR"}
    req45["Data"]["ControlParameters"]["PeriodicLimits"] = [
        {"PeriodType": "Month", "PeriodAlignment": "Calendar",
         "Amount": "300.00", "Currency": "EUR"}]
    bank45.create_consent(req45)
    consent45 = bank45.authorise_consent()
    payment45 = bank45.create_payment(payment_request(
        "40.00", make_link(sha256_hex(eur_chain.encode()),
                           "AgentPaymentMandate"), currency="EUR"))
    assert_valid("OBDomesticVRPResponse", payment45["body"],
                 "case 45 payment")
    write_case(BUILD / "case-45", bank45, user_pub, consent45,
               payment45)
    r = run_checker(user_pub, bank45, eur_open, eur_chain, consent45,
                    payment45)
    check("case 45: not established — (d): both records in EUR, "
          "outside the example's scope",
          r["overall"] == NE and r["d"] == NE
          and r["reasons"].get("d") == "outside the example's scope"
          and all(r[k] == EST for k in "abcef"))
    table.append(("45", "not established ((d): non-GBP pair)", r))

    # ---- Case 46: a zero amount
    chain46 = chain_for(agent_key, narrow, MERCHANT, 0)
    payment46 = payment_with("0.00", chain46)
    assert_valid("OBDomesticVRPResponse", payment46["body"],
                 "case 46 payment")
    write_case(BUILD / "case-46", bank, user_pub, consent1, payment46,
               {"mandate-chain.txt": chain46})
    r = run_checker(user_pub, bank, narrow, chain46, consent1,
                    payment46)
    check("case 46: not established — (d): a zero amount",
          r["overall"] == NE and r["d"] == NE
          and r["reasons"].get("d") == "amount-not-positive")
    table.append(("46", "not established ((d): zero amount)", r))

    # ---- Case 47: a duplicate key in the protected header
    dup_header = (
        b'{"alg":"PS256","alg":"PS256","typ":"JOSE","kid":"'
        + BANK_KID.encode()
        + b'","b64":false,"crit":["b64","' + OB_IAT.encode()
        + b'"],"'
        + OB_IAT.encode() + b'":1797000000}')
    head47 = b64u(dup_header)
    sig47 = bank.key.sign(
        head47.encode() + b"." + consent1["body_bytes"],
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=32), hashes.SHA256())
    consent47 = {"body_bytes": consent1["body_bytes"],
                 "signature": head47 + ".." + b64u(sig47)}
    write_case(BUILD / "case-47", bank, user_pub, consent47, payment1)
    r = run_checker(user_pub, bank, narrow, chain1, consent47,
                    payment1)
    check("case 47: not established — a duplicate key in the "
          "protected header is header-rejected",
          r["overall"] == NE
          and r["reasons"].get("consent-signature")
          == "header-rejected")
    table.append(("47", "not established (duplicate header key)", r))

    # ---- Tests
    tampered = bytearray(payment1["body_bytes"])
    tampered[len(tampered) // 2] ^= 0x01
    check("test: a changed byte in a signed body fails verification",
          verify_bank_signature(bytes(tampered), payment1["signature"],
                                bank_pub)[0] == "invalid")
    broken = copy.deepcopy(consent1["body"])
    del broken["Data"]["ConsentId"]
    check("test: consent response missing ConsentId is rejected",
          len(schema_errors("OBDomesticVRPConsentResponse",
                            broken)) > 0)
    broken = copy.deepcopy(payment1["body"])
    del broken["Data"]["Instruction"]
    check("test: payment response missing Instruction is rejected",
          len(schema_errors("OBDomesticVRPResponse", broken)) > 0)

    # ---- Field sensitivity (docs/FIELD-SENSITIVITY.md): every
    # leaf field of the case-1 bodies, changed alone and
    # re-signed; the stated expectation is asserted, and the
    # enumeration is asserted complete against the bodies.
    import re as _re

    def leaf_paths(obj, prefix=""):
        paths = []
        if isinstance(obj, dict):
            for k in sorted(obj):
                paths += leaf_paths(
                    obj[k], f"{prefix}.{k}" if prefix else k)
        elif isinstance(obj, list) and obj and \
                all(isinstance(x, dict) for x in obj):
            for i, item in enumerate(obj):
                paths += leaf_paths(item, f"{prefix}[{i}]")
        else:
            paths.append(prefix)
        return paths

    def set_path(obj, path, value):
        tokens = _re.findall(r"[^.\[\]]+|\[\d+\]", path)
        cur = obj
        for tok in tokens[:-1]:
            cur = cur[int(tok[1:-1])] if tok.startswith("[") \
                else cur[tok]
        last = tokens[-1]
        if last.startswith("["):
            cur[int(last[1:-1])] = value
        else:
            cur[last] = value

    CONSENT_MUTATIONS = {
        "Data.ConsentId": ("consent-999", True),
        "Data.ControlParameters.MaximumIndividualAmount.Amount":
            ("30.00", True),
        "Data.ControlParameters.MaximumIndividualAmount.Currency":
            ("EUR", True),
        "Data.ControlParameters.PSUAuthenticationMethods":
            (["UK.OBIE.SCA"], False),
        "Data.ControlParameters.PSUInteractionTypes":
            (["InSession"], False),
        "Data.ControlParameters.PeriodicLimits[0].Amount":
            ("30.00", True),
        "Data.ControlParameters.PeriodicLimits[0].Currency":
            ("EUR", True),
        "Data.ControlParameters.PeriodicLimits[0].PeriodAlignment":
            ("Consent", False),
        "Data.ControlParameters.PeriodicLimits[0].PeriodType":
            ("Week", False),
        "Data.ControlParameters.SupplementaryData.AgentMandate.Digest":
            ("0" * 64, True),
        "Data.ControlParameters.SupplementaryData.AgentMandate.DigestAlgorithm":
            ("sha-512", True),
        "Data.ControlParameters.SupplementaryData.AgentMandate.Format":
            ("ap2/other", True),
        "Data.ControlParameters.VRPType":
            (["UK.OBIE.VRPType.Sweeping"], False),
        "Data.ControlParameters.ValidFromDateTime":
            ("2026-12-08T00:00:00Z", True),
        "Data.ControlParameters.ValidToDateTime":
            ("2026-12-06T00:00:00Z", True),
        "Data.CreationDateTime": ("2026-12-07T11:00:00Z", True),
        "Data.DebtorAccount.Identification": ("99999999999999", True),
        "Data.DebtorAccount.Name": ("Other Name", True),
        "Data.DebtorAccount.SchemeName": ("UK.OBIE.IBAN", True),
        "Data.Initiation.CreditorAccount.Identification":
            ("99999999999999", True),
        "Data.Initiation.CreditorAccount.Name": ("Other Name", True),
        "Data.Initiation.CreditorAccount.SchemeName":
            ("UK.OBIE.IBAN", True),
        "Data.Initiation.DebtorAccount.Identification":
            ("99999999999999", True),
        "Data.Initiation.DebtorAccount.Name": ("Other Name", True),
        "Data.Initiation.DebtorAccount.SchemeName":
            ("UK.OBIE.IBAN", True),
        "Data.Initiation.RemittanceInformation.Unstructured":
            (["Other"], True),
        "Data.ReadRefundAccount": ("Yes", False),
        "Data.Status": ("CANC", True),
        "Data.StatusUpdateDateTime": ("2026-12-07T11:00:00Z", True),
        "Links.Self": ("https://bank.example/other", False),
        "Risk.PaymentContextCode": ("TransferToSelf", True),
    }
    PAYMENT_MUTATIONS = {
        "Data.ConsentId": ("consent-999", True),
        "Data.CreationDateTime": ("2027-01-15T10:05:00Z", True),
        "Data.DebtorAccount.Identification": ("99999999999999", True),
        "Data.DebtorAccount.Name": ("Other Name", True),
        "Data.DebtorAccount.SchemeName": ("UK.OBIE.IBAN", True),
        "Data.DomesticVRPId": ("vrp-999", False),
        "Data.Initiation.CreditorAccount.Identification":
            ("99999999999999", True),
        "Data.Initiation.CreditorAccount.Name": ("Other Name", True),
        "Data.Initiation.CreditorAccount.SchemeName":
            ("UK.OBIE.IBAN", True),
        "Data.Initiation.DebtorAccount.Identification":
            ("99999999999999", True),
        "Data.Initiation.DebtorAccount.Name": ("Other Name", True),
        "Data.Initiation.DebtorAccount.SchemeName":
            ("UK.OBIE.IBAN", True),
        "Data.Initiation.RemittanceInformation.Unstructured":
            (["Other"], True),
        "Data.Instruction.CreditorAccount.Identification":
            ("99999999999999", True),
        "Data.Instruction.CreditorAccount.Name": ("Other Name", True),
        "Data.Instruction.CreditorAccount.SchemeName":
            ("UK.OBIE.IBAN", True),
        "Data.Instruction.EndToEndIdentification": ("e2e-999", False),
        "Data.Instruction.InstructedAmount.Amount": ("75.00", True),
        "Data.Instruction.InstructedAmount.Currency": ("EUR", True),
        "Data.Instruction.InstructionIdentification":
            ("instruction-999", False),
        "Data.Instruction.RemittanceInformation.Unstructured":
            (["Other"], False),
        "Data.Instruction.SupplementaryData.AgentPaymentMandate.Digest":
            ("0" * 64, True),
        "Data.Instruction.SupplementaryData.AgentPaymentMandate.DigestAlgorithm":
            ("sha-512", True),
        "Data.Instruction.SupplementaryData.AgentPaymentMandate.Format":
            ("ap2/other", True),
        "Data.Status": ("RJCT", True),
        "Data.StatusUpdateDateTime": ("2026-12-07T10:06:00Z", False),
        "Links.Self": ("https://bank.example/other", False),
        "Risk.PaymentContextCode": ("TransferToSelf", True),
    }
    for kind, base, mutations in (
            ("consent", consent1, CONSENT_MUTATIONS),
            ("payment", payment1, PAYMENT_MUTATIONS)):
        leaves = leaf_paths(base["body"])
        check(f"field sensitivity: the {kind} enumeration is "
              "complete", set(leaves) == set(mutations))
        for path in leaves:
            value, expect_change = mutations[path]
            mutated = copy.deepcopy(base["body"])
            set_path(mutated, path, value)
            rec = bank._record(mutated)
            if kind == "consent":
                r = run_checker(user_pub, bank, narrow, chain1, rec,
                                payment1)
            else:
                r = run_checker(user_pub, bank, narrow, chain1,
                                consent1, rec)
            changed = r["overall"] != "correspondence established"
            check(f"field sensitivity: {kind} {path} -> "
                  f"{'changes' if expect_change else 'no change'}",
                  changed == expect_change)

    # ---- No private key is written anywhere under build/
    leaks = [str(p) for p in BUILD.rglob("*") if p.is_file()
             and b"PRIVATE KEY" in p.read_bytes()]
    check("no private key material under build/", not leaks)

    # ---- Adversarial suite (tests/adversarial.py)
    adv = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "adversarial.py")],
        capture_output=True, text=True)
    print(adv.stdout, end="")
    if adv.stderr:
        print(adv.stderr, end="", file=sys.stderr)
    check("adversarial suite passes", adv.returncode == 0)

    # ---- Run hygiene: the vendored SDK appends to
    # vendor/.logs/mandate_operations.log at run time, and imports
    # leave compiled files. Delete both, then assert they are gone.
    logs_dir = ROOT / "vendor" / ".logs"
    if logs_dir.exists():
        shutil.rmtree(logs_dir)
    for cache_dir in sorted(ROOT.rglob("__pycache__")):
        shutil.rmtree(cache_dir, ignore_errors=True)
    for pyc in ROOT.rglob("*.pyc"):
        pyc.unlink()
    check("no file exists under vendor/.logs",
          not logs_dir.exists() or not any(logs_dir.rglob("*")))
    compiled = [str(p) for p in ROOT.rglob("*")
                if p.suffix == ".pyc" or p.name == "__pycache__"]
    check("the package contains no compiled file", not compiled)

    # ---- Meta-test: the checker-error catch-all in check_link
    # must never have fired, in any main case above.
    check("meta: no main-case result carries the checker-error "
          "reason",
          not any("checker-error" in str(r.get("reasons", {}))
                  for r in CHECK_LINK_RESULTS))

    # ---- summary
    print()
    print("case | expected | derived | a b c d e f")
    for num, expected, r in table:
        if r is None:
            print(f"{num} | {expected} | (construction) | -")
        else:
            props = " ".join({EST: "E", CON: "C", NE: "N"}[r[k]]
                             for k in "abcdef")
            print(f"{num} | {expected} | {r['overall']} | {props}")
    print("\npayee correspondence (every case): not established: "
          "no authenticated mapping")
    print("budget (every case): single-payment feasibility is "
          "evaluated assuming no prior spend; actual cumulative "
          "compliance is not established without the complete "
          "payment history")
    print("periodic limits (every case): single-payment "
          "feasibility is evaluated assuming no prior spend; "
          "actual cumulative compliance is not established "
          "without the complete payment history")
    failed = [label for label, ok in RESULTS if not ok]
    print(f"\n{FIXTURES} VRP records validated against the published "
          "schemas (date-time format checking on)")
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} assertions "
          "passed")
    if failed:
        print("FAILED:", failed)
        return 1
    print("RESULT: all expected results asserted and matched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
