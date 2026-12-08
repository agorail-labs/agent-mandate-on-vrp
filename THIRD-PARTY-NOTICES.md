# Third-party notices

This package bundles two pieces of third-party material. The
package's own code is under Apache-2.0 (see LICENSE).

## UK Open Banking VRP OpenAPI file

`spec/vrp-openapi.json` is the publisher's OpenAPI file for
variable recurring payments ("OBL VRP Profile", version 4.0.1),
from OpenBankingUK/read-write-api-specs, tag `v4.0.1-Update-1`,
commit 484a1795680d9852600247878b9fd2bfe584c0aa, file SHA-256
aad3a137f671e2d0cef7c4a8925992da80347f51092129d08a95dd8e3fb0a4e6.

The file's `info.license` names the publisher's open licence
(https://www.openbanking.org.uk/open-licence). That page subjects
the publisher's specifications to the MIT licence (Copyright 2023
Open Banking Limited), whose text is bundled verbatim at
`spec/LICENCE`.

## Agent Payments Protocol SDK

`vendor/ap2-sdk/` is the AP2 Python SDK from
google-agentic-commerce/AP2 (`code/sdk/python`) at commit
e1ea56db72a6385bce3e5c1112b3a56ce60acb43, vendored unmodified, with its own `VENDOR.md`, `LICENSE`
(Apache-2.0) and `NOTICE` inside that directory.
