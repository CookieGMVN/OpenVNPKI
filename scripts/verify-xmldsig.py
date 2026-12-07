#!/usr/bin/env python3
"""Checks OVNP's signed e-invoice samples with signxml (lxml/libxml2), an
XML-DSig implementation independent of OVNP's own.

    python3 -m venv .venv-xml && .venv-xml/bin/pip install signxml
    mkdir -p .ovnp-test/xml
    OVNP_XMLDSIG_SAMPLES="$PWD/.ovnp-test/xml" cargo test -p ovnp-xmldsig --test einvoice write_samples
    .venv-xml/bin/python scripts/verify-xmldsig.py .ovnp-test/xml

The schema check is off: signxml's schema rejects the SigningTime element
inside SignatureProperty, which the e-invoice format puts there.
"""
import base64
import sys
from pathlib import Path

from lxml import etree
from signxml import XMLVerifier

DATA = Path(__file__).resolve().parent.parent / "crates/xmldsig/tests/data"
SAMPLES = [
    ("rsa.xml", "test-rsa.cert.der"),
    ("rsa-xsi.xml", "test-rsa.cert.der"),
    ("rsa-no-dscks.xml", "test-rsa.cert.der"),
    ("ec.xml", "test-ec.cert.der"),
]


def pem(der_path):
    b64 = base64.b64encode(der_path.read_bytes()).decode()
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


failed = False
for name, cert in SAMPLES:
    xml = (Path(sys.argv[1]) / name).read_bytes()
    try:
        results = XMLVerifier().verify(xml, x509_cert=pem(DATA / cert), expect_references=2, validate_schema=False)
        signed = [etree.QName(r.signed_xml).localname for r in results]
        print(f"{name}: valid, signed {signed}")
    except Exception as e:  # noqa: BLE001 - report every failure and carry on
        failed = True
        print(f"{name}: INVALID: {type(e).__name__}: {e}")
sys.exit(1 if failed else 0)
