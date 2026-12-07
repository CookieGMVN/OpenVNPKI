"""Checks every signature in a PDF with pyHanko, without trusting any root.

Called by verify-pdf.sh. Checks integrity, the signature, byte-range
coverage, that later revisions only add what is allowed, and the embedded
timestamp token's own signature. It does not check who signed.
"""

import logging
import sys
import warnings

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature


def main(path):
    # An untrusted self-signed certificate is expected; the library logs it as an error.
    logging.disable(logging.CRITICAL)
    warnings.simplefilter("ignore")
    with open(path, "rb") as f:
        reader = PdfFileReader(f)
        sigs = reader.embedded_signatures
        if not sigs:
            print("FAIL: no signatures found")
            return 1
        last = len(sigs) - 1
        ok = True
        for i, sig in enumerate(sigs):
            st = validate_pdf_signature(sig)
            print(f"--- signature {i + 1} of {len(sigs)}: {sig.field_name}")
            print(st.pretty_print_details())
            good = st.intact and st.valid
            # A signature must cover its whole revision; the last one the whole file.
            want = "ENTIRE_FILE" if i == last else "ENTIRE_REVISION"
            cov = st.coverage.name
            good = good and cov == want
            mod = st.modification_level
            good = good and mod is not None and mod.name in ("NONE", "LTA_UPDATES", "FORM_FILLING")
            if st.timestamp_validity is not None:
                tv = st.timestamp_validity
                print(f"timestamp token: intact={tv.intact} valid={tv.valid} trusted={tv.trusted}")
                good = good and tv.intact and tv.valid
            print(f"RESULT: {'ok' if good else 'FAIL'} (intact={st.intact} valid={st.valid} coverage={cov} expected={want})")
            ok = ok and good
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
