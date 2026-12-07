"""Writes, for each signature in a PDF, the signed bytes and the CMS.

Called by verify-pdf.sh as: verify-pdf-extract.py <pdf> <outdir>
Files: <outdir>/content-N.bin (the bytes the ByteRange covers) and
<outdir>/cms-N.der (the /Contents value without its zero padding).
Prints the number of signatures.
"""

import sys
import warnings

warnings.simplefilter("ignore")

from pyhanko.pdf_utils.reader import PdfFileReader


def der_len(b):
    """Length of the DER element at the start of b."""
    if b[0] != 0x30:
        raise ValueError("CMS does not start with a SEQUENCE")
    if b[1] < 0x80:
        return 2 + b[1]
    k = b[1] & 0x7F
    return 2 + k + int.from_bytes(b[2 : 2 + k], "big")


def main(path, out):
    data = open(path, "rb").read()
    with open(path, "rb") as f:
        sigs = PdfFileReader(f).embedded_signatures
        for n, sig in enumerate(sigs, 1):
            a, b, c, d = [int(x) for x in sig.sig_object["/ByteRange"]]
            if a != 0 or b + 0 > c or c + d > len(data):
                raise ValueError(f"signature {n}: odd ByteRange")
            open(f"{out}/content-{n}.bin", "wb").write(data[:b] + data[c : c + d])
            cms = bytes(sig.sig_object["/Contents"])
            open(f"{out}/cms-{n}.der", "wb").write(cms[: der_len(cms)])
        print(len(sigs))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
