"""Converts Wycheproof ECDSA DER test vectors into the text fixtures tests/test.c reads.

    wycheproofToText.py <curve> <wycheproof json> > tests/wycheproof<Curve>.txt

curve is secp256k1, secp256r1 or secp384r1. One line per vector, space separated:

    tcId curve publicKeyHex messageHex signatureDerHex result flags

publicKeyHex is x||y, uncompressed without the 0x04 prefix, as
starkecdsa_public_key_from_string_on_curve reads it. An empty message or an empty flag list is "-".
Pinned source: C2SP/wycheproof cb2308fa39a7451e03405ef4796d62dc9924d82d, testvectors_v1/.
"""
from json import load
from sys import argv, exit

curveByName = {
    "secp256k1": "secp256k1",
    "secp256r1": "prime256v1",
    "secp384r1": "secp384r1",
}
resultNames = ("valid", "invalid", "acceptable")


def convert(path, curve):
    with open(path) as handle:
        document = load(handle)
    count = 0
    for group in document["testGroups"]:
        uncompressed = group["publicKey"]["uncompressed"]
        if not uncompressed.startswith("04"):
            raise ValueError(f"{path}: public key is not an uncompressed point")
        for test in group["tests"]:
            if test["result"] not in resultNames:
                raise ValueError(f"{path}: tcId {test['tcId']} has result {test['result']}")
            fields = [
                str(test["tcId"]),
                curve,
                uncompressed[2:],
                test["msg"] or "-",
                test["sig"] or "-",
                test["result"],
                ",".join(test["flags"]) or "-",
            ]
            print(" ".join(fields))
            count += 1
    if count != document["numberOfTests"]:
        raise ValueError(f"{path}: read {count} vectors, file declares {document['numberOfTests']}")


if len(argv) != 3 or argv[1] not in curveByName:
    exit(__doc__)
convert(argv[2], curveByName[argv[1]])
