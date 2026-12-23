"""
Signing certificates that prove nothing about who signed an app.

AOSP publishes the private halves of its test keys in the source tree
(build/make/target/product/security). Anyone can sign an APK with them, and
real phones ship system packages signed with them: every phone we have seen
carries `com.android.cts.ctsshim` signed with `testkey`.

The stalkerware corpus lists `testkey` as an AllTracker certificate, because a
sample of it was signed with that key. Matching on it called the CTS shim
"AllTracker" on the first real phone tested (realme RMX3392), with a critical
finding and a score of 0/100. A certificate anyone can use identifies no one, so
these are never used to identify an app, and never treated as a manufacturer's
key either.

Fingerprints computed from the published .x509.pem files on
android.googlesource.com, branch main, 2026-12-19.
"""

#: name -> SHA-1 of the certificate, uppercase and colon-free.
AOSP_TEST_KEYS_SHA1 = {
    "testkey": "61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81",
    "platform": "27196E386B875E76ADF700E7EA84E4C6EEE33DFA",
    "shared": "5B368CFF2DA2686996BC95EAC190EAA4F5630FE5",
    "media": "B79DF4A82E90B57EA76525AB7037AB238A42F5D3",
    "networkstack": "7C8BDABD21F953A1B18CCBE7B91393D9FDF94830",
    "sdk_sandbox": "74847689BD67577964AE628AF2301ACF8910B499",
    "bluetooth": "DC0605CDD6552D84481D8FCCE4A8D28E294E570B",
    "nfc": "2CDC0BE9A0B9EC3D4A0D3A958023A770BA5A0A6D",
}

PUBLIC_CERTS_SHA1 = frozenset(AOSP_TEST_KEYS_SHA1.values())


def is_public_cert(sha1: str) -> bool:
    """True if this certificate's private key is public knowledge."""
    return (sha1 or "").strip().upper().replace(":", "") in PUBLIC_CERTS_SHA1


#: name -> the short form `dumpsys package` prints ("signatures:[d7f1f224]"):
#: Java's Arrays.hashCode over the certificate's DER bytes, in hex. Computed
#: from the same .x509.pem files, 2026-12-21; testkey's matches
#: com.android.cts.ctsshim on the realme RMX3392.
AOSP_TEST_KEYS_SHORT = {
    "testkey": "d7f1f224",
    "platform": "b4addb29",
    "shared": "9542d9b9",
    "media": "aa7e44b2",
    "networkstack": "e708811f",
    "sdk_sandbox": "fc01139a",
    "bluetooth": "d77294ce",
    "nfc": "27387c38",
}

PUBLIC_CERTS_SHORT = frozenset(AOSP_TEST_KEYS_SHORT.values())


def is_public_short_signature(short: str) -> bool:
    """True if this `dumpsys` short signature is one of the public test keys."""
    return (short or "").strip().lower() in PUBLIC_CERTS_SHORT


#: Platform certificates whose private keys leaked and were used to sign
#: malware. Google's Android Partner Vulnerability Initiative disclosed them in
#: November 2022 (APVI issue 42420002, https://apvi.issues.chromium.org/issues/42420002);
#: VirusTotal attributed them to Samsung, LG, MediaTek, szroco and Revoview, and
#: some remain unattributed. List as published by the MVT project:
#: https://github.com/mvt-project/mvt-indicators/issues/17 (opened 2024-11-08).
#:
#: A platform key signs the phone's most privileged system apps, so an app
#: signed with one looks like part of the phone. A leaked one proves nothing:
#: an app outside the firmware carrying it is never "the maker's", and is
#: itself a finding. Samsung was reported to keep signing its own firmware with
#: its leaked key, so firmware (system) apps carrying one are not flagged.
LEAKED_PLATFORM_CERTS_SHA256 = frozenset({
    "2464ddfefa071f268ea7667123df05ead2293272ff2a64d9cee021c38b46c6af",
    "2bfa22964760a25d99ab9a14910e44fe2063b51d5b4ac2e4282573ce94996aa3",
    "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42",
    "369c38b18401ea16785f11720e37d7a2bc5a4d209e76955c0858ea469ad62fdf",
    "4274243d7a954ac6482866f0cc67ca1843ca94d68a0ee53f837d6740a8134421",
    "5304915c4bb7baca28776231993996fde1baffcbbe6500fb0fc7f2d3a2888cb7",
    "9200c550f2374706eff37e3a8674bc03aeba8b25c052de638972ab94365af0a2",
    "9fc510e167d8d312e758273285414e77edac9fed944741f5682be92501f095d4",
    "a7a0e10a61a5af93624376df60e9def9436358f50aa6174e5423633b856e2be1",
    "b01dcea669eefdd991fc6a24678a8b6e6a6d0ad8986950328c69d0eea1dec0d5",
})


def is_leaked_platform_cert(sha256: str) -> bool:
    """True for a certificate SHA-256 whose private key is known to be public."""
    return (sha256 or "").strip().lower().replace(":", "") in LEAKED_PLATFORM_CERTS_SHA256
