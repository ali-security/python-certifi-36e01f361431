import hashlib
import os
import re
import ssl
import unittest

import certifi


# SHA-256 fingerprints of the e-Tugra root certificates, which Mozilla
# distrusted after the security issues reported in e-Tugra's systems.
# See CVE-2023-37920 / GHSA-xqr8-7jwr-rhp7.
DISTRUSTED_E_TUGRA_ROOTS = {
    # E-Tugra Certification Authority
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    # E-Tugra Global Root CA RSA v3
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    # E-Tugra Global Root CA ECC v3
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# SHA-256 fingerprint of the GLOBALTRUST 2020 root certificate, which Mozilla
# distrusted after compliance issues with the CA's operations.
# See CVE-2024-39689 / GHSA-248v-346w-9cwc.
DISTRUSTED_GLOBALTRUST_ROOTS = {
    # GLOBALTRUST 2020
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# SHA-256 fingerprint of the emSign ECC Root CA - G3 root certificate, which
# Mozilla removed from its root store. See CVE-2026-144304.
DISTRUSTED_EMSIGN_ROOTS = {
    # emSign ECC Root CA - G3
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_trusted(self) -> None:
        pems = PEM_CERT_RE.findall(certifi.contents())
        assert pems
        fingerprints = {
            hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            for pem in pems
        }
        assert not fingerprints & DISTRUSTED_E_TUGRA_ROOTS

    def test_e_tugra_roots_not_loaded_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        loaded = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        assert loaded
        assert not loaded & DISTRUSTED_E_TUGRA_ROOTS

    def test_globaltrust_roots_not_trusted(self) -> None:
        content = certifi.contents()
        assert "GLOBALTRUST 2020" not in content
        pems = PEM_CERT_RE.findall(content)
        assert pems
        fingerprints = {
            hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            for pem in pems
        }
        assert not fingerprints & DISTRUSTED_GLOBALTRUST_ROOTS

    def test_globaltrust_roots_not_loaded_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        loaded = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        assert loaded
        assert not loaded & DISTRUSTED_GLOBALTRUST_ROOTS

    def test_emsign_roots_not_trusted(self) -> None:
        content = certifi.contents()
        assert "emSign ECC Root CA - G3" not in content
        pems = PEM_CERT_RE.findall(content)
        assert pems
        fingerprints = {
            hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            for pem in pems
        }
        assert not fingerprints & DISTRUSTED_EMSIGN_ROOTS

    def test_emsign_roots_not_loaded_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        loaded = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        assert loaded
        assert not loaded & DISTRUSTED_EMSIGN_ROOTS
