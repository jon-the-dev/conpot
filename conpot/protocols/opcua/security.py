# Copyright (C) 2026 MushMush Foundation
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.

"""Server certificate for the OPC UA Sign and SignAndEncrypt modes."""

import datetime
import logging
import os
import tempfile

from asyncua import ua
from asyncua.crypto import uacrypto
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

logger = logging.getLogger(__name__)

# Template name -> asyncua policy. SecurityPolicy None is always offered too:
# clients need it for GetEndpoints.
SECURITY_POLICIES = {
    "Basic256Sha256_Sign": ua.SecurityPolicyType.Basic256Sha256_Sign,
    "Basic256Sha256_SignAndEncrypt": ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
}

KEY_FILE = "opcua_key.pem"
CERTIFICATE_FILE = "opcua_cert.der"
# Long enough that the identity never has to change under a running sensor.
CERTIFICATE_DAYS = 20 * 365


def _write_file(path, data, mode):
    """Create path atomically, so a crash cannot leave half a key behind."""
    # mkstemp creates the file 0600 before any key material is in it.
    fd, temp_path = tempfile.mkstemp(dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            os.fchmod(f.fileno(), mode)
        os.replace(temp_path, path)
    except BaseException:
        os.unlink(temp_path)
        raise


def _load_or_create_key(path):
    if os.path.exists(path):
        os.chmod(path, 0o600)
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _write_file(path, uacrypto.pem_from_key(key), 0o600)
    logger.info("Generated OPC UA private key %s", path)
    return key


def _create_certificate(key, application_uri, common_name):
    """Self-signed application instance certificate (OPC 10000-6, 6.2.2).

    The real host name is left out on purpose: it would identify the sensor.
    """
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64])])
    now = datetime.datetime.now(datetime.timezone.utc)
    usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=True,
        key_encipherment=True,
        data_encipherment=True,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    uri = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(application_uri)])
    extended = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=CERTIFICATE_DAYS))
        .add_extension(uri, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage(extended), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )


def load_or_create_identity(directory, application_uri, common_name):
    """Return (certificate, private key), creating them on the first start.

    Files that exist are used as they are, so the identity is stable across
    restarts and an operator can supply their own pair.
    """
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        key = _load_or_create_key(os.path.join(directory, KEY_FILE))
        path = os.path.join(directory, CERTIFICATE_FILE)
        if os.path.exists(path):
            with open(path, "rb") as f:
                certificate = x509.load_der_x509_certificate(f.read())
        else:
            certificate = _create_certificate(key, application_uri, common_name)
            _write_file(path, uacrypto.der_from_x509(certificate), 0o644)
            logger.info("Generated OPC UA certificate %s", path)
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(
            "Cannot load or create the OPC UA certificate in certificate_dir "
            "{}: {}".format(directory, exc)
        ) from exc
    if certificate.public_key() != key.public_key():
        raise ValueError(
            "{} and {} in {} do not belong together; remove both to generate a "
            "new pair".format(KEY_FILE, CERTIFICATE_FILE, directory)
        )
    # Logs a warning if it expired or names another application_uri.
    uacrypto.check_certificate(certificate, application_uri)
    return certificate, key
