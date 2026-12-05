"""
TLS for the PUF cloud: a small private CA + a server certificate, created automatically.

  certs/ca.crt, certs/ca.key        the CA. Created once and then reused, so the ESP32 never needs re-flashing
                                    when the laptop's IP changes. Keep ca.key private (it is chmod 600).
  certs/server.crt, certs/server.key  the server certificate, signed by the CA. Re-issued automatically when the
                                    laptop's IP addresses/host names change or when it is about to expire.
  ../firmware/puf_auth/server_ca.h  the CA certificate as a C string for the ESP32 (written when the CA is created
                                    or the file is missing/different).

Notes
  * Every IP is added to the certificate twice: as an IP address and as a DNS name. The ESP32's TLS library
    (mbedTLS 2.x) only matches DNS names, and it connects to an IP literal.
  * Validity starts on 1970-01-01 on purpose: the ESP32 has no real-time clock until it gets NTP, so it believes
    it is 1970 and would reject any certificate that "starts later".
  * Your own certificate (e.g. from mkcert or a real CA) can be used instead: set CLOUD_CERT and CLOUD_KEY.
"""
import datetime as dt, ipaddress, os, socket, ssl

HERE = os.path.dirname(os.path.abspath(__file__))
CERT_DIR = os.environ.get("CLOUD_CERT_DIR", os.path.join(HERE, "certs"))
FW_HEADER = os.environ.get("CLOUD_FW_HEADER", os.path.join(HERE, "..", "firmware", "puf_auth", "server_ca.h"))
EPOCH = dt.datetime(1970, 1, 1)
END = dt.datetime(2049, 12, 31)            # UTCTime limit; the CA is valid until then
RENEW_DAYS = 30


def _utcnow():
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def lan_addresses():
    """Best-effort list of this machine's IPv4 addresses (no traffic is sent)."""
    found = {"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))     # UDP "connect" only selects the outgoing interface
        found.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return sorted(found)


def wanted_names():
    names = {"localhost", socket.gethostname()}
    names.update(lan_addresses())
    extra = os.environ.get("CLOUD_HOSTS", "")
    names.update(x.strip() for x in extra.split(",") if x.strip())
    return sorted(n for n in names if n)


def _san_entries(names, x509):
    out = []
    for n in names:
        try:
            ip = ipaddress.ip_address(n)
            out.append(x509.IPAddress(ip))
        except ValueError:
            pass
        out.append(x509.DNSName(n))          # IPs are also added as DNS names (see the note at the top)
    return out


def _write(path, data, mode=0o644):
    with open(path, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _make_ca(x509, hashes, rsa, ser, NameOID):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PUF Auth Demo"),
                      x509.NameAttribute(NameOID.COMMON_NAME, "PUF Auth Demo CA")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(EPOCH).not_valid_after(END)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                         key_encipherment=False, data_encipherment=False, key_agreement=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def _make_leaf(ca_key, ca_cert, names, x509, hashes, rsa, NameOID, ExtendedKeyUsageOID):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PUF Auth Cloud")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(EPOCH)
            .not_valid_after(_utcnow() + dt.timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_encipherment=True, content_commitment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                         encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(_san_entries(names, x509)), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


def _write_firmware_header(ca_pem):
    header = ("// Written by cloud/server.py. This is the cloud's CA certificate; the ESP32 uses it to check the server.\n"
              "// Do not edit. If this file changes, re-flash puf_auth.ino once.\n#pragma once\n"
              "static const char SERVER_CA_PEM[] = R\"PEM(\n" + ca_pem.decode() + ")PEM\";\n")
    folder = os.path.dirname(os.path.abspath(FW_HEADER))
    if not os.path.isdir(folder):
        return None
    if os.path.exists(FW_HEADER):
        with open(FW_HEADER, encoding="utf-8") as f:
            old = f.read()
    else:
        old = ""
    if old == header:
        return False
    with open(FW_HEADER, "w", encoding="utf-8") as f:
        f.write(header)
    return True


def ensure_certificates(log=print):
    """Return (certfile, keyfile). Creates/renews the CA and server certificate when needed."""
    own_cert, own_key = os.environ.get("CLOUD_CERT"), os.environ.get("CLOUD_KEY")
    own_ca = os.environ.get("CLOUD_CA")
    if own_cert or own_key:
        if not (own_cert and own_key):
            raise SystemExit("Set both CLOUD_CERT and CLOUD_KEY to use a custom TLS certificate.")
        if not own_ca or not os.path.isfile(own_ca):
            raise SystemExit("Custom TLS certificates also need CLOUD_CA pointing to the CA PEM trusted by the ESP32.")
        with open(own_ca, "rb") as f:
            ca_pem = f.read()
        try:
            ssl.PEM_cert_to_DER_cert(ca_pem.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            raise SystemExit("CLOUD_CA must contain a PEM-encoded CA certificate.")
        changed = _write_firmware_header(ca_pem)
        if changed is None:
            raise SystemExit("Could not find the firmware folder; set CLOUD_FW_HEADER to the ESP32 server_ca.h path.")
        if changed:
            log("TLS: wrote CLOUD_CA into firmware/puf_auth/server_ca.h  ->  RE-FLASH puf_auth.ino")
        log(f"TLS: using your certificate {own_cert}")
        return own_cert, own_key
    if own_ca:
        raise SystemExit("CLOUD_CA is only used with both CLOUD_CERT and CLOUD_KEY.")
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization as ser
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError:
        raise SystemExit("HTTPS needs the 'cryptography' package:  pip install cryptography\n"
                         "(or run without TLS with CLOUD_HTTPS=0, or supply CLOUD_CERT and CLOUD_KEY)")
    os.makedirs(CERT_DIR, exist_ok=True)
    ca_crt, ca_key_f = os.path.join(CERT_DIR, "ca.crt"), os.path.join(CERT_DIR, "ca.key")
    srv_crt, srv_key_f = os.path.join(CERT_DIR, "server.crt"), os.path.join(CERT_DIR, "server.key")

    if os.path.exists(ca_crt) and os.path.exists(ca_key_f):
        ca_cert = x509.load_pem_x509_certificate(open(ca_crt, "rb").read())
        ca_key = ser.load_pem_private_key(open(ca_key_f, "rb").read(), password=None)
    else:
        ca_key, ca_cert = _make_ca(x509, hashes, rsa, ser, NameOID)
        _write(ca_key_f, ca_key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()), 0o600)
        _write(ca_crt, ca_cert.public_bytes(ser.Encoding.PEM))
        log("TLS: created a new certificate authority (certs/ca.crt)")
    ca_pem = ca_cert.public_bytes(ser.Encoding.PEM)

    names = wanted_names()
    need = True
    if os.path.exists(srv_crt) and os.path.exists(srv_key_f):
        cur = x509.load_pem_x509_certificate(open(srv_crt, "rb").read())
        try:
            san = cur.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            have = set(san.get_values_for_type(x509.DNSName))
        except x509.ExtensionNotFound:
            have = set()
        fresh = cur.not_valid_after > _utcnow() + dt.timedelta(days=RENEW_DAYS)
        try:
            signed = cur.issuer == ca_cert.subject
        except Exception:
            signed = False
        need = not (set(names) <= have and fresh and signed)
    if need:
        key, cert = _make_leaf(ca_key, ca_cert, names, x509, hashes, rsa, NameOID, ExtendedKeyUsageOID)
        _write(srv_key_f, key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()), 0o600)
        _write(srv_crt, cert.public_bytes(ser.Encoding.PEM))
        log("TLS: issued a server certificate for " + ", ".join(names))

    changed = _write_firmware_header(ca_pem)
    if changed:
        log("TLS: wrote the CA into firmware/puf_auth/server_ca.h  ->  RE-FLASH puf_auth.ino once so the ESP32 can verify this server")
    elif changed is None:
        log("TLS: firmware folder not found; copy certs/ca.crt into server_ca.h by hand (see README)")
    return srv_crt, srv_key_f


class _NonBlockingTLSContext(ssl.SSLContext):
    """Defer TLS handshake to the worker thread so one stalled/preconnect socket cannot block the accept loop."""
    def wrap_socket(self, sock, *args, **kwargs):
        sock.settimeout(10.0)
        kwargs.setdefault("do_handshake_on_connect", False)
        return super().wrap_socket(sock, *args, **kwargs)


def ssl_context(certfile, keyfile):
    ctx = _NonBlockingTLSContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile, keyfile)
    return ctx
