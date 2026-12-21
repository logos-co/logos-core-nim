"""The independent PQ TLS 1.3 peer of `tests/test_remote_tls.nim` (DECISIONS G128, 513c8faa).

pyOpenSSL (OpenSSL 3.5+, not the carrier's BoringSSL) on one side of a connection, with an
ML-DSA-65 key and X.509 certificate generated via OpenSSL (or classical P-256 ECDSA with
`--classical` for negative control tests), so that a mistake the carrier shares with its own
test peer still shows. Test only: nothing in the core imports or ships this file.

    tlspeer.py keygen DIR [--classical]
    tlspeer.py server DIR PEER_CERT [--tls12] [--p256-only] [--aes128-only] [--alpn] [--alpn-proto P]
    tlspeer.py client DIR PEER_CERT PORT [--tls12] [--aes128-only] [--no-cert] [--body-len N] [--alpn] [--alpn-proto P]

`keygen` writes `DIR/key.pem` and `DIR/cert.der`. `server` prints `port=N` once it listens and serves
one connection, echoing what it reads. `client` sends one frame (TRANSPORT §2.1: a 4-byte big-endian
length, then the body) and expects it back. Both end by printing a report of `key=value` lines:

    handshake     ok, or failed
    error         why the handshake failed
    version       the negotiated TLS version
    group         the negotiated key-exchange group
    cipher        the negotiated TLS cipher suite
    binding       RFC 9266 `tls-exporter`, in hex (TRANSPORT §8.4.1)
    sni           the server name a server received
    alpn_offered  server with --alpn: the ALPN protocols the client offered, comma-separated, or none
    alpn          client with --alpn: the protocol the server selected, or none
    echo          client: ok, or why the frame did not come back
    close         clean when the peer ended with close_notify, else why not
"""

import argparse
import datetime
import os
import signal
import socket
import struct
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from OpenSSL import SSL, crypto

EXPORTER_LABEL = b"EXPORTER-Channel-Binding"
EXPORTER_LEN = 32
ALPN_OFFERED = [b"logos.remote.tls-tcp", b"h2"]
PQ_CIPHERSUITES = b"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
AES128_CIPHERSUITE = b"TLS_AES_128_GCM_SHA256"
DEADLINE_S = 600  # the suite kills a peer far sooner; this only stops an orphan


def keygen(directory, classical=False):
    key_pem = os.path.join(directory, "key.pem")
    cert_der = os.path.join(directory, "cert.der")
    if classical:
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "tlspeer")])
        now = datetime.datetime.now(datetime.timezone.utc)
        usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(usage, critical=True)
            .sign(key, hashes.SHA256())
        )
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with open(key_pem, "wb") as f:
            f.write(pem)
        with open(cert_der, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.DER))
        return

    openssl = os.environ.get("LCN_TLS_PEER_OPENSSL", "openssl")
    cert_pem = os.path.join(directory, "cert.pem")
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "ML-DSA-65",
            "-nodes",
            "-keyout",
            key_pem,
            "-out",
            cert_pem,
            "-subj",
            "/CN=tlspeer",
            "-days",
            "2",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        [openssl, "x509", "-in", cert_pem, "-outform", "DER", "-out", cert_der],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def context(args):
    """TLS 1.3 by default; the peer's certificate must be exactly `PEER_CERT`."""
    with open(args.peer_cert, "rb") as f:
        expected = f.read()

    def pinned(_conn, cert, _errnum, _depth, _ok):
        der = crypto.dump_certificate(crypto.FILETYPE_ASN1, cert)
        return der == expected

    version = SSL.TLS1_2_VERSION if args.tls12 else SSL.TLS1_3_VERSION
    ctx = SSL.Context(SSL.TLS_METHOD)
    ctx.set_min_proto_version(version)
    ctx.set_max_proto_version(version)
    ctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, pinned)
    if not args.tls12:
        ciphers = AES128_CIPHERSUITE if getattr(args, "aes128_only", False) else PQ_CIPHERSUITES
        if SSL._lib.SSL_CTX_set_ciphersuites(ctx._context, ciphers) != 1:
            raise RuntimeError("SSL_CTX_set_ciphersuites failed")
    if getattr(args, "p256_only", False):
        ctx.set_tmp_ecdh(ec.SECP256R1())
    alpn_proto = getattr(args, "alpn_proto", "") or ""
    if getattr(args, "alpn", False) or alpn_proto:
        if args.command == "server":
            if alpn_proto:
                target = alpn_proto.encode()
                ctx.set_alpn_select_callback(lambda _c, opts: select_alpn_exact(opts, target))
            else:
                ctx.set_alpn_select_callback(select_alpn)
        else:
            protos = [alpn_proto.encode()] if alpn_proto else ALPN_OFFERED
            ctx.set_alpn_protos(protos)
    if not getattr(args, "no_cert", False):
        key_pem = os.path.join(args.dir, "key.pem").encode()
        cert_der = os.path.join(args.dir, "cert.der").encode()
        if SSL._lib.SSL_CTX_use_PrivateKey_file(ctx._context, key_pem, SSL._lib.SSL_FILETYPE_PEM) != 1:
            raise RuntimeError("SSL_CTX_use_PrivateKey_file failed")
        if SSL._lib.SSL_CTX_use_certificate_file(ctx._context, cert_der, SSL._lib.SSL_FILETYPE_ASN1) != 1:
            raise RuntimeError("SSL_CTX_use_certificate_file failed")
    return ctx


offered = []


def select_alpn(_conn, options):
    """Records what the client offered; selects the tls-tcp name if it is there."""
    offered.extend(o.decode(errors="replace") for o in options)
    if b"logos.remote.tls-tcp" in options:
        return b"logos.remote.tls-tcp"
    return SSL.NO_OVERLAPPING_PROTOCOLS


def select_alpn_exact(options, target):
    offered.extend(o.decode(errors="replace") for o in options)
    if target in options:
        return target
    return SSL.NO_OVERLAPPING_PROTOCOLS


def say(key, value):
    print(f"{key}={value}", flush=True)


def one_line(error):
    return " ".join(str(error).split())


def group_name(conn):
    # pyOpenSSL 25.1 has no public call for this; cryptography's binding does.
    name = SSL._lib.SSL_get0_group_name(conn._ssl)
    return SSL._ffi.string(name).decode() if name != SSL._ffi.NULL else "none"


def handshake(conn):
    """Reports the handshake; True when it completed."""
    try:
        conn.do_handshake()
    except (SSL.Error, OSError) as e:
        say("handshake", "failed")
        say("error", one_line(e))
        return False
    say("handshake", "ok")
    say("version", conn.get_protocol_version_name())
    say("group", group_name(conn))
    say("cipher", conn.get_cipher_name() or "none")
    say("binding", conn.export_keying_material(EXPORTER_LABEL, EXPORTER_LEN, b"").hex())
    return True


def read_exactly(conn, n):
    data = bytearray()
    while len(data) < n:
        data += conn.recv(min(n - len(data), 65536))
    return bytes(data)


def run_server(args):
    listener = socket.create_server(("127.0.0.1", 0))
    say("port", listener.getsockname()[1])
    sock, _ = listener.accept()
    conn = SSL.Connection(context(args), sock)
    conn.set_accept_state()
    if not handshake(conn):
        return
    name = conn.get_servername()
    say("sni", name.decode() if name else "")
    if args.alpn or args.alpn_proto:
        say("alpn_offered", ",".join(offered) if offered else "none")
    try:
        while True:
            conn.sendall(conn.recv(65536))
    except SSL.ZeroReturnError:
        say("close", "clean")
        conn.shutdown()
    except (SSL.Error, OSError) as e:
        say("close", one_line(e))


def run_client(args):
    sock = socket.create_connection(("127.0.0.1", args.port))
    conn = SSL.Connection(context(args), sock)
    conn.set_connect_state()
    if not handshake(conn):
        return
    if args.alpn or args.alpn_proto:
        selected = conn.get_alpn_proto_negotiated()
        say("alpn", selected.decode(errors="replace") if selected else "none")
    body = bytes(i % 251 for i in range(args.body_len))
    frame = struct.pack(">I", len(body)) + body
    try:
        conn.sendall(frame)
        echoed = read_exactly(conn, len(frame))
        say("echo", "ok" if echoed == frame else "different bytes")
    except (SSL.Error, OSError) as e:
        say("echo", one_line(e) or type(e).__name__)
        return
    try:
        conn.shutdown()
        while True:
            conn.recv(65536)
    except SSL.ZeroReturnError:
        say("close", "clean")
    except (SSL.Error, OSError) as e:
        say("close", one_line(e) or type(e).__name__)


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    kg = commands.add_parser("keygen")
    kg.add_argument("dir")
    kg.add_argument("--classical", action="store_true")
    server = commands.add_parser("server")
    client = commands.add_parser("client")
    for p in (server, client):
        p.add_argument("dir")
        p.add_argument("peer_cert")
        p.add_argument("--tls12", action="store_true")
        p.add_argument("--aes128-only", action="store_true")
        p.add_argument("--alpn", action="store_true")
        p.add_argument("--alpn-proto", default="")
    server.add_argument("--p256-only", action="store_true")
    client.add_argument("port", type=int)
    client.add_argument("--no-cert", action="store_true")
    client.add_argument("--body-len", type=int, default=100_000)
    args = parser.parse_args()

    signal.alarm(DEADLINE_S)
    if args.command == "keygen":
        keygen(args.dir, classical=args.classical)
    elif args.command == "server":
        run_server(args)
    else:
        run_client(args)


if __name__ == "__main__":
    sys.exit(main())
