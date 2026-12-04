#!/usr/bin/env python3
"""PQ PKI handshake-size and latency bench for the PKI migration paper.

Subcommands
  calc     Compute the TLS 1.3 server first-flight size per profile from standard key and
           signature sizes plus certificate field sizes measured on test certificates.
  wire     Run real TLS 1.3 handshakes on localhost and count the bytes of the server's
           first flight on the wire, with and without the intermediate certificate.
  serve    Run a TLS 1.3 server for one profile (used by the latency script).
  connect  Time repeated TLS 1.3 handshakes against a server (used by the latency script).
  storm    Open many connections at once against a server started with --threads and time
           how long it takes until every one of them has its first response (reconnection
           after a restart).

Requirements: Python whose ssl module is linked to OpenSSL 3.5 or later, and the
`cryptography` package with ML-DSA support. Run `python pqpki_bench.py check` to verify.

Composite (ECDSA + ML-DSA) certificates cannot be generated with these libraries, so `wire`
measures the RSA and pure ML-DSA profiles; the composite profiles remain computed by `calc`.
"""
import argparse, csv, datetime, json, os, socket, ssl, statistics, sys, tempfile, threading, time

HOST_NAME = "gateway.service.example.go.kr"
LIMIT = 10 * 1460  # initial congestion window: 10 segments (RFC 6928) of 1460 bytes

# ---------------------------------------------------------------- sizes from the standards
PK = {"RSA2048": 256, "P256": 64, "P384": 96, "MLDSA65": 1952, "MLDSA87": 2592}
SG = {"RSA2048": 256, "P256": 64, "P384": 96, "MLDSA65": 3309, "MLDSA87": 4627}

# name, root algs, CA algs, end-entity algs, measurable on the wire with these libraries
PROFILES = [
    ("ecdsa", "ECDSA P-256 all layers", ["P256"], ["P256"], ["P256"], True),
    ("rsa", "RSA-2048 all layers", ["RSA2048"], ["RSA2048"], ["RSA2048"], True),
    ("pure65", "Pure ML-DSA-65 all layers", ["MLDSA65"], ["MLDSA65"], ["MLDSA65"], True),
    ("pure87_65", "Pure: CA ML-DSA-87, end entity ML-DSA-65", ["MLDSA87"], ["MLDSA87"], ["MLDSA65"], True),
    ("proposed", "Proposed: composite, CA Cat.5, end entity Cat.3", ["MLDSA87"], ["P384", "MLDSA87"], ["P256", "MLDSA65"], False),
    ("comp5", "Composite, all layers Cat.5", ["MLDSA87"], ["P384", "MLDSA87"], ["P384", "MLDSA87"], False),
]

# TLS 1.3 framing other than certificates and signatures (bytes), hybrid key share assumed
FRAME = {
    "key_share X25519MLKEM768 (1088 + 32)": 1120,
    "rest of ServerHello": 90,
    "EncryptedExtensions": 30,
    "Certificate message header": 8,
    "CertificateVerify header": 8,
    "Finished (SHA-384)": 52,
    "three protected records": 66,
}
PER_CERT = 5  # per-entry length and empty extensions


def check():
    ok = True
    print("Python", sys.version.split()[0], "|", ssl.OPENSSL_VERSION)
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        print("  ! the ssl module needs OpenSSL 3.5 or later for ML-DSA in TLS"); ok = False
    try:
        import cryptography
        from cryptography.hazmat.primitives.asymmetric import mldsa  # noqa: F401
        print("cryptography", cryptography.__version__, "| ML-DSA available")
    except Exception as e:  # pragma: no cover
        print("  ! cryptography with ML-DSA support is required:", e); ok = False
    return ok


# ---------------------------------------------------------------- certificates
def _key(alg):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, mldsa
    if alg == "RSA2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if alg == "P256":
        return ec.generate_private_key(ec.SECP256R1())
    if alg == "MLDSA65":
        return mldsa.MLDSA65PrivateKey.generate()
    if alg == "MLDSA87":
        return mldsa.MLDSA87PrivateKey.generate()
    raise ValueError(alg)


def _hash(alg):
    from cryptography.hazmat.primitives import hashes
    return None if alg.startswith("MLDSA") else hashes.SHA256()


def _name(cn):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "KR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Government PKI"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Certification Authority"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])


def _common(builder, issuer_key, subject_key):
    from cryptography import x509
    aia = x509.oid.AuthorityInformationAccessOID
    return (builder
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()), False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
        .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            [x509.UniformResourceIdentifier("http://crl.pki.example.go.kr/ca1.crl")], None, None, None)]), False)
        .add_extension(x509.AuthorityInformationAccess([
            x509.AccessDescription(aia.OCSP, x509.UniformResourceIdentifier("http://ocsp.pki.example.go.kr")),
            x509.AccessDescription(aia.CA_ISSUERS, x509.UniformResourceIdentifier("http://pki.example.go.kr/ca1.cer"))]), False)
        .add_extension(x509.CertificatePolicies([x509.PolicyInformation(
            x509.ObjectIdentifier("1.2.410.100001.2.1.1"), None)]), False))


def make_chain(root_alg, ca_alg, ee_alg):
    """Return (root_cert, ca_cert, ee_cert, ee_key) for single-algorithm layers."""
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    rk, ck, ek = _key(root_alg), _key(ca_alg), _key(ee_alg)
    ku_ca = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
    ku_ee = x509.KeyUsage(True, False, False, False, False, False, False, False, False)
    root = (x509.CertificateBuilder()
        .subject_name(_name("Example Root CA")).issuer_name(_name("Example Root CA"))
        .public_key(rk.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=7300))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(ku_ca, True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(rk.public_key()), False)
        .sign(rk, _hash(root_alg)))
    ca = _common(x509.CertificateBuilder()
        .subject_name(_name("Example Issuing CA 1")).issuer_name(_name("Example Root CA"))
        .public_key(ck.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(ku_ca, True), rk, ck).sign(rk, _hash(root_alg))
    ee = _common(x509.CertificateBuilder()
        .subject_name(_name(HOST_NAME)).issuer_name(_name("Example Issuing CA 1"))
        .public_key(ek.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(ku_ee, True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST_NAME)]), False),
        ck, ek).sign(ck, _hash(ca_alg))
    return root, ca, ee, ek


def _pem(cert):
    from cryptography.hazmat.primitives import serialization
    return cert.public_bytes(serialization.Encoding.PEM)


def _der_len(cert):
    from cryptography.hazmat.primitives import serialization
    return len(cert.public_bytes(serialization.Encoding.DER))


def write_material(directory, root_alg, ca_alg, ee_alg):
    """Write PEM files for a server (with and without the intermediate) and for the client."""
    from cryptography.hazmat.primitives import serialization
    root, ca, ee, ek = make_chain(root_alg, ca_alg, ee_alg)
    os.makedirs(directory, exist_ok=True)
    p = lambda n: os.path.join(directory, n)
    open(p("key.pem"), "wb").write(ek.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(p("server_with.pem"), "wb").write(_pem(ee) + _pem(ca))      # intermediate sent
    open(p("server_without.pem"), "wb").write(_pem(ee))             # intermediate omitted
    open(p("trust_root.pem"), "wb").write(_pem(root))               # client knows the root only
    open(p("trust_root_ca.pem"), "wb").write(_pem(root) + _pem(ca))  # intermediate pre-distributed
    # A second PKI of the same profile for the client side of mutual TLS (the peer operator).
    root2, ca2, ee2, ek2 = make_chain(root_alg, ca_alg, ee_alg)
    open(p("ckey.pem"), "wb").write(ek2.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(p("client_with.pem"), "wb").write(_pem(ee2) + _pem(ca2))
    open(p("client_without.pem"), "wb").write(_pem(ee2))
    open(p("ctrust_root.pem"), "wb").write(_pem(root2))
    open(p("ctrust_root_ca.pem"), "wb").write(_pem(root2) + _pem(ca2))
    return {"ca_der": _der_len(ca), "ee_der": _der_len(ee)}


# ---------------------------------------------------------------- calc
def cert_overhead():
    """Non-cryptographic bytes of a CA and an end-entity certificate, measured with P-256 keys."""
    from cryptography.hazmat.primitives import serialization
    _, ca, ee, _ = make_chain("P256", "P256", "P256")
    def over(cert):
        pk = len(cert.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))
        return _der_len(cert) - pk - len(cert.signature)
    return over(ca), over(ee)


def computed(ca_over, ee_over):
    f = lambda d, algs: sum(d[a] for a in algs)
    frame = sum(FRAME.values())
    rows = []
    for slug, label, r, c, e, _ in PROFILES:
        without = frame + PER_CERT + ee_over + f(PK, e) + f(SG, c) + f(SG, e)
        with_ = without + PER_CERT + ca_over + f(PK, c) + f(SG, r)
        rows.append({"profile": slug, "label": label, "with_intermediate": with_, "without_intermediate": without})
    return rows


def cmd_calc(args):
    ca_over, ee_over = cert_overhead()
    rows = computed(ca_over, ee_over)
    print(f"certificate fields other than key and signature: CA {ca_over} B, end entity {ee_over} B")
    print(f"handshake framing incl. hybrid key share: {sum(FRAME.values())} B; initial window: {LIMIT} B")
    print(f"{'profile':<50}{'with':>9}{'without':>9}")
    for r in rows:
        mark = lambda v: f"{v:>8}{'*' if v > LIMIT else ' '}"
        print(f"{r['label']:<50}{mark(r['with_intermediate'])}{mark(r['without_intermediate'])}")
    print("* exceeds the initial window")
    _save(args.out, "calc", {"ca_overhead": ca_over, "ee_overhead": ee_over, "frame": FRAME, "limit": LIMIT, "rows": rows})


# ---------------------------------------------------------------- TLS helpers
SAME_PKI = os.environ.get("PQ_SAME_PKI") == "1"


def _trust(directory, with_intermediate, side="server"):
    """Trust store used to verify the given side's chain.
    Intermediate sent -> the verifier knows the root only; omitted -> it was pre-distributed."""
    pre = "c" if side == "client" and not SAME_PKI else ""
    return os.path.join(directory, pre + ("trust_root.pem" if with_intermediate else "trust_root_ca.pem"))


def _chain(directory, with_intermediate, side="server"):
    """Certificate file and key of the given side.

    In mutual TLS the two sides use different PKIs of the same profile, as two operators do.
    This also keeps each side's own issuer out of its trust store. OpenSSL completes the chain
    it sends from the trust store by default, so with one shared PKI (PQ_SAME_PKI=1) an endpoint
    configured with only its own certificate still sends the pre-distributed intermediate and
    the root unless automatic chain building is turned off (SSL_MODE_NO_AUTO_CHAIN)."""
    if side == "client" and not SAME_PKI:
        return (os.path.join(directory, "client_with.pem" if with_intermediate else "client_without.pem"),
                os.path.join(directory, "ckey.pem"))
    return (os.path.join(directory, "server_with.pem" if with_intermediate else "server_without.pem"),
            os.path.join(directory, "key.pem"))


def server_context(directory, with_intermediate, mutual=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.num_tickets = 0
    ctx.load_cert_chain(*_chain(directory, with_intermediate))
    if mutual:  # mutual TLS: the client must present a chain of the same profile
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(_trust(directory, with_intermediate, "client"))
    return ctx


def client_context(directory, with_intermediate, mutual=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(_trust(directory, with_intermediate))
    if mutual:
        ctx.load_cert_chain(*_chain(directory, with_intermediate, "client"))
    return ctx


def _nodelay(sock):
    """Disable Nagle's algorithm, as production TLS servers do. Without this the tail of a
    multi-write flight waits for an ACK and every large flight costs one more round trip.
    Set PQ_NAGLE=1 to keep Nagle on and observe that effect."""
    if os.environ.get("PQ_NAGLE") != "1":
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def _serve_one(ctx, conn, timeout=10):
    try:
        conn.settimeout(timeout)
        _nodelay(conn)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            if tls.recv(1):          # a one-byte request: answer it (first response)
                tls.sendall(b"!")
                tls.recv(1)          # then wait for the client to close
    except Exception:
        pass


def serve_forever(ctx, sock, stop, threads=False):
    """One connection at a time by default; with threads=True every accepted connection gets
    its own thread, so that many handshakes can be in progress at once (storm)."""
    sock.settimeout(0.2)
    while not stop.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        if threads:
            threading.Thread(target=_serve_one, args=(ctx, conn, 60), daemon=True).start()
        else:
            _serve_one(ctx, conn)


GROUPS = {0x11EC: "X25519MLKEM768", 0x001D: "x25519", 0x0017: "secp256r1", 0x11EB: "SecP256r1MLKEM768",
          0x11ED: "SecP384r1MLKEM1024", 0x0201: "MLKEM768"}


def server_hello_group(data):
    """Read the selected key-share group from the (unencrypted) ServerHello."""
    try:
        if data[0] != 0x16 or data[5] != 0x02:
            return "?"
        i = 5 + 4 + 2 + 32            # record header, handshake header, version, random
        i += 1 + data[i]              # session id
        i += 2 + 1                    # cipher suite, compression
        end = i + 2 + int.from_bytes(data[i:i + 2], "big"); i += 2
        while i < end:
            ext, ln = int.from_bytes(data[i:i + 2], "big"), int.from_bytes(data[i + 2:i + 4], "big")
            if ext == 0x0033:
                g = int.from_bytes(data[i + 4:i + 6], "big")
                return GROUPS.get(g, hex(g))
            i += 4 + ln
    except Exception:
        pass
    return "?"


def one_handshake_bytes(ctx, addr):
    """Do one handshake through memory BIOs and count what the server sends before the client's Finished."""
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(inc, out, server_hostname=HOST_NAME)
    sock = socket.create_connection(addr, timeout=10)
    first_client, server_bytes, first_server = None, 0, b""
    try:
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                pending = out.read()
                if pending:
                    if first_client is None:
                        first_client = len(pending)
                    sock.sendall(pending)
                data = sock.recv(65536)
                if not data:
                    raise ConnectionError("server closed during handshake")
                if not first_server:
                    first_server = data
                server_bytes += len(data)
                inc.write(data)
        last = out.read()         # client (Certificate, CertificateVerify,) Finished
        sock.sendall(last)
        return {"client_hello": first_client, "server_flight": server_bytes, "client_flight": len(last),
                "group": server_hello_group(first_server), "cipher": tls.cipher()[0]}
    finally:
        sock.close()


def cmd_wire(args):
    if not check():
        sys.exit(1)
    ca_over, ee_over = cert_overhead()
    model = {r["profile"]: r for r in computed(ca_over, ee_over)}
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for slug, label, r, c, e, measurable in PROFILES:
            if not measurable:
                continue
            d = os.path.join(tmp, slug)
            sizes = write_material(d, r[0], c[0], e[0])
            for with_int in (True, False):
                listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen(16)
                stop = threading.Event()
                t = threading.Thread(target=serve_forever, args=(server_context(d, with_int, args.mutual), listener, stop), daemon=True)
                t.start()
                try:
                    runs = [one_handshake_bytes(client_context(d, with_int, args.mutual), listener.getsockname()) for _ in range(args.repeat)]
                finally:
                    stop.set(); t.join(); listener.close()
                flights = [x["server_flight"] for x in runs]
                key = "with_intermediate" if with_int else "without_intermediate"
                results.append({
                    "profile": slug, "label": label, "intermediate_sent": with_int, "mutual": args.mutual,
                    "client_flight_bytes": int(statistics.median([x["client_flight"] for x in runs])),
                    "server_flight_bytes": int(statistics.median(flights)),
                    "min": min(flights), "max": max(flights),
                    "computed_bytes": model[slug][key],
                    "client_hello_bytes": runs[0]["client_hello"], "group": runs[0]["group"], "cipher": runs[0]["cipher"],
                    "ca_cert_der": sizes["ca_der"], "ee_cert_der": sizes["ee_der"],
                    "exceeds_initial_window": int(statistics.median(flights)) > LIMIT,
                })
    print(f"{'profile':<44}{'chain':>9}{'measured':>10}{'computed':>10}{'diff':>7}{'client':>9}  {'group':<16}{'>14.6k'}")
    for r in results:
        print(f"{r['label']:<44}{'with' if r['intermediate_sent'] else 'without':>9}{r['server_flight_bytes']:>10}"
              f"{r['computed_bytes']:>10}{r['server_flight_bytes'] - r['computed_bytes']:>+7}{r['client_flight_bytes']:>9}  {r['group']:<16}"
              f"{'yes' if r['exceeds_initial_window'] else 'no'}")
    _save(args.out, "wire_mutual" if args.mutual else "wire", {"python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION, "repeat": args.repeat,
                             "limit": LIMIT, "rows": results}, results)


# ---------------------------------------------------------------- latency (used inside network namespaces)
def cmd_serve(args):
    slug, label, r, c, e, measurable = next(p for p in PROFILES if p[0] == args.profile)
    if not measurable:
        sys.exit("this profile cannot be generated with these libraries")
    if not os.path.exists(os.path.join(args.dir, "key.pem")):
        write_material(args.dir, r[0], c[0], e[0])
    listener = socket.socket(); listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.bind, args.port)); listener.listen(4096 if args.threads else 64)
    print("serving", args.profile, "with" if args.chain == "with" else "without", "intermediate", flush=True)
    serve_forever(server_context(args.dir, args.chain == "with", args.mutual), listener, threading.Event(), args.threads)


def cmd_connect(args):
    ctx = client_context(args.dir, args.chain == "with", args.mutual)
    times, resp = [], []
    for _ in range(args.repeat):
        t0 = time.perf_counter()
        sock = socket.create_connection((args.host, args.port), timeout=30)
        _nodelay(sock)
        tls = ctx.wrap_socket(sock, server_hostname=HOST_NAME)  # returns when the client has sent its Finished
        times.append((time.perf_counter() - t0) * 1000)
        tls.sendall(b"?")   # one-byte request, sent right behind the client's last flight
        tls.recv(1)         # the server answers only after it has verified the client's flight
        resp.append((time.perf_counter() - t0) * 1000)
        tls.close()
        time.sleep(0.05)
    row = {"profile": args.profile, "chain": args.chain, "rtt_ms": args.rtt, "n": len(times),
           "nagle": os.environ.get("PQ_NAGLE") == "1", "mutual": args.mutual,
           "median_ms": round(statistics.median(times), 2), "min_ms": round(min(times), 2), "max_ms": round(max(times), 2),
           "response_median_ms": round(statistics.median(resp), 2), "response_min_ms": round(min(resp), 2),
           "response_max_ms": round(max(resp), 2)}
    if len(resp) >= 4:   # quartiles and every repetition, so spread can be judged
        q = statistics.quantiles(resp, n=4, method="inclusive")
        row["response_q1_ms"], row["response_q3_ms"] = round(q[0], 2), round(q[2], 2)
    if len(resp) >= 20:  # tail of the distribution, which is what packet loss changes
        row["response_p90_ms"], row["response_p95_ms"] = _pct(resp, 90), _pct(resp, 95)
    for k in ("PQ_LOSS", "PQ_INITCWND"):   # set by the latency script, recorded with the result
        if os.environ.get(k):
            row[k[3:].lower()] = os.environ[k]
    row["samples_ms"] = [round(t, 2) for t in times]
    row["response_samples_ms"] = [round(t, 2) for t in resp]
    print(json.dumps(row), flush=True)


def _pct(values, p):
    v = sorted(values)
    return round(v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))], 2)


def cmd_storm(args):
    """Start args.conns connections at the same instant and wait until each has received its
    first response. Reports, per repetition, the time until the last connection is served."""
    ctx = client_context(args.dir, args.chain == "with", args.mutual)
    totals, per_conn, failed = [], [], 0
    for _ in range(args.repeat):
        done = [None] * args.conns
        gate = threading.Barrier(args.conns + 1)

        def one(i):
            gate.wait()
            t0 = time.perf_counter()
            try:
                sock = socket.create_connection((args.host, args.port), timeout=60)
                _nodelay(sock)
                tls = ctx.wrap_socket(sock, server_hostname=HOST_NAME)
                tls.sendall(b"?")
                tls.recv(1)
                done[i] = (time.perf_counter() - t0) * 1000
                tls.close()
            except Exception:
                pass

        workers = [threading.Thread(target=one, args=(i,), daemon=True) for i in range(args.conns)]
        for w in workers:
            w.start()
        gate.wait()
        t0 = time.perf_counter()
        for w in workers:
            w.join()
        ok = [d for d in done if d is not None]
        failed += args.conns - len(ok)
        totals.append((time.perf_counter() - t0) * 1000)
        per_conn += ok
        time.sleep(1.0)
    row = {"profile": args.profile, "chain": args.chain, "rtt_ms": args.rtt, "mutual": args.mutual,
           "conns": args.conns, "repeat": args.repeat, "failed": failed,
           "total_median_ms": round(statistics.median(totals), 1), "total_min_ms": round(min(totals), 1),
           "total_max_ms": round(max(totals), 1),
           "conn_median_ms": round(statistics.median(per_conn), 1) if per_conn else None,
           "conn_p95_ms": _pct(per_conn, 95) if per_conn else None,
           "total_samples_ms": [round(t, 1) for t in totals]}
    print(json.dumps(row), flush=True)


def _save(out, name, payload, rows=None):
    if not out:
        return
    os.makedirs(out, exist_ok=True)
    json.dump(payload, open(os.path.join(out, name + ".json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    if rows:
        with open(os.path.join(out, name + ".csv"), "w", newline="", encoding="utf-8-sig") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    print("saved to", os.path.abspath(out))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    a = sub.add_parser("calc"); a.add_argument("--out", default="results")
    a = sub.add_parser("wire"); a.add_argument("--out", default="results"); a.add_argument("--repeat", type=int, default=5)
    a.add_argument("--mutual", action="store_true", help="mutual TLS: the client also sends its chain")
    for n in ("serve", "connect", "storm"):
        a = sub.add_parser(n)
        a.add_argument("--profile", required=True); a.add_argument("--chain", choices=["with", "without"], required=True)
        a.add_argument("--dir", required=True); a.add_argument("--port", type=int, default=4433)
        a.add_argument("--mutual", action="store_true")
    sub.choices["serve"].add_argument("--bind", default="0.0.0.0")
    sub.choices["serve"].add_argument("--threads", action="store_true", help="one thread per connection (for storm)")
    for n in ("storm",):
        sub.choices[n].add_argument("--host", required=True)
        sub.choices[n].add_argument("--conns", type=int, default=200)
        sub.choices[n].add_argument("--repeat", type=int, default=5)
        sub.choices[n].add_argument("--rtt", type=float, default=0)
    sub.choices["connect"].add_argument("--host", required=True)
    sub.choices["connect"].add_argument("--repeat", type=int, default=30)
    sub.choices["connect"].add_argument("--rtt", type=float, default=0)
    args = ap.parse_args()
    {"check": lambda a: sys.exit(0 if check() else 1), "calc": cmd_calc, "wire": cmd_wire,
     "serve": cmd_serve, "connect": cmd_connect, "storm": cmd_storm}[args.cmd](args)


if __name__ == "__main__":
    main()
