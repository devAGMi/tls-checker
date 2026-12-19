#!/usr/bin/env python3
"""Offline exporter for existing certificates and keys of authorized HTTPS lab servers."""
import argparse
import base64
import hashlib
import json
import struct
import sys
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path

import certifi
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

LOG_LIST = Path(__file__).resolve().parents[1] / "app/src/main/assets/ct-public-logs.json"


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def spki(key):
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def read_certs(path):
    data = Path(path).read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificates(data)
    return [x509.load_der_x509_certificate(data)]


def read_key(path):
    data = Path(path).read_bytes()
    load = (serialization.load_pem_private_key if data.lstrip().startswith(b"-----BEGIN")
            else serialization.load_der_private_key)
    try:
        return load(data, None)
    except TypeError:
        return load(data, getpass("Contraseña de la clave privada: ").encode())


def hostname_value(host):
    # Restrict export to one explicitly identified DNS hostname, not a URL or wildcard.
    host = host.strip().rstrip(".").encode("idna").decode("ascii").lower()
    import re
    if len(host) > 253 or "." not in host or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")
    ):
        raise ValueError("Introduce un nombre DNS concreto, sin URL, puerto ni comodín")
    return host


def checked_chain(leaf, key, candidates, roots, hostname, now=None):
    if spki(key.public_key()) != spki(leaf.public_key()):
        raise ValueError("La clave privada no corresponde al certificado hoja")
    unique = {fingerprint(c): c for c in candidates if fingerprint(c) != fingerprint(leaf)}
    verifier = PolicyBuilder().store(Store(roots)).time(
        now or datetime.now(timezone.utc)
    ).build_server_verifier(x509.DNSName(hostname_value(hostname)))
    chain = verifier.verify(leaf, list(unique.values()))
    if len(chain) < 2:
        raise ValueError("Falta el emisor del certificado hoja")
    return chain


def load_logs(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    logs = {}
    for item in data["logs"]:
        log_id = base64.b64decode(item["log_id"], validate=True)
        der = base64.b64decode(item["key"], validate=True)
        if len(log_id) != 32 or hashlib.sha256(der).digest() != log_id:
            raise ValueError("ID de registro CT no corresponde a su clave pública")
        if log_id in logs:
            raise ValueError("ID de registro CT duplicado")
        logs[log_id] = (item["description"], item["operator"], der)
    return data.get("version", "unknown"), data.get("timestamp", "unknown"), logs


def verify_scts(leaf, issuer, logs):
    try:
        scts = leaf.extensions.get_extension_for_oid(
            ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS).value
    except x509.ExtensionNotFound:
        return []
    leaf.verify_directly_issued_by(issuer)
    issuer_hash = hashlib.sha256(spki(issuer.public_key())).digest()
    tbs = leaf.tbs_precertificate_bytes
    if not 0 < len(tbs) < (1 << 24):
        raise ValueError("Longitud TBS inválida")
    results = []
    for sct in scts:
        record = {"id": sct.log_id.hex(), "status": "UNKNOWN_LOG", "operator": None,
                  "name": None}
        results.append(record)
        if sct.log_id not in logs:
            continue
        name, operator, der = logs[sct.log_id]
        record.update(name=name, operator=operator, status="UNSUPPORTED")
        if (sct.version.name != "v1" or sct.entry_type.name != "PRE_CERTIFICATE"
                or sct.signature_hash_algorithm.name != "sha256"):
            continue
        delta = sct.timestamp - datetime(1970, 1, 1, tzinfo=sct.timestamp.tzinfo)
        ms = (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000
        ext = sct.extension_bytes
        message = (b"\x00\x00" + struct.pack(">QH", ms, 1) + issuer_hash
                   + len(tbs).to_bytes(3, "big") + tbs
                   + struct.pack(">H", len(ext)) + ext)
        try:
            key = serialization.load_der_public_key(der)
            if sct.signature_algorithm.name == "ECDSA" and isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(sct.signature, message, ec.ECDSA(hashes.SHA256()))
            elif sct.signature_algorithm.name == "RSA" and isinstance(key, rsa.RSAPublicKey):
                key.verify(sct.signature, message, padding.PKCS1v15(), hashes.SHA256())
            else:
                continue
            record["status"] = "VALID"
        except InvalidSignature:
            record["status"] = "INVALID"
        except UnsupportedAlgorithm:
            record["status"] = "UNSUPPORTED"
    return results


def require_lab_scts(results):
    valid = [r for r in results if r["status"] == "VALID"]
    if any(r["status"] != "VALID" for r in results):
        raise ValueError("Al menos un SCT no pudo verificarse; no se exporta")
    if len({r["id"] for r in valid}) < 2 or len({r["operator"] for r in valid}) < 2:
        raise ValueError("El perfil de laboratorio exige dos SCT válidos de operadores distintos")


def make_p12(key, chain, hostname, password):
    if not password:
        raise ValueError("Se requiere contraseña no vacía")
    # Root stays in the trust store, not in the transmitted certificate chain.
    extras = chain[1:-1]
    data = pkcs12.serialize_key_and_certificates(
        hostname.encode("ascii"), key, chain[0], extras,
        serialization.BestAvailableEncryption(password))
    reopened_key, reopened_leaf, reopened_extras = pkcs12.load_key_and_certificates(data, password)
    if (reopened_key is None or reopened_leaf is None
            or spki(reopened_key.public_key()) != spki(key.public_key())
            or fingerprint(reopened_leaf) != fingerprint(chain[0])
            or [fingerprint(c) for c in reopened_extras] != [fingerprint(c) for c in extras]):
        raise ValueError("La comprobación del PKCS#12 reabierto no coincide")
    return data


def write_new(path, data):
    # Do not overwrite existing private key files or follow a preexisting symlink.
    with Path(path).open("xb") as stream:
        stream.write(data)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--hostname", required=True)
    p.add_argument("--cert", required=True, type=Path, help="PEM/DER del certificado hoja")
    p.add_argument("--key", required=True, type=Path, help="Clave privada PEM/DER existente")
    p.add_argument("--chain", required=True, type=Path, help="Intermediarios PEM; admite fullchain")
    p.add_argument("--roots", default=Path(certifi.where()), type=Path,
                   help="Bundle de raíces confiables (por defecto certifi/Mozilla)")
    p.add_argument("--log-list", default=LOG_LIST, type=Path,
                   help="Instantánea local de claves de registros públicos")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check-only", action="store_true")
    mode.add_argument("--output", type=Path, help="Nuevo archivo .p12 o .pkcs12")
    a = p.parse_args(argv)
    try:
        hostname = hostname_value(a.hostname)
        if a.output is not None:
            if a.output.suffix.lower() not in (".p12", ".pkcs12"):
                raise ValueError("Selecciona una salida .p12 o .pkcs12")
            if a.output.exists() or a.output.is_symlink():
                raise ValueError("La salida ya existe; elige un nombre nuevo")
        certs = read_certs(a.cert)
        if len(certs) != 1:
            raise ValueError("--cert debe contener solamente el certificado hoja")
        leaf = certs[0]
        key = read_key(a.key)
        chain = checked_chain(leaf, key, read_certs(a.chain), read_certs(a.roots), hostname)
        now = datetime.now(timezone.utc)
        print(f"Hostname: {hostname}\nCadena y nombre DNS: VALID\nClave privada: MATCH")
        print(f"Leaf SHA256: {fingerprint(leaf)}")
        print(f"Not before UTC: {leaf.not_valid_before_utc.isoformat()}")
        print(f"Not after UTC: {leaf.not_valid_after_utc.isoformat()}")
        print(f"Días restantes: {(leaf.not_valid_after_utc - now).total_seconds()/86400:.1f}")
        for i, cert in enumerate(chain):
            print(f"Chain[{i}]: {cert.subject.rfc4514_string()} | {fingerprint(cert)}")
        version, timestamp, logs = load_logs(a.log_list)
        print(f"Public CT snapshot: {version}, {timestamp}")
        results = verify_scts(leaf, chain[1], logs)
        for r in results:
            print(f"SCT {r['id']} {r['name'] or '-'}: {r['status']}")
        print("Nota: firmas SCT solamente; no se verifica inclusión, revocación ni política Android.")
        require_lab_scts(results)
        print("SCT lab profile: VALID")
        if a.output is not None:
            pw = getpass("Nueva contraseña PKCS#12: ")
            confirm = getpass("Repite la contraseña: ")
            if pw != confirm or len(pw) < 12:
                raise ValueError("Usa una contraseña coincidente de al menos 12 caracteres")
            write_new(a.output, make_p12(key, chain, hostname, pw.encode("utf-8")))
            print("PKCS#12 round-trip: VALID")
            print(f"Guardado: {a.output}")
        return 0
    except (ValueError, TypeError, OSError, VerificationError, UnsupportedAlgorithm,
            KeyError, InvalidSignature) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("Cancelado", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
