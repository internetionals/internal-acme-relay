"""Tests for handlers/ari_acme_ca_handler.py against the real acme2certifier code.

Run with the library versions of the acme2certifier image (Ubuntu 26.04):

    uv run --no-project --with acme2certifier==0.47.2 --with acme==4.0.0 \
        --with josepy==2.2.0 --with cryptography==46.0.5 --with pytest \
        pytest tests
"""

import base64
import datetime
import importlib.util
import json
import logging
import sqlite3
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acme2certifier.dbhandlers.wsgi_handler import DBstore

HANDLER_PATH = Path(__file__).resolve().parent.parent / "handlers" / "ari_acme_ca_handler.py"
LOGGER = logging.getLogger("test")
NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)
KEY = ec.generate_private_key(ec.SECP256R1())


def load_handler_module():
    spec = importlib.util.spec_from_file_location("ari_acme_ca_handler", HANDLER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ari = load_handler_module()


def make_cert(names, not_before, not_after, serial=None, aki=b"\x01\x02\x03\x04"):
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(KEY.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier(aki, None, None), critical=False
        )
    )
    return builder.sign(KEY, hashes.SHA256())


def make_csr_pem(names):
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
        )
        .sign(KEY, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


@pytest.fixture
def dbstore(tmp_path):
    store = DBstore(False, LOGGER, db_name=str(tmp_path / "acme_srv.db"))
    with sqlite3.connect(store.db_name) as dbs:
        dbs.execute(
            "INSERT INTO account (name, alg, jwk, contact) VALUES ('acc', 'ES256', '{}', '')"
        )
        dbs.execute(
            "INSERT INTO orders (name, account_id, status_id, identifiers, expires) "
            "VALUES ('ord', 1, 5, '[]', 0)"
        )
    return store


def store_cert(dbstore, name, cert):
    raw = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    with sqlite3.connect(dbstore.db_name) as dbs:
        dbs.execute(
            "INSERT INTO certificate (name, cert_raw, order_id, csr, issue_uts, expire_uts) "
            "VALUES (?, ?, 1, '', ?, ?)",
            (
                name,
                raw,
                int(cert.not_valid_before_utc.timestamp()),
                int(cert.not_valid_after_utc.timestamp()),
            ),
        )


@pytest.fixture
def handler(dbstore, monkeypatch):
    # The base class opens the configured database on construction.
    monkeypatch.setattr(
        "acme2certifier.cahandlers.acme_ca_handler.DBstore", lambda *a, **k: dbstore
    )
    return ari.CAhandler(False, LOGGER)


class FakeResponse:
    def __init__(self, body, location="https://ca/order/1"):
        self._body = body
        self.headers = {"Location": location}

    def json(self):
        return self._body


class FakeClient:
    def __init__(self, renewal_info=True, reject_replaces=False):
        self.directory = {"newOrder": "https://ca/new-order"}
        if renewal_info:
            self.directory["renewalInfo"] = "https://ca/renewal-info"
        self.reject_replaces = reject_replaces
        self.posted = []
        self.plain_orders = []

    def _post(self, url, payload):
        self.posted.append((url, json.loads(payload.json_dumps())))
        if self.reject_replaces:
            raise RuntimeError("urn:ietf:params:acme:error:alreadyReplaced")
        return FakeResponse(
            {"status": "pending", "identifiers": [], "authorizations": [], "finalize": "https://ca/fin"}
        )

    def new_order(self, csr_pem, profile=None):
        self.plain_orders.append(csr_pem)
        return "plain-order"


def test_ari_cert_id_rfc9773_example():
    # RFC 9773 section 4.1: AKI 69:88:5B:6B:87:46:40:41:E1:B3:7B:84:7B:A0:AE:2C:DE:01:C8:D4,
    # serial 00:87:65:43:21.
    aki = bytes.fromhex("69885B6B87464041E1B37B847BA0AE2CDE01C8D4")
    cert = make_cert(["a.example"], NOW - DAY, NOW + DAY, serial=0x87654321, aki=aki)
    assert ari.ari_cert_id(cert) == "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"


def test_ari_cert_id_serial_without_high_bit():
    cert = make_cert(["a.example"], NOW - DAY, NOW + DAY, serial=0x7F, aki=b"\xff")
    assert ari.ari_cert_id(cert) == "_w.fw"


def test_new_order_payload_contains_replaces():
    payload = json.loads(
        ari.NewOrderWithReplaces(
            identifiers=ari._identifier_objects(frozenset({("dns", "a.example")})),
            profile="",
            replaces="abc.def",
        ).json_dumps()
    )
    assert payload["replaces"] == "abc.def"
    assert "profile" not in payload
    assert payload["identifiers"] == [{"type": "dns", "value": "a.example"}]


def test_lookup_picks_newest_valid_cert_with_same_identifiers(handler, dbstore):
    older = make_cert(["app.example", "www.example"], NOW - 10 * DAY, NOW + 80 * DAY)
    newer = make_cert(["www.example", "APP.example"], NOW - 2 * DAY, NOW + 88 * DAY)
    superset = make_cert(["app.example", "www.example", "x.example"], NOW - DAY, NOW + 89 * DAY)
    subset = make_cert(["app.example"], NOW - DAY, NOW + 89 * DAY)
    expired = make_cert(["app.example", "www.example"], NOW - 100 * DAY, NOW - 10 * DAY)
    for i, cert in enumerate([older, newer, superset, subset, expired]):
        store_cert(dbstore, f"cert{i}", cert)

    csr_pem = make_csr_pem(["app.example", "www.example"])
    assert handler._ari_replaces_lookup(csr_pem) == ari.ari_cert_id(newer)


def test_lookup_without_match_returns_none(handler, dbstore):
    store_cert(dbstore, "other", make_cert(["other.example"], NOW - DAY, NOW + DAY))
    assert handler._ari_replaces_lookup(make_csr_pem(["app.example"])) is None


def test_order_new_sends_replaces(handler, dbstore):
    cert = make_cert(["app.example"], NOW - DAY, NOW + 89 * DAY)
    store_cert(dbstore, "c1", cert)
    client = FakeClient()

    order = handler._order_new(client, make_csr_pem(["app.example"]))

    assert client.plain_orders == []
    url, payload = client.posted[0]
    assert url == "https://ca/new-order"
    assert payload["replaces"] == ari.ari_cert_id(cert)
    assert order.uri == "https://ca/order/1"


def test_order_new_falls_back_when_ca_rejects_replaces(handler, dbstore):
    store_cert(dbstore, "c1", make_cert(["app.example"], NOW - DAY, NOW + 89 * DAY))
    client = FakeClient(reject_replaces=True)

    assert handler._order_new(client, make_csr_pem(["app.example"])) == "plain-order"
    assert len(client.posted) == 1
    assert len(client.plain_orders) == 1


def test_order_new_without_previous_cert_is_plain(handler):
    client = FakeClient()
    assert handler._order_new(client, make_csr_pem(["app.example"])) == "plain-order"
    assert client.posted == []


def test_order_new_without_ari_support_is_plain(handler, dbstore):
    store_cert(dbstore, "c1", make_cert(["app.example"], NOW - DAY, NOW + 89 * DAY))
    client = FakeClient(renewal_info=False)
    assert handler._order_new(client, make_csr_pem(["app.example"])) == "plain-order"
    assert client.posted == []


def test_dns_records_with_two_values_on_one_name_are_all_removed(handler):
    # example.com + *.example.com: both authorizations use _acme-challenge.example.com
    handler.dns_record_dic["_acme-challenge.example.com"] = "value-base"
    handler.dns_record_dic["_acme-challenge.example.com"] = "value-wildcard"
    handler.dns_record_dic["_acme-challenge.other.example"] = "value-other"
    handler.dns_record_dic["_acme-challenge.example.com"] = "value-base"  # duplicate

    assert sorted(handler.dns_record_dic.items()) == [
        ("_acme-challenge.example.com", "value-base"),
        ("_acme-challenge.example.com", "value-wildcard"),
        ("_acme-challenge.other.example", "value-other"),
    ]


def test_deprovision_runs_rm_for_every_value(handler, monkeypatch):
    handler.dns_update_script = "/opt/dns-alias/dns_alias.sh"
    handler.acme_sh_script = "/opt/acmesh/acme.sh"
    handler.dns_record_dic["_acme-challenge.example.com"] = "value-base"
    handler.dns_record_dic["_acme-challenge.example.com"] = "value-wildcard"
    commands = []
    monkeypatch.setattr(handler, "_shell_exec", lambda cmd, env=None: commands.append(cmd) or 0)

    handler._dns_challenge_deprovision()

    assert len(commands) == 2
    assert all("dns_alias_rm _acme-challenge.example.com" in c for c in commands)
    assert any(c.endswith(" value-base") for c in commands)
    assert any(c.endswith(" value-wildcard") for c in commands)
