"""acme2certifier's acme_ca_handler, plus ARI "replaces" towards the upstream CA.

Also removes every TXT record it provisioned, including two values on one
name (a wildcard and its base name), which the stock handler leaves behind.

When an internal client orders a certificate for exactly the same set of
identifiers as a certificate this server obtained before (and that has not
expired yet), the upstream newOrder carries that certificate's ARI ID in the
"replaces" field (RFC 9773). Let's Encrypt exempts such orders from all rate
limits as long as the replaced certificate was not already replaced via ARI.

If the upstream CA rejects the order (certificate already replaced, issued
to another account, different CA after switching acme_url, ...), the order is
retried as a plain order by the original handler.

Load it with
    [CAhandler]
    handler_module: /opt/a2c-handlers/ari_acme_ca_handler.py
"""

import base64
import time
from typing import FrozenSet, Optional, Tuple

import josepy as jose
from acme import crypto_util, messages
from cryptography import x509

from acme2certifier.cahandlers.acme_ca_handler import CAhandler as _BaseCAhandler

Identifier = Tuple[str, str]


class NewOrderWithReplaces(messages.NewOrder):
    """newOrder payload with the RFC 9773 "replaces" field."""

    replaces: str = jose.field("replaces", omitempty=True)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def ari_cert_id(cert: x509.Certificate) -> str:
    """ARI certificate ID: base64url(AKI keyIdentifier) "." base64url(DER serial)."""
    aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    key_id = aki.value.key_identifier
    if not key_id:
        raise ValueError("certificate has no AKI keyIdentifier")
    serial = cert.serial_number
    # Content octets of the DER INTEGER: minimal big-endian two's complement,
    # i.e. with a leading zero byte when the high bit is set.
    serial_der = serial.to_bytes((serial.bit_length() + 8) // 8, "big")
    return f"{_b64url(key_id)}.{_b64url(serial_der)}"


def csr_identifiers(csr_pem: bytes) -> FrozenSet[Identifier]:
    """Identifiers as acme.client.ClientV2.new_order derives them from a CSR."""
    csr = x509.load_pem_x509_csr(csr_pem)
    names = crypto_util.get_names_from_subject_and_extensions(csr.subject, csr.extensions)
    result = {("dns", name.lower()) for name in names}
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        result |= {("ip", str(ip)) for ip in san.get_values_for_type(x509.IPAddress)}
    except x509.ExtensionNotFound:
        pass
    return frozenset(result)


def cert_identifiers(cert: x509.Certificate) -> FrozenSet[Identifier]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return frozenset()
    return frozenset(
        {("dns", name.lower()) for name in san.get_values_for_type(x509.DNSName)}
        | {("ip", str(ip)) for ip in san.get_values_for_type(x509.IPAddress)}
    )


def _identifier_objects(identifiers: FrozenSet[Identifier]):
    types = {"dns": messages.IDENTIFIER_FQDN, "ip": messages.IDENTIFIER_IP}
    return [
        messages.Identifier(typ=types[typ], value=value)
        for typ, value in sorted(identifiers)
    ]


class DNSRecordList(dict):
    """dns_record_dic replacement that keeps every TXT value per name.

    The base handler stores provisioned records as dns_record_dic[fqdn] = value
    and removes them by iterating items(). A wildcard order for example.com
    and *.example.com provisions two values on the same name; with a plain
    dict the first one would never be removed.
    """

    def __setitem__(self, key, value):
        values = self.get(key)
        if values is None:
            values = []
            super().__setitem__(key, values)
        if value not in values:
            values.append(value)

    def items(self):
        return [(key, value) for key, values in super().items() for value in values]


class CAhandler(_BaseCAhandler):
    """acme_ca_handler that marks repeat orders as ARI replacements."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.dns_record_dic = DNSRecordList()

    def _ari_candidates(self):
        """Certificates in the local database that have not expired yet."""
        now = int(time.time())
        vlist = ("name", "cert_raw")
        if "django" in type(self.dbstore).__module__:
            return self.dbstore.certificates_search("expire_uts__gt", now, vlist=vlist)
        return self.dbstore.certificates_search("expire_uts", now, vlist=vlist, operant=">")

    def _ari_replaces_lookup(self, csr_pem: bytes) -> Optional[str]:
        """ARI ID of the newest valid certificate for the same identifier set."""
        wanted = csr_identifiers(csr_pem)
        newest = None
        for row in self._ari_candidates() or []:
            raw = row.get("cert_raw")
            if not raw:
                continue
            try:
                cert = x509.load_der_x509_certificate(base64.b64decode(raw))
            except Exception:  # pylint: disable=broad-except
                continue
            if cert.not_valid_after_utc.timestamp() <= time.time():
                continue
            if cert_identifiers(cert) != wanted:
                continue
            if newest is None or cert.not_valid_before_utc > newest.not_valid_before_utc:
                newest = cert
        return ari_cert_id(newest) if newest is not None else None

    def _order_new_replacing(self, acmeclient, csr_pem: bytes, replaces: str):
        """Same as acme.client.ClientV2.new_order, with "replaces" in the payload."""
        payload = NewOrderWithReplaces(
            identifiers=_identifier_objects(csr_identifiers(csr_pem)),
            profile=self.profile or "",
            replaces=replaces,
        )
        # pylint: disable=protected-access
        response = acmeclient._post(acmeclient.directory["newOrder"], payload)
        body = messages.Order.from_json(response.json())
        authorizations = [
            acmeclient._authzr_from_response(acmeclient._post_as_get(url), uri=url)
            for url in body.authorizations
        ]
        return messages.OrderResource(
            body=body,
            uri=response.headers.get("Location"),
            authorizations=authorizations,
            csr_pem=csr_pem,
        )

    def _order_new(self, acmeclient, csr_pem: bytes) -> messages.OrderResource:
        replaces = None
        try:
            acmeclient.directory["renewalInfo"]
            replaces = self._ari_replaces_lookup(csr_pem)
        except KeyError:
            self.logger.debug("ARI: upstream CA has no renewalInfo endpoint")
        except Exception as err:  # pylint: disable=broad-except
            self.logger.warning("ARI: lookup of certificate to replace failed: %s", err)

        if replaces:
            try:
                order = self._order_new_replacing(acmeclient, csr_pem, replaces)
                self.logger.info("ARI: upstream order replaces certificate %s", replaces)
                return order
            except Exception as err:  # pylint: disable=broad-except
                self.logger.warning(
                    "ARI: upstream order replacing %s rejected (%s); retrying as a new order",
                    replaces,
                    err,
                )
        return super()._order_new(acmeclient, csr_pem)
