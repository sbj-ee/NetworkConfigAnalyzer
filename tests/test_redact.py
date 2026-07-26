from nca.redact import (
    COMMUNITY,
    KEY,
    PASSWORD,
    PEM,
    SECRET,
    contains_plaintext_secrets,
    redact_text,
)


def test_redacts_common_secret_shapes():
    raw = """
username admin secret 5 SuperSecretHash
enable secret 5 EnableSecretValue
snmp-server community public RO
neighbor 1.1.1.1
 password 7 BGPNeighborSecret
tacacs-server host 1.1.1.1
 key 7 TacacsKeyValue
crypto isakmp key SharedKey address 1.1.1.1
 message-digest-key 1 md5 OSPFMD5
 key-string WIFIKEY
 pre-shared-key TYPE7 PSKVALUE
"""
    out = redact_text(raw)
    assert "SuperSecretHash" not in out
    assert "EnableSecretValue" not in out
    assert "public" not in out.split("community", 1)[-1].split()[0]
    assert "BGPNeighborSecret" not in out
    assert "TacacsKeyValue" not in out
    assert "SharedKey" not in out
    assert "OSPFMD5" not in out
    assert "WIFIKEY" not in out
    assert "PSKVALUE" not in out
    assert SECRET in out
    assert PASSWORD in out
    assert COMMUNITY in out
    assert KEY in out
    assert not contains_plaintext_secrets(out)


def test_redacts_pem_blocks():
    raw = """
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/fakekeymaterialhereonlyfortests
morefakelines
-----END RSA PRIVATE KEY-----
hostname keepme
"""
    out = redact_text(raw)
    assert "MIIEowIBAAKCAQEA" not in out
    assert "fakekeymaterial" not in out
    assert out.count(PEM) >= 3
    assert "hostname keepme" in out


def test_preserves_structure(iosxr_text):
    out = redact_text(iosxr_text)
    assert "hostname xr-pe1" in out
    assert "router bgp 65001" in out
    assert "SuperSecretHash" not in out
    assert "BGPNeighborSecret" not in out
    assert "public" not in out
    assert not contains_plaintext_secrets(out)
