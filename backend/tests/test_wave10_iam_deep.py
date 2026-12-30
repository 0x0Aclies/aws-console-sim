"""Wave 10 (v1.9.0) integration tests: Deep IAM Console Parity.

Covers:
- Account summary & live security recommendations (missing password policy, users without MFA,
  active access keys, missing alias; live IdP & instance profile counts)
- Account alias CRUD (get, create, replace old -> new, delete, idempotent delete, regex 422)
- Password policy CRUD (200 configured: false when absent, put/get/delete, idempotent delete, bounds 422)
- Credential report (auto-generate on GET when absent, explicit POST generate, CSV parsing)
- Identity providers (OIDC & SAML CRUD, XXE/DOCTYPE/ENTITY blocked 400, malformed XML 400,
  short SAML doc 400, bad thumbprint 422, bad URL 422, cross-account delete ARN 400,
  raw SAML body absent from list & CloudTrail)
- Instance profiles CRUD (create bare & with roleName, attach/remove role, delete w/ cascade, 404)
- Virtual MFA devices CRUD (create returns one-time base32StringSeed, list omits seed/QR,
  seed absent from CloudTrail, cross-account/bad serialNumber 400)
- IAM explicit-deny enforcement (403 + CloudTrail) across new routes, including
  iam:DeleteAccountAlias on alias replace and iam:AddRoleToInstanceProfile on create w/ roleName
- /api/dashboard & /api/search IAM gating for iamIdentityProviders & iamInstanceProfiles
  (including >= 3 char keyword threshold)
- Wire-proxy CLI parity (GetAccountSummary, ListAccountAliases, ListOpenIDConnectProviders,
  ListInstanceProfiles, ListVirtualMFADevices) + wire-proxy IAM deny checks
- CloudTrail sensitive key redaction for base32, seed, samlMetadataDocument
"""
from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.cloudtrail import record_event
from app.main import app


def _sigv4(service: str = "iam", access_key: str = "test", region: str = "us-east-1") -> str:
    return (
        f"AWS4-HMAC-SHA256 Credential={access_key}/20261229/{region}/{service}/aws4_request, "
        "SignedHeaders=host, Signature=deadbeef"
    )


def _iam_wire(client: TestClient, params: dict[str, str], access_key: str = "test"):
    return client.post(
        "/",
        data={"Version": "2010-05-08", **params},
        headers={
            "Authorization": _sigv4("iam", access_key=access_key, region="us-east-1"),
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )


def _create_user_with_policy(
    client: TestClient, username: str, statements: list[dict]
) -> tuple[str, str]:
    assert client.post("/api/services/iam/users", json={"userName": username}).status_code == 200
    assert (
        client.put(
            f"/api/services/iam/users/{username}/inline-policies",
            json={
                "policyName": "TestPolicy",
                "document": {"Version": "2012-10-17", "Statement": statements},
            },
        ).status_code
        == 200
    )
    ak = client.post(f"/api/services/iam/users/{username}/access-keys").json()["accessKeyId"]
    return f"arn:aws:iam::123456789012:user/{username}", ak


def _has_denied_ct(client: TestClient, event_name: str, principal_arn: str) -> bool:
    events = client.get("/api/services/cloudtrail/events?limit=250").json()["events"]
    return any(
        e.get("eventName") == event_name
        and e.get("principalArn") == principal_arn
        and e.get("decision") in ("EXPLICIT_DENY", "IMPLICIT_DENY")
        for e in events
    )


def _valid_saml_xml(entity_id: str = "https://idp.example.local/metadata") -> str:
    body = (
        '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" '
        f'entityID="{entity_id}">'
        '<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        '<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" '
        'Location="https://idp.example.local/sso"/>'
        "</IDPSSODescriptor>"
        "</EntityDescriptor>"
    )
    # Pad with valid XML comment to exceed AWS/botocore 1000-byte minimum
    pad_len = max(0, 1050 - len(body))
    if pad_len > 0:
        body = body + f"<!-- {'x' * pad_len} -->"
    return body


def test_wave10_version_and_dashboard_baseline(sim_env):
    assert tuple(int(p) for p in app.version.split(".")) >= (1, 9, 0)
    with TestClient(app) as client:
        counts = client.get("/api/dashboard").json()["counts"]
        assert "iamIdentityProviders" in counts
        assert "iamInstanceProfiles" in counts
        assert counts["iamIdentityProviders"] == 0
        assert counts["iamInstanceProfiles"] == 0


def test_wave10_account_summary_and_recommendations(sim_env):
    with TestClient(app) as client:
        # Initially: no password policy, no alias
        r = client.get("/api/services/iam/account-summary")
        assert r.status_code == 200
        data = r.json()
        assert isinstance(data["summary"], dict)
        assert data["alias"] is None
        assert data["hasPasswordPolicy"] is False
        assert data["identityProvidersCount"] == 0
        assert data["instanceProfilesCount"] == 0
        rec_ids = {rec["id"] for rec in data["recommendations"]}
        assert "missing-password-policy" in rec_ids
        assert "missing-account-alias" in rec_ids

        # Create a user without MFA + active access key + password policy + alias
        assert client.post("/api/services/iam/users", json={"userName": "w10-alice"}).status_code == 200
        assert client.post("/api/services/iam/users/w10-alice/access-keys").status_code == 200
        assert (
            client.put("/api/services/iam/account-alias", json={"alias": "sim-acme-dev"}).status_code
            == 200
        )
        assert (
            client.put(
                "/api/services/iam/password-policy",
                json={"MinimumPasswordLength": 14, "RequireSymbols": True},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/oidc",
                json={
                    "url": "https://token.actions.githubusercontent.com",
                    "clientIdList": ["sts.amazonaws.com"],
                    "thumbprintList": ["6938fd4d98bab03faadb97b34396831e3780aea1"],
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/instance-profiles",
                json={"name": "w10-summary-ip"},
            ).status_code
            == 200
        )

        r2 = client.get("/api/services/iam/account-summary")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["alias"] == "sim-acme-dev"
        assert d2["hasPasswordPolicy"] is True
        assert d2["identityProvidersCount"] == 1
        assert d2["instanceProfilesCount"] == 1
        rec_ids_2 = {rec["id"] for rec in d2["recommendations"]}
        assert "missing-password-policy" not in rec_ids_2
        assert "missing-account-alias" not in rec_ids_2
        assert "users-without-mfa" in rec_ids_2
        assert "active-access-keys" in rec_ids_2


def test_wave10_account_alias_crud_and_validation(sim_env):
    with TestClient(app) as client:
        r0 = client.get("/api/services/iam/account-alias")
        assert r0.status_code == 200
        assert r0.json() == {"alias": None, "aliases": []}

        # Invalid aliases -> 422
        for bad in ("AB", "Bad_Alias", "-starts-dash", "ends-dash-", "a" * 64, "has space"):
            assert (
                client.put("/api/services/iam/account-alias", json={"alias": bad}).status_code == 422
            )

        # Create
        r1 = client.put("/api/services/iam/account-alias", json={"alias": "first-alias-1"})
        assert r1.status_code == 200
        assert r1.json() == {"alias": "first-alias-1", "aliases": ["first-alias-1"]}

        # Idempotent put of same alias
        r_same = client.put("/api/services/iam/account-alias", json={"alias": "first-alias-1"})
        assert r_same.status_code == 200
        assert r_same.json() == {"alias": "first-alias-1", "aliases": ["first-alias-1"]}

        # Replace existing alias
        r2 = client.put("/api/services/iam/account-alias", json={"alias": "second-alias-2"})
        assert r2.status_code == 200
        assert r2.json() == {"alias": "second-alias-2", "aliases": ["second-alias-2"]}
        assert client.get("/api/services/iam/account-alias").json()["alias"] == "second-alias-2"

        # Delete + idempotent delete
        rd = client.delete("/api/services/iam/account-alias")
        assert rd.status_code == 200
        assert rd.json()["alias"] is None
        rd2 = client.delete("/api/services/iam/account-alias")
        assert rd2.status_code == 200
        assert rd2.json()["alias"] is None


def test_wave10_password_policy_crud_and_validation(sim_env):
    with TestClient(app) as client:
        # Absent -> HTTP 200 configured: false
        r0 = client.get("/api/services/iam/password-policy")
        assert r0.status_code == 200
        assert r0.json() == {"configured": False, "policy": None}

        # Idempotent delete when absent
        assert client.delete("/api/services/iam/password-policy").status_code == 200

        # Invalid bounds -> 422
        assert (
            client.put("/api/services/iam/password-policy", json={"MinimumPasswordLength": 5}).status_code
            == 422
        )
        assert (
            client.put("/api/services/iam/password-policy", json={"MinimumPasswordLength": 129}).status_code
            == 422
        )
        assert (
            client.put("/api/services/iam/password-policy", json={"MaxPasswordAge": 0}).status_code
            == 422
        )
        assert (
            client.put("/api/services/iam/password-policy", json={"PasswordReusePrevention": 25}).status_code
            == 422
        )

        # Configure full policy
        r_put = client.put(
            "/api/services/iam/password-policy",
            json={
                "MinimumPasswordLength": 16,
                "RequireSymbols": True,
                "RequireNumbers": True,
                "RequireUppercaseCharacters": True,
                "RequireLowercaseCharacters": True,
                "AllowUsersToChangePassword": True,
                "MaxPasswordAge": 90,
                "PasswordReusePrevention": 12,
                "HardExpiry": True,
            },
        )
        assert r_put.status_code == 200
        assert r_put.json()["configured"] is True
        pol = r_put.json()["policy"]
        assert pol["MinimumPasswordLength"] == 16
        assert pol["RequireSymbols"] is True
        assert pol["MaxPasswordAge"] == 90
        assert pol["PasswordReusePrevention"] == 12
        assert pol["HardExpiry"] is True

        r_get = client.get("/api/services/iam/password-policy")
        assert r_get.status_code == 200
        assert r_get.json()["configured"] is True
        assert r_get.json()["policy"]["MinimumPasswordLength"] == 16

        # Delete -> back to configured: false
        assert client.delete("/api/services/iam/password-policy").status_code == 200
        assert client.get("/api/services/iam/password-policy").json() == {
            "configured": False,
            "policy": None,
        }


def test_wave10_credential_report_generate_and_parse(sim_env):
    with TestClient(app) as client:
        assert client.post("/api/services/iam/users", json={"userName": "w10-report-user"}).status_code == 200

        # Auto-generate on GET when not yet created
        r_auto = client.get("/api/services/iam/credential-report")
        assert r_auto.status_code == 200
        d = r_auto.json()
        assert d["reportFormat"] == "text/csv"
        assert d["generatedTime"] is not None
        assert "user,arn," in d["csv"]
        assert isinstance(d["rows"], list)
        assert any(row.get("user") == "w10-report-user" for row in d["rows"])

        # Explicit POST generate
        r_gen = client.post("/api/services/iam/credential-report")
        assert r_gen.status_code == 200
        assert "state" in r_gen.json()


def test_wave10_identity_providers_oidc_and_saml(sim_env):
    with TestClient(app) as client:
        # Bad OIDC URL / thumbprint -> 422
        assert (
            client.post(
                "/api/services/iam/identity-providers/oidc",
                json={
                    "url": "http://insecure.example.local",
                    "clientIdList": ["aud"],
                    "thumbprintList": ["a" * 40],
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/oidc",
                json={
                    "url": "https://valid.example.local",
                    "clientIdList": ["aud"],
                    "thumbprintList": ["not-a-valid-hex-thumbprint"],
                },
            ).status_code
            == 422
        )

        # Create OIDC
        tp = "A" * 40
        r_oidc = client.post(
            "/api/services/iam/identity-providers/oidc",
            json={
                "url": "https://oidc.example.local/issuer",
                "clientIdList": ["sts.amazonaws.com", "my-app"],
                "thumbprintList": [tp],
            },
        )
        assert r_oidc.status_code == 200
        oidc_arn = r_oidc.json()["arn"]
        assert oidc_arn.startswith("arn:aws:iam::123456789012:oidc-provider/")

        # SAML XXE / DOCTYPE / ENTITY / malformed / too-short -> 400
        assert (
            client.post(
                "/api/services/iam/identity-providers/saml",
                json={
                    "name": "BadDocType",
                    "samlMetadataDocument": '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>' + (" " * 1000),
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/saml",
                json={
                    "name": "BadEntity",
                    "samlMetadataDocument": "<!ENTITY foo 'bar'><EntityDescriptor/>" + (" " * 1000),
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/saml",
                json={
                    "name": "BadXml",
                    "samlMetadataDocument": "<EntityDescriptor><unclosed>" + (" " * 1000),
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/saml",
                json={
                    "name": "TooShort",
                    "samlMetadataDocument": "<EntityDescriptor/>",
                },
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/saml",
                json={
                    "name": "bad/name!",
                    "samlMetadataDocument": _valid_saml_xml(),
                },
            ).status_code
            == 422
        )

        # Create valid SAML
        saml_secret_marker = "SAML_UNIQUE_METADATA_BODY_MARKER_9981"
        saml_doc = _valid_saml_xml(f"https://idp.example.local/{saml_secret_marker}")
        r_saml = client.post(
            "/api/services/iam/identity-providers/saml",
            json={"name": "CorpOkta", "samlMetadataDocument": saml_doc},
        )
        assert r_saml.status_code == 200
        saml_arn = r_saml.json()["arn"]
        assert saml_arn == "arn:aws:iam::123456789012:saml-provider/CorpOkta"

        # List returns both OIDC and SAML, without raw SAML metadata body
        r_list = client.get("/api/services/iam/identity-providers")
        assert r_list.status_code == 200
        assert saml_secret_marker not in r_list.text
        provs = {p["arn"]: p for p in r_list.json()["providers"]}
        assert oidc_arn in provs and provs[oidc_arn]["type"] == "OIDC"
        assert provs[oidc_arn]["clientIdList"] == ["sts.amazonaws.com", "my-app"]
        assert provs[oidc_arn]["thumbprintList"] == ["a" * 40]
        assert saml_arn in provs and provs[saml_arn]["type"] == "SAML"
        assert provs[saml_arn]["name"] == "CorpOkta"

        # Verify raw SAML metadata body is NOT in CloudTrail
        ct_text = client.get("/api/services/cloudtrail/events?limit=200").text
        assert saml_secret_marker not in ct_text

        # Cross-account / invalid delete ARNs -> 400
        for bad_arn in (
            "arn:aws:iam::999999999999:oidc-provider/evil.com",
            "arn:aws:iam::999999999999:saml-provider/EvilIdP",
            "arn:aws:iam::123456789012:role/NotAnIdP",
            "arn:aws:iam::123456789012:oidc-provider/../evil",
        ):
            assert (
                client.delete("/api/services/iam/identity-providers", params={"arn": bad_arn}).status_code
                == 400
            )

        # Delete both cleanly
        assert (
            client.delete("/api/services/iam/identity-providers", params={"arn": oidc_arn}).status_code
            == 200
        )
        assert (
            client.delete("/api/services/iam/identity-providers", params={"arn": saml_arn}).status_code
            == 200
        )
        assert client.get("/api/services/iam/identity-providers").json()["providers"] == []


def test_wave10_instance_profiles_crud(sim_env):
    with TestClient(app) as client:
        assert (
            client.post("/api/services/iam/roles", json={"roleName": "w10-ec2-role"}).status_code
            == 200
        )

        # Create invalid name -> 422
        assert (
            client.post("/api/services/iam/instance-profiles", json={"name": "bad/name"}).status_code
            == 422
        )

        # Create with roleName
        r_ip = client.post(
            "/api/services/iam/instance-profiles",
            json={"name": "w10-web-profile", "path": "/apps/", "roleName": "w10-ec2-role"},
        )
        assert r_ip.status_code == 200
        ip = r_ip.json()
        assert ip["name"] == "w10-web-profile"
        assert ip["path"] == "/apps/"
        assert [r["roleName"] for r in ip["roles"]] == ["w10-ec2-role"]

        # Create bare, attach role, remove role
        assert (
            client.post("/api/services/iam/instance-profiles", json={"name": "w10-bare"}).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/instance-profiles/w10-bare/role",
                json={"roleName": "w10-ec2-role"},
            ).status_code
            == 200
        )
        listed = {
            p["name"]: p for p in client.get("/api/services/iam/instance-profiles").json()["instanceProfiles"]
        }
        assert [r["roleName"] for r in listed["w10-bare"]["roles"]] == ["w10-ec2-role"]

        assert (
            client.delete(
                "/api/services/iam/instance-profiles/w10-bare/role",
                params={"roleName": "w10-ec2-role"},
            ).status_code
            == 200
        )
        listed2 = {
            p["name"]: p for p in client.get("/api/services/iam/instance-profiles").json()["instanceProfiles"]
        }
        assert listed2["w10-bare"]["roles"] == []

        # Delete profile WITH attached role (auto-detaches) + delete bare + 404 nonexistent
        assert client.delete("/api/services/iam/instance-profiles/w10-web-profile").status_code == 200
        assert client.delete("/api/services/iam/instance-profiles/w10-bare").status_code == 200
        assert client.delete("/api/services/iam/instance-profiles/no-such-ip").status_code == 404
        assert client.get("/api/services/iam/instance-profiles").json()["instanceProfiles"] == []


def test_wave10_virtual_mfa_devices_and_redaction(sim_env):
    with TestClient(app) as client:
        # Invalid name -> 422
        assert (
            client.post("/api/services/iam/mfa-devices", json={"name": "bad/mfa"}).status_code == 422
        )

        # Create returns one-time base32StringSeed
        r_mfa = client.post(
            "/api/services/iam/mfa-devices",
            json={"name": "alice-phone", "path": "/devices/"},
        )
        assert r_mfa.status_code == 200
        mfa = r_mfa.json()
        sn = mfa["serialNumber"]
        seed = mfa["base32StringSeed"]
        assert sn == "arn:aws:iam::123456789012:mfa/devices/alice-phone"
        assert isinstance(seed, str) and len(seed) >= 16

        # List does NOT expose seed or QRCodePNG
        r_list = client.get("/api/services/iam/mfa-devices")
        assert r_list.status_code == 200
        assert seed not in r_list.text
        devs = r_list.json()["devices"]
        assert len(devs) == 1
        assert devs[0]["serialNumber"] == sn
        assert set(devs[0].keys()) == {"serialNumber", "userName", "userArn", "enableDate"}

        # Seed MUST NOT appear in CloudTrail
        ct_text = client.get("/api/services/cloudtrail/events?limit=200").text
        assert seed not in ct_text

        # Bad / cross-account serialNumber rejected 400
        for bad_sn in (
            "arn:aws:iam::999999999999:mfa/alice-phone",
            "arn:aws:iam::123456789012:user/alice",
            "arn:aws:iam::123456789012:mfa/../evil",
            "not-an-arn",
        ):
            assert (
                client.delete("/api/services/iam/mfa-devices", params={"serialNumber": bad_sn}).status_code
                == 400
            )

        assert (
            client.delete("/api/services/iam/mfa-devices", params={"serialNumber": sn}).status_code
            == 200
        )
        assert client.get("/api/services/iam/mfa-devices").json()["devices"] == []

        # Direct cloudtrail.py redaction check for base32 / seed / samlMetadataDocument
        ev = record_event(
            event_source="iam.amazonaws.com",
            event_name="RedactionTest",
            request_params={
                "base32StringSeed": "SECRETBASE32SEED",
                "customSeed": "OTHERSEEDVALUE",
                "samlMetadataDocument": "<xml>SECRET</xml>",
                "safeKey": "visible",
            },
        )
        rp = ev["requestParameters"]
        assert rp["base32StringSeed"] == "[REDACTED]"
        assert rp["customSeed"] == "[REDACTED]"
        assert rp["samlMetadataDocument"] == "[REDACTED]"
        assert rp["safeKey"] == "visible"


def test_wave10_iam_explicit_deny_and_cloudtrail(sim_env):
    with TestClient(app) as client:
        # Setup existing alias, role, instance profile with role
        assert client.put("/api/services/iam/account-alias", json={"alias": "existing-alias"}).status_code == 200
        assert client.post("/api/services/iam/roles", json={"roleName": "w10-deny-role"}).status_code == 200
        assert (
            client.post(
                "/api/services/iam/instance-profiles",
                json={"name": "w10-deny-ip", "roleName": "w10-deny-role"},
            ).status_code
            == 200
        )

        # User denied DeleteAccountAlias specifically -> alias replace MUST fail 403 and keep existing alias
        no_del_alias_arn, _ = _create_user_with_policy(
            client,
            "w10-no-del-alias",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:DeleteAccountAlias", "Resource": "*"},
            ],
        )
        r_rep = client.put(
            "/api/services/iam/account-alias",
            json={"alias": "new-alias-blocked"},
            headers={"X-Sim-Principal-Arn": no_del_alias_arn},
        )
        assert r_rep.status_code == 403
        assert _has_denied_ct(client, "DeleteAccountAlias", no_del_alias_arn)
        assert client.get("/api/services/iam/account-alias").json()["alias"] == "existing-alias"

        # User denied AddRoleToInstanceProfile -> profile create with roleName MUST fail 403 and leave no orphan
        no_add_role_arn, _ = _create_user_with_policy(
            client,
            "w10-no-add-role",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:AddRoleToInstanceProfile", "Resource": "*"},
            ],
        )
        r_ip = client.post(
            "/api/services/iam/instance-profiles",
            json={"name": "w10-orphan-check", "roleName": "w10-deny-role"},
            headers={"X-Sim-Principal-Arn": no_add_role_arn},
        )
        assert r_ip.status_code == 403
        assert _has_denied_ct(client, "AddRoleToInstanceProfile", no_add_role_arn)
        names = {
            p["name"] for p in client.get("/api/services/iam/instance-profiles").json()["instanceProfiles"]
        }
        assert "w10-orphan-check" not in names

        # User denied RemoveRoleFromInstanceProfile -> delete of profile with attached role MUST fail 403
        no_rm_role_arn, _ = _create_user_with_policy(
            client,
            "w10-no-rm-role",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:RemoveRoleFromInstanceProfile", "Resource": "*"},
            ],
        )
        r_del_ip = client.delete(
            "/api/services/iam/instance-profiles/w10-deny-ip",
            headers={"X-Sim-Principal-Arn": no_rm_role_arn},
        )
        assert r_del_ip.status_code == 403
        assert _has_denied_ct(client, "RemoveRoleFromInstanceProfile", no_rm_role_arn)

        # Broad explicit deny across all Wave 10 IAM actions
        denied_arn, _ = _create_user_with_policy(
            client,
            "w10-deny-all",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "iam:GetAccountSummary",
                        "iam:ListAccountAliases",
                        "iam:CreateAccountAlias",
                        "iam:DeleteAccountAlias",
                        "iam:GetAccountPasswordPolicy",
                        "iam:UpdateAccountPasswordPolicy",
                        "iam:DeleteAccountPasswordPolicy",
                        "iam:GenerateCredentialReport",
                        "iam:GetCredentialReport",
                        "iam:ListOpenIDConnectProviders",
                        "iam:ListSAMLProviders",
                        "iam:CreateOpenIDConnectProvider",
                        "iam:CreateSAMLProvider",
                        "iam:DeleteOpenIDConnectProvider",
                        "iam:DeleteSAMLProvider",
                        "iam:ListInstanceProfiles",
                        "iam:CreateInstanceProfile",
                        "iam:ListVirtualMFADevices",
                        "iam:CreateVirtualMFADevice",
                        "iam:DeleteVirtualMFADevice",
                    ],
                    "Resource": "*",
                },
            ],
        )
        h = {"X-Sim-Principal-Arn": denied_arn}
        checks = [
            ("GET", "/api/services/iam/account-summary", None, None, "GetAccountSummary"),
            ("GET", "/api/services/iam/account-alias", None, None, "ListAccountAliases"),
            ("PUT", "/api/services/iam/account-alias", {"alias": "blocked-alias"}, None, "CreateAccountAlias"),
            ("DELETE", "/api/services/iam/account-alias", None, None, "DeleteAccountAlias"),
            ("GET", "/api/services/iam/password-policy", None, None, "GetAccountPasswordPolicy"),
            ("PUT", "/api/services/iam/password-policy", {"MinimumPasswordLength": 12}, None, "UpdateAccountPasswordPolicy"),
            ("DELETE", "/api/services/iam/password-policy", None, None, "DeleteAccountPasswordPolicy"),
            ("POST", "/api/services/iam/credential-report", None, None, "GenerateCredentialReport"),
            ("GET", "/api/services/iam/credential-report", None, None, "GetCredentialReport"),
            ("GET", "/api/services/iam/identity-providers", None, None, "ListOpenIDConnectProviders"),
            (
                "POST",
                "/api/services/iam/identity-providers/oidc",
                {
                    "url": "https://denied.example.local",
                    "clientIdList": ["sts.amazonaws.com"],
                    "thumbprintList": ["b" * 40],
                },
                None,
                "CreateOpenIDConnectProvider",
            ),
            (
                "POST",
                "/api/services/iam/identity-providers/saml",
                {"name": "DeniedSaml", "samlMetadataDocument": _valid_saml_xml()},
                None,
                "CreateSAMLProvider",
            ),
            (
                "DELETE",
                "/api/services/iam/identity-providers",
                None,
                {"arn": "arn:aws:iam::123456789012:oidc-provider/denied.example.local"},
                "DeleteOpenIDConnectProvider",
            ),
            (
                "DELETE",
                "/api/services/iam/identity-providers",
                None,
                {"arn": "arn:aws:iam::123456789012:saml-provider/DeniedSaml"},
                "DeleteSAMLProvider",
            ),
            ("GET", "/api/services/iam/instance-profiles", None, None, "ListInstanceProfiles"),
            ("POST", "/api/services/iam/instance-profiles", {"name": "denied-ip"}, None, "CreateInstanceProfile"),
            ("GET", "/api/services/iam/mfa-devices", None, None, "ListVirtualMFADevices"),
            ("POST", "/api/services/iam/mfa-devices", {"name": "denied-mfa"}, None, "CreateVirtualMFADevice"),
            (
                "DELETE",
                "/api/services/iam/mfa-devices",
                None,
                {"serialNumber": "arn:aws:iam::123456789012:mfa/denied-mfa"},
                "DeleteVirtualMFADevice",
            ),
        ]
        for method, path, body, params, ev_name in checks:
            resp = client.request(method, path, json=body, params=params, headers=h)
            assert resp.status_code == 403, f"Expected 403 for {method} {path}, got {resp.status_code}: {resp.text}"
            assert _has_denied_ct(client, ev_name, denied_arn), f"Missing denied CloudTrail event {ev_name}"


def test_wave10_dashboard_and_search_iam_gating(sim_env):
    with TestClient(app) as client:
        assert (
            client.post(
                "/api/services/iam/identity-providers/oidc",
                json={
                    "url": "https://zeta-auth.example.local",
                    "clientIdList": ["sts.amazonaws.com"],
                    "thumbprintList": ["c" * 40],
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/saml",
                json={"name": "ZetaSamlIdp", "samlMetadataDocument": _valid_saml_xml()},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/instance-profiles",
                json={"name": "zeta-worker-profile"},
            ).status_code
            == 200
        )

        # Root sees counts and search results
        counts = client.get("/api/dashboard").json()["counts"]
        assert counts["iamIdentityProviders"] == 2
        assert counts["iamInstanceProfiles"] == 1

        res_oidc = client.get("/api/search?q=zeta-auth").json()["resources"]
        assert any(
            r["type"] == "IAM Identity Provider" and r["href"] == "/iam/identity-providers"
            for r in res_oidc
        )
        res_saml = client.get("/api/search?q=zetasaml").json()["resources"]
        assert any(
            r["type"] == "IAM Identity Provider"
            and r["name"] == "ZetaSamlIdp"
            and r["href"] == "/iam/identity-providers"
            for r in res_saml
        )
        res_ip = client.get("/api/search?q=zeta-worker").json()["resources"]
        assert any(
            r["type"] == "IAM Instance Profile"
            and r["name"] == "zeta-worker-profile"
            and r["href"] == "/iam/instance-profiles"
            for r in res_ip
        )

        # Keyword threshold >= 3 chars ("nt" / "in" are 2 chars and absent from ARNs/names -> must NOT match via keyword)
        res_short = client.get("/api/search?q=nt").json()["resources"]
        assert not any(r["type"] == "IAM Identity Provider" for r in res_short)
        res_short_ip = client.get("/api/search?q=in").json()["resources"]
        assert not any(r["type"] == "IAM Instance Profile" for r in res_short_ip)
        res_kw_idp = client.get("/api/search?q=identity%20provider").json()["resources"]
        assert any(r["type"] == "IAM Identity Provider" for r in res_kw_idp)
        res_kw_ip = client.get("/api/search?q=instance%20profile").json()["resources"]
        assert any(r["type"] == "IAM Instance Profile" for r in res_kw_ip)

        # Restricted user sees 0 counts and no search results
        no_iam_arn, _ = _create_user_with_policy(
            client,
            "w10-no-deep-iam",
            [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
        )
        h = {"X-Sim-Principal-Arn": no_iam_arn}
        r_counts = client.get("/api/dashboard", headers=h).json()["counts"]
        assert r_counts["iamIdentityProviders"] == 0
        assert r_counts["iamInstanceProfiles"] == 0
        r_search = client.get("/api/search?q=zeta", headers=h).json()["resources"]
        assert not any(
            r["type"] in ("IAM Identity Provider", "IAM Instance Profile") for r in r_search
        )


def test_wave10_wire_proxy_iam_parity(sim_env):
    with TestClient(app) as client:
        # Seed resources via REST
        assert client.put("/api/services/iam/account-alias", json={"alias": "wire-alias-10"}).status_code == 200
        assert (
            client.post(
                "/api/services/iam/identity-providers/oidc",
                json={
                    "url": "https://wire-oidc.example.local",
                    "clientIdList": ["sts.amazonaws.com"],
                    "thumbprintList": ["d" * 40],
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/instance-profiles",
                json={"name": "wire-ip-10"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/mfa-devices",
                json={"name": "wire-mfa-10"},
            ).status_code
            == 200
        )

        # Wire proxy parity (root)
        r_sum = _iam_wire(client, {"Action": "GetAccountSummary"})
        assert r_sum.status_code == 200
        assert "<SummaryMap>" in r_sum.text

        r_alias = _iam_wire(client, {"Action": "ListAccountAliases"})
        assert r_alias.status_code == 200
        assert "wire-alias-10" in r_alias.text

        r_oidc = _iam_wire(client, {"Action": "ListOpenIDConnectProviders"})
        assert r_oidc.status_code == 200
        assert "wire-oidc.example.local" in r_oidc.text

        r_ip = _iam_wire(client, {"Action": "ListInstanceProfiles"})
        assert r_ip.status_code == 200
        assert "wire-ip-10" in r_ip.text

        r_mfa = _iam_wire(client, {"Action": "ListVirtualMFADevices"})
        assert r_mfa.status_code == 200
        assert "wire-mfa-10" in r_mfa.text

        # Resource-scoped explicit deny on wire proxy via new _RESOURCE_EXACT_KEYS mappings
        scoped_arn, scoped_ak = _create_user_with_policy(
            client,
            "w10-wire-scoped",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": "iam:DeleteInstanceProfile",
                    "Resource": "arn:aws:iam::123456789012:instance-profile/wire-ip-10",
                },
                {
                    "Effect": "Deny",
                    "Action": "iam:DeleteVirtualMFADevice",
                    "Resource": "arn:aws:iam::123456789012:mfa/wire-mfa-10",
                },
                {
                    "Effect": "Deny",
                    "Action": "iam:DeleteOpenIDConnectProvider",
                    "Resource": "arn:aws:iam::123456789012:oidc-provider/wire-oidc.example.local",
                },
            ],
        )
        assert (
            _iam_wire(
                client,
                {"Action": "DeleteInstanceProfile", "InstanceProfileName": "wire-ip-10"},
                access_key=scoped_ak,
            ).status_code
            == 403
        )
        assert (
            _iam_wire(
                client,
                {
                    "Action": "DeleteVirtualMFADevice",
                    "SerialNumber": "arn:aws:iam::123456789012:mfa/wire-mfa-10",
                },
                access_key=scoped_ak,
            ).status_code
            == 403
        )
        assert (
            _iam_wire(
                client,
                {
                    "Action": "DeleteOpenIDConnectProvider",
                    "OpenIDConnectProviderArn": "arn:aws:iam::123456789012:oidc-provider/wire-oidc.example.local",
                },
                access_key=scoped_ak,
            ).status_code
            == 403
        )
        assert _has_denied_ct(client, "DeleteInstanceProfile", scoped_arn)
        assert _has_denied_ct(client, "DeleteVirtualMFADevice", scoped_arn)
        assert _has_denied_ct(client, "DeleteOpenIDConnectProvider", scoped_arn)


def test_wave10_wire_proxy_decoy_rolename_and_path_validation(sim_env):
    with TestClient(app) as client:
        # Seed SAML, OIDC, MFA, Instance Profile, and a decoy role
        assert client.post("/api/services/iam/roles", json={"roleName": "decoy-role"}).status_code == 200
        assert (
            client.post(
                "/api/services/iam/identity-providers/saml",
                json={"name": "CorpSSO", "samlMetadataDocument": _valid_saml_xml()},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/services/iam/identity-providers/oidc",
                json={
                    "url": "https://decoy-oidc.example.local/issuer",
                    "clientIdList": ["sts.amazonaws.com"],
                    "thumbprintList": ["e" * 40],
                },
            ).status_code
            == 200
        )
        assert (
            client.post("/api/services/iam/mfa-devices", json={"name": "decoy-mfa"}).status_code
            == 200
        )
        assert (
            client.post("/api/services/iam/instance-profiles", json={"name": "decoy-ip"}).status_code
            == 200
        )

        saml_arn = "arn:aws:iam::123456789012:saml-provider/CorpSSO"
        oidc_arn = "arn:aws:iam::123456789012:oidc-provider/decoy-oidc.example.local/issuer"
        oidc_create_arn = "arn:aws:iam::123456789012:oidc-provider/blocked-new.example.local/auth"
        mfa_sn = "arn:aws:iam::123456789012:mfa/decoy-mfa"
        ip_arn = "arn:aws:iam::123456789012:instance-profile/decoy-ip"

        user_arn, ak = _create_user_with_policy(
            client,
            "w10-decoy-bypass-test",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:DeleteSAMLProvider", "Resource": saml_arn},
                {"Effect": "Deny", "Action": "iam:DeleteOpenIDConnectProvider", "Resource": oidc_arn},
                {"Effect": "Deny", "Action": "iam:CreateOpenIDConnectProvider", "Resource": oidc_create_arn},
                {"Effect": "Deny", "Action": "iam:DeleteVirtualMFADevice", "Resource": mfa_sn},
                {"Effect": "Deny", "Action": "iam:AddRoleToInstanceProfile", "Resource": ip_arn},
                {"Effect": "Deny", "Action": "iam:RemoveRoleFromInstanceProfile", "Resource": ip_arn},
            ],
        )

        # Decoy RoleName MUST NOT bypass resource-scoped explicit deny
        assert (
            _iam_wire(
                client,
                {
                    "Action": "DeleteSAMLProvider",
                    "SAMLProviderArn": saml_arn,
                    "RoleName": "decoy-role",
                },
                access_key=ak,
            ).status_code
            == 403
        )
        assert (
            _iam_wire(
                client,
                {
                    "Action": "DeleteOpenIDConnectProvider",
                    "OpenIDConnectProviderArn": oidc_arn,
                    "RoleName": "decoy-role",
                },
                access_key=ak,
            ).status_code
            == 403
        )
        assert (
            _iam_wire(
                client,
                {
                    "Action": "CreateOpenIDConnectProvider",
                    "Url": "https://blocked-new.example.local/auth",
                    "ClientIDList.member.1": "sts.amazonaws.com",
                    "ThumbprintList.member.1": "f" * 40,
                    "RoleName": "decoy-role",
                },
                access_key=ak,
            ).status_code
            == 403
        )
        assert (
            _iam_wire(
                client,
                {
                    "Action": "DeleteVirtualMFADevice",
                    "SerialNumber": mfa_sn,
                    "RoleName": "decoy-role",
                },
                access_key=ak,
            ).status_code
            == 403
        )
        assert (
            _iam_wire(
                client,
                {
                    "Action": "AddRoleToInstanceProfile",
                    "InstanceProfileName": "decoy-ip",
                    "RoleName": "decoy-role",
                },
                access_key=ak,
            ).status_code
            == 403
        )
        assert (
            _iam_wire(
                client,
                {
                    "Action": "RemoveRoleFromInstanceProfile",
                    "InstanceProfileName": "decoy-ip",
                    "RoleName": "decoy-role",
                },
                access_key=ak,
            ).status_code
            == 403
        )
        assert _has_denied_ct(client, "DeleteSAMLProvider", user_arn)
        assert _has_denied_ct(client, "DeleteOpenIDConnectProvider", user_arn)
        assert _has_denied_ct(client, "CreateOpenIDConnectProvider", user_arn)
        assert _has_denied_ct(client, "DeleteVirtualMFADevice", user_arn)

        # Path traversal / invalid path characters rejected 400
        for bad_path in (
            "/allowed/../restricted/",
            "/double//slash/",
            "no-leading-slash/",
            "/has space/",
            "/wild*/",
            "/quest?/",
        ):
            r_bad = _iam_wire(
                client,
                {"Action": "CreateUser", "UserName": "bad-path-user", "Path": bad_path},
            )
            assert r_bad.status_code == 400, f"Expected 400 for Path={bad_path!r}, got {r_bad.status_code}"
            assert "InvalidParameterValue" in r_bad.text

        # Cross-account / malformed ARNs and serialNumber rejected 400 on wire proxy
        for params in (
            {
                "Action": "DeleteSAMLProvider",
                "SAMLProviderArn": "arn:aws:iam::999999999999:saml-provider/Evil",
            },
            {
                "Action": "DeleteOpenIDConnectProvider",
                "OpenIDConnectProviderArn": "arn:aws:iam::999999999999:oidc-provider/evil.com",
            },
            {
                "Action": "DeleteVirtualMFADevice",
                "SerialNumber": "arn:aws:iam::999999999999:mfa/evil",
            },
            {
                "Action": "DeleteVirtualMFADevice",
                "SerialNumber": "arn:aws:iam::123456789012:mfa/evil/../other",
            },
        ):
            r_arn = _iam_wire(client, params)
            assert r_arn.status_code == 400, f"Expected 400 for {params}, got {r_arn.status_code}"


def test_wave10_account_summary_secondary_gating(sim_env):
    from botocore.exceptions import ClientError

    with TestClient(app) as client:
        assert client.post("/api/services/iam/users", json={"userName": "w10-sum-user"}).status_code == 200
        assert client.post("/api/services/iam/users/w10-sum-user/access-keys").status_code == 200

        # Principal allowed ONLY iam:GetAccountSummary — secondary fields & recs must be null/omitted
        only_sum_arn, _ = _create_user_with_policy(
            client,
            "w10-only-summary",
            [{"Effect": "Allow", "Action": "iam:GetAccountSummary", "Resource": "*"}],
        )
        r = client.get(
            "/api/services/iam/account-summary",
            headers={"X-Sim-Principal-Arn": only_sum_arn},
        )
        assert r.status_code == 200
        body = r.json()
        assert isinstance(body["summary"], dict)
        assert body["alias"] is None
        assert body["hasPasswordPolicy"] is None
        assert body["identityProvidersCount"] is None
        assert body["instanceProfilesCount"] is None
        assert body["recommendations"] == []

        # Unexpected non-NoSuchEntity error on get_account_password_policy -> None, no spurious warning
        fake_err = ClientError(
            {"Error": {"Code": "ServiceUnavailable", "Message": "transient"}},
            "GetAccountPasswordPolicy",
        )
        with patch("app.routers.iam.boto_client") as mock_boto:
            real_iam = __import__("app.moto_client", fromlist=["boto_client"]).boto_client("iam")

            class _WrappedIAM:
                def __getattr__(self, name):
                    if name == "get_account_password_policy":
                        def _boom():
                            raise fake_err
                        return _boom
                    return getattr(real_iam, name)

            mock_boto.return_value = _WrappedIAM()
            r_err = client.get("/api/services/iam/account-summary")
        assert r_err.status_code == 200
        d_err = r_err.json()
        assert d_err["hasPasswordPolicy"] is None
        assert not any(rec["id"] == "missing-password-policy" for rec in d_err["recommendations"])


def test_wave10_credential_report_authz_root_row_and_timestamp(sim_env):
    from datetime import datetime, timezone

    with TestClient(app) as client:
        assert client.post("/api/services/iam/users", json={"userName": "w10-cr-user"}).status_code == 200

        # User with GetCredentialReport but explicitly denied GenerateCredentialReport -> 403 on auto-generate
        no_gen_arn, _ = _create_user_with_policy(
            client,
            "w10-cr-no-gen",
            [
                {"Effect": "Allow", "Action": "iam:GetCredentialReport", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:GenerateCredentialReport", "Resource": "*"},
            ],
        )
        r_deny = client.get(
            "/api/services/iam/credential-report",
            headers={"X-Sim-Principal-Arn": no_gen_arn},
        )
        assert r_deny.status_code == 403
        assert _has_denied_ct(client, "GenerateCredentialReport", no_gen_arn)

        # Root GET auto-generates, includes <root_account>, and returns current-year generatedTime
        r_ok = client.get("/api/services/iam/credential-report")
        assert r_ok.status_code == 200
        data = r_ok.json()
        gen_time = data["generatedTime"]
        assert gen_time is not None
        assert not gen_time.startswith("2015-02-02")
        assert gen_time.startswith(str(datetime.now(timezone.utc).year))
        users = [row["user"] for row in data["rows"]]
        assert users[0] == "<root_account>"
        assert data["rows"][0]["arn"] == "arn:aws:iam::123456789012:root"
        assert "w10-cr-user" in users
        assert "<root_account>,arn:aws:iam::123456789012:root," in data["csv"]

        # Formula-injection username is neutralized in downloadable CSV
        assert client.post("/api/services/iam/users", json={"userName": "=cmd"}).status_code == 200
        assert client.post("/api/services/iam/credential-report").status_code == 200
        r_csv = client.get("/api/services/iam/credential-report")
        assert r_csv.status_code == 200
        assert "'=cmd," in r_csv.json()["csv"]


def test_wave10_idp_detail_gating_and_oidc_ssrf_validation(sim_env):
    with TestClient(app) as client:
        r_oidc = client.post(
            "/api/services/iam/identity-providers/oidc",
            json={
                "url": "https://gated-oidc.example.local/tenant",
                "clientIdList": ["sts.amazonaws.com"],
                "thumbprintList": ["1" * 40],
            },
        )
        assert r_oidc.status_code == 200
        oidc_arn = r_oidc.json()["arn"]

        # Denied GetOpenIDConnectProvider -> list returns ONLY arn/type/name
        no_detail_arn, _ = _create_user_with_policy(
            client,
            "w10-no-oidc-detail",
            [
                {
                    "Effect": "Allow",
                    "Action": ["iam:ListOpenIDConnectProviders", "iam:ListSAMLProviders"],
                    "Resource": "*",
                },
                {
                    "Effect": "Deny",
                    "Action": "iam:GetOpenIDConnectProvider",
                    "Resource": oidc_arn,
                },
            ],
        )
        r_list = client.get(
            "/api/services/iam/identity-providers",
            headers={"X-Sim-Principal-Arn": no_detail_arn},
        )
        assert r_list.status_code == 200
        provs = r_list.json()["providers"]
        assert len(provs) == 1
        assert set(provs[0].keys()) == {"arn", "type", "name"}
        assert provs[0]["arn"] == oidc_arn
        assert provs[0]["type"] == "OIDC"

        # Specific ARN enforced on POST /identity-providers/oidc
        target_arn = "arn:aws:iam::123456789012:oidc-provider/scoped-deny.example.local/path"
        scoped_create_arn, _ = _create_user_with_policy(
            client,
            "w10-scoped-oidc-create",
            [
                {"Effect": "Allow", "Action": "iam:CreateOpenIDConnectProvider", "Resource": "*"},
                {"Effect": "Deny", "Action": "iam:CreateOpenIDConnectProvider", "Resource": target_arn},
            ],
        )
        r_sc = client.post(
            "/api/services/iam/identity-providers/oidc",
            json={
                "url": "https://scoped-deny.example.local/path",
                "clientIdList": ["aud"],
                "thumbprintList": ["2" * 40],
            },
            headers={"X-Sim-Principal-Arn": scoped_create_arn},
        )
        assert r_sc.status_code == 403
        assert _has_denied_ct(client, "CreateOpenIDConnectProvider", scoped_create_arn)

        # SSRF / query / fragment / internal hostname rejections -> 422
        for bad_url in (
            "https://127.0.0.1",
            "https://127.0.0.1:8443/oidc",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/issuer",
            "https://[::1]/issuer",
            "https://localhost/issuer",
            "https://moto:5000",
            "https://backend/api",
            "https://frontend",
            "https://cloudshell",
            "https://valid.example.local/issuer?foo=bar",
            "https://valid.example.local/issuer#frag",
            "https://valid.example.local/issuer?",
            "https://valid.example.local/issuer#",
        ):
            r_bad = client.post(
                "/api/services/iam/identity-providers/oidc",
                json={
                    "url": bad_url,
                    "clientIdList": ["aud"],
                    "thumbprintList": ["3" * 40],
                },
            )
            assert r_bad.status_code == 422, f"Expected 422 for {bad_url!r}, got {r_bad.status_code}"

        # Tightened ARN validation against DEL, //, *, ?
        for bad_arn in (
            "arn:aws:iam::123456789012:oidc-provider/bad\x7fname",
            "arn:aws:iam::123456789012:oidc-provider/bad//name",
            "arn:aws:iam::123456789012:oidc-provider/bad*",
            "arn:aws:iam::123456789012:oidc-provider/bad?",
        ):
            assert (
                client.delete("/api/services/iam/identity-providers", params={"arn": bad_arn}).status_code
                == 400
            )


def test_wave10_alias_double_dash_rollback_and_ip_role_deny(sim_env):
    from botocore.exceptions import ClientError

    with TestClient(app) as client:
        # Double-hyphen alias rejected 422
        assert (
            client.put("/api/services/iam/account-alias", json={"alias": "bad--alias"}).status_code
            == 422
        )

        # Rollback restores old alias when create_account_alias fails on replace
        assert client.put("/api/services/iam/account-alias", json={"alias": "keep-me-alias"}).status_code == 200
        real_iam = __import__("app.moto_client", fromlist=["boto_client"]).boto_client("iam")
        state = {"failed_once": False}

        class _FailFirstCreate:
            def __getattr__(self, name):
                if name == "create_account_alias":
                    def _create(AccountAlias):
                        if not state["failed_once"]:
                            state["failed_once"] = True
                            raise ClientError(
                                {"Error": {"Code": "EntityAlreadyExists", "Message": "conflict"}},
                                "CreateAccountAlias",
                            )
                        return real_iam.create_account_alias(AccountAlias=AccountAlias)
                    return _create
                return getattr(real_iam, name)

        with patch("app.routers.iam.boto_client", return_value=_FailFirstCreate()):
            r_fail = client.put("/api/services/iam/account-alias", json={"alias": "next-alias-1"})
        assert r_fail.status_code == 409
        assert client.get("/api/services/iam/account-alias").json()["alias"] == "keep-me-alias"

        # Instance profile role attach/remove explicit-deny 403
        assert client.post("/api/services/iam/roles", json={"roleName": "w10-ip-role"}).status_code == 200
        assert client.post("/api/services/iam/instance-profiles", json={"name": "w10-ip-guard"}).status_code == 200
        deny_ip_arn, _ = _create_user_with_policy(
            client,
            "w10-deny-ip-role-ops",
            [
                {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
                {
                    "Effect": "Deny",
                    "Action": [
                        "iam:AddRoleToInstanceProfile",
                        "iam:RemoveRoleFromInstanceProfile",
                    ],
                    "Resource": "arn:aws:iam::123456789012:instance-profile/w10-ip-guard",
                },
            ],
        )
        h = {"X-Sim-Principal-Arn": deny_ip_arn}
        assert (
            client.post(
                "/api/services/iam/instance-profiles/w10-ip-guard/role",
                json={"roleName": "w10-ip-role"},
                headers=h,
            ).status_code
            == 403
        )
        assert (
            client.delete(
                "/api/services/iam/instance-profiles/w10-ip-guard/role",
                params={"roleName": "w10-ip-role"},
                headers=h,
            ).status_code
            == 403
        )
        assert _has_denied_ct(client, "AddRoleToInstanceProfile", deny_ip_arn)
        assert _has_denied_ct(client, "RemoveRoleFromInstanceProfile", deny_ip_arn)


def test_wave10_cloudtrail_response_redaction_and_lookup_gating(sim_env):
    with TestClient(app) as client:
        # responseElements sensitive keys must be redacted
        ev = record_event(
            event_source="iam.amazonaws.com",
            event_name="ResponseRedactionTest",
            response_elements={
                "base32StringSeed": "RESP_SECRET_SEED",
                "secretAccessKey": "RESP_SECRET_KEY",
                "safeField": "visible",
            },
        )
        re_el = ev["responseElements"]
        assert re_el["base32StringSeed"] == "[REDACTED]"
        assert re_el["secretAccessKey"] == "[REDACTED]"
        assert re_el["safeField"] == "visible"

        # GET /api/services/cloudtrail/events enforces cloudtrail:LookupEvents
        no_ct_arn, _ = _create_user_with_policy(
            client,
            "w10-no-ct-lookup",
            [{"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}],
        )
        r_denied = client.get(
            "/api/services/cloudtrail/events",
            headers={"X-Sim-Principal-Arn": no_ct_arn},
        )
        assert r_denied.status_code == 403
        assert _has_denied_ct(client, "LookupEvents", no_ct_arn)

        allow_ct_arn, _ = _create_user_with_policy(
            client,
            "w10-allow-ct-lookup",
            [{"Effect": "Allow", "Action": "cloudtrail:LookupEvents", "Resource": "*"}],
        )
        r_ok = client.get(
            "/api/services/cloudtrail/events",
            headers={"X-Sim-Principal-Arn": allow_ct_arn},
        )
        assert r_ok.status_code == 200
