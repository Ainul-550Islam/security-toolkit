"""Offline unit tests for read-only provider validation, masking, backoff, and evidence."""

from __future__ import annotations

import base64
import email.message
import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "python") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "python"))

from platform_service import PlatformService
from services.cloud_aws import AwsInventoryAdapter
from services.cloud_azure import AzureInventoryAdapter
from services.cloud_common import (
    CloudAdapterError,
    ProviderValidationResult,
    mask_identifier,
    retry_with_backoff,
)
from services.cloud_gcp import GcpInventoryAdapter
from services.evidence_service import export_validation_report, verify_validation_chain
from services.integration_service import IntegrationService
from services.notifications import NotificationService, SlackAuthValidator
from services.ticketing import JiraCloudAdapter, TicketingError

_TEST_ENC_KEY = base64.b64encode(b"V" * 32).decode("ascii")


class _JsonResponse:
    def __init__(self, payload: dict[str, Any], status: int = 200) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def __enter__(self) -> _JsonResponse:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    def getcode(self) -> int:
        return self.status

    def read(self, limit: int = -1) -> bytes:
        return self._raw if limit < 0 else self._raw[:limit]


class CommonHelpersTests(unittest.TestCase):
    def test_mask_identifier_is_deterministic_salted_and_hides_raw_id(self) -> None:
        raw_account = "123456789012"
        first = mask_identifier(raw_account, salt="unit-salt-a", prefix="aws")
        second = mask_identifier(raw_account, salt="unit-salt-a", prefix="aws")
        different_salt = mask_identifier(raw_account, salt="unit-salt-b", prefix="aws")

        self.assertEqual(first, second)
        self.assertNotEqual(first, different_salt)
        self.assertTrue(first.startswith("aws:"))
        self.assertEqual(len(first), len("aws:") + 12)
        self.assertNotIn(raw_account, first)
        self.assertEqual(mask_identifier("", prefix="aws"), "")

    def test_retry_with_backoff_applies_jitter_and_stops_at_max_attempts(self) -> None:
        delays: list[float] = []
        calls = 0

        class ThrottlingException(Exception):
            pass

        def flaky() -> str:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise ThrottlingException("SlowDown")
            return "recovered"

        result = retry_with_backoff(
            flaky,
            max_attempts=3,
            base_delay=0.2,
            max_delay=2.0,
            jitter_ratio=0.5,
            sleeper=delays.append,
            rand=lambda: 0.5,
        )
        self.assertEqual(result, "recovered")
        self.assertEqual(calls, 3)
        self.assertEqual(len(delays), 2)
        self.assertAlmostEqual(delays[0], 0.25, places=3)
        self.assertAlmostEqual(delays[1], 0.5, places=3)

        with self.assertRaises(CloudAdapterError) as exhausted:
            retry_with_backoff(
                lambda: (_ for _ in ()).throw(ThrottlingException("still throttled")),
                max_attempts=2,
                base_delay=0.1,
                sleeper=lambda _s: None,
            )
        self.assertEqual(exhausted.exception.code, "throttled")

    def test_validation_result_fails_closed_on_unknown_state_and_masks_raw_account(self) -> None:
        result = ProviderValidationResult(
            provider="aws",
            state="BOGUS_STATE",
            account_hash="123456789012",
            regions_checked=("us-east-1",),
            permissions_missing=("s3:ListAllMyBuckets",),
            details={"api_key": "super-secret-value", "mode": "read_only"},
        ).to_dict()
        self.assertEqual(result["state"], "UNAVAILABLE")
        self.assertTrue(result["account_hash"].startswith("id:"))
        self.assertNotIn("123456789012", json.dumps(result))
        self.assertNotIn("super-secret-value", json.dumps(result))


class CloudValidationTests(unittest.TestCase):
    def test_aws_validate_ok_degraded_and_not_configured(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            unconfigured = AwsInventoryAdapter().validate_connection()
        self.assertEqual(unconfigured["state"], "NOT_CONFIGURED")

        class AccessDeniedError(Exception):
            pass

        class AwsClientDouble:
            def __init__(self, service: str, deny_rds: bool = False) -> None:
                self.service = service
                self.deny_rds = deny_rds

            def get_caller_identity(self) -> dict[str, str]:
                return {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/ReadOnly"}

            def describe_regions(self, **_kw: Any) -> dict[str, Any]:
                return {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "us-west-2"}]}

            def describe_instances(self, **_kw: Any) -> dict[str, Any]:
                return {"Reservations": []}

            def describe_security_groups(self, **_kw: Any) -> dict[str, Any]:
                return {"SecurityGroups": []}

            def describe_db_instances(self, **_kw: Any) -> dict[str, Any]:
                if self.deny_rds:
                    raise AccessDeniedError("User is not authorized for rds:DescribeDBInstances")
                return {"DBInstances": []}

            def get_paginator(self, _name: str) -> Any:
                return SimpleNamespace(paginate=lambda **_kw: [{"Buckets": []}])

        ok_adapter = AwsInventoryAdapter(
            session_factory=lambda **_kw: SimpleNamespace(
                client=lambda svc, **_ckw: AwsClientDouble(svc, deny_rds=False)
            ),
            sleeper=lambda _s: None,
        )
        ok_res = ok_adapter.validate_connection(
            SimpleNamespace(account_identifier="111122223333", region_scope=[]),
            {"ref": "workload_identity"},
        )
        self.assertEqual(ok_res["state"], "OK")
        self.assertTrue(ok_res["account_hash"].startswith("aws:"))
        self.assertNotIn("111122223333", json.dumps(ok_res))
        self.assertEqual(ok_res["regions_checked"], ["us-east-1", "us-west-2"])
        self.assertEqual(ok_res["permissions_missing"], [])

        degraded_adapter = AwsInventoryAdapter(
            session_factory=lambda **_kw: SimpleNamespace(
                client=lambda svc, **_ckw: AwsClientDouble(svc, deny_rds=True)
            ),
            sleeper=lambda _s: None,
        )
        deg_res = degraded_adapter.validate_connection(
            SimpleNamespace(account_identifier="111122223333", region_scope=["us-east-1"]),
            {"ref": "workload_identity"},
        )
        self.assertEqual(deg_res["state"], "DEGRADED")
        self.assertEqual(deg_res["permissions_missing"], ["rds:DescribeDBInstances"])

    def test_azure_validate_ok_and_permission_gap(self) -> None:
        sub_id = "12345678-1234-1234-1234-123456789abc"
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(AzureInventoryAdapter().validate_connection()["state"], "NOT_CONFIGURED")

        ok_client = SimpleNamespace(
            resources=SimpleNamespace(list=lambda **_kw: [{
                "id": f"/subscriptions/{sub_id}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/sa1",
                "location": "eastus",
            }]),
            close=lambda: None,
        )
        ok_res = AzureInventoryAdapter(
            resource_client_factory=lambda _sub, _creds: ok_client,
            sleeper=lambda _s: None,
        ).validate_connection(SimpleNamespace(account_identifier=sub_id, region_scope=[]), {"ref": "workload_identity"})
        self.assertEqual(ok_res["state"], "OK")
        self.assertNotIn(sub_id, json.dumps(ok_res))
        self.assertIn("eastus", ok_res["regions_checked"])

        class AuthorizationFailed(Exception):
            pass

        denied_client = SimpleNamespace(
            resources=SimpleNamespace(list=lambda **_kw: (_ for _ in ()).throw(AuthorizationFailed("403"))),
            close=lambda: None,
        )
        deg_res = AzureInventoryAdapter(
            resource_client_factory=lambda _sub, _creds: denied_client,
            sleeper=lambda _s: None,
        ).validate_connection(SimpleNamespace(account_identifier=sub_id, region_scope=["westus"]), {"ref": "workload_identity"})
        self.assertEqual(deg_res["state"], "DEGRADED")
        self.assertIn("Microsoft.Resources/subscriptions/resources/read", deg_res["permissions_missing"])

    def test_gcp_validate_ok_and_iam_permission_gap(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(GcpInventoryAdapter().validate_connection()["state"], "NOT_CONFIGURED")

        class PermissionDenied(Exception):
            pass

        class GcpDouble:
            def search_all_resources(self, **_kw: Any) -> list[dict[str, Any]]:
                return [{
                    "name": "//storage.googleapis.com/projects/demo-sec-proj/buckets/b1",
                    "project": "projects/demo-sec-proj",
                    "location": "us-central1",
                }]

            def search_all_iam_policies(self, **_kw: Any) -> list[dict[str, Any]]:
                raise PermissionDenied("403 cloudasset.assets.searchAllIamPolicies denied")

            def close(self) -> None:
                return None

        res = GcpInventoryAdapter(
            asset_client_factory=lambda _creds: GcpDouble(),
            sleeper=lambda _s: None,
        ).validate_connection(
            SimpleNamespace(account_identifier="demo-sec-proj", region_scope=[]),
            {"ref": "workload_identity"},
        )
        self.assertEqual(res["state"], "DEGRADED")
        self.assertNotIn("demo-sec-proj", json.dumps(res))
        self.assertEqual(res["permissions_missing"], ["cloudasset.assets.searchAllIamPolicies"])
        self.assertIn("us-central1", res["regions_checked"])


class JiraAndNotificationValidationTests(unittest.TestCase):
    def test_jira_pat_auth_retry_after_idempotent_create_and_validate(self) -> None:
        sleeps: list[float] = []
        created_issues: list[dict[str, Any]] = []
        rate_limited_once = False

        def transport(request: Any, *, timeout: float) -> _JsonResponse:
            nonlocal rate_limited_once
            parsed = urllib.parse.urlsplit(request.full_url)
            auth = request.get_header("Authorization") or ""
            self.assertTrue(auth.startswith("Bearer "), f"expected PAT Bearer header, got {auth!r}")
            if not rate_limited_once and parsed.path == "/rest/api/3/myself":
                rate_limited_once = True
                hdrs = email.message.Message()
                hdrs["Retry-After"] = "1.5"
                raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", hdrs, None)
            if parsed.path == "/rest/api/3/myself":
                return _JsonResponse({"accountId": "user-uuid-9988", "emailAddress": "ops@acme.test"})
            if parsed.path == "/rest/api/3/project/SEC":
                return _JsonResponse({
                    "id": "10001",
                    "key": "SEC",
                    "issueTypes": [{"name": "Task"}, {"name": "Bug"}],
                })
            if parsed.path == "/rest/api/3/search/jql":
                q = urllib.parse.parse_qs(parsed.query).get("jql", [""])[0]
                for issue in created_issues:
                    for lbl in issue["labels"]:
                        if f'labels = "{lbl}"' in q:
                            return _JsonResponse({"issues": [{"key": issue["key"]}]})
                return _JsonResponse({"issues": []})
            if parsed.path == "/rest/api/3/issue" and request.get_method() == "POST":
                body = json.loads(request.data.decode("utf-8"))
                key = f"SEC-{len(created_issues) + 1}"
                created_issues.append({
                    "key": key,
                    "labels": body["fields"]["labels"],
                    "properties": body.get("properties", []),
                })
                return _JsonResponse({"key": key}, status=201)
            raise AssertionError(f"unexpected Jira request: {request.get_method()} {parsed.path}")

        adapter = JiraCloudAdapter(
            transport=transport,
            url_validator=lambda _u: None,
            sleeper=sleeps.append,
        )
        val = adapter.validate_connection(
            site_url="https://acme.atlassian.net",
            credentials={"auth_mode": "pat", "pat": "jira-pat-secret-value"},
            project_key="SEC",
            issue_type="Task",
            field_mapping={"customfield_10042": "platform-security"},
        )
        self.assertEqual(val["state"], "OK")
        self.assertEqual(sleeps, [1.5])
        self.assertNotIn("ops@acme.test", json.dumps(val))
        self.assertNotIn("user-uuid-9988", json.dumps(val))

        first = adapter.upsert_finding(
            site_url="https://acme.atlassian.net",
            credentials={"auth_mode": "pat", "pat": "jira-pat-secret-value"},
            project_key="SEC",
            issue_type="Task",
            org_id="org-1",
            project_id="proj-1",
            finding={"id": "f-100", "title": "Finding A", "severity": "High"},
            idempotency_key="idem-key-12345678",
            field_mapping={"customfield_10042": "platform-security"},
        )
        second = adapter.upsert_finding(
            site_url="https://acme.atlassian.net",
            credentials={"auth_mode": "pat", "pat": "jira-pat-secret-value"},
            project_key="SEC",
            issue_type="Task",
            org_id="org-1",
            project_id="proj-1",
            finding={"id": "f-different-id", "title": "Finding A retry", "severity": "High"},
            idempotency_key="idem-key-12345678",
        )
        self.assertEqual(first.key, "SEC-1")
        self.assertEqual(second.key, "SEC-1")
        self.assertEqual(len(created_issues), 1)
        self.assertEqual(created_issues[0]["properties"][0]["key"], "sectoolkit.idempotency")

        with self.assertRaises(TicketingError):
            adapter.validate_field_mapping({"invalid_field": "x"})

    def test_slack_auth_test_and_dry_run_notifications_never_post_messages(self) -> None:
        requests_seen: list[tuple[str, str]] = []

        def slack_transport(req: Any, *, timeout: float) -> _JsonResponse:
            requests_seen.append((req.get_method(), req.full_url))
            auth = req.get_header("Authorization") or ""
            if "valid-bot" in auth:
                return _JsonResponse({"ok": True, "team_id": "T12345678", "user_id": "U999"})
            return _JsonResponse({"ok": False, "error": "invalid_auth"})

        validator = SlackAuthValidator(
            transport=slack_transport,
            url_validator=lambda _u: None,
        )
        with patch.dict(os.environ, {"SECURITY_TOOLKIT_ENCRYPTION_ACTIVE_KEY_ID": "k1", "SECURITY_TOOLKIT_ENCRYPTION_KEY": _TEST_ENC_KEY}):
            with tempfile.TemporaryDirectory() as tmp:
                platform = PlatformService(os.path.join(tmp, "notify.db"))
                svc = NotificationService(platform, slack_validator=validator, resolve_dns=False)

                ok_slack = svc.validate_connection(channel="slack", config={"bot_token": "valid-bot"})
                self.assertEqual(ok_slack["state"], "OK")
                self.assertFalse(ok_slack["details"]["message_sent"])
                self.assertNotIn("T12345678", json.dumps(ok_slack))
                self.assertEqual(requests_seen, [("POST", "https://slack.com/api/auth.test")])

                bad_slack = svc.validate_connection(channel="slack", config={"bot_token": "bad-bot"})
                self.assertEqual(bad_slack["state"], "ERROR")
                self.assertEqual(bad_slack["error_code"], "auth_failed")

                dry_hook = svc.validate_connection(
                    channel="webhook",
                    config={"webhook_url": "https://hooks.slack.com/services/T1/B1/S1", "has_secret": True},
                )
                self.assertEqual(dry_hook["state"], "OK")
                self.assertEqual(len(requests_seen), 2, "dry-run webhook check must not make outbound HTTP POST")

                email_stub = svc.validate_connection(channel="email", config={"email_to": "secops@acme.test"})
                self.assertEqual(email_stub["state"], "NOT_CONFIGURED")


class EvidenceAndAggregateValidationTests(unittest.TestCase):
    def test_export_validation_report_is_redacted_and_hash_chained(self) -> None:
        raw_results = [
            ProviderValidationResult(
                provider="aws",
                state="OK",
                account_hash=mask_identifier("123456789012", prefix="aws"),
                regions_checked=("us-east-1",),
            ),
            {
                "provider": "arn:aws:iam::123456789012:role/Admin",
                "state": "ERROR",
                "account_hash": "ops@secret.example.com",
                "error_code": "auth_failed",
                "token": "ghp_" + ("Z" * 40),
            },
        ]
        exported = export_validation_report(raw_results, generated_at="2026-11-26T00:00:00Z")
        serialized = json.dumps(exported, sort_keys=True)
        self.assertNotIn("123456789012", serialized)
        self.assertNotIn("ops@secret.example.com", serialized)
        self.assertNotIn("ghp_", serialized)
        self.assertTrue(verify_validation_chain(exported["report"]["entries"]))

        tampered = json.loads(json.dumps(exported["report"]["entries"]))
        tampered[1]["entry"]["state"] = "OK"
        self.assertFalse(verify_validation_chain(tampered))

    def test_integration_service_validate_all_aggregates_tenant_states(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            platform = PlatformService(os.path.join(tmp, "int.db"))
            org = platform.org_create("Tenant Val")
            proj = platform.project_create(org.id, "proj-val")
            svc = IntegrationService(platform)
            created = svc.create_integration(
                org.id,
                project_id=proj.id,
                name="SIEM Hook",
                connector_kind="siem",
                provider="splunk",
                auth_mode="hmac",
                endpoint_url="https://siem.acme.com/ingest",
                credential_ref="SIEM_HMAC_SECRET",
                actor="user:creator",
            )
            summary = svc.validate_all(org.id, actor="user:manager")
            self.assertEqual(summary["count"], 1)
            self.assertEqual(summary["items"][0]["integration_id"], created["id"])
            self.assertEqual(summary["items"][0]["state"], "OK")
            self.assertEqual(summary["states"]["OK"], 1)


if __name__ == "__main__":
    unittest.main()
