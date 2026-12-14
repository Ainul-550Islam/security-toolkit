"""Read-only AWS inventory and connection validation adapter."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Mapping
from typing import Any

from core.clock import utcnow_iso
from interfaces.secrets import EnvironmentSecretProvider, SecretProvider, SecretRef
from services.cloud_common import (
    MAX_PROVIDER_PAGES,
    MAX_PROVIDER_RESOURCES,
    MAX_PROVIDER_TIMEOUT_SECONDS,
    CloudAdapterError,
    ProviderValidationResult,
    bounded_int,
    classify_permission_gap,
    is_not_configured_error,
    mask_identifier,
    provider_error_code,
    resource_entry,
    retry_with_backoff,
)

_AWS_ACCOUNT_RE = re.compile(r"^\d{12}$")
_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
_PUBLIC_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


class AwsInventoryAdapter:
    """Bounded read-only AWS adapter using explicit SDK sessions or test doubles."""

    def __init__(
        self,
        *,
        session_factory: Callable[..., Any] | None = None,
        secret_provider: SecretProvider | None = None,
        max_resources: int = MAX_PROVIDER_RESOURCES,
        max_pages: int = MAX_PROVIDER_PAGES,
        timeout_seconds: float = MAX_PROVIDER_TIMEOUT_SECONDS,
        max_attempts: int = 3,
        jitter_ratio: float = 0.15,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self._session_factory = session_factory
        self._secret_provider = secret_provider or EnvironmentSecretProvider()
        self.max_resources = bounded_int(max_resources, default=MAX_PROVIDER_RESOURCES, minimum=1, maximum=2000)
        self.max_pages = bounded_int(max_pages, default=MAX_PROVIDER_PAGES, minimum=1, maximum=100)
        self.timeout_seconds = max(1.0, min(float(timeout_seconds), 60.0))
        self.max_attempts = bounded_int(max_attempts, default=3, minimum=1, maximum=5)
        self.jitter_ratio = max(0.0, min(float(jitter_ratio), 1.0))
        self._sleeper = sleeper

    def _call(self, operation: Callable[[], Any]) -> Any:
        return retry_with_backoff(
            operation,
            max_attempts=self.max_attempts,
            jitter_ratio=self.jitter_ratio,
            sleeper=self._sleeper,
        )

    def _resolve_secret_material(self, credentials: Mapping[str, Any]) -> dict[str, Any]:
        resolved = dict(credentials)
        secret_ref = str(resolved.get("secret_ref", "") or "").strip()
        if secret_ref and "access_key_id" not in resolved:
            ref = SecretRef(name=secret_ref).validate()
            if self._secret_provider.has(ref):
                resolved["session_token"] = self._secret_provider.get(ref).reveal()
        return resolved

    def _build_client_config(self) -> Any:
        try:
            from botocore.config import Config  # type: ignore[import-untyped]
        except ImportError:
            return None
        return Config(
            connect_timeout=self.timeout_seconds,
            read_timeout=self.timeout_seconds,
            retries={"max_attempts": 1, "mode": "standard"},
        )

    def _client(self, session: Any, service: str, *, region_name: str = "") -> Any:
        config = self._build_client_config()
        kwargs: dict[str, Any] = {}
        if region_name:
            kwargs["region_name"] = region_name
        if config is not None:
            try:
                return session.client(service, config=config, **kwargs)
            except TypeError:
                return session.client(service, **kwargs)
        return session.client(service, **kwargs)

    @staticmethod
    def _has_ambient_aws_credentials() -> bool:
        return any(
            bool(os.environ.get(var, "").strip())
            for var in (
                "AWS_ACCESS_KEY_ID",
                "AWS_PROFILE",
                "AWS_WEB_IDENTITY_TOKEN_FILE",
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            )
        )

    def _session(self, credentials: Mapping[str, Any], *, allow_ambient: bool = False) -> Any:
        resolved = self._resolve_secret_material(credentials)
        if self._session_factory is not None:
            return self._session_factory(**self._session_kwargs(resolved))
        try:
            import boto3  # type: ignore[import-untyped]
        except ImportError as exc:
            raise CloudAdapterError("provider_sdk_unavailable") from exc
        kwargs = self._session_kwargs(resolved, allow_ambient=allow_ambient)
        return boto3.session.Session(**kwargs)

    @staticmethod
    def _session_kwargs(
        credentials: Mapping[str, Any],
        *,
        allow_ambient: bool = False,
    ) -> dict[str, str]:
        ref = str(credentials.get("ref", "")).strip()
        access_key = str(credentials.get("access_key_id", "")).strip()
        secret_key = str(credentials.get("secret_access_key", "")).strip()
        session_token = str(credentials.get("session_token", "")).strip()
        profile = str(credentials.get("profile", "")).strip()
        if access_key and secret_key:
            result = {
                "aws_access_key_id": access_key,
                "aws_secret_access_key": secret_key,
            }
            if session_token:
                result["aws_session_token"] = session_token
            return result
        if profile:
            return {"profile_name": profile}
        if ref == "workload_identity" or allow_ambient:
            return {}
        raise CloudAdapterError("credentials_missing")

    @staticmethod
    def _validate_account_id(value: str) -> str:
        account_id = str(value or "").strip()
        if not _AWS_ACCOUNT_RE.fullmatch(account_id):
            raise CloudAdapterError("configuration_invalid")
        return account_id

    def _regions(self, session: Any, configured_regions: list[str]) -> list[str]:
        if configured_regions:
            regions: list[str] = []
            for region in configured_regions[:16]:
                candidate = str(region or "").strip()
                if not _REGION_RE.fullmatch(candidate):
                    raise CloudAdapterError("configuration_invalid")
                regions.append(candidate)
            return regions
        ec2 = self._client(session, "ec2", region_name="us-east-1")
        response = self._call(lambda: ec2.describe_regions(AllRegions=False))
        discovered = [
            str(item.get("RegionName", "")).strip()
            for item in response.get("Regions", [])
            if _REGION_RE.fullmatch(str(item.get("RegionName", "")).strip())
        ]
        return discovered[:16] or ["us-east-1"]

    def _append(self, items: list[dict[str, Any]], entry: dict[str, Any]) -> None:
        if len(items) >= self.max_resources:
            raise CloudAdapterError("resource_limit_exceeded")
        items.append(entry)

    def inventory(self, account: Any, credentials: Mapping[str, Any]) -> list[dict[str, Any]]:
        expected_account = self._validate_account_id(getattr(account, "account_identifier", ""))
        configured_regions = list(getattr(account, "region_scope", []) or [])
        resources: list[dict[str, Any]] = []
        try:
            session = self._session(credentials)
            sts = self._client(session, "sts")
            identity = self._call(sts.get_caller_identity)
            actual_account = str(identity.get("Account", "")).strip()
            if actual_account != expected_account:
                raise CloudAdapterError("scope_mismatch")
            regions = self._regions(session, configured_regions)
            self._collect_s3(session, regions, resources)
            for region in regions:
                self._collect_ec2_instances(session, region, resources)
                self._collect_security_groups(session, region, resources)
                self._collect_rds(session, region, resources)
        except CloudAdapterError:
            raise
        except Exception as exc:
            raise CloudAdapterError(provider_error_code(exc)) from None
        return resources

    def validate(
        self,
        account: Any = None,
        credentials: Mapping[str, Any] | None = None,
    ) -> ProviderValidationResult:
        """Perform a strictly read-only STS + permission-gap check."""
        started = time.monotonic()
        checked_at = utcnow_iso()
        cred_map: Mapping[str, Any] = credentials or {}
        if (
            self._session_factory is None
            and not cred_map
            and not self._has_ambient_aws_credentials()
        ):
            return ProviderValidationResult(
                provider="aws",
                state="NOT_CONFIGURED",
                error_code="credentials_missing",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        expected_account = ""
        raw_expected = str(getattr(account, "account_identifier", "") or cred_map.get("account_id", "") or "").strip()
        if raw_expected:
            if not _AWS_ACCOUNT_RE.fullmatch(raw_expected):
                return ProviderValidationResult(
                    provider="aws",
                    state="ERROR",
                    error_code="configuration_invalid",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            expected_account = raw_expected

        try:
            session = self._session(cred_map, allow_ambient=True)
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            if is_not_configured_error(exc):
                return ProviderValidationResult(
                    provider="aws",
                    state="NOT_CONFIGURED",
                    error_code=provider_error_code(exc),
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            code = provider_error_code(exc)
            return ProviderValidationResult(
                provider="aws",
                state="UNAVAILABLE" if code in {"network_error", "timeout", "provider_unavailable"} else "ERROR",
                error_code=code,
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        try:
            sts = self._client(session, "sts")
            identity = self._call(sts.get_caller_identity)
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            if is_not_configured_error(exc):
                return ProviderValidationResult(
                    provider="aws",
                    state="NOT_CONFIGURED",
                    error_code="credentials_missing",
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )
            code = provider_error_code(exc)
            state = "UNAVAILABLE" if code in {"network_error", "timeout", "provider_unavailable", "throttled"} else "ERROR"
            missing = ("sts:GetCallerIdentity",) if code == "permission_denied" else ()
            return ProviderValidationResult(
                provider="aws",
                state=state,
                permissions_missing=missing,
                error_code=code,
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        caller_account = str(identity.get("Account", "")).strip()
        account_hash = mask_identifier(caller_account, prefix="aws")
        if expected_account and caller_account != expected_account:
            return ProviderValidationResult(
                provider="aws",
                state="ERROR",
                account_hash=account_hash,
                error_code="scope_mismatch",
                checked_at=checked_at,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        permissions_missing: list[str] = []
        configured_regions = list(getattr(account, "region_scope", []) or cred_map.get("regions", []) or [])
        default_region = (
            os.environ.get("AWS_REGION", "").strip()
            or os.environ.get("AWS_DEFAULT_REGION", "").strip()
            or "us-east-1"
        )
        regions_checked: list[str] = []
        try:
            regions_checked = self._regions(session, configured_regions)
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            gap = classify_permission_gap(exc, "ec2:DescribeRegions")
            if gap:
                permissions_missing.append(gap)
                regions_checked = [default_region] if _REGION_RE.fullmatch(default_region) else ["us-east-1"]
            else:
                code = provider_error_code(exc)
                return ProviderValidationResult(
                    provider="aws",
                    state="ERROR" if code == "configuration_invalid" else "DEGRADED",
                    account_hash=account_hash,
                    error_code=code,
                    checked_at=checked_at,
                    latency_ms=int((time.monotonic() - started) * 1000),
                )

        probe_region = regions_checked[0] if regions_checked else "us-east-1"
        ec2 = self._client(session, "ec2", region_name=probe_region)
        rds = self._client(session, "rds", region_name=probe_region)
        s3 = self._client(session, "s3")

        probes: tuple[tuple[str, Callable[[], Any]], ...] = (
            ("ec2:DescribeInstances", lambda: ec2.describe_instances(MaxResults=5)),
            ("ec2:DescribeSecurityGroups", lambda: ec2.describe_security_groups(MaxResults=5)),
            ("rds:DescribeDBInstances", lambda: rds.describe_db_instances(MaxRecords=20)),
            ("s3:ListAllMyBuckets", lambda: s3.get_paginator("list_buckets").paginate()),
        )
        for perm_name, probe_fn in probes:
            try:
                result = self._call(probe_fn)
                if perm_name == "s3:ListAllMyBuckets" and hasattr(result, "__iter__"):
                    for _page in result:
                        break
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                    raise
                gap = classify_permission_gap(exc, perm_name)
                if gap:
                    permissions_missing.append(gap)
                else:
                    code = provider_error_code(exc)
                    return ProviderValidationResult(
                        provider="aws",
                        state="DEGRADED",
                        account_hash=account_hash,
                        regions_checked=tuple(regions_checked),
                        permissions_missing=tuple(permissions_missing),
                        error_code=code,
                        checked_at=checked_at,
                        latency_ms=int((time.monotonic() - started) * 1000),
                    )

        return ProviderValidationResult(
            provider="aws",
            state="DEGRADED" if permissions_missing else "OK",
            account_hash=account_hash,
            regions_checked=tuple(regions_checked),
            permissions_missing=tuple(permissions_missing),
            checked_at=checked_at,
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    def validate_connection(
        self,
        account: Any = None,
        credentials: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return serialized read-only validation payload."""
        return self.validate(account=account, credentials=credentials).to_dict()

    def _collect_ec2_instances(self, session: Any, region: str, out: list[dict[str, Any]]) -> None:
        ec2 = self._client(session, "ec2", region_name=region)
        token = ""
        for _ in range(self.max_pages):
            kwargs: dict[str, Any] = {"MaxResults": min(100, self.max_resources)}
            if token:
                kwargs["NextToken"] = token
            page = self._call(lambda kw=kwargs: ec2.describe_instances(**kw))
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    instance_id = str(instance.get("InstanceId", "")).strip()
                    if not instance_id:
                        continue
                    tags = _aws_tags(instance.get("Tags", []))
                    public_ip = str(instance.get("PublicIpAddress", "")).strip()
                    self._append(out, resource_entry(
                        resource_type="compute_instance",
                        resource_id=instance_id,
                        name=tags.get("Name", instance_id),
                        region=region,
                        attributes={
                            "state": (instance.get("State") or {}).get("Name", ""),
                            "instance_type": instance.get("InstanceType", ""),
                            "public_ip": bool(public_ip),
                            "public_endpoint": bool(public_ip or instance.get("PublicDnsName")),
                            "metadata_http_tokens": (instance.get("MetadataOptions") or {}).get("HttpTokens", ""),
                        },
                        tags=tags,
                    ))
            token = str(page.get("NextToken", "") or "")
            if not token:
                return
        raise CloudAdapterError("page_limit_exceeded")

    def _collect_security_groups(self, session: Any, region: str, out: list[dict[str, Any]]) -> None:
        ec2 = self._client(session, "ec2", region_name=region)
        token = ""
        for _ in range(self.max_pages):
            kwargs: dict[str, Any] = {"MaxResults": min(100, self.max_resources)}
            if token:
                kwargs["NextToken"] = token
            page = self._call(lambda kw=kwargs: ec2.describe_security_groups(**kw))
            for group in page.get("SecurityGroups", []):
                group_id = str(group.get("GroupId", "")).strip()
                if not group_id:
                    continue
                open_ports = _open_ports(group.get("IpPermissions", []))
                tags = _aws_tags(group.get("Tags", []))
                self._append(out, resource_entry(
                    resource_type="security_group",
                    resource_id=group_id,
                    name=str(group.get("GroupName") or group_id),
                    region=region,
                    attributes={"open_ports": open_ports, "vpc_id": group.get("VpcId", "")},
                    tags=tags,
                ))
            token = str(page.get("NextToken", "") or "")
            if not token:
                return
        raise CloudAdapterError("page_limit_exceeded")

    def _collect_rds(self, session: Any, region: str, out: list[dict[str, Any]]) -> None:
        rds = self._client(session, "rds", region_name=region)
        marker = ""
        for _ in range(self.max_pages):
            kwargs: dict[str, Any] = {"MaxRecords": min(100, self.max_resources)}
            if marker:
                kwargs["Marker"] = marker
            page = self._call(lambda kw=kwargs: rds.describe_db_instances(**kw))
            for db in page.get("DBInstances", []):
                identifier = str(db.get("DBInstanceIdentifier", "")).strip()
                if not identifier:
                    continue
                self._append(out, resource_entry(
                    resource_type="database",
                    resource_id=identifier,
                    name=identifier,
                    region=region,
                    attributes={
                        "engine": db.get("Engine", ""),
                        "public_endpoint": bool(db.get("PubliclyAccessible")),
                        "storage_encrypted": bool(db.get("StorageEncrypted")),
                    },
                ))
            marker = str(page.get("Marker", "") or "")
            if not marker:
                return
        raise CloudAdapterError("page_limit_exceeded")

    def _collect_s3(self, session: Any, allowed_regions: list[str], out: list[dict[str, Any]]) -> None:
        s3 = self._client(session, "s3")
        paginator = s3.get_paginator("list_buckets")
        pages = self._call(lambda: paginator.paginate(PaginationConfig={"PageSize": min(100, self.max_resources)}))
        allowed = set(allowed_regions)
        for page_index, page in enumerate(pages):
            if page_index >= self.max_pages:
                raise CloudAdapterError("page_limit_exceeded")
            for bucket in page.get("Buckets", []):
                name = str(bucket.get("Name", "")).strip()
                if not name:
                    continue
                bucket_region = _bucket_region(s3, name)
                if allowed and bucket_region not in allowed:
                    continue
                public_acl = _bucket_public_acl(s3, name)
                public_policy = _bucket_public_policy(s3, name)
                block = _bucket_public_access_block(s3, name)
                encrypted = _bucket_encrypted(s3, name)
                self._append(out, resource_entry(
                    resource_type="storage_bucket",
                    resource_id=f"s3://{name}",
                    name=name,
                    region=bucket_region,
                    attributes={
                        "public": bool((public_acl or public_policy) and not block),
                        "public_acl": public_acl,
                        "public_policy": public_policy,
                        "public_access_blocked": block,
                        "encryption_enabled": encrypted,
                    },
                ))


def _aws_tags(raw: Any) -> dict[str, str]:
    tags: dict[str, str] = {}
    if not isinstance(raw, list):
        return tags
    for item in raw[:32]:
        if isinstance(item, Mapping):
            key = str(item.get("Key", "")).strip()
            if key:
                tags[key[:64]] = str(item.get("Value", "")).strip()[:128]
    return tags


def _open_ports(permissions: Any) -> list[dict[str, Any]]:
    exposed: list[dict[str, Any]] = []
    if not isinstance(permissions, list):
        return exposed
    for perm in permissions[:64]:
        if not isinstance(perm, Mapping):
            continue
        protocol = str(perm.get("IpProtocol", "")).lower()
        from_port = perm.get("FromPort")
        to_port = perm.get("ToPort")
        port: Any = "*" if protocol in {"-1", "all"} or from_port is None else from_port
        if isinstance(from_port, int) and isinstance(to_port, int) and from_port != to_port:
            port = f"{from_port}-{to_port}"
        cidrs = [
            str(entry.get("CidrIp", ""))
            for entry in perm.get("IpRanges", [])
            if isinstance(entry, Mapping)
        ] + [
            str(entry.get("CidrIpv6", ""))
            for entry in perm.get("Ipv6Ranges", [])
            if isinstance(entry, Mapping)
        ]
        for cidr in cidrs:
            if cidr in {"0.0.0.0/0", "::/0"}:
                exposed.append({"port": port, "cidr": cidr})
    return exposed[:32]


def _bucket_public_acl(s3: Any, bucket: str) -> bool:
    try:
        acl = s3.get_bucket_acl(Bucket=bucket)
    except Exception as exc:
        if provider_error_code(exc) == "permission_denied":
            return False
        raise
    for grant in acl.get("Grants", []):
        if not isinstance(grant, Mapping):
            continue
        grantee = grant.get("Grantee") or {}
        if isinstance(grantee, Mapping) and str(grantee.get("URI", "")) in _PUBLIC_URIS:
            return True
    return False


def _bucket_public_policy(s3: Any, bucket: str) -> bool:
    try:
        status = s3.get_bucket_policy_status(Bucket=bucket)
    except Exception:
        return False
    policy_status = status.get("PolicyStatus") or {}
    return bool(isinstance(policy_status, Mapping) and policy_status.get("IsPublic"))


def _bucket_public_access_block(s3: Any, bucket: str) -> bool:
    try:
        response = s3.get_public_access_block(Bucket=bucket)
    except Exception:
        return False
    cfg = response.get("PublicAccessBlockConfiguration") or {}
    if not isinstance(cfg, Mapping):
        return False
    return all(bool(cfg.get(flag)) for flag in (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    ))


def _bucket_encrypted(s3: Any, bucket: str) -> bool:
    try:
        response = s3.get_bucket_encryption(Bucket=bucket)
    except Exception:
        return False
    cfg = response.get("ServerSideEncryptionConfiguration") or {}
    return bool(isinstance(cfg, Mapping) and cfg.get("Rules"))


def _bucket_region(s3: Any, bucket: str) -> str:
    try:
        response = s3.get_bucket_location(Bucket=bucket)
    except Exception:
        return "us-east-1"
    constraint = response.get("LocationConstraint")
    if not constraint:
        return "us-east-1"
    if str(constraint) == "EU":
        return "eu-west-1"
    return str(constraint)[:32]


__all__ = ["AwsInventoryAdapter"]
