"""Local policy, native artifact integrity, and OpenSSH receipt authentication."""

from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import Future, wait
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath
from threading import Lock
from types import MappingProxyType
from typing import Any, TypeVar

from .envelope import (
    CHALLENGE_PROFILE, EXECUTION_PLAN_PROFILE, GH_ACTIONS_PROFILE, GH_ATTESTATION_PROFILE, QUANTIFIER_RANK,
    SARIF_PROFILE, SCHEMA_ID, SHIFT_PROFILE, TEST_RUN_V2_PROFILE, TOMBSTONE_PROFILE,
    EnvelopeCheckResult, validate_envelope,
)
from .jcs import JCSError, SHA256_PATTERN, jcs_bytes, load_strict_json, sha256_bytes, signing_payload
from .keelpin import PROFILES as KEELPIN_PROFILES, native_problem as _keelpin_native_problem, vote as _keelpin_vote
from .riskweir import PROFILE as RISKWEIR_PROFILE, native_problem as _riskweir_native_problem, vote as _riskweir_vote


SSHSIG_NAMESPACE = SCHEMA_ID
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
ALLOWED_SSH_KEY_TYPES = frozenset({
    "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
})
_PRINCIPAL = re.compile(r"[A-Za-z0-9_.@+-]+")
_SUPPORT_PROFILES = frozenset({
    "ci.test_run@1", TEST_RUN_V2_PROFILE, EXECUTION_PLAN_PROFILE, "ci.fix_check@1", "ci.obligation@1",
    "drift.gate@1", "countergreen.replay@1", "countergreen.replay@2", CHALLENGE_PROFILE, TOMBSTONE_PROFILE,
    SHIFT_PROFILE, SARIF_PROFILE, GH_ACTIONS_PROFILE, GH_ATTESTATION_PROFILE, RISKWEIR_PROFILE,
}) | KEELPIN_PROFILES
_NATIVE_PROJECTIONS = {
    **dict.fromkeys(KEELPIN_PROFILES, (_keelpin_native_problem, _keelpin_vote)),
    RISKWEIR_PROFILE: (_riskweir_native_problem, _riskweir_vote),
}


class TrustPolicyError(ValueError):
    pass


_ArtifactKey = tuple[str, tuple[str, ...]]
_ArtifactDigest = tuple[str | None, str | None]
_SignatureResult = tuple[bool, str, str | None]
_CacheKey = TypeVar("_CacheKey")
_CacheValue = TypeVar("_CacheValue")


class VerificationCache:
    """Share verification within one evaluation with stable artifact and verifier files."""

    def __init__(self) -> None:
        self.artifact_digests: dict[_ArtifactKey, _ArtifactDigest] = {}
        self.sshsig_results: dict[tuple, _SignatureResult] = {}
        self._pending_artifacts: dict[_ArtifactKey, Future[_ArtifactDigest]] = {}
        self._pending_signatures: dict[tuple, Future[_SignatureResult]] = {}
        self.artifact_hash_count = 0
        self.sshsig_call_count = 0
        self._lock = Lock()
        self._closed = False
        self._directory: tempfile.TemporaryDirectory[str] | None = None
        self._signers: dict[tuple[str, str], Path] = {}
        self._signature_seq = 0

    def _check_open(self) -> None:
        if self._closed:
            raise RuntimeError("verification cache is closed")

    def _memoize(self, key: _CacheKey, results: dict[_CacheKey, _CacheValue],
                 pending: dict[_CacheKey, Future[_CacheValue]], compute: Callable[[], _CacheValue]) -> _CacheValue:
        with self._lock:
            self._check_open()
            if key in results:
                return results[key]
            future = pending.get(key)
            leader = future is None
            if future is None:
                pending[key] = future = Future()
        if not leader:
            return future.result()
        try:
            result = compute()
            with self._lock:
                results[key] = result
            future.set_result(result)
            return result
        except BaseException as exc:
            future.set_exception(exc)
            raise
        finally:
            with self._lock:
                del pending[key]

    def _signature_paths(self, principal: str, key_line: str) -> tuple[Path, Path]:
        signer_key = (principal, key_line)
        with self._lock:
            if self._directory is None:
                self._directory = tempfile.TemporaryDirectory()
            directory = Path(self._directory.name)
            if signer_key not in self._signers:
                self._signers[signer_key] = _write_signer(directory, principal, key_line)
            self._signature_seq += 1
            return directory / f"sig-{self._signature_seq}.sig", self._signers[signer_key]

    def close(self) -> None:
        with self._lock:
            self._closed = True
            pending = (*self._pending_artifacts.values(), *self._pending_signatures.values())
        # A verifier may still be using the shared allowed signers file.
        wait(pending)
        with self._lock:
            self.artifact_digests.clear()
            self.sshsig_results.clear()
            self._signers.clear()
            directory, self._directory = self._directory, None
        if directory is not None:
            directory.cleanup()

    def __enter__(self) -> VerificationCache:
        with self._lock:
            self._check_open()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


@dataclass(frozen=True)
class _Key:
    key_id: str
    algorithm: str
    line: str
    fingerprint: bytes
    revoked: bool


@dataclass(frozen=True)
class IssuerTrust:
    principals: tuple[str, ...]
    public_keys: tuple[_Key, ...]
    allowed_profiles: frozenset[str]
    allowed_subjects: frozenset[str] | None
    allowed_domains: frozenset[str] | None
    allowed_change_events: frozenset[str]
    runner_attested_profiles: frozenset[str]
    allowed_origins: frozenset[str] | None = None


@dataclass(frozen=True)
class TrustPolicy:
    trust_root_id: str
    allowed_algorithms: frozenset[str]
    issuers: Mapping[str, IssuerTrust]
    trusted_origins: frozenset[str]
    revoked_key_ids: frozenset[str]
    pinned_policy_digest: str | None

    def check_policy(self, policy_bytes: bytes) -> None:
        """Require a matching consumer-policy pin before evaluating its bytes."""
        _check_pin(self.pinned_policy_digest, policy_bytes)


@dataclass(frozen=True)
class TrustConfig:
    """External owner-controlled policy and trust configuration (mechanism/policy split)."""

    trust_root_id: str
    policy: Mapping[str, Any]
    policy_bytes: bytes
    trust: TrustPolicy
    trust_bytes: bytes
    config_digest: str
    scope_defaults: Mapping[str, str]


def _read_external_regular_file(path: Path, candidate_roots: Iterable[Path]) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        st = path.lstat()
    except OSError as exc:
        raise TrustPolicyError(f"cannot load trust config {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise TrustPolicyError(f"trust config must not be a symbolic link: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise TrustPolicyError(f"trust config must be a regular file: {path}")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise TrustPolicyError(f"cannot resolve trust config {path}: {exc}") from exc
    for root in candidate_roots:
        try:
            boundary = Path(root).resolve()
        except OSError:
            continue
        if resolved.is_relative_to(boundary):
            raise TrustPolicyError(
                f"trust config must be external to the candidate repository and dossier: {path}"
            )
    try:
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise TrustPolicyError(f"trust config must be a regular file: {path}")
            if info.st_size > MAX_ARTIFACT_BYTES:
                raise TrustPolicyError("trust config exceeds maximum size")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                raw = stream.read(MAX_ARTIFACT_BYTES + 1)
            if len(raw) > MAX_ARTIFACT_BYTES:
                raise TrustPolicyError("trust config exceeds maximum size")
            return raw
        finally:
            os.close(fd)
    except OSError as exc:
        raise TrustPolicyError(f"cannot read trust config {path}: {exc}") from exc


def load_trust_config(
    path: str | Path, *, candidate_roots: Iterable[Path] = (),
    policy_validator: Callable[[bytes], dict[str, Any]] | None = None,
) -> TrustConfig:
    """Load and validate an external trust-config file; fail closed if missing or invalid."""
    raw = _read_external_regular_file(Path(path), candidate_roots)
    try:
        parsed = load_strict_json(raw)
    except JCSError as exc:
        raise TrustPolicyError(f"invalid trust config JSON: {exc}") from exc
    cfg = _object(parsed, {"schema", "trust_root_id", "policy", "trust"}, {"scope_defaults"}, "trust config")
    if cfg["schema"] != "assertide.trust_config/1" or not _text(cfg["trust_root_id"]):
        raise TrustPolicyError("trust config requires schema 'assertide.trust_config/1' and non-empty trust_root_id")
    if not isinstance(cfg["policy"], dict):
        raise TrustPolicyError("trust config policy must be a JSON object")
    try:
        policy_bytes = jcs_bytes(cfg["policy"])
    except JCSError as exc:
        raise TrustPolicyError(f"invalid trust config policy: {exc}") from exc
    if policy_validator is None:
        from .graph import _validate_policy

        policy_validator = _validate_policy
    try:
        policy_obj = policy_validator(policy_bytes)
    except ValueError as exc:
        raise TrustPolicyError(f"invalid trust config policy: {exc}") from exc

    trust_section = _object(
        cfg["trust"], {"allowed_algorithms", "trusted_origins", "issuers"},
        {"revoked_key_ids", "pinned_policy_digest"}, "trust config trust",
    )
    computed_pin = sha256_bytes(policy_bytes)
    if "pinned_policy_digest" in trust_section:
        _check_pin(_digest(trust_section["pinned_policy_digest"]), policy_bytes)
    trust_obj: dict[str, Any] = {
        "schema": "assertide.trust/1",
        "trust_root_id": cfg["trust_root_id"],
        "allowed_algorithms": trust_section["allowed_algorithms"],
        "trusted_origins": trust_section["trusted_origins"],
        "issuers": trust_section["issuers"],
        "pinned_policy_digest": computed_pin,
    }
    if "revoked_key_ids" in trust_section:
        trust_obj["revoked_key_ids"] = trust_section["revoked_key_ids"]
    trust_bytes = jcs_bytes(trust_obj)
    trust_policy = load_trust_policy(trust_bytes, policy_bytes=policy_bytes)
    if not trust_policy.trusted_origins or not trust_policy.issuers:
        raise TrustPolicyError("trust config requires at least one trusted origin and one issuer")
    for name, issuer in trust_policy.issuers.items():
        has_key = any(key.algorithm in trust_policy.allowed_algorithms for key in issuer.public_keys)
        if not has_key and not issuer.runner_attested_profiles:
            raise TrustPolicyError(f"trust config issuer {name!r} has no allowed public key or runner-attested profile")

    scope_defaults: dict[str, str] = {}
    if "scope_defaults" in cfg:
        raw_scope = _object(cfg["scope_defaults"], set(), {"domain", "environment", "quantifier"},
                            "trust config scope_defaults")
        for key, value in raw_scope.items():
            if not _text(value):
                raise TrustPolicyError(f"trust config scope_defaults.{key} must be a non-empty string")
            if key == "quantifier" and value not in QUANTIFIER_RANK:
                raise TrustPolicyError("trust config scope_defaults.quantifier must be a known quantifier")
            scope_defaults[key] = value

    return TrustConfig(
        trust_root_id=cfg["trust_root_id"],
        policy=MappingProxyType(policy_obj),
        policy_bytes=policy_bytes,
        trust=trust_policy,
        trust_bytes=trust_bytes,
        config_digest=sha256_bytes(raw),
        scope_defaults=MappingProxyType(scope_defaults),
    )


def _read_policy(path_or_bytes: str | Path | bytes) -> Any:
    try:
        raw = path_or_bytes if isinstance(path_or_bytes, bytes) else Path(path_or_bytes).read_bytes()
        return load_strict_json(raw)
    except (OSError, JCSError, TypeError, ValueError) as exc:
        raise TrustPolicyError(f"cannot load trust policy: {exc}") from exc


def _object(value: Any, required: set[str], optional: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not required <= value.keys() <= required | optional:
        raise TrustPolicyError(f"{name}: missing required fields or unexpected fields")
    return value


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _strings(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(_text(item) for item in value) or len(set(value)) != len(value):
        raise TrustPolicyError(f"{name} must be a list of distinct non-empty strings")
    return tuple(value)


def _digest(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(SHA256_PATTERN, value):
        raise TrustPolicyError("pinned_policy_digest must be a SHA-256 digest")
    return value


def _check_pin(pin: str | None, policy_bytes: bytes) -> None:
    if pin is None:
        raise TrustPolicyError("pinned_policy_digest is required to evaluate policy bytes")
    if not isinstance(policy_bytes, bytes) or sha256_bytes(policy_bytes) != pin:
        raise TrustPolicyError("policy_digest_mismatch")


def _principal(value: Any) -> bool:
    return isinstance(value, str) and _PRINCIPAL.fullmatch(value) is not None


def _ssh_fingerprint(blob: bytes) -> bytes:
    return b"SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=")


def _key(value: Any) -> _Key:
    cfg = _object(value, {"key_id", "algorithm", "key"}, {"revoked"}, "public key")
    key_id, algorithm, line, revoked = cfg["key_id"], cfg["algorithm"], cfg["key"], cfg.get("revoked", False)
    if (not _text(key_id) or not isinstance(algorithm, str) or algorithm not in ALLOWED_SSH_KEY_TYPES
            or not isinstance(line, str) or not line.startswith(algorithm + " ")
            or not line.isprintable() or type(revoked) is not bool):
        raise TrustPolicyError("invalid SSH public key fields")
    tokens = line.split()
    try:
        blob = base64.b64decode(tokens[1], validate=True)
    except (IndexError, ValueError, binascii.Error) as exc:
        raise TrustPolicyError("invalid SSH public key encoding") from exc
    # SSH's first length-prefixed field is the wire key type. The verifier,
    # not this parser, interprets the key and checks the signature.
    kind = algorithm.encode("ascii")
    if not blob.startswith(len(kind).to_bytes(4, "big") + kind) or len(blob) <= 4 + len(kind):
        raise TrustPolicyError("SSH public key blob does not match its algorithm")
    encoded = base64.b64encode(blob).decode("ascii")
    return _Key(key_id, algorithm, f"{algorithm} {encoded}", _ssh_fingerprint(blob), revoked)


def _issuer(value: Any, name: str) -> IssuerTrust:
    cfg = _object(value, {"principals", "public_keys", "allowed_profiles"},
                  {"allowed_subjects", "allowed_domains", "allowed_change_events", "runner_attested_profiles",
                   "allowed_origins"},
                  f"issuer {name!r}")
    principals = _strings(cfg["principals"], "principals")
    if not all(_principal(principal) for principal in principals):
        raise TrustPolicyError("principals must be literal OpenSSH principals, not patterns")
    if not isinstance(cfg["public_keys"], list):
        raise TrustPolicyError("public_keys must be a list")
    keys = tuple(_key(key) for key in cfg["public_keys"])
    if len({key.key_id for key in keys}) != len(keys):
        raise TrustPolicyError("duplicate key ID within an issuer")
    profiles = frozenset(_strings(cfg["allowed_profiles"], "allowed_profiles"))
    runner = frozenset(_strings(cfg.get("runner_attested_profiles", []), "runner_attested_profiles"))
    events = frozenset(_strings(cfg.get("allowed_change_events", []), "allowed_change_events"))
    if not runner <= profiles or not events <= {"challenge", "revoke", "supersede"}:
        raise TrustPolicyError("invalid runner profile or change-event authorization")

    def scope(field: str) -> frozenset[str] | None:
        return None if cfg.get(field) is None else frozenset(_strings(cfg[field], field))

    origins = frozenset(_strings(cfg["allowed_origins"], "allowed_origins")) if "allowed_origins" in cfg else None
    return IssuerTrust(principals, keys, profiles, scope("allowed_subjects"), scope("allowed_domains"),
                       events, runner, allowed_origins=origins)


def load_trust_policy(path_or_bytes: str | Path | bytes, *, policy_bytes: bytes | None = None) -> TrustPolicy:
    """Load an external trust policy; absence of runner/event grants denies those paths."""
    cfg = _object(_read_policy(path_or_bytes), {"trust_root_id", "allowed_algorithms", "issuers", "trusted_origins"},
                  {"schema", "revoked_key_ids", "pinned_policy_digest"}, "trust policy")
    if ("schema" in cfg and cfg["schema"] != "assertide.trust/1") or not _text(cfg["trust_root_id"]):
        raise TrustPolicyError("invalid trust policy schema or trust_root_id")
    algorithms = frozenset(_strings(cfg["allowed_algorithms"], "allowed_algorithms"))
    if not algorithms <= ALLOWED_SSH_KEY_TYPES:
        raise TrustPolicyError("allowed_algorithms includes unsupported SSH key types")
    origins = frozenset(_strings(cfg["trusted_origins"], "trusted_origins"))
    revoked_ids = frozenset(_strings(cfg.get("revoked_key_ids", []), "revoked_key_ids"))
    pin = _digest(cfg["pinned_policy_digest"]) if "pinned_policy_digest" in cfg else None
    if policy_bytes is not None:
        _check_pin(pin, policy_bytes)
    if not isinstance(cfg["issuers"], dict) or not all(_text(name) for name in cfg["issuers"]):
        raise TrustPolicyError("issuers must map non-empty issuer IDs to issuer policies")
    issuers = {name: _issuer(value, name) for name, value in cfg["issuers"].items()}
    # Revocation follows the same key material even if another issuer lists it
    # under an alias, or lists the same key with a different comment.
    material = {}
    revoked_material = set()
    for issuer in issuers.values():
        for key in issuer.public_keys:
            if material.setdefault(key.key_id, key.fingerprint) != key.fingerprint:
                raise TrustPolicyError("one key ID identifies different SSH keys")
            if key.revoked or key.key_id in revoked_ids:
                revoked_material.add(key.fingerprint)
    for name, issuer in issuers.items():
        issuers[name] = replace(issuer, public_keys=tuple(
            replace(key, revoked=True) if key.fingerprint in revoked_material else key
            for key in issuer.public_keys
        ))
    return TrustPolicy(cfg["trust_root_id"], algorithms, MappingProxyType(issuers), origins, revoked_ids, pin)


def check_slice0_manifest(path_or_bytes: str | Path | bytes, policy_bytes: bytes) -> None:
    """Check a legacy manifest and policy pin without granting Slice 1 authentication."""
    cfg = _object(_read_policy(path_or_bytes),
                  {"pinned_policy_digest", "trusted_origins", "trusted_issuers", "authorized_change_actors"},
                  set(), "Slice 0 manifest")
    _check_pin(_digest(cfg["pinned_policy_digest"]), policy_bytes)
    _strings(cfg["trusted_origins"], "trusted_origins")
    for field in ("trusted_issuers", "authorized_change_actors"):
        mapping = cfg[field]
        if not isinstance(mapping, dict) or not all(_text(key) for key in mapping):
            raise TrustPolicyError(f"{field} must map IDs to lists of issuer IDs")
        for values in mapping.values():
            _strings(values, field)


def find_ssh_keygen() -> str | None:
    return shutil.which("ssh-keygen")


@dataclass(frozen=True)
class SSHSigHeader:
    version: int
    pubkey_algorithm: str
    pubkey_fingerprint: bytes
    namespace: str
    hash_algorithm: str


def parse_sshsig_header(sig_bytes: bytes) -> SSHSigHeader:
    """Read SSHSIG metadata for filtering only; it is not authenticated."""
    if not isinstance(sig_bytes, bytes):
        raise ValueError("invalid_sshsig_armor")
    lines = sig_bytes.replace(b"\r\n", b"\n").removesuffix(b"\n").split(b"\n")
    if (len(lines) < 3 or lines[0] != b"-----BEGIN SSH SIGNATURE-----"
            or lines[-1] != b"-----END SSH SIGNATURE-----" or not all(lines[1:-1])):
        raise ValueError("invalid_sshsig_armor")
    encoded = b"".join(lines[1:-1])
    try:
        wire = base64.b64decode(encoded, validate=True)
    except binascii.Error as exc:
        raise ValueError("invalid_sshsig_armor") from exc
    if base64.b64encode(wire) != encoded:
        raise ValueError("invalid_sshsig_armor")

    def read_string(data: bytes, offset: int) -> tuple[bytes, int]:
        start = offset + 4
        if start > len(data):
            raise ValueError("truncated_sshsig_wire")
        end = start + int.from_bytes(data[offset:start], "big")
        if end > len(data):
            raise ValueError("truncated_sshsig_wire")
        return data[start:end], end

    if not wire.startswith(b"SSHSIG"):
        raise ValueError("invalid_sshsig_magic")
    if len(wire) < 10:
        raise ValueError("truncated_sshsig_wire")
    version = int.from_bytes(wire[6:10], "big")
    if version != 1:
        raise ValueError("unsupported_sshsig_version")
    publickey, offset = read_string(wire, 10)
    try:
        kind, end = read_string(publickey, 0)
    except ValueError as exc:
        raise ValueError("invalid_sshsig_pubkey") from exc
    if not kind or end == len(publickey) or any(not 0x21 <= ch <= 0x7e for ch in kind):
        raise ValueError("invalid_sshsig_pubkey")
    namespace, offset = read_string(wire, offset)
    _, offset = read_string(wire, offset)  # Reserved for future use.
    hash_algorithm, offset = read_string(wire, offset)
    signature, offset = read_string(wire, offset)
    if offset != len(wire):
        raise ValueError("trailing_sshsig_bytes")
    if not signature:
        raise ValueError("truncated_sshsig_wire")
    try:
        namespace_text = namespace.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid_sshsig_namespace") from exc
    if not namespace_text:
        raise ValueError("invalid_sshsig_namespace")
    try:
        hash_text = hash_algorithm.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid_sshsig_hash_algorithm") from exc
    return SSHSigHeader(version, kind.decode("ascii"), _ssh_fingerprint(publickey), namespace_text, hash_text)


def _verify_sshsig(
    receipt_id: str, sig_bytes: bytes, *, principal: str, keys: tuple[_Key, ...],
    allowed_algorithms: set[str] | frozenset[str], revoked_key_ids: set[str] | frozenset[str],
    ssh_keygen_path: str | None, cache: VerificationCache | None = None,
) -> tuple[bool, str, str | None]:
    if not ssh_keygen_path or not shutil.which(ssh_keygen_path):
        return False, "verifier_unavailable", None
    if isinstance(sig_bytes, bytes) and len(sig_bytes) > MAX_SIGNATURE_BYTES:
        return False, "signature_too_large", None
    if not _principal(principal):
        return False, "wrong_principal", None
    try:
        payload = signing_payload(receipt_id)
    except JCSError:
        return False, "receipt_digest_mismatch", None
    if not isinstance(sig_bytes, bytes):
        return False, "signature_verification_failed", None
    algorithms, revoked_ids = frozenset(allowed_algorithms), frozenset(revoked_key_ids)

    def verify() -> _SignatureResult:
        try:
            header = parse_sshsig_header(sig_bytes)
        except ValueError:
            return False, "signature_verification_failed", None
        if header.namespace != SSHSIG_NAMESPACE or header.hash_algorithm not in {"sha256", "sha512"}:
            return False, "signature_verification_failed", None
        eligible = [key for key in keys if key.algorithm in algorithms]
        if not eligible:
            return False, "no_allowed_key", None
        if header.pubkey_algorithm not in algorithms:
            return False, "signature_verification_failed", None
        candidate = next((key for key in eligible if key.fingerprint == header.pubkey_fingerprint), None)
        if candidate is None:
            return False, "signature_verification_failed", None
        # Revocation follows the key material across aliases. The header alone
        # never proves the claimed key signed the receipt, even for revoked keys.
        revoked = any(key.fingerprint == candidate.fingerprint and (key.revoked or key.key_id in revoked_ids)
                      for key in keys)
        return _run_sshsig(payload, sig_bytes, principal, candidate, revoked, ssh_keygen_path, cache=cache)

    if cache is None:
        return verify()
    signature_key = (receipt_id, sha256_bytes(sig_bytes), principal,
                     tuple((key.key_id, key.fingerprint, key.revoked) for key in keys),
                     algorithms, revoked_ids, ssh_keygen_path)
    return cache._memoize(signature_key, cache.sshsig_results, cache._pending_signatures, verify)


def _write_signer(directory: Path, principal: str, key_line: str) -> Path:
    contents = f'{principal} namespaces="{SSHSIG_NAMESPACE}" {key_line}\n'.encode("ascii")
    signers = directory / f"signers-{hashlib.sha256(contents).hexdigest()}.txt"
    signers.write_bytes(contents)
    return signers


def _run_sshsig(
    payload: bytes, sig_bytes: bytes, principal: str, key: _Key, revoked: bool,
    ssh_keygen_path: str, *, cache: VerificationCache | None = None,
) -> _SignatureResult:
    invoked = False
    try:
        workspace = tempfile.TemporaryDirectory() if cache is None else nullcontext()
        with workspace as directory:
            if cache is None:
                signature = Path(directory) / "receipt.sig"
                signers = _write_signer(signature.parent, principal, key.line)
            else:
                signature, signers = cache._signature_paths(principal, key.line)
            try:
                signature.write_bytes(sig_bytes)
                invoked = True
                result = subprocess.run(
                    [ssh_keygen_path, "-Y", "verify", "-f", str(signers), "-I", principal,
                     "-n", SSHSIG_NAMESPACE, "-s", str(signature)],
                    input=payload, timeout=10, capture_output=True, check=False,
                )
            finally:
                if cache is not None:
                    signature.unlink(missing_ok=True)
    except subprocess.TimeoutExpired:
        return False, "verifier_timeout", None
    except OSError:
        return False, "verifier_unavailable", None
    finally:
        if cache is not None and invoked:
            with cache._lock:
                cache.sshsig_call_count += 1
    if result.returncode == 0 and (tokens := result.stdout.split()) and tokens[-1] == key.fingerprint:
        if revoked:
            return False, "revoked_key", key.key_id
        return True, "signature_verified", key.key_id
    return False, "signature_verification_failed", None


def verify_sshsig(
    receipt_id: str, sig_bytes: bytes, *, principal: str, allowed_keys: list[dict],
    allowed_algorithms: set[str], revoked_key_ids: set[str], ssh_keygen_path: str | None = None,
) -> tuple[bool, str, str | None]:
    if not ssh_keygen_path:
        return False, "verifier_unavailable", None
    keys = []
    for entry in allowed_keys:
        try:
            keys.append(_key(entry))
        except TrustPolicyError:
            continue
    return _verify_sshsig(receipt_id, sig_bytes, principal=principal, keys=tuple(keys),
                          allowed_algorithms=allowed_algorithms, revoked_key_ids=revoked_key_ids,
                          ssh_keygen_path=ssh_keygen_path)


def _artifact_parts(name: Any) -> tuple[str, ...]:
    if (not isinstance(name, str) or not name or "\x00" in name
            or PureWindowsPath(name).anchor or Path(name).is_absolute()):
        raise ValueError("expected a relative artifact path")
    parts = Path(name).parts
    if ".." in parts:
        raise ValueError("artifact path cannot traverse a parent")
    # Slice 0 carriers may include the store's conventional prefix.
    if parts and parts[0] == "artifacts":
        parts = parts[1:]
    if not parts:
        raise ValueError("artifact path must name a file")
    return parts


def _resolve_trusted_root(path: Path) -> Path:
    root = Path(path).absolute()
    if ".." in root.parts:
        raise ValueError("root directory cannot traverse a parent")
    # Allow OS aliases in trusted ancestors, but leave the directory itself
    # (and all untrusted paths below it) for the no-follow descriptor walk.
    try:
        return root.parent.resolve(strict=True) / root.name
    except RuntimeError as exc:
        raise ValueError("root directory has a symlink loop") from exc


def _open_directory(parts: tuple[str, ...], *, root_fd: int | None = None) -> int:
    """Walk relative to pinned directories; never follow a replaced path component."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(parts[0], flags) if root_fd is None else os.dup(root_fd)
    try:
        for part in (parts[1:] if root_fd is None else parts):
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _verify_artifact(root_fd: int, parts: tuple[str, ...],
                     cache: VerificationCache | None,
                     contents: bytearray | None = None) -> tuple[str | None, str | None]:
    parent = _open_directory(parts[:-1], root_fd=root_fd)
    try:
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None, "artifact_path_invalid"
            if st.st_size > MAX_ARTIFACT_BYTES:
                return None, "artifact_too_large"
            with os.fdopen(fd, "rb", buffering=0, closefd=False) as stream:
                if cache is not None:
                    with cache._lock:
                        cache.artifact_hash_count += 1
                digest = hashlib.sha256()
                remaining = MAX_ARTIFACT_BYTES
                while remaining and (chunk := stream.read(min(remaining, 256 * 1024))):
                    digest.update(chunk)
                    if contents is not None:
                        contents.extend(chunk)
                    remaining -= len(chunk)
                if remaining == 0 and stream.read(1):
                    return None, "artifact_too_large"
                return "sha256:" + digest.hexdigest(), None
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _artifact_error(exc: OSError | ValueError | KeyError | TypeError) -> str:
    if isinstance(exc, FileNotFoundError):
        return "artifact_missing"
    if not isinstance(exc, OSError) or exc.errno in {errno.ELOOP, errno.ENOTDIR}:
        return "artifact_path_invalid"
    return "artifact_unreadable"


def verify_artifacts(native: list[dict], artifact_paths: dict[str, str] | None,
                     artifacts_dir: Path | None, cache: VerificationCache | None = None, *,
                     _contents: dict[str, bytes] | None = None) -> tuple[bool, list[str]]:
    try:
        expected = {item["role"]: item["digest"] for item in native}
        paths = {} if artifact_paths is None else artifact_paths
        if len(expected) != len(native) or not isinstance(paths, dict) or paths.keys() != expected.keys():
            return False, ["artifact_binding_mismatch"]
        if not expected:
            return True, []
        if artifacts_dir is None:
            return False, ["artifact_root_missing"]
        if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd):
            return False, ["artifact_verifier_unavailable"]
        parts = {role: _artifact_parts(paths[role]) for role in expected}
        root = _resolve_trusted_root(artifacts_dir)
        root_fd = None
        root_key = str(root)

        def artifact_digest(path: tuple[str, ...], contents: bytearray | None = None) -> tuple[str | None, str | None]:
            nonlocal root_fd
            try:
                if root_fd is None:
                    root_fd = _open_directory(root.parts)
                if contents is None:
                    return _verify_artifact(root_fd, path, cache)
                return _verify_artifact(root_fd, path, cache, contents)
            except (OSError, ValueError) as exc:
                if cache is None:
                    raise
                return None, _artifact_error(exc)

        try:
            reasons = []
            for role, digest in expected.items():
                path = parts[role]
                contents = bytearray() if _contents is not None else None
                if cache is None or contents is not None:
                    actual, reason = artifact_digest(path, contents)
                else:
                    actual, reason = cache._memoize(
                        (root_key, path), cache.artifact_digests, cache._pending_artifacts,
                        lambda: artifact_digest(path),
                    )
                if reason is not None:
                    reasons.append(reason)
                elif actual != digest:
                    reasons.append("artifact_digest_mismatch")
                elif contents is not None:
                    _contents[role] = bytes(contents)
            return not reasons, list(dict.fromkeys(reasons))
        finally:
            if root_fd is not None:
                os.close(root_fd)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return False, [_artifact_error(exc)]


@dataclass(frozen=True)
class ReceiptVerification:
    receipt_id: str | None
    classification: str
    envelope: EnvelopeCheckResult
    auth_mode: str
    matched_key_id: str | None
    reasons: tuple[str, ...]
    admissible_positive: bool


def verify_receipt(
    body: Any, trust: TrustPolicy, *, declared_id: str | None = None, signature: bytes | None = None,
    principal: str | None = None, artifact_paths: dict[str, str] | None = None,
    artifacts_dir: Path | None = None, runner_attested: bool = False, ssh_keygen_path: str | None = None,
    cache: VerificationCache | None = None,
) -> ReceiptVerification:
    """Check ingress, not claim adequacy. runner_attested must come from a trusted caller."""
    envelope = validate_envelope(body, declared_id=declared_id)
    receipt_id = envelope.receipt_id
    projection = _NATIVE_PROJECTIONS.get(body["profile"]) if envelope.valid_envelope else None

    def result(classification: str, auth_mode: str, *reasons: str, key_id: str | None = None) -> ReceiptVerification:
        positive = classification == "admissible" and (
            projection is None or projection[1](body)[1] == "supports")
        return ReceiptVerification(receipt_id, classification, envelope, auth_mode, key_id, reasons,
                                   positive)

    if not envelope.valid_envelope or receipt_id is None:
        return result("quarantined", "rejected", *envelope.error_codes)
    profile = body["profile"]
    if (projection is not None and artifact_paths in (None, {}) and signature is None
            and (not runner_attested or profile == RISKWEIR_PROFILE)):
        return result("advisory", "unsigned", "unsigned_advisory", "native_artifacts_unbound")
    contents = {} if projection is not None else None
    if contents is None:
        intact, reasons = verify_artifacts(body["native"], artifact_paths, artifacts_dir, cache=cache)
    else:
        intact, reasons = verify_artifacts(body["native"], artifact_paths, artifacts_dir, cache=cache, _contents=contents)
    if not intact:
        return result("quarantined", "rejected", *reasons)
    if projection is not None and (problem := projection[0](body, contents)):
        return result("quarantined", "rejected", problem)
    if envelope.advisory_only:
        return result("advisory", "unsigned", "unknown_profile")
    if not isinstance(trust, TrustPolicy):
        return result("quarantined", "rejected", "invalid_trust_policy")
    profile, subject = body["profile"], body["subject"]
    issuer = trust.issuers.get(body["issuer"])
    if issuer is None:
        if signature is None:
            return result("advisory", "unsigned", "untrusted_issuer")
        return result("quarantined", "rejected", "untrusted_issuer")
    if profile not in issuer.allowed_profiles:
        return result("quarantined", "rejected", "profile_not_authorized")
    if ((issuer.allowed_subjects is not None and subject["id"] not in issuer.allowed_subjects)
            or (issuer.allowed_domains is not None and subject["scope"]["domain"] not in issuer.allowed_domains)):
        return result("quarantined", "rejected", "issuer_scope_unauthorized")
    if profile == "evidence.change@1" and body["result"]["event"] not in issuer.allowed_change_events:
        return result("quarantined", "rejected", "unauthorized_change_actor")
    if profile in _SUPPORT_PROFILES:
        origins = set(body["origins"])
        if not origins or not origins <= trust.trusted_origins:
            return result("quarantined", "rejected", "untrusted_origin")
        if issuer.allowed_origins is not None and not origins <= issuer.allowed_origins:
            return result("quarantined", "rejected", "issuer_origin_unauthorized")
    if signature is not None:
        if profile == RISKWEIR_PROFILE and body["result"].get("advisory") is True:
            return result("advisory", "unsigned", "producer_advisory_only")
        if principal is None and len(issuer.principals) == 1:
            principal = issuer.principals[0]
        if principal is None or principal not in issuer.principals:
            return result("quarantined", "rejected", "wrong_principal")
        ok, code, key = _verify_sshsig(
            receipt_id, signature, principal=principal, keys=issuer.public_keys,
            allowed_algorithms=trust.allowed_algorithms, revoked_key_ids=trust.revoked_key_ids,
            ssh_keygen_path=ssh_keygen_path, cache=cache,
        )
        return result("admissible", "sshsig", code, key_id=key) if ok else result(
            "quarantined", "rejected", code, key_id=key)
    if runner_attested is True and profile != RISKWEIR_PROFILE and profile in issuer.runner_attested_profiles:
        return result("admissible", "protected_runner")
    if profile == RISKWEIR_PROFILE and body["result"].get("advisory") is True:
        return result("advisory", "unsigned", "unsigned_advisory", "producer_advisory_only")
    return result("advisory", "unsigned", "unsigned_advisory")


verify_receipt_authenticity = verify_receipt
