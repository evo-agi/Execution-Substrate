package scripts_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func runHealthcheckTLSOperatorRulesModuleSetupCode() string {
	return fmt.Sprintf(`
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("operator_rules_p0v", %q)
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)
`, p0vLocalRuntimePath())
}

func runHealthcheckTLSOperatorRulesPythonArgs(t *testing.T, args []string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", args...)
	cmd.Dir = executionSubstrateRepoRoot
	cmd.Env = append(os.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python snippet failed: %v\n%s", err, output)
	}
	text := strings.TrimSpace(string(output))
	if text == "" {
		t.Fatalf("python snippet produced no output")
	}
	lines := strings.Split(text, "\n")
	if lines[len(lines)-1] != "ok" {
		t.Fatalf("python snippet did not finish with ok: %s", output)
	}
	return string(output)
}

func runHealthcheckTLSOperatorRulesPython(t *testing.T, code string) string {
	t.Helper()
	return runHealthcheckTLSOperatorRulesPythonArgs(t, []string{"-B", "-c", code})
}

func runHealthcheckTLSOperatorRulesPythonIsolated(t *testing.T, code string) string {
	t.Helper()
	return runHealthcheckTLSOperatorRulesPythonArgs(t, []string{"-I", "-S", "-B", "-c", code})
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesConstantsAndVocabularies(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
assert m.FINAL_SCHEMA_VERSION == "execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.v1"
assert m.REMOTE_PROTOCOL_VERSION == "execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.remote.v1"
assert m.ROUTE_ID == "operator-healthcheck-tls-status-noninteractive"
assert m.ROUTE_VERSION == "v1"
assert m.OWNER_REPO == "execution-substrate"
assert m.MAX_COLLECTOR_SOURCE_BYTES == 131072
assert m.MAX_STDOUT_BYTES == 65536
assert m.MAX_STDERR_BYTES == 8192
assert m.MAX_FINAL_JSON_BYTES == 65536
assert m.SSH_TIMEOUT_SECONDS == 20.0
assert m.TERMINATION_GRACE_SECONDS == 2.0
assert m.SAFE_USAGE_ERROR == "invalid operator-healthcheck TLS noninteractive status invocation"
assert m.SAFE_PREFLIGHT_ERROR == "operator-healthcheck TLS noninteractive status local prerequisite failed"
assert m.SAFE_STARTUP_ERROR == "p0v_isolated_runtime_required"
assert m.SAFE_FINAL_EMISSION_ERROR == "p0v_final_emission_failed"
assert m.SAFE_RUNTIME_ERROR == "p0v_runtime_failed"
assert m.SUPPORTED_SSH == "/usr/bin/ssh"
assert m.NULL_SSH_CONFIG == "/dev/null"
assert m.REMOTE_PYTHON == "/usr/bin/python3"
assert m.RESULT_SUMMARY_LABELS == {"remote_status_passed", "remote_status_blocked"}
assert m.STATUS_VALUES == {"pass", "fail", "not_available"}
assert m.SUBJECT_LABELS == {"client_operator", "other_subject", "subject_malformed", "subject_unavailable"}
assert m.ISSUER_LABELS == {"issuer_present", "issuer_unavailable", "issuer_malformed"}
assert m.EXPECTED_URI_LABELS == {"operator/local"}
assert m.IDENTITY_CLASSIFICATIONS == {
    "expected_operator_local_identity",
    "legacy_operator_identity",
    "identity_mismatch",
    "identity_malformed",
    "identity_not_end_entity",
    "identity_not_for_client_auth",
    "identity_unavailable",
}
assert m.TRUST_CLASSIFICATIONS == {
    "trusted_by_fixed_ca",
    "trust_verification_failed",
    "trust_verification_unavailable",
    "trust_noninteractive_auth_required",
    "trust_unavailable",
}
assert m.FILE_POSTURE_LABELS == {"owner_only_or_root_controlled", "readable_by_group_or_other", "unavailable"}
assert m.SAFE_MODE_LABELS == {"fixed_operator_cert_path", "fixed_operator_key_path", "fixed_server_client_ca_path"}
assert m.SSH_BATCH_LABELS == {"used", "not_attempted"}
assert m.LINEAGE_AUTHORITY_LABELS == {"none"}
assert m.FAILURE_CLASSES == {
    "ssh_batch_mode_failed",
    "remote_status_unavailable",
    "unexpected_output_shape",
    "forbidden_output_material",
    "noninteractive_auth_required",
    "cert_metadata_expired",
    "cert_metadata_not_yet_valid",
    "trust_chain_unavailable",
    "trust_chain_failed",
    "identity_mismatch",
    "key_pair_mismatch",
    "remote_status_failed",
    "local_runtime_failed",
}
assert m.SUMMARY_BY_FAILURE == {
    None: "operator_healthcheck_tls_status_passed",
    "ssh_batch_mode_failed": "no_prompt_ssh_transport_failed",
    "remote_status_unavailable": "remote_status_unavailable",
    "unexpected_output_shape": "remote_protocol_shape_invalid",
    "forbidden_output_material": "forbidden_output_material_detected",
    "noninteractive_auth_required": "noninteractive_auth_required",
    "cert_metadata_expired": "certificate_expired",
    "cert_metadata_not_yet_valid": "certificate_not_yet_valid",
    "trust_chain_unavailable": "trust_chain_unavailable",
    "trust_chain_failed": "trust_chain_failed",
    "identity_mismatch": "identity_mismatch",
    "key_pair_mismatch": "key_pair_mismatch",
    "remote_status_failed": "remote_status_failed",
    "local_runtime_failed": "local_runtime_failed",
}
assert m.REMOTE_TOP_LEVEL_KEYS == {
    "protocol_version",
    "collector_sha256",
    "helper_exit_code",
    "status_available",
    "result",
    "auth_posture",
    "certificate",
    "key_pair",
    "identity",
    "trust_chain",
    "file_posture",
    "redaction",
}
assert m.REMOTE_NESTED_KEYS == {
    "result": {"status", "ok", "summary_label", "failure_class"},
    "auth_posture": {
        "runs_as_root",
        "fixed_sudo_used",
        "noninteractive_auth_required",
        "direct_read_succeeded",
        "sudo_prompt_allowed",
    },
    "certificate": {
        "status",
        "not_before",
        "not_after",
        "expired",
        "not_yet_valid",
        "public_fingerprint_sha256",
        "file_sha256",
        "public_key_sha256",
        "subject_label",
        "issuer_label",
        "issuer_digest_sha256",
        "failure_class",
    },
    "key_pair": {
        "status",
        "public_key_match",
        "cert_public_key_sha256",
        "key_public_key_sha256",
        "failure_class",
    },
    "identity": {
        "status",
        "expected_uri_label",
        "matches_expected",
        "legacy_operator_uri_present",
        "classification",
        "failure_class",
    },
    "trust_chain": {"status", "classification", "issuer_digest_sha256", "failure_class"},
    "file_posture": {"certificate", "key", "trust_bundle", "safe_mode_labels"},
    "redaction": {
        "private_key_pem_bodies_included",
        "certificate_pem_bodies_included",
        "raw_stdout_retained",
        "raw_stderr_retained",
        "raw_logs_retained",
        "env_values_included",
        "remote_paths_included",
        "endpoint_secrets_included",
        "raw_openssl_output_included",
        "raw_exceptions_included",
        "command_strings_included",
    },
}
assert m.FINAL_TOP_LEVEL_KEYS == {
    "schema_version",
    "route",
    "generated_at",
    "target",
    "provenance",
    "live_contact_attempted",
    "status_available",
    "result",
    "failure_class",
    "exit_codes",
    "auth_posture",
    "certificate",
    "key_pair",
    "identity",
    "trust_chain",
    "redaction",
    "non_authority_labels",
    "owning_repo_contract_labels",
    "profile_lineage_hints",
}
assert m.FINAL_NESTED_KEYS == {
    "route": {
        "id",
        "version",
        "owner_repo",
        "requires_interactive_tty",
        "supports_noninteractive",
        "scheduled_execution_allowed",
        "current_status",
    },
    "target": {"kind", "sha256"},
    "provenance": {
        "route_runtime_sha256",
        "remote_collector_sha256",
        "internal_protocol_version",
        "source_revision",
    },
    "result": {"status", "ok", "summary"},
    "exit_codes": {"facade_exit_code", "transport_exit_code", "helper_exit_code"},
    "auth_posture": {
        "ssh_batch_mode",
        "tty_required",
        "pseudo_tty_created",
        "sudo_prompt_allowed",
        "password_prompt_observed",
        "noninteractive_ready",
        "fixed_sudo_used",
    },
    "owning_repo_contract_labels": {
        "route_contract_owner",
        "profile_diagnostic_owner",
        "profile_provenance_owner",
        "scheduler_summary_owner",
        "bridge_projection_owner",
    },
    "profile_lineage_hints": {
        "profile_refresh_may_be_needed",
        "cp_diagnose_remote_profile_rerun_may_be_needed",
        "mutates_profile",
        "lineage_authority",
    },
}
assert m.EXPECTED_NON_AUTHORITY_LABELS == [
    "evidence_projection_only",
    "not_cp_run_control",
    "not_im_readiness_authority",
    "not_es_runtime_truth",
    "not_maintenance_agent_authority",
    "not_bridge_authority",
    "not_coordinator_authority",
    "not_production_readiness",
    "not_operational_acceptance",
    "not_live_proof",
    "not_renewal_authority",
]
assert m.default_redaction() == {
    "private_key_pem_bodies_included": False,
    "certificate_pem_bodies_included": False,
    "raw_stdout_retained": False,
    "raw_stderr_retained": False,
    "raw_logs_retained": False,
    "env_values_included": False,
    "remote_paths_included": False,
    "endpoint_secrets_included": False,
    "raw_openssl_output_included": False,
    "raw_exceptions_included": False,
    "command_strings_included": False,
    "final_schema_validated": True,
    "forbidden_material_scan": "pass",
}
certificate, key_pair, identity, trust_chain = m.default_status_objects()
assert certificate == {
    "status": "not_available",
    "not_before": None,
    "not_after": None,
    "expired": None,
    "not_yet_valid": None,
    "public_fingerprint_sha256": None,
    "file_sha256": None,
    "public_key_sha256": None,
    "subject_label": None,
    "issuer_label": None,
    "issuer_digest_sha256": None,
    "failure_class": None,
}
assert key_pair == {
    "status": "not_available",
    "public_key_match": None,
    "cert_public_key_sha256": None,
    "key_public_key_sha256": None,
    "failure_class": None,
}
assert identity == {
    "status": "not_available",
    "expected_uri_label": "operator/local",
    "matches_expected": None,
    "legacy_operator_uri_present": None,
    "classification": None,
    "failure_class": None,
}
assert trust_chain == {
    "status": "not_available",
    "classification": None,
    "issuer_digest_sha256": None,
    "failure_class": None,
}
print("ok")
`
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesParsingSshArgvAndPrerequisites(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import hashlib
import os
import pathlib
import signal
import tempfile

def guard_parse_timeout(signum, frame):
    raise AssertionError("operator rules parsing test timed out")

signal.signal(signal.SIGALRM, guard_parse_timeout)
signal.alarm(60)

def refuse(label, kind, fn):
    try:
        fn()
    except kind as exc:
        print(f"refused {label}: {type(exc).__name__}")
        return
    except Exception as exc:
        print(f"wrong refusal {label}: {type(exc).__name__}")
        raise
    raise AssertionError(f"accepted {label}")

def expect_parse(label, argv, target, output_format):
    parsed = m.parse_args(argv)
    assert type(parsed) is m.ParsedArgs
    assert parsed.ssh_target == target
    assert parsed.output_format == output_format

def expect_parse_refused(label, argv):
    refuse(label, m.UsageError, lambda: m.parse_args(argv))

for label, argv in [
    ("no args", []),
    ("missing target", ["--format", "json"]),
    ("missing format", ["--ssh-target", "user@host"]),
    ("missing target value", ["--ssh-target"]),
    ("missing format value", ["--ssh-target", "user@host", "--format"]),
    ("duplicate target", ["--ssh-target", "user@host", "--ssh-target", "other@host", "--format", "json"]),
    ("duplicate format", ["--ssh-target", "user@host", "--format", "json", "--format", "json"]),
    ("unknown option", ["--ssh-target", "user@host", "--format", "json", "--interactive-tty"]),
    ("unknown flag", ["--check-only"]),
    ("positional", ["user@host"]),
    ("extra positional", ["--ssh-target", "user@host", "--format", "json", "extra"]),
    ("equals target", ["--ssh-target=user@host", "--format", "json"]),
    ("equals format", ["--ssh-target", "user@host", "--format=json"]),
    ("equals unknown", ["--ssh-target", "user@host", "--format", "json", "--timeout=1"]),
    ("option-like target value", ["--ssh-target", "--format", "json"]),
    ("empty target value", ["--ssh-target", "", "--format", "json"]),
    ("newline target value", ["--ssh-target", "host\nname", "--format", "json"]),
    ("carriage return target value", ["--ssh-target", "host\rname", "--format", "json"]),
    ("format json uppercase", ["--ssh-target", "user@host", "--format", "JSON"]),
    ("format text", ["--ssh-target", "user@host", "--format", "text"]),
    ("format empty", ["--ssh-target", "user@host", "--format", ""]),
    ("format number", ["--ssh-target", "user@host", "--format", "1"]),
    ("format null", ["--ssh-target", "user@host", "--format", "null"]),
    ("format object", ["--ssh-target", "user@host", "--format", "{}"]),
    ("secret-like token", ["token=value", "--ssh-target", "user@host", "--format", "json"]),
]:
    expect_parse_refused(label, argv)

for label, target in [
    ("leading dash", "-oProxyCommand=id"),
    ("space target", "host name"),
    ("tab target", "host\tname"),
    ("semicolon target", "host;id"),
    ("backtick target", "host" + chr(96) + "id" + chr(96)),
    ("pipe target", "host|id"),
    ("ampersand target", "host&id"),
    ("less than target", "host<id"),
    ("greater than target", "host>id"),
    ("command substitution target", "host$(id)"),
]:
    expect_parse_refused("target " + label, ["--ssh-target", target, "--format", "json"])

for label, target in [
    ("root-token", "root-token"),
    ("unseal-key", "UNSEAL-KEY"),
    ("client-token", "client-token"),
    ("vault-token", "vault-token"),
    ("api-key", "api-key"),
    ("jwt-svid", "jwt-svid"),
    ("private-key", "private-key"),
    ("password", "password"),
    ("secret", "secret"),
    ("begin rsa private key", "BEGIN RSA PRIVATE KEY"),
    ("begin private key", "BEGIN PRIVATE KEY"),
    ("begin certificate", "BEGIN CERTIFICATE"),
    ("begin rsa private key hyphen", "BEGIN-RSA-PRIVATE-KEY"),
    ("begin private key hyphen", "BEGIN-PRIVATE-KEY"),
    ("begin certificate hyphen", "BEGIN-CERTIFICATE"),
    ("hvs token", "hvs." + "a" * 20),
    ("hvb token", "hvb." + "a" * 20),
    ("s token", "s." + "a" * 20),
    ("sk token", "sk-" + "a" * 20),
    ("token equals", "token=value"),
    ("password equals", "password=value"),
    ("secret equals", "secret=value"),
    ("embedded hvs token", "x hvs." + "a" * 20),
    ("underscore secret", "_secret"),
]:
    expect_parse_refused("secret target " + label, ["--ssh-target", target, "--format", "json"])

for target in [
    "host",
    "user@host",
    "s.example-host",
    "operator",
    "status",
    "remote",
    "host.example",
    "host$name",
]:
    expect_parse("good target " + target, ["--ssh-target", target, "--format", "json"], target, "json")

collector_hash = "a" * 64
expected_argv = [
    "/usr/bin/ssh",
    "-F", "/dev/null",
    "-T",
    "-o", "BatchMode=yes",
    "-o", "NumberOfPasswordPrompts=0",
    "-o", "KbdInteractiveAuthentication=no",
    "-o", "PasswordAuthentication=no",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "ConnectTimeout=10",
    "-o", "ConnectionAttempts=1",
    "-o", "ProxyCommand=none",
    "-o", "ProxyJump=none",
    "-o", "PermitLocalCommand=no",
    "-o", "ClearAllForwardings=yes",
    "-o", "ForwardAgent=no",
    "-o", "RequestTTY=no",
    "-o", "ControlMaster=no",
    "-o", "ControlPath=none",
    "-o", "ControlPersist=no",
    "-o", "CanonicalizeHostname=no",
    "user@host",
    "exec /usr/bin/python3 -I -S -B - --protocol "
    "execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.remote.v1"
    " --collector-sha256 " + collector_hash,
]
assert m.build_ssh_argv("user@host", collector_hash) == expected_argv
refuse("build argv hostile target", m.UsageError, lambda: m.build_ssh_argv("-bad", collector_hash))
refuse("build argv empty target", m.UsageError, lambda: m.build_ssh_argv("bad target", collector_hash))
expected_remote = (
    "exec /usr/bin/python3 -I -S -B - --protocol "
    "execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.remote.v1"
    " --collector-sha256 " + collector_hash
)
assert m.remote_command(collector_hash) == expected_remote
for label, bad_hash in [
    ("short hash", "a" * 63),
    ("long hash", "a" * 65),
    ("uppercase hash", "A" * 64),
    ("non hex hash", "g" * 64),
    ("leading space hash", " " + "a" * 64),
    ("trailing newline hash", "a" * 64 + "\n"),
    ("empty hash", ""),
]:
    refuse("remote command " + label, m.LocalPreflightError, lambda bad_hash=bad_hash: m.remote_command(bad_hash))

assert m.sha256_hex(b"abc") == hashlib.sha256(b"abc").hexdigest()
assert m.target_sha256_label("user@host") == hashlib.sha256(b"user@host").hexdigest()
assert m.target_sha256_label("caf\u00e9") == hashlib.sha256("caf\u00e9".encode("utf-8")).hexdigest()

with tempfile.TemporaryDirectory() as tmp_name:
    tmp = pathlib.Path(tmp_name)
    runtime_source = pathlib.Path("scripts/remote_alpha_operator_healthcheck_tls_status_noninteractive.py").resolve()
    assert runtime_source.is_file()
    saved_file = m.__file__
    m.__file__ = "scripts/remote_alpha_operator_healthcheck_tls_status_noninteractive.py"
    try:
        repo_root, runtime_path, collector_path = m.script_paths()
    finally:
        m.__file__ = saved_file
    assert repo_root == pathlib.Path.cwd().resolve()
    assert runtime_path == runtime_source
    assert collector_path == runtime_source.parent / "internal" / "remote_alpha_operator_healthcheck_tls_status_noninteractive_remote.py"

    exact = tmp / "exact.bin"
    exact.write_bytes(b"x" * 16)
    assert m.read_source(exact, 16) == b"x" * 16
    assert m.read_source(exact) == b"x" * 16
    refuse("read source over limit", m.LocalPreflightError, lambda: m.read_source(exact, 15))
    refuse("read source missing", m.LocalPreflightError, lambda: m.read_source(tmp / "missing.bin"))
    refuse("read source directory", m.LocalPreflightError, lambda: m.read_source(tmp))

    ssh_path = tmp / "ssh"
    ssh_path.write_text("#!/bin/sh\n")
    os.chmod(ssh_path, 0o755)
    null_config = tmp / "null-config"
    null_config.write_text("")
    saved_ssh = m.SUPPORTED_SSH
    saved_null = m.NULL_SSH_CONFIG
    try:
        m.SUPPORTED_SSH = str(ssh_path)
        m.NULL_SSH_CONFIG = str(null_config)
        assert m.require_supported_ssh() is None
        m.SUPPORTED_SSH = str(tmp / "missing-ssh")
        refuse("supported ssh missing", m.LocalPreflightError, m.require_supported_ssh)
        m.SUPPORTED_SSH = str(tmp)
        refuse("supported ssh directory", m.LocalPreflightError, m.require_supported_ssh)
        not_executable = tmp / "not-executable-ssh"
        not_executable.write_text("#!/bin/sh\n")
        os.chmod(not_executable, 0o644)
        m.SUPPORTED_SSH = str(not_executable)
        refuse("supported ssh not executable", m.LocalPreflightError, m.require_supported_ssh)
        m.SUPPORTED_SSH = str(ssh_path)
        m.NULL_SSH_CONFIG = str(tmp / "missing-null-config")
        refuse("null ssh config missing", m.LocalPreflightError, m.require_supported_ssh)
    finally:
        m.SUPPORTED_SSH = saved_ssh
        m.NULL_SSH_CONFIG = saved_null
signal.alarm(0)
print("ok")
`
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesRemoteProtocolValidation(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import copy
import json

def refuse(label, kind, fn):
    try:
        fn()
    except kind as exc:
        print(f"refused {label}: {type(exc).__name__}")
        return
    except Exception as exc:
        print(f"wrong refusal {label}: {type(exc).__name__}")
        raise
    raise AssertionError(f"accepted {label}")

def good_remote():
    return {
        "protocol_version": m.REMOTE_PROTOCOL_VERSION,
        "collector_sha256": "b" * 64,
        "helper_exit_code": 0,
        "status_available": True,
        "result": {
            "status": "pass",
            "ok": True,
            "summary_label": "remote_status_passed",
            "failure_class": None,
        },
        "auth_posture": {
            "runs_as_root": False,
            "fixed_sudo_used": False,
            "noninteractive_auth_required": False,
            "direct_read_succeeded": True,
            "sudo_prompt_allowed": False,
        },
        "certificate": {
            "status": "pass",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "expired": False,
            "not_yet_valid": False,
            "public_fingerprint_sha256": "1" * 64,
            "file_sha256": "2" * 64,
            "public_key_sha256": "3" * 64,
            "subject_label": "client_operator",
            "issuer_label": "issuer_present",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": None,
        },
        "key_pair": {
            "status": "pass",
            "public_key_match": True,
            "cert_public_key_sha256": "3" * 64,
            "key_public_key_sha256": "3" * 64,
            "failure_class": None,
        },
        "identity": {
            "status": "pass",
            "expected_uri_label": "operator/local",
            "matches_expected": True,
            "legacy_operator_uri_present": False,
            "classification": "expected_operator_local_identity",
            "failure_class": None,
        },
        "trust_chain": {
            "status": "pass",
            "classification": "trusted_by_fixed_ca",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": None,
        },
        "file_posture": {
            "certificate": "owner_only_or_root_controlled",
            "key": "owner_only_or_root_controlled",
            "trust_bundle": "owner_only_or_root_controlled",
            "safe_mode_labels": [
                "fixed_operator_cert_path",
                "fixed_operator_key_path",
                "fixed_server_client_ca_path",
            ],
        },
        "redaction": {
            "private_key_pem_bodies_included": False,
            "certificate_pem_bodies_included": False,
            "raw_stdout_retained": False,
            "raw_stderr_retained": False,
            "raw_logs_retained": False,
            "env_values_included": False,
            "remote_paths_included": False,
            "endpoint_secrets_included": False,
            "raw_openssl_output_included": False,
            "raw_exceptions_included": False,
            "command_strings_included": False,
        },
    }

GOOD_HASH = "b" * 64

def reject_remote(label, mutate, collector_hash=GOOD_HASH):
    payload = good_remote()
    mutate(payload)
    refuse(label, m.ProtocolError, lambda: m.validate_remote_protocol(payload, collector_hash))

def accept_remote(label, mutate):
    payload = good_remote()
    mutate(payload)
    m.validate_remote_protocol(payload, GOOD_HASH)

def failed_remote(failure="identity_mismatch"):
    payload = good_remote()
    payload["helper_exit_code"] = 1
    payload["status_available"] = True
    payload["result"].update({
        "status": "fail",
        "ok": False,
        "summary_label": "remote_status_blocked",
        "failure_class": failure,
    })
    for part in ["certificate", "key_pair", "identity", "trust_chain"]:
        payload[part].update({"status": "fail", "failure_class": failure})
    return payload

def accept_failed(label, mutate):
    payload = failed_remote()
    mutate(payload)
    m.validate_remote_protocol(payload, GOOD_HASH)

def reject_failed(label, mutate):
    payload = failed_remote()
    mutate(payload)
    refuse(label, m.ProtocolError, lambda: m.validate_remote_protocol(payload, GOOD_HASH))

def reject_remote_doc(label, payload, collector_hash=GOOD_HASH):
    refuse(label, m.ProtocolError, lambda: m.validate_remote_protocol(payload, collector_hash))

def set_part(part, **fields):
    return lambda d: d[part].update(fields)

m.validate_remote_protocol(good_remote(), GOOD_HASH)
m.validate_remote_protocol(failed_remote(), GOOD_HASH)

assert m.duplicate_rejecting_pairs([("a", 1), ("b", 2)]) == {"a": 1, "b": 2}
refuse("duplicate top-level json key", m.ProtocolError, lambda: m.duplicate_rejecting_pairs([("a", 1), ("a", 2)]))
for constant in ["NaN", "Infinity", "-Infinity", "nan"]:
    refuse("json constant " + constant, m.ProtocolError, lambda constant=constant: m.reject_json_constant(constant))
assert m.strict_json_loads('{"a":1,"b":[true,null]}') == {"a": 1, "b": [True, None]}
refuse("strict json duplicate", m.ProtocolError, lambda: m.strict_json_loads('{"a":1,"a":2}'))
refuse("strict json nested duplicate", m.ProtocolError, lambda: m.strict_json_loads('{"a":{"b":1,"b":2}}'))
for text in ["NaN", "Infinity", "-Infinity", "[NaN]", '{"a": Infinity}']:
    refuse("strict json nonfinite " + text, m.ProtocolError, lambda text=text: m.strict_json_loads(text))
for text in ["{", "", "tru", '{"a":}', "[1,]"]:
    refuse("strict json malformed " + repr(text), m.ProtocolError, lambda text=text: m.strict_json_loads(text))
assert m.strict_json_loads("1") == 1

assert m.require_object({"a": 1}) == {"a": 1}
for value in [None, [], "x", 1, 1.5, True]:
    refuse("require object " + type(value).__name__, m.ProtocolError, lambda value=value: m.require_object(value))
assert m.require_keys("label", {"a": 1, "b": 2}, {"b", "a"}) is None
for value, allowed in [({"a": 1}, {"a", "b"}), ({"a": 1, "b": 2}, {"a"}), ({"a": 1, "b": 2}, {"a", "b", "c"})]:
    refuse("require keys mismatch", m.ProtocolError, lambda value=value, allowed=allowed: m.require_keys("label", value, allowed))

for status in ["pass", "fail", "not_available"]:
    assert m.require_status(status) == status
for status in ["", "PASS", "unknown", 0, 1, 1.5, True, False, None, [], {}]:
    refuse("require status " + repr(status), m.ProtocolError, lambda status=status: m.require_status(status))
assert m.require_enum("a", {"a", "b"}) == "a"
for value in ["c", "", 1, True, False, None, [], {}]:
    refuse("require enum " + repr(value), m.ProtocolError, lambda value=value: m.require_enum(value, {"a", "b"}))
assert m.require_optional_enum(None, {"a"}) is None
assert m.require_optional_enum("a", {"a"}) == "a"
for value in ["b", 1, True, [], {}]:
    refuse("require optional enum " + repr(value), m.ProtocolError, lambda value=value: m.require_optional_enum(value, {"a"}))
assert m.require_optional_failure(None) is None
for failure in sorted(m.FAILURE_CLASSES):
    assert m.require_optional_failure(failure) == failure
for value in ["", "bogus", 1, True, [], {}]:
    refuse("require optional failure " + repr(value), m.ProtocolError, lambda value=value: m.require_optional_failure(value))
for value in [None, True, False]:
    assert m.require_optional_bool(value) is value
for value in [0, 1, "true", "false", [], {}]:
    refuse("require optional bool " + repr(value), m.ProtocolError, lambda value=value: m.require_optional_bool(value))
assert m.require_optional_sha256(None) is None
assert m.require_optional_sha256("a" * 64) == "a" * 64
for value in ["a" * 63, "a" * 65, "A" * 64, "g" * 64, "", 1, True, [], {}]:
    refuse("require optional sha256 " + repr(value), m.ProtocolError, lambda value=value: m.require_optional_sha256(value))
assert m.require_sha256("a" * 64) == "a" * 64
for value in [None, "a" * 63, "A" * 64, "", 1, True, [], {}]:
    refuse("require sha256 " + repr(value), m.ProtocolError, lambda value=value: m.require_sha256(value))
for value in [None, "2026-01-01T00:00:00Z", "2026-01-01T19:59:59Z", "2024-02-29T23:59:59Z"]:
    assert m.require_optional_timestamp(value) == value
for value in [
    "2026-13-01T00:00:00Z",
    "2026-02-30T00:00:00Z",
    "2026-01-01T24:00:00Z",
    "2026-01-01T00:00:00+00:00",
    "2026-01-01T00:00:00z",
    "2026-01-01T00:00:00",
    "2026-01-01T00:00:00Z\n",
    "2026-1-01T00:00:00Z",
    1,
    True,
    [],
    {},
]:
    refuse("require optional timestamp " + repr(value), m.ProtocolError, lambda value=value: m.require_optional_timestamp(value))
# Python before 3.14 refuses hour 24 by itself, so the pattern is asked too.
assert m.TIMESTAMP_RE.fullmatch("2026-01-01T24:00:00Z") is None
assert m.require_timestamp("2026-01-01T00:00:00Z") == "2026-01-01T00:00:00Z"
for value in [None, "2026-13-01T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}]:
    refuse("require timestamp " + repr(value), m.ProtocolError, lambda value=value: m.require_timestamp(value))
for value in [True, False]:
    assert m.require_bool(value) is value
for value in [0, 1, None, "true", "false", [], {}]:
    refuse("require bool " + repr(value), m.ProtocolError, lambda value=value: m.require_bool(value))
for value in [0, 1, -1, 42]:
    assert m.require_int(value) == value
assert m.require_int(2, {0, 1, 2}) == 2
for value in [3, -1]:
    refuse("require int outside allowed " + repr(value), m.ProtocolError, lambda value=value: m.require_int(value, {0, 1, 2}))
for value in [True, False, 1.0, "1", None, [], {}]:
    refuse("require int wrong type " + repr(value), m.ProtocolError, lambda value=value: m.require_int(value))
assert m.require_optional_int(None) is None
assert m.require_optional_int(7) == 7
for value in [True, False, 1.0, "1", [], {}]:
    refuse("require optional int " + repr(value), m.ProtocolError, lambda value=value: m.require_optional_int(value))
assert m.require_exact_list(["a", "b"], ["a", "b"]) == ["a", "b"]
for value in [["b", "a"], ["a"], ["a", "b", "c"], ["a", "b", "b"], "ab", ("a", "b"), None, {}]:
    refuse("require exact list " + repr(value), m.ProtocolError, lambda value=value: m.require_exact_list(value, ["a", "b"]))

def reject_bytes(label, raw, collector_hash=GOOD_HASH, stderr=b""):
    refuse(label, m.ProtocolError, lambda: m.validate_remote_protocol_bytes(raw, stderr, collector_hash))

good_raw = json.dumps(good_remote(), separators=(",", ":")).encode("utf-8") + b"\n"
assert m.validate_remote_protocol_bytes(good_raw, b"", GOOD_HASH) == good_remote()
reject_bytes("bytes stderr nonempty", good_raw, stderr=b"x")
reject_bytes("bytes missing newline", good_raw[:-1])
reject_bytes("bytes two newlines", good_raw + b"\n")
reject_bytes("bytes leading newline", b"\n" + good_raw)
reject_bytes("bytes invalid utf8", b"\xff\n")
for raw in [b"[]\n", b"null\n", b"1\n", b'"x"\n']:
    reject_bytes("bytes non-object " + repr(raw), raw)
reject_bytes("bytes duplicate top key", b'{"protocol_version":"a","protocol_version":"b"}\n')
reject_bytes("bytes NaN", b'{"value":NaN}\n')
reject_bytes("bytes Infinity", b'{"value":Infinity}\n')
reject_bytes("bytes -Infinity", b'{"value":-Infinity}\n')
reject_bytes("bytes wrong hash", good_raw, collector_hash="0" * 64)

for key in sorted(m.REMOTE_TOP_LEVEL_KEYS):
    reject_remote("missing top " + key, lambda d, key=key: d.pop(key))
reject_remote("unknown top key", lambda d: d.__setitem__("extra", True))
reject_remote("wrong protocol version", lambda d: d.__setitem__("protocol_version", "wrong"))
reject_remote("wrong collector hash", lambda d: d.__setitem__("collector_sha256", "0" * 64))
reject_remote("helper exit bool", lambda d: d.__setitem__("helper_exit_code", True))
reject_remote("helper exit float", lambda d: d.__setitem__("helper_exit_code", 1.0))
reject_remote("helper exit string", lambda d: d.__setitem__("helper_exit_code", "1"))
reject_remote("helper exit none", lambda d: d.__setitem__("helper_exit_code", None))
reject_remote("helper exit three", lambda d: d.__setitem__("helper_exit_code", 3))
reject_remote("helper exit negative", lambda d: d.__setitem__("helper_exit_code", -1))
reject_remote("status_available int", lambda d: d.__setitem__("status_available", 1))
reject_remote("status_available string", lambda d: d.__setitem__("status_available", "true"))
reject_remote("status_available none", lambda d: d.__setitem__("status_available", None))

for section, keys in sorted(m.REMOTE_NESTED_KEYS.items()):
    for key in sorted(keys):
        reject_remote(f"missing {section}.{key}", lambda d, section=section, key=key: d[section].pop(key))
    reject_remote(f"unknown {section} key", lambda d, section=section: d[section].__setitem__("extra", True))
    for bad in [None, [], "x", 1, True]:
        reject_remote(
            f"nonobject {section} {type(bad).__name__}",
            lambda d, section=section, bad=bad: d.__setitem__(section, bad),
        )

for key in ["status", "summary_label"]:
    for value in ["unknown", "", 1, 1.5, True, False, None, [], {}]:
        reject_remote(f"result.{key} {value!r}", lambda d, key=key, value=value: d["result"].__setitem__(key, value))
for key in ["ok"]:
    for value in [0, 1, "true", "false", None, [], {}]:
        reject_remote(f"result.{key} {value!r}", lambda d, key=key, value=value: d["result"].__setitem__(key, value))
for value in ["bogus", "", 1, True, [], {}]:
    reject_remote(f"result.failure_class {value!r}", lambda d, value=value: d["result"].__setitem__("failure_class", value))
reject_remote("ok true with a known failure class", lambda d: d["result"].__setitem__("failure_class", "identity_mismatch"))

for key in ["runs_as_root", "fixed_sudo_used", "noninteractive_auth_required", "direct_read_succeeded", "sudo_prompt_allowed"]:
    for value in [0, 1, "true", None, [], {}]:
        reject_remote(f"auth_posture.{key} {value!r}", lambda d, key=key, value=value: d["auth_posture"].__setitem__(key, value))
for key in ["runs_as_root", "fixed_sudo_used", "direct_read_succeeded"]:
    accept_remote(f"auth_posture.{key} true", lambda d, key=key: d["auth_posture"].__setitem__(key, True))
    accept_remote(f"auth_posture.{key} false", lambda d, key=key: d["auth_posture"].__setitem__(key, False))
accept_remote("auth_posture.noninteractive_auth_required false", lambda d: d["auth_posture"].__setitem__("noninteractive_auth_required", False))
reject_remote("ok true auth_posture.noninteractive_auth_required true", lambda d: d["auth_posture"].__setitem__("noninteractive_auth_required", True))
accept_failed("auth_posture.noninteractive_auth_required true in failed doc", lambda d: d["auth_posture"].__setitem__("noninteractive_auth_required", True))
reject_remote("auth_posture sudo_prompt_allowed true", lambda d: d["auth_posture"].__setitem__("sudo_prompt_allowed", True))

for bad_status in ["unknown", "", 1, True, None, [], {}]:
    reject_remote(f"certificate.status {bad_status!r}", lambda d, v=bad_status: d["certificate"].__setitem__("status", v))
    reject_remote(f"key_pair.status {bad_status!r}", lambda d, v=bad_status: d["key_pair"].__setitem__("status", v))
    reject_remote(f"identity.status {bad_status!r}", lambda d, v=bad_status: d["identity"].__setitem__("status", v))
    reject_remote(f"trust_chain.status {bad_status!r}", lambda d, v=bad_status: d["trust_chain"].__setitem__("status", v))

for key in ["not_before", "not_after"]:
    accept_remote(f"certificate.{key} timestamp in ok doc", lambda d, key=key: d["certificate"].__setitem__(key, "2026-01-01T00:00:00Z"))
    accept_failed(f"certificate.{key} None in failed doc", lambda d, key=key: d["certificate"].__setitem__(key, None))
    reject_remote(f"ok true certificate.{key} None", lambda d, key=key: d["certificate"].__setitem__(key, None))
    for value in ["2026-13-01T00:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}]:
        reject_remote(f"certificate.{key} {value!r}", lambda d, key=key, v=value: d["certificate"].__setitem__(key, v))

for key in ["expired", "not_yet_valid"]:
    for value in [0, 1, "true", [], {}]:
        reject_remote(f"certificate.{key} {value!r}", lambda d, key=key, v=value: d["certificate"].__setitem__(key, v))
    accept_remote(f"certificate.{key} false in ok doc", lambda d, key=key: d["certificate"].__setitem__(key, False))
    for value in [None, True]:
        accept_failed(
            f"certificate.{key} {value!r} in failed doc",
            lambda d, key=key, v=value: d["certificate"].__setitem__(key, v),
        )
        reject_remote(f"ok true certificate.{key} {value!r}", lambda d, key=key, v=value: d["certificate"].__setitem__(key, v))

for field, allowed, required in [
    ("subject_label", m.SUBJECT_LABELS, False),
    ("issuer_label", m.ISSUER_LABELS, False),
]:
    for value in sorted(allowed):
        accept_remote(f"certificate.{field} {value}", lambda d, field=field, v=value: d["certificate"].__setitem__(field, v))
    if not required:
        accept_remote(f"certificate.{field} none", lambda d, field=field: d["certificate"].__setitem__(field, None))
    for value in ["unknown", "", 1, True, [], {}]:
        reject_remote(f"certificate.{field} {value!r}", lambda d, field=field, v=value: d["certificate"].__setitem__(field, v))

for key in ["public_fingerprint_sha256", "file_sha256", "public_key_sha256"]:
    accept_failed(f"certificate.{key} none in failed doc", lambda d, key=key: d["certificate"].__setitem__(key, None))
    reject_remote(f"ok true certificate.{key} None", lambda d, key=key: d["certificate"].__setitem__(key, None))
    for value in ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}]:
        reject_remote(f"certificate.{key} {value!r}", lambda d, key=key, v=value: d["certificate"].__setitem__(key, v))
accept_failed("certificate.issuer_digest_sha256 none in failed doc", lambda d: d["certificate"].__setitem__("issuer_digest_sha256", None))
reject_remote("ok true certificate.issuer_digest_sha256 None", lambda d: d["certificate"].__setitem__("issuer_digest_sha256", None))
accept_remote(
    "ok true certificate and trust issuer digests both null",
    lambda d: (
        d["certificate"].__setitem__("issuer_digest_sha256", None),
        d["trust_chain"].__setitem__("issuer_digest_sha256", None),
    ),
)
for value in ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}]:
    reject_remote(f"certificate.issuer_digest_sha256 {value!r}", lambda d, v=value: d["certificate"].__setitem__("issuer_digest_sha256", v))

for key in ["public_key_match"]:
    for value in [0, 1, "true", [], {}]:
        reject_remote(f"key_pair.{key} {value!r}", lambda d, key=key, v=value: d["key_pair"].__setitem__(key, v))
    accept_remote("key_pair.public_key_match true in ok doc", lambda d: d["key_pair"].__setitem__("public_key_match", True))
    for value in [None, False]:
        accept_failed(
            f"key_pair.{key} {value!r} in failed doc",
            lambda d, key=key, v=value: d["key_pair"].__setitem__(key, v),
        )
        reject_remote(f"ok true key_pair.{key} {value!r}", lambda d, key=key, v=value: d["key_pair"].__setitem__(key, v))
for key in ["cert_public_key_sha256", "key_public_key_sha256"]:
    accept_failed(f"key_pair.{key} none in failed doc", lambda d, key=key: d["key_pair"].__setitem__(key, None))
    reject_remote(f"ok true key_pair.{key} None", lambda d, key=key: d["key_pair"].__setitem__(key, None))
    for value in ["a" * 63, "A" * 64, "g" * 64, 1, True, [], {}]:
        reject_remote(f"key_pair.{key} {value!r}", lambda d, key=key, v=value: d["key_pair"].__setitem__(key, v))

for value in sorted(m.EXPECTED_URI_LABELS):
    accept_remote(f"identity expected uri {value}", lambda d, v=value: d["identity"].__setitem__("expected_uri_label", v))
for value in ["operator/other", "", None, 1, True, [], {}]:
    reject_remote(f"identity expected uri {value!r}", lambda d, v=value: d["identity"].__setitem__("expected_uri_label", v))
for key in ["matches_expected", "legacy_operator_uri_present"]:
    for value in [0, 1, "true", [], {}]:
        reject_remote(f"identity.{key} {value!r}", lambda d, key=key, v=value: d["identity"].__setitem__(key, v))
accept_remote("identity.matches_expected true in ok doc", lambda d: d["identity"].__setitem__("matches_expected", True))
for value in [None, False]:
    accept_failed(
        f"identity.matches_expected {value!r} in failed doc",
        lambda d, v=value: d["identity"].__setitem__("matches_expected", v),
    )
    reject_remote(f"ok true identity.matches_expected {value!r}", lambda d, v=value: d["identity"].__setitem__("matches_expected", v))
accept_remote("identity.legacy_operator_uri_present false in ok doc", lambda d: d["identity"].__setitem__("legacy_operator_uri_present", False))
for value in [None, True]:
    accept_failed(
        f"identity.legacy_operator_uri_present {value!r} in failed doc",
        lambda d, v=value: d["identity"].__setitem__("legacy_operator_uri_present", v),
    )
    reject_remote(
        f"ok true identity.legacy_operator_uri_present {value!r}",
        lambda d, v=value: d["identity"].__setitem__("legacy_operator_uri_present", v),
    )
for value in sorted(m.IDENTITY_CLASSIFICATIONS):
    if value == "expected_operator_local_identity":
        accept_remote(f"identity classification {value} in ok doc", lambda d, v=value: d["identity"].__setitem__("classification", v))
    else:
        accept_failed(
            f"identity classification {value} in failed doc",
            lambda d, v=value: d["identity"].__setitem__("classification", v),
        )
        reject_remote(f"ok true identity classification {value}", lambda d, v=value: d["identity"].__setitem__("classification", v))
accept_failed("identity classification none in failed doc", lambda d: d["identity"].__setitem__("classification", None))
reject_remote("ok true identity classification None", lambda d: d["identity"].__setitem__("classification", None))
for value in ["unknown", "", 1, True, [], {}]:
    reject_remote(f"identity classification {value!r}", lambda d, v=value: d["identity"].__setitem__("classification", v))

for value in sorted(m.TRUST_CLASSIFICATIONS):
    if value == "trusted_by_fixed_ca":
        accept_remote(f"trust classification {value} in ok doc", lambda d, v=value: d["trust_chain"].__setitem__("classification", v))
    else:
        accept_failed(
            f"trust classification {value} in failed doc",
            lambda d, v=value: d["trust_chain"].__setitem__("classification", v),
        )
        reject_remote(f"ok true trust classification {value}", lambda d, v=value: d["trust_chain"].__setitem__("classification", v))
accept_failed("trust classification none in failed doc", lambda d: d["trust_chain"].__setitem__("classification", None))
reject_remote("ok true trust classification None", lambda d: d["trust_chain"].__setitem__("classification", None))
for value in ["unknown", "", 1, True, [], {}]:
    reject_remote(f"trust classification {value!r}", lambda d, v=value: d["trust_chain"].__setitem__("classification", v))
accept_failed("trust digest none in failed doc", lambda d: d["trust_chain"].__setitem__("issuer_digest_sha256", None))
reject_remote("ok true trust digest none", lambda d: d["trust_chain"].__setitem__("issuer_digest_sha256", None))
for value in ["a" * 63, "A" * 64, "g" * 64, 1, True, [], {}]:
    reject_remote(f"trust digest {value!r}", lambda d, v=value: d["trust_chain"].__setitem__("issuer_digest_sha256", v))

for field in ["certificate", "key", "trust_bundle"]:
    for value in sorted(m.FILE_POSTURE_LABELS):
        accept_remote(f"file_posture.{field} {value}", lambda d, field=field, v=value: d["file_posture"].__setitem__(field, v))
    accept_remote(f"file_posture.{field} none", lambda d, field=field: d["file_posture"].__setitem__(field, None))
    for value in ["unknown", "", 1, True, [], {}]:
        reject_remote(f"file_posture.{field} {value!r}", lambda d, field=field, v=value: d["file_posture"].__setitem__(field, v))
all_safe_labels = sorted(m.SAFE_MODE_LABELS)
for value in [[], all_safe_labels, (all_safe_labels * 4)[:12]]:
    accept_remote(f"safe mode labels len {len(value)}", lambda d, v=value: d["file_posture"].__setitem__("safe_mode_labels", v))
for value in [
    (all_safe_labels * 5)[:13],
    all_safe_labels * 5,
    "fixed_operator_cert_path",
    None,
    1,
    {"a": 1},
]:
    reject_remote(f"safe mode labels bad {type(value).__name__}", lambda d, v=value: d["file_posture"].__setitem__("safe_mode_labels", v))
for value in [["unknown"], [1], [True], [None], [{}], all_safe_labels + ["unknown"]]:
    reject_remote(f"safe mode labels item {value!r}", lambda d, v=value: d["file_posture"].__setitem__("safe_mode_labels", v))

for key in sorted(m.REMOTE_NESTED_KEYS["redaction"]):
    reject_remote(f"redaction {key} true", lambda d, key=key: d["redaction"].__setitem__(key, True))
    for value in [1, 0, "False", None, [], {}]:
        reject_remote(f"redaction {key} {value!r}", lambda d, key=key, v=value: d["redaction"].__setitem__(key, v))

def pass_case(d):
    return None

def set_parts_failed(d, failure="identity_mismatch"):
    for part in ["certificate", "key_pair", "identity", "trust_chain"]:
        d[part].update({"status": "fail", "failure_class": failure})

def fail_available_case(d):
    d["helper_exit_code"] = 1
    d["result"].update({"status": "fail", "ok": False, "summary_label": "remote_status_blocked", "failure_class": "identity_mismatch"})
    d["identity"].update({"status": "fail", "failure_class": "identity_mismatch"})

def fail_unavailable_case(d):
    d["helper_exit_code"] = 1
    d["status_available"] = False
    d["auth_posture"]["noninteractive_auth_required"] = True
    d["result"].update({"status": "not_available", "ok": False, "summary_label": "remote_status_blocked", "failure_class": "noninteractive_auth_required"})
    for part in ["certificate", "key_pair", "identity", "trust_chain"]:
        d[part].update({"status": "not_available", "failure_class": "noninteractive_auth_required"})

def fail_all_parts_pass_case(d):
    d["helper_exit_code"] = 1
    d["result"].update({"status": "fail", "ok": False, "summary_label": "remote_status_blocked", "failure_class": "identity_mismatch"})

def fail_all_parts_pass_unavailable_case(d):
    d["helper_exit_code"] = 1
    d["status_available"] = False
    d["result"].update({"status": "not_available", "ok": False, "summary_label": "remote_status_blocked", "failure_class": "identity_mismatch"})

def fail_all_parts_pass_noninteractive_case(d):
    d["helper_exit_code"] = 1
    d["status_available"] = False
    d["auth_posture"]["noninteractive_auth_required"] = True
    d["result"].update({"status": "not_available", "ok": False, "summary_label": "remote_status_blocked", "failure_class": "noninteractive_auth_required"})

for label, mutate in [
    ("pass result", pass_case),
    ("fail available result", fail_available_case),
    ("fail unavailable result", fail_unavailable_case),
    ("fail all parts pass noninteractive", fail_all_parts_pass_noninteractive_case),
]:
    accept_remote(label, mutate)

def set_fail_case(d, helper, status, failure, summary):
    d["helper_exit_code"] = helper
    set_parts_failed(d, failure or "identity_mismatch")
    d["result"].update({
        "ok": False,
        "status": status,
        "failure_class": failure,
        "summary_label": summary,
    })

for label, mutate in [
    ("ok true status fail", lambda d: d["result"].__setitem__("status", "fail")),
    ("ok true failure class", lambda d: d["result"].update({
        "failure_class": "identity_mismatch",
        "summary_label": "remote_status_blocked",
    })),
    ("ok true helper one", lambda d: d.__setitem__("helper_exit_code", 1)),
    ("ok true helper two", lambda d: d.__setitem__("helper_exit_code", 2)),
    ("ok true unavailable", lambda d: d.__setitem__("status_available", False)),
    ("ok false missing failure", lambda d: set_fail_case(
        d, 1, "fail", None, "remote_status_blocked")),
    ("ok false helper zero", lambda d: set_fail_case(
        d, 0, "fail", "identity_mismatch", "remote_status_blocked")),
    ("ok false helper two", lambda d: set_fail_case(
        d, 2, "fail", "identity_mismatch", "remote_status_blocked")),
    ("ok false pass status", lambda d: set_fail_case(
        d, 1, "pass", "identity_mismatch", "remote_status_blocked")),
    ("ok false available not available", lambda d: (
        set_fail_case(d, 1, "not_available", "identity_mismatch", "remote_status_blocked"),
        d.__setitem__("status_available", True),
    )),
    ("ok false all parts pass", fail_all_parts_pass_case),
    ("ok false all parts pass unavailable", fail_all_parts_pass_unavailable_case),
]:
    reject_remote(label, mutate)

def set_fail_doc(d, status_available, helper_exit_code):
    d["status_available"] = status_available
    d["helper_exit_code"] = helper_exit_code
    set_parts_failed(d)
    status = "fail" if status_available else "not_available"
    d["result"].update({
        "ok": False,
        "status": status,
        "summary_label": "remote_status_blocked",
        "failure_class": "identity_mismatch",
    })

for label, helper_value in [("false", False), ("zero float", 0.0)]:
    reject_remote("pass helper exit " + label, lambda d, v=helper_value: d.__setitem__("helper_exit_code", v))
for label, helper_value in [("true", True), ("one float", 1.0)]:
    reject_remote(
        "fail helper exit " + label,
        lambda d, v=helper_value: set_fail_doc(d, True, v),
    )
for label, status_value in [("one", 1), ("string", "true")]:
    reject_remote(
        "fail available status_available " + label,
        lambda d, v=status_value: set_fail_doc(d, v, 1),
    )
for label, status_value in [("zero", 0), ("empty", "")]:
    reject_remote(
        "fail unavailable status_available " + label,
        lambda d, v=status_value: set_fail_doc(d, v, 1),
    )

for key in ["result", "certificate", "key_pair", "identity", "trust_chain"]:
    for value in sorted(m.FAILURE_CLASSES):
        def set_failure(d, section=key, value=value):
            if section == "result":
                d["result"]["failure_class"] = value
            else:
                d[section]["failure_class"] = value
        accept_failed(f"failure class {key} {value}", set_failure)
    for value in ["bogus", "", 1, True, [], {}]:
        def set_bad_failure(d, section=key, value=value):
            if section == "result":
                d["result"]["failure_class"] = value
            else:
                d[section]["failure_class"] = value
        reject_failed(f"bad failure class {key} {value!r}", set_bad_failure)

for part in ["certificate", "key_pair", "identity", "trust_chain"]:
    reject_remote(
        f"ok true {part} status fail",
        set_part(part, status="fail", failure_class="identity_mismatch"),
    )
    reject_remote(
        f"ok true {part} status not_available",
        set_part(part, status="not_available", failure_class="identity_mismatch"),
    )
    reject_remote(
        f"ok true {part} failure_class set",
        set_part(part, failure_class="identity_mismatch"),
    )
    reject_failed(
        f"part pass with failure_class {part}",
        set_part(part, status="pass", failure_class="identity_mismatch"),
    )
    reject_failed(
        f"part fail without failure_class {part}",
        set_part(part, failure_class=None),
    )
    reject_failed(
        f"part not_available without failure_class {part}",
        set_part(part, status="not_available", failure_class=None),
    )

failed_field_values = {
    "result": {
        "summary_label": ["unknown", "", 1, 1.5, True, False, None, [], {}],
    },
    "certificate": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "not_before": ["2026-13-01T00:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}],
        "not_after": ["2026-13-01T00:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}],
        "expired": [0, 1, "true", [], {}],
        "not_yet_valid": [0, 1, "true", [], {}],
        "subject_label": ["unknown", "", 1, True, [], {}],
        "issuer_label": ["unknown", "", 1, True, [], {}],
        "public_fingerprint_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "file_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "public_key_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "issuer_digest_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "key_pair": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "public_key_match": [0, 1, "true", [], {}],
        "cert_public_key_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "key_public_key_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "identity": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "expected_uri_label": ["operator/other", "", None, 1, True, [], {}],
        "matches_expected": [0, 1, "true", [], {}],
        "legacy_operator_uri_present": [0, 1, "true", [], {}],
        "classification": ["unknown", "", 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "trust_chain": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "classification": ["unknown", "", 1, True, [], {}],
        "issuer_digest_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "auth_posture": {
        "runs_as_root": [0, 1, "true", None, [], {}],
        "fixed_sudo_used": [0, 1, "true", None, [], {}],
        "noninteractive_auth_required": [0, 1, "true", None, [], {}],
        "direct_read_succeeded": [0, 1, "true", None, [], {}],
        "sudo_prompt_allowed": [0, 1, "true", None, [], {}],
    },
}
failed_field_cases = []
for section, fields in failed_field_values.items():
    for key, values in fields.items():
        for value in values:
            failed_field_cases.append((f"failed {section}.{key} {value!r}", section, key, value))
assert len(failed_field_cases) == 215
failed_field_rows_ran = 0
for label, section, key, value in failed_field_cases:
    reject_failed(label, lambda d, s=section, k=key, v=value: d[s].__setitem__(k, v))
    failed_field_rows_ran += 1
assert failed_field_rows_ran == 215

ok_remote_rejections = [
    ("ok true summary_label blocked", lambda d: d["result"].__setitem__("summary_label", "remote_status_blocked")),
    ("ok true key pair digests differ", lambda d: d["key_pair"].__setitem__("key_public_key_sha256", "5" * 64)),
    (
        "ok true key pair digests both null",
        lambda d: d["key_pair"].update({"cert_public_key_sha256": None, "key_public_key_sha256": None}),
    ),
    (
        "ok true key pair cert digest differs from certificate",
        lambda d: d["key_pair"].update({"cert_public_key_sha256": "5" * 64, "key_public_key_sha256": "5" * 64}),
    ),
    (
        "ok true certificate not_after before not_before",
        lambda d: d["certificate"].__setitem__("not_after", "2025-01-01T00:00:00Z"),
    ),
    ("ok true certificate not_before null", lambda d: d["certificate"].__setitem__("not_before", None)),
    ("ok true certificate not_after null", lambda d: d["certificate"].__setitem__("not_after", None)),
    (
        "ok true certificate public_fingerprint null",
        lambda d: d["certificate"].__setitem__("public_fingerprint_sha256", None),
    ),
    ("ok true certificate file_sha null", lambda d: d["certificate"].__setitem__("file_sha256", None)),
    ("ok true certificate public_key_sha null", lambda d: d["certificate"].__setitem__("public_key_sha256", None)),
    ("ok true trust issuer digest differs", lambda d: d["trust_chain"].__setitem__("issuer_digest_sha256", "5" * 64)),
    ("ok true certificate issuer digest differs", lambda d: d["certificate"].__setitem__("issuer_digest_sha256", "5" * 64)),
    ("ok true certificate issuer digest null", lambda d: d["certificate"].__setitem__("issuer_digest_sha256", None)),
    ("ok true trust issuer digest null", lambda d: d["trust_chain"].__setitem__("issuer_digest_sha256", None)),
]
assert len(ok_remote_rejections) == 14
for label, mutate in ok_remote_rejections:
    reject_remote(label, mutate)

print("ok")
`
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesRemoteCollectorDocumentsAreAccepted(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + fmt.Sprintf(`
import datetime as dt
import hashlib
import importlib.util
import json
import pathlib
import sys
import tempfile

spec = importlib.util.spec_from_file_location("operator_rules_remote", %q)
remote = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = remote
spec.loader.exec_module(remote)

expected_uri = b"spiffe://execution.internal/operator/local"
legacy_uri = b"spiffe://execution.internal/operator"

def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(body)]) + body + content

def cert_with_uri(uri):
    oid = tlv(0x06, bytes.fromhex("551d11"))
    ext = tlv(0x30, oid + tlv(0x04, tlv(0x30, tlv(0x86, uri))))
    block = tlv(0xA3, tlv(0x30, ext))
    alg = tlv(0x30, tlv(0x06, bytes.fromhex("2a864886f70d01010b")) + tlv(0x05, b""))
    name = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, bytes.fromhex("550403")) + tlv(0x0C, b"client.operator"))))
    validity = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"270101000000Z"))
    spki = tlv(0x30, alg + tlv(0x03, b"\x00\x01"))
    version = tlv(0xA0, tlv(0x02, b"\x02"))
    tbs = tlv(0x30, version + tlv(0x02, b"\x01") + alg + name + validity + name + spki + block)
    return tlv(0x30, tbs + alg + tlv(0x03, b"\x00sig"))

expected_der = cert_with_uri(expected_uri)
legacy_der = cert_with_uri(legacy_uri)
collector_hash = "c" * 64

with tempfile.TemporaryDirectory() as tmp_name:
    tmp = pathlib.Path(tmp_name)
    cert = tmp / "operator-client-cert.pem"
    key = tmp / "operator-client-key.pem"
    ca = tmp / "server-client-ca.pem"
    cert.write_bytes(b"certificate-public-bytes")
    key.write_bytes(b"key-private-bytes-not-emitted")
    ca.write_bytes(b"ca-public-bytes")
    paths = remote.Paths(str(cert), str(key), str(ca))

    class Runner:
        def __init__(self, mode):
            self.mode = mode

        def __call__(self, args, input_bytes=None):
            args = tuple(args)
            if args and args[0] == remote.SUDO:
                return remote.CommandResult(1, b"", b"sudo password required")
            if self.mode == "noninteractive_auth_required" and args in remote.sudo_allowlist(paths):
                return remote.CommandResult(1, b"", b"permission denied")
            if args == (remote.OPENSSL, "x509", "-in", str(cert), "-outform", "DER"):
                if self.mode == "identity_mismatch":
                    return remote.CommandResult(0, legacy_der)
                if self.mode == "remote_status_unavailable":
                    return remote.CommandResult(127, b"", b"missing")
                return remote.CommandResult(0, expected_der)
            if args == (remote.OPENSSL, "x509", "-in", str(cert), "-pubkey", "-noout"):
                return remote.CommandResult(0, b"cert-pub-pem")
            if args[:5] == (remote.OPENSSL, "x509", "-in", str(cert), "-noout"):
                if args[-1] == "-dates":
                    if self.mode == "remote_status_unavailable":
                        return remote.CommandResult(125, b"", b"", False, True)
                    if self.mode == "cert_metadata_expired":
                        dates = b"notBefore=Jan  1 00:00:00 2025 GMT\nnotAfter=Jan  2 00:00:00 2025 GMT\n"
                        return remote.CommandResult(0, dates)
                    if self.mode == "cert_metadata_not_yet_valid":
                        dates = b"notBefore=Jan  1 00:00:00 2030 GMT\nnotAfter=Jan  2 00:00:00 2030 GMT\n"
                        return remote.CommandResult(0, dates)
                    dates = b"notBefore=Jan  1 00:00:00 2026 GMT\nnotAfter=Jan  1 00:00:00 2027 GMT\n"
                    return remote.CommandResult(0, dates)
                if args[-1] == "-sha256":
                    return remote.CommandResult(0, ("sha256 Fingerprint=" + "AA:" * 31 + "AA\n").encode())
                if args[-2:] == ("-nameopt", "RFC2253"):
                    return remote.CommandResult(0, b"subject=CN=client.operator\nissuer=CN=operator-ca\n")
            if args[:3] == (remote.OPENSSL, "pkey", "-pubin"):
                return remote.CommandResult(0, b"cert-public-key-der")
            if args[:3] == (remote.OPENSSL, "pkey", "-in"):
                if self.mode == "key_pair_mismatch":
                    return remote.CommandResult(0, b"different-key-der")
                return remote.CommandResult(0, b"cert-public-key-der")
            if args[:2] == (remote.OPENSSL, "verify"):
                if self.mode == "trust_chain_failed":
                    return remote.CommandResult(2, b"", b"verify failed")
                if self.mode == "trust_chain_unavailable":
                    return remote.CommandResult(127, b"", b"missing")
                return remote.CommandResult(0, b"ok\n")
            if args and args[0] == remote.SHA256SUM:
                digest = hashlib.sha256(cert.read_bytes()).hexdigest().encode() + b"  x\n"
                return remote.CommandResult(0, digest)
            if args and args[0] == remote.STAT:
                return remote.CommandResult(0, b"600:0:0:regular file\n")
            return remote.CommandResult(127, b"", b"missing")

    def collect(mode):
        payload = remote.collect_status(
            paths=paths,
            runner=Runner(mode),
            now=lambda: dt.datetime(2026, 7, 27, tzinfo=dt.timezone.utc),
        )
        payload["collector_sha256"] = collector_hash
        return payload

    def final_document(payload, transport_exit_code):
        return m.build_document(m.RouteOutcome(
            generated_at="2026-07-27T00:00:00Z",
            target_hash="a" * 64,
            route_runtime_sha256="b" * 64,
            collector_sha256=collector_hash,
            source_rev=None,
            live_contact_attempted=True,
            failure_class=None,
            transport_exit_code=transport_exit_code,
            helper_exit_code=payload["helper_exit_code"],
            remote=payload,
        ))

    expected_failures = {
        "success": None,
        "cert_metadata_expired": "cert_metadata_expired",
        "cert_metadata_not_yet_valid": "cert_metadata_not_yet_valid",
        "key_pair_mismatch": "key_pair_mismatch",
        "identity_mismatch": "identity_mismatch",
        "trust_chain_failed": "trust_chain_failed",
        "trust_chain_unavailable": "trust_chain_unavailable",
        "remote_status_unavailable": "remote_status_unavailable",
        "noninteractive_auth_required": "noninteractive_auth_required",
    }
    for mode, want_failure in sorted(expected_failures.items()):
        payload = collect(mode)
        assert payload["result"]["failure_class"] == want_failure, (mode, payload)
        m.validate_remote_protocol(payload, collector_hash)
        document = final_document(payload, payload["helper_exit_code"])
        m.validate_final_document(document)

    for failure in sorted(m.FAILURE_CLASSES):
        payload = remote.safe_failure_payload(collector_hash, failure)
        assert payload["result"]["failure_class"] == failure, (failure, payload)
        m.validate_remote_protocol(payload, collector_hash)

    safe_failure = remote.safe_failure_payload(collector_hash, "remote_status_unavailable")
    m.validate_final_document(final_document(safe_failure, safe_failure["helper_exit_code"]))
    parse_failure = remote.safe_failure_payload("", "remote_status_unavailable")
    m.validate_remote_protocol(parse_failure, "")

print("ok")
`, p0vRemoteCollectorPath())
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesBuildDocumentClassificationAndEmission(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import copy
import io
import json
import types

def refuse(label, kind, fn):
    try:
        fn()
    except kind as exc:
        print(f"refused {label}: {type(exc).__name__}")
        return
    except Exception as exc:
        print(f"wrong refusal {label}: {type(exc).__name__}")
        raise
    raise AssertionError(f"accepted {label}")

def remote(ok=True, failure=None, helper_exit=0, status_available=True,
           noninteractive_auth_required=False, fixed_sudo_used=False):
    status = "pass" if ok else ("not_available" if not status_available else "fail")
    return {
        "protocol_version": m.REMOTE_PROTOCOL_VERSION,
        "collector_sha256": "b" * 64,
        "helper_exit_code": helper_exit,
        "status_available": status_available,
        "result": {
            "status": status,
            "ok": ok,
            "summary_label": "remote_status_passed" if ok else "remote_status_blocked",
            "failure_class": failure,
        },
        "auth_posture": {
            "runs_as_root": False,
            "fixed_sudo_used": fixed_sudo_used,
            "noninteractive_auth_required": noninteractive_auth_required,
            "direct_read_succeeded": True,
            "sudo_prompt_allowed": False,
        },
        "certificate": {
            "status": "pass" if ok else "not_available",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "expired": False,
            "not_yet_valid": False,
            "public_fingerprint_sha256": "1" * 64,
            "file_sha256": "2" * 64,
            "public_key_sha256": "3" * 64,
            "subject_label": "client_operator",
            "issuer_label": "issuer_present",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": failure,
        },
        "key_pair": {
            "status": "pass" if ok else "not_available",
            "public_key_match": True if ok else None,
            "cert_public_key_sha256": "3" * 64,
            "key_public_key_sha256": "3" * 64,
            "failure_class": failure,
        },
        "identity": {
            "status": "pass" if ok else "not_available",
            "expected_uri_label": "operator/local",
            "matches_expected": True if ok else None,
            "legacy_operator_uri_present": False if ok else None,
            "classification": "expected_operator_local_identity",
            "failure_class": failure,
        },
        "trust_chain": {
            "status": "pass" if ok else "not_available",
            "classification": "trusted_by_fixed_ca",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": failure,
        },
        "file_posture": {
            "certificate": "owner_only_or_root_controlled",
            "key": "owner_only_or_root_controlled",
            "trust_bundle": "owner_only_or_root_controlled",
            "safe_mode_labels": [
                "fixed_operator_cert_path",
                "fixed_operator_key_path",
                "fixed_server_client_ca_path",
            ],
        },
        "redaction": {
            "private_key_pem_bodies_included": False,
            "certificate_pem_bodies_included": False,
            "raw_stdout_retained": False,
            "raw_stderr_retained": False,
            "raw_logs_retained": False,
            "env_values_included": False,
            "remote_paths_included": False,
            "endpoint_secrets_included": False,
            "raw_openssl_output_included": False,
            "raw_exceptions_included": False,
            "command_strings_included": False,
        },
    }

def outcome(remote_obj=None, failure_class=None, live_contact_attempted=True,
            transport_exit_code=0, helper_exit_code=0):
    return m.RouteOutcome(
        generated_at="2026-08-01T00:00:00Z",
        target_hash="a" * 64,
        route_runtime_sha256="c" * 64,
        collector_sha256="b" * 64,
        source_rev=None,
        live_contact_attempted=live_contact_attempted,
        failure_class=failure_class,
        transport_exit_code=transport_exit_code,
        helper_exit_code=helper_exit_code,
        remote=remote_obj,
    )

success_remote = remote()
success_doc = m.build_document(outcome(remote_obj=success_remote))
expected_doc = {
    "schema_version": "execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.v1",
    "route": {
        "id": "operator-healthcheck-tls-status-noninteractive",
        "version": "v1",
        "owner_repo": "execution-substrate",
        "requires_interactive_tty": False,
        "supports_noninteractive": True,
        "scheduled_execution_allowed": False,
        "current_status": "implemented",
    },
    "generated_at": "2026-08-01T00:00:00Z",
    "target": {"kind": "ssh_target_sha256", "sha256": "a" * 64},
    "provenance": {
        "route_runtime_sha256": "c" * 64,
        "remote_collector_sha256": "b" * 64,
        "internal_protocol_version": "execution-substrate.remote-alpha.operator-healthcheck-tls-status-noninteractive.remote.v1",
        "source_revision": None,
    },
    "live_contact_attempted": True,
    "status_available": True,
    "result": {
        "status": "pass",
        "ok": True,
        "summary": "operator_healthcheck_tls_status_passed",
    },
    "failure_class": None,
    "exit_codes": {"facade_exit_code": None, "transport_exit_code": 0, "helper_exit_code": 0},
    "auth_posture": {
        "ssh_batch_mode": "used",
        "tty_required": False,
        "pseudo_tty_created": False,
        "sudo_prompt_allowed": False,
        "password_prompt_observed": False,
        "noninteractive_ready": True,
        "fixed_sudo_used": False,
    },
    "certificate": success_remote["certificate"],
    "key_pair": success_remote["key_pair"],
    "identity": success_remote["identity"],
    "trust_chain": success_remote["trust_chain"],
    "redaction": m.default_redaction(),
    "non_authority_labels": [
        "evidence_projection_only",
        "not_cp_run_control",
        "not_im_readiness_authority",
        "not_es_runtime_truth",
        "not_maintenance_agent_authority",
        "not_bridge_authority",
        "not_coordinator_authority",
        "not_production_readiness",
        "not_operational_acceptance",
        "not_live_proof",
        "not_renewal_authority",
    ],
    "owning_repo_contract_labels": {
        "route_contract_owner": "execution-substrate",
        "profile_diagnostic_owner": "control-plane",
        "profile_provenance_owner": "infrastructure-manager",
        "scheduler_summary_owner": "maintenance-agent",
        "bridge_projection_owner": "bridge",
    },
    "profile_lineage_hints": {
        "profile_refresh_may_be_needed": False,
        "cp_diagnose_remote_profile_rerun_may_be_needed": False,
        "mutates_profile": False,
        "lineage_authority": "none",
    },
}
assert success_doc == expected_doc
assert m.validate_final_document(success_doc) == m.canonical_json_bytes(success_doc)

expected_summaries = {
    "ssh_batch_mode_failed": "no_prompt_ssh_transport_failed",
    "remote_status_unavailable": "remote_status_unavailable",
    "unexpected_output_shape": "remote_protocol_shape_invalid",
    "forbidden_output_material": "forbidden_output_material_detected",
    "noninteractive_auth_required": "noninteractive_auth_required",
    "cert_metadata_expired": "certificate_expired",
    "cert_metadata_not_yet_valid": "certificate_not_yet_valid",
    "trust_chain_unavailable": "trust_chain_unavailable",
    "trust_chain_failed": "trust_chain_failed",
    "identity_mismatch": "identity_mismatch",
    "key_pair_mismatch": "key_pair_mismatch",
    "remote_status_failed": "remote_status_failed",
    "local_runtime_failed": "local_runtime_failed",
}
for failure_class in sorted(m.FAILURE_CLASSES):
    local_failure = failure_class == "local_runtime_failed"
    document = m.build_document(outcome(
        remote_obj=None,
        failure_class=failure_class,
        live_contact_attempted=not local_failure,
        transport_exit_code=None,
        helper_exit_code=None,
    ))
    assert document["failure_class"] == failure_class
    assert document["result"] == {
        "status": "not_available",
        "ok": False,
        "summary": expected_summaries[failure_class],
    }
    assert document["status_available"] is False
    assert document["live_contact_attempted"] is (not local_failure)
    refreshed = failure_class in {"cert_metadata_expired", "identity_mismatch", "trust_chain_failed"}
    assert document["profile_lineage_hints"] == {
        "profile_refresh_may_be_needed": refreshed,
        "cp_diagnose_remote_profile_rerun_may_be_needed": refreshed,
        "mutates_profile": False,
        "lineage_authority": "none",
    }
    assert document["auth_posture"] == {
        "ssh_batch_mode": "used" if not local_failure else "not_attempted",
        "tty_required": False,
        "pseudo_tty_created": False,
        "sudo_prompt_allowed": False,
        "password_prompt_observed": False,
        "noninteractive_ready": False,
        "fixed_sudo_used": False,
    }
    assert document["certificate"] == m.default_status_objects()[0]
    assert document["key_pair"] == m.default_status_objects()[1]
    assert document["identity"] == m.default_status_objects()[2]
    assert document["trust_chain"] == m.default_status_objects()[3]
    assert document["exit_codes"] == {
        "facade_exit_code": None,
        "transport_exit_code": None,
        "helper_exit_code": None,
    }
    if local_failure:
        assert m.validate_final_document(document) == m.canonical_json_bytes(document)

unknown_doc = m.build_document(outcome(
    remote_obj=None,
    failure_class="not_a_failure_class",
    live_contact_attempted=True,
    transport_exit_code=5,
    helper_exit_code=None,
))
assert unknown_doc["failure_class"] == "remote_status_failed"
assert unknown_doc["result"]["summary"] == "remote_status_failed"
assert unknown_doc["result"]["status"] == "not_available"

blocked_remote = remote(
    ok=False,
    failure="noninteractive_auth_required",
    helper_exit=1,
    status_available=False,
    noninteractive_auth_required=True,
    fixed_sudo_used=True,
)
blocked_doc = m.build_document(outcome(
    remote_obj=blocked_remote,
    failure_class=None,
    live_contact_attempted=True,
    transport_exit_code=1,
    helper_exit_code=1,
))
assert blocked_doc["failure_class"] == "noninteractive_auth_required"
assert blocked_doc["result"] == {
    "status": "not_available",
    "ok": False,
    "summary": "noninteractive_auth_required",
}
assert blocked_doc["status_available"] is False
assert blocked_doc["exit_codes"] == {
    "facade_exit_code": None,
    "transport_exit_code": 1,
    "helper_exit_code": 1,
}
assert blocked_doc["auth_posture"]["noninteractive_ready"] is False
assert blocked_doc["auth_posture"]["fixed_sudo_used"] is True
assert blocked_doc["auth_posture"]["ssh_batch_mode"] == "used"
assert m.validate_final_document(blocked_doc) == m.canonical_json_bytes(blocked_doc)

failed_remote = remote(ok=False, failure="cert_metadata_expired", helper_exit=1, status_available=True)
failed_doc = m.build_document(outcome(
    remote_obj=failed_remote,
    failure_class=None,
    live_contact_attempted=True,
    transport_exit_code=1,
    helper_exit_code=1,
))
assert failed_doc["failure_class"] == "cert_metadata_expired"
assert failed_doc["result"] == {
    "status": "fail",
    "ok": False,
    "summary": "certificate_expired",
}
assert failed_doc["status_available"] is True
assert failed_doc["profile_lineage_hints"]["profile_refresh_may_be_needed"] is True
assert failed_doc["profile_lineage_hints"]["cp_diagnose_remote_profile_rerun_may_be_needed"] is True
assert m.validate_final_document(failed_doc) == m.canonical_json_bytes(failed_doc)

conditional_remote = remote(
    noninteractive_auth_required=True,
    fixed_sudo_used=True,
)
conditional_doc = m.build_document(outcome(
    remote_obj=conditional_remote,
    failure_class="identity_mismatch",
    live_contact_attempted=True,
    transport_exit_code=0,
    helper_exit_code=0,
))
assert conditional_doc["failure_class"] == "identity_mismatch"
assert conditional_doc["result"] == {
    "status": "fail",
    "ok": False,
    "summary": "identity_mismatch",
}
assert conditional_doc["auth_posture"]["noninteractive_ready"] is False
assert conditional_doc["auth_posture"]["fixed_sudo_used"] is True
assert conditional_doc["profile_lineage_hints"]["profile_refresh_may_be_needed"] is True
assert m.validate_final_document(conditional_doc) == m.canonical_json_bytes(conditional_doc)

classification_remote = remote()
classification_remote["result"]["failure_class"] = "identity_mismatch"
classification_remote["certificate"]["failure_class"] = "cert_metadata_expired"
classification_remote["key_pair"]["failure_class"] = "key_pair_mismatch"
classification_remote["identity"]["failure_class"] = "trust_chain_failed"
classification_remote["trust_chain"]["failure_class"] = "remote_status_failed"
assert m.classify_remote_failure(classification_remote) == "identity_mismatch"
classification_remote["result"]["failure_class"] = None
assert m.classify_remote_failure(classification_remote) == "cert_metadata_expired"
classification_remote["certificate"]["failure_class"] = None
assert m.classify_remote_failure(classification_remote) == "key_pair_mismatch"
classification_remote["key_pair"]["failure_class"] = None
assert m.classify_remote_failure(classification_remote) == "trust_chain_failed"
classification_remote["identity"]["failure_class"] = None
assert m.classify_remote_failure(classification_remote) == "remote_status_failed"
classification_remote["trust_chain"]["failure_class"] = None
assert m.classify_remote_failure(classification_remote) is None
classification_remote["result"]["ok"] = False
assert m.classify_remote_failure(classification_remote) == "remote_status_failed"
classification_remote["result"]["failure_class"] = "bogus"
refuse("classify invalid failure class", m.ProtocolError, lambda: m.classify_remote_failure(classification_remote))

assert m.canonical_json_bytes({"b": 1, "a": "caf\u00e9"}) == b'{"a":"caf\xc3\xa9","b":1}\n'
assert m.canonical_json_bytes({"z": None, "a": [True, 2]}) == b'{"a":[true,2],"z":null}\n'

class Capture:
    def __init__(self):
        self.buffer = io.BytesIO()

    def write(self, text):
        data = text.encode("utf-8")
        self.buffer.write(data)
        return len(text)

    def flush(self):
        return None

saved_sys = m.sys
fake_sys = types.SimpleNamespace(stdout=Capture(), stderr=Capture())
m.sys = fake_sys
try:
    assert m.emit_document(success_doc) == 0
    assert fake_sys.stdout.buffer.getvalue() == m.canonical_json_bytes(success_doc)
    fake_sys.stdout.buffer.seek(0)
    fake_sys.stdout.buffer.truncate()
    assert m.emit_document(blocked_doc) == 1
    assert fake_sys.stdout.buffer.getvalue() == m.canonical_json_bytes(blocked_doc)
    fake_sys.stdout.buffer.seek(0)
    fake_sys.stdout.buffer.truncate()
    bad_doc = copy.deepcopy(success_doc)
    bad_doc["schema_version"] = "wrong"
    refuse("emit validates final schema", m.FinalSchemaError, lambda: m.emit_document(bad_doc))
    assert fake_sys.stdout.buffer.getvalue() == b""
finally:
    m.sys = saved_sys

print("ok")
`
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesFinalSchemaValidation(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import copy
import json

def refuse(label, kind, fn):
    try:
        fn()
    except kind as exc:
        print(f"refused {label}: {type(exc).__name__}")
        return
    except Exception as exc:
        print(f"wrong refusal {label}: {type(exc).__name__}")
        raise
    raise AssertionError(f"accepted {label}")

def good_remote():
    return {
        "protocol_version": m.REMOTE_PROTOCOL_VERSION,
        "collector_sha256": "b" * 64,
        "helper_exit_code": 0,
        "status_available": True,
        "result": {
            "status": "pass",
            "ok": True,
            "summary_label": "remote_status_passed",
            "failure_class": None,
        },
        "auth_posture": {
            "runs_as_root": False,
            "fixed_sudo_used": False,
            "noninteractive_auth_required": False,
            "direct_read_succeeded": True,
            "sudo_prompt_allowed": False,
        },
        "certificate": {
            "status": "pass",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "expired": False,
            "not_yet_valid": False,
            "public_fingerprint_sha256": "1" * 64,
            "file_sha256": "2" * 64,
            "public_key_sha256": "3" * 64,
            "subject_label": "client_operator",
            "issuer_label": "issuer_present",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": None,
        },
        "key_pair": {
            "status": "pass",
            "public_key_match": True,
            "cert_public_key_sha256": "3" * 64,
            "key_public_key_sha256": "3" * 64,
            "failure_class": None,
        },
        "identity": {
            "status": "pass",
            "expected_uri_label": "operator/local",
            "matches_expected": True,
            "legacy_operator_uri_present": False,
            "classification": "expected_operator_local_identity",
            "failure_class": None,
        },
        "trust_chain": {
            "status": "pass",
            "classification": "trusted_by_fixed_ca",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": None,
        },
        "file_posture": {
            "certificate": "owner_only_or_root_controlled",
            "key": "owner_only_or_root_controlled",
            "trust_bundle": "owner_only_or_root_controlled",
            "safe_mode_labels": [
                "fixed_operator_cert_path",
                "fixed_operator_key_path",
                "fixed_server_client_ca_path",
            ],
        },
        "redaction": {
            "private_key_pem_bodies_included": False,
            "certificate_pem_bodies_included": False,
            "raw_stdout_retained": False,
            "raw_stderr_retained": False,
            "raw_logs_retained": False,
            "env_values_included": False,
            "remote_paths_included": False,
            "endpoint_secrets_included": False,
            "raw_openssl_output_included": False,
            "raw_exceptions_included": False,
            "command_strings_included": False,
        },
    }

def make_doc(remote_obj=None, failure_class=None, live_contact_attempted=True,
             transport_exit_code=0, helper_exit_code=0):
    return m.build_document(m.RouteOutcome(
        generated_at="2026-08-01T00:00:00Z",
        target_hash="a" * 64,
        route_runtime_sha256="c" * 64,
        collector_sha256="b" * 64,
        source_rev=None,
        live_contact_attempted=live_contact_attempted,
        failure_class=failure_class,
        transport_exit_code=transport_exit_code,
        helper_exit_code=helper_exit_code,
        remote=remote_obj,
    ))

success_doc = make_doc(remote_obj=good_remote())
assert m.validate_final_document(success_doc) == m.canonical_json_bytes(success_doc)
failure_doc = make_doc(
    remote_obj=None,
    failure_class="ssh_batch_mode_failed",
    live_contact_attempted=True,
    transport_exit_code=255,
    helper_exit_code=None,
)
assert m.validate_final_document(failure_doc) == m.canonical_json_bytes(failure_doc)
local_failure_doc = make_doc(
    remote_obj=None,
    failure_class="local_runtime_failed",
    live_contact_attempted=True,
    transport_exit_code=None,
    helper_exit_code=None,
)
assert m.validate_final_document(local_failure_doc) == m.canonical_json_bytes(local_failure_doc)

def reject_doc(label, mutate, kind=m.FinalSchemaError):
    doc = copy.deepcopy(success_doc)
    mutate(doc)
    refuse(label, kind, lambda: m.validate_final_document(doc))

def reject_named_doc(label, base, mutate, kind=m.FinalSchemaError):
    doc = copy.deepcopy(base)
    mutate(doc)
    refuse(label, kind, lambda: m.validate_final_document(doc))

for bad in [None, [], "x", 1, True]:
    refuse("nonobject final document " + type(bad).__name__, m.FinalSchemaError, lambda bad=bad: m.validate_final_document(bad))

for key in sorted(m.FINAL_TOP_LEVEL_KEYS):
    reject_doc("missing top " + key, lambda d, key=key: d.pop(key))
reject_doc("unknown top key", lambda d: d.__setitem__("extra", True))

for key, allowed in sorted(m.FINAL_NESTED_KEYS.items()):
    for sub in sorted(allowed):
        reject_doc(f"missing {key}.{sub}", lambda d, key=key, sub=sub: d[key].pop(sub))
    reject_doc(f"unknown {key} key", lambda d, key=key: d[key].__setitem__("extra", True))
    for bad in [None, [], "x", 1, True]:
        reject_doc(f"nonobject {key} {type(bad).__name__}", lambda d, key=key, bad=bad: d.__setitem__(key, bad))

for obj in ["certificate", "key_pair", "identity", "trust_chain"]:
    for sub in sorted(m.REMOTE_NESTED_KEYS[obj]):
        reject_doc(f"missing {obj}.{sub}", lambda d, obj=obj, sub=sub: d[obj].pop(sub))
    reject_doc(f"unknown {obj} key", lambda d, obj=obj: d[obj].__setitem__("extra", True))
    for bad in [None, [], "x", 1, True]:
        reject_doc(f"nonobject {obj} {type(bad).__name__}", lambda d, obj=obj, bad=bad: d.__setitem__(obj, bad))

for value in ["wrong", "", 1, None, True, [], {}]:
    reject_doc(f"schema version {value!r}", lambda d, v=value: d.__setitem__("schema_version", v))
for key, values in [
    ("id", ["other", "", None, 1, True]),
    ("version", ["v2", "", None, 1]),
    ("owner_repo", ["other", "", None, 1]),
    ("requires_interactive_tty", [0, 1, True, None, "false", []]),
    ("supports_noninteractive", [0, 1, False, None, "true", []]),
    ("scheduled_execution_allowed", [0, 1, True, None, "false", []]),
    ("current_status", ["other", "", None, 1]),
]:
    for value in values:
        reject_doc(f"route.{key} {value!r}", lambda d, key=key, v=value: d["route"].__setitem__(key, v))

for value in ["yesterday", "", "2026-01-01T00:00:00+00:00", "2026-13-01T00:00:00Z", None, 1, True, [], {}]:
    reject_doc(f"generated_at {value!r}", lambda d, v=value: d.__setitem__("generated_at", v))
for value in ["other", "", None, 1, True]:
    reject_doc(f"target.kind {value!r}", lambda d, v=value: d["target"].__setitem__("kind", v))
for value in ["not-a-hash", "a" * 63, "a" * 65, "A" * 64, "g" * 64, None, 1, True, [], {}]:
    reject_doc(f"target.sha256 {value!r}", lambda d, v=value: d["target"].__setitem__("sha256", v))
for key in ["route_runtime_sha256", "remote_collector_sha256"]:
    for value in ["not-a-hash", "a" * 63, "A" * 64, None, 1, True, [], {}]:
        reject_doc(f"provenance.{key} {value!r}", lambda d, key=key, v=value: d["provenance"].__setitem__(key, v))
for value in ["wrong", "", None, 1, True]:
    reject_doc(f"provenance.internal_protocol_version {value!r}", lambda d, v=value: d["provenance"].__setitem__("internal_protocol_version", v))
for value in ["ABC", "a" * 40, 0, 1, True, [], {}]:
    reject_doc(f"provenance.source_revision {value!r}", lambda d, v=value: d["provenance"].__setitem__("source_revision", v))
for key in ["live_contact_attempted", "status_available"]:
    for value in [0, 1, "true", "false", None, [], {}]:
        reject_doc(f"{key} {value!r}", lambda d, key=key, v=value: d.__setitem__(key, v))
for value in ["bogus", "", 1, True, False, [], {}]:
    reject_doc(f"failure_class {value!r}", lambda d, v=value: d.__setitem__("failure_class", v))

for value in ["unknown", "", "PASS", None, 1, True, [], {}]:
    reject_doc(f"result.status {value!r}", lambda d, v=value: d["result"].__setitem__("status", v))
for value in [0, 1, "true", "false", None, [], {}]:
    reject_doc(f"result.ok {value!r}", lambda d, v=value: d["result"].__setitem__("ok", v))
for value in ["wrong", "", None, 1, True, "certificate_expired", "remote_status_failed"]:
    reject_doc(f"result.summary {value!r}", lambda d, v=value: d["result"].__setitem__("summary", v))

for value in [0, 1, "0", False, True, [], {}]:
    reject_doc(f"exit_codes.facade_exit_code {value!r}", lambda d, v=value: d["exit_codes"].__setitem__("facade_exit_code", v))
for key in ["transport_exit_code", "helper_exit_code"]:
    for value in [True, False, 1.0, "0", [], {}]:
        reject_doc(f"exit_codes.{key} {value!r}", lambda d, key=key, v=value: d["exit_codes"].__setitem__(key, v))
for value in ["used", "not_attempted"]:
    doc = copy.deepcopy(success_doc)
    doc["auth_posture"]["ssh_batch_mode"] = value
    assert m.validate_final_document(doc) == m.canonical_json_bytes(doc)
for value in ["unknown", "", None, 1, True, [], {}]:
    reject_doc(f"auth_posture.ssh_batch_mode {value!r}", lambda d, v=value: d["auth_posture"].__setitem__("ssh_batch_mode", v))
for key in [
    "tty_required",
    "pseudo_tty_created",
    "sudo_prompt_allowed",
    "password_prompt_observed",
    "noninteractive_ready",
    "fixed_sudo_used",
]:
    for value in [0, 1, "true", "false", None, [], {}]:
        reject_doc(f"auth_posture.{key} {value!r}", lambda d, key=key, v=value: d["auth_posture"].__setitem__(key, v))
for key in ["tty_required", "pseudo_tty_created", "sudo_prompt_allowed", "password_prompt_observed"]:
    reject_doc(f"auth_posture.{key} true", lambda d, key=key: d["auth_posture"].__setitem__(key, True))
doc = copy.deepcopy(success_doc)
doc["auth_posture"]["fixed_sudo_used"] = not doc["auth_posture"]["fixed_sudo_used"]
assert m.validate_final_document(doc) == m.canonical_json_bytes(doc)
for value in [False, True]:
    doc = copy.deepcopy(failure_doc)
    doc["auth_posture"]["noninteractive_ready"] = value
    assert m.validate_final_document(doc) == m.canonical_json_bytes(doc)

for field, values in [
    ("certificate", [
        ("status", ["unknown", "", 1, True, None]),
        ("not_before", ["2026-13-01T00:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}]),
        ("not_after", ["2026-13-01T00:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}]),
        ("expired", [0, 1, "true", [], {}]),
        ("not_yet_valid", [0, 1, "true", [], {}]),
        ("public_fingerprint_sha256", ["a" * 63, "A" * 64, 1, True, [], {}]),
        ("file_sha256", ["a" * 63, "A" * 64, 1, True, [], {}]),
        ("public_key_sha256", ["a" * 63, "A" * 64, 1, True, [], {}]),
        ("issuer_digest_sha256", ["a" * 63, "A" * 64, 1, True, [], {}]),
        ("subject_label", ["unknown", "", 1, True, [], {}]),
        ("issuer_label", ["unknown", "", 1, True, [], {}]),
        ("failure_class", ["bogus", "", 1, True, [], {}]),
    ]),
    ("key_pair", [
        ("status", ["unknown", "", 1, True, None]),
        ("public_key_match", [0, 1, "true", [], {}]),
        ("cert_public_key_sha256", ["a" * 63, "A" * 64, 1, True, [], {}]),
        ("key_public_key_sha256", ["a" * 63, "A" * 64, 1, True, [], {}]),
        ("failure_class", ["bogus", "", 1, True, [], {}]),
    ]),
    ("identity", [
        ("status", ["unknown", "", 1, True, None]),
        ("expected_uri_label", ["operator/other", "", None, 1, True, [], {}]),
        ("matches_expected", [0, 1, "true", [], {}]),
        ("legacy_operator_uri_present", [0, 1, "true", [], {}]),
        ("classification", ["unknown", "", 1, True, [], {}]),
        ("failure_class", ["bogus", "", 1, True, [], {}]),
    ]),
    ("trust_chain", [
        ("status", ["unknown", "", 1, True, None]),
        ("classification", ["unknown", "", 1, True, [], {}]),
        ("issuer_digest_sha256", ["a" * 63, "A" * 64, 1, True, [], {}]),
        ("failure_class", ["bogus", "", 1, True, [], {}]),
    ]),
]:
    for key, values in values:
        for value in values:
            reject_doc(
                f"{field}.{key} {value!r}",
                lambda d, field=field, key=key, v=value: d[field].__setitem__(key, v),
            )

failed_field_values = {
    "certificate": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "not_before": ["2026-13-01T00:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}],
        "not_after": ["2026-13-01T00:00:00Z", "2026-01-01T00:00:00", 1, True, [], {}],
        "expired": [0, 1, "true", [], {}],
        "not_yet_valid": [0, 1, "true", [], {}],
        "subject_label": ["unknown", "", 1, True, [], {}],
        "issuer_label": ["unknown", "", 1, True, [], {}],
        "public_fingerprint_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "file_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "public_key_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "issuer_digest_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "key_pair": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "public_key_match": [0, 1, "true", [], {}],
        "cert_public_key_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "key_public_key_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "identity": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "expected_uri_label": ["operator/other", "", None, 1, True, [], {}],
        "matches_expected": [0, 1, "true", [], {}],
        "legacy_operator_uri_present": [0, 1, "true", [], {}],
        "classification": ["unknown", "", 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "trust_chain": {
        "status": ["unknown", "", 1, True, None, [], {}],
        "classification": ["unknown", "", 1, True, [], {}],
        "issuer_digest_sha256": ["a" * 63, "a" * 65, "A" * 64, "g" * 64, 1, True, [], {}],
        "failure_class": ["bogus", "", 1, True, [], {}],
    },
    "auth_posture": {
        "noninteractive_ready": [0, 1, "true", "false", "unknown", None, [], {}],
    },
}
failed_field_cases = []
for section, fields in failed_field_values.items():
    for key, values in fields.items():
        for value in values:
            failed_field_cases.append((f"failed {section}.{key} {value!r}", section, key, value))
assert len(failed_field_cases) == 184
failed_field_rows_ran = 0
for label, section, key, value in failed_field_cases:
    reject_named_doc(
        label,
        failure_doc,
        lambda d, s=section, k=key, v=value: d[s].__setitem__(k, v),
    )
    failed_field_rows_ran += 1
assert failed_field_rows_ran == 184

for key in sorted(m.default_redaction()):
    reject_doc(f"missing redaction.{key}", lambda d, key=key: d["redaction"].pop(key))
reject_doc("unknown redaction key", lambda d: d["redaction"].__setitem__("extra", False))
for value in [False, True, "", "FAIL", 1, None, [], {}]:
    reject_doc(f"redaction.forbidden_material_scan {value!r}", lambda d, v=value: d["redaction"].__setitem__("forbidden_material_scan", v))
for value in [False, "true", 1, None, [], {}]:
    reject_doc(f"redaction.final_schema_validated {value!r}", lambda d, v=value: d["redaction"].__setitem__("final_schema_validated", v))
for key in sorted(m.default_redaction()):
    if key in {"forbidden_material_scan", "final_schema_validated"}:
        continue
    for value in [True, 0, 1, "false", "true", None, [], {}]:
        reject_doc(f"redaction.{key} {value!r}", lambda d, key=key, v=value: d["redaction"].__setitem__(key, v))

for value in [
    list(reversed(m.EXPECTED_NON_AUTHORITY_LABELS)),
    m.EXPECTED_NON_AUTHORITY_LABELS[1:],
    m.EXPECTED_NON_AUTHORITY_LABELS + ["extra"],
    m.EXPECTED_NON_AUTHORITY_LABELS + [m.EXPECTED_NON_AUTHORITY_LABELS[0]],
    m.EXPECTED_NON_AUTHORITY_LABELS[:-1],
    "not-a-list",
    None,
    1,
    {},
]:
    reject_doc(f"non_authority_labels {type(value).__name__}", lambda d, v=value: d.__setitem__("non_authority_labels", v))
for key in sorted(m.FINAL_NESTED_KEYS["owning_repo_contract_labels"]):
    reject_doc(f"missing owners.{key}", lambda d, key=key: d["owning_repo_contract_labels"].pop(key))
reject_doc("unknown owners key", lambda d: d["owning_repo_contract_labels"].__setitem__("extra", "x"))
for key, value in [
    ("route_contract_owner", "other"),
    ("route_contract_owner", None),
    ("profile_diagnostic_owner", "other"),
    ("profile_provenance_owner", "other"),
    ("scheduler_summary_owner", "other"),
    ("bridge_projection_owner", "other"),
]:
    reject_doc(f"owners.{key} {value!r}", lambda d, key=key, v=value: d["owning_repo_contract_labels"].__setitem__(key, v))
for value in ["not-a-dict", None, [], 1]:
    reject_doc(f"owners {value!r}", lambda d, v=value: d.__setitem__("owning_repo_contract_labels", v))
for key in ["profile_refresh_may_be_needed", "cp_diagnose_remote_profile_rerun_may_be_needed", "mutates_profile"]:
    for value in [0, 1, "true", "false", None, [], {}]:
        reject_doc(f"lineage.{key} {value!r}", lambda d, key=key, v=value: d["profile_lineage_hints"].__setitem__(key, v))
for key in ["profile_refresh_may_be_needed", "cp_diagnose_remote_profile_rerun_may_be_needed"]:
    doc = copy.deepcopy(success_doc)
    doc["profile_lineage_hints"][key] = True
    assert m.validate_final_document(doc) == m.canonical_json_bytes(doc)
reject_doc("lineage mutates profile", lambda d: d["profile_lineage_hints"].__setitem__("mutates_profile", True))
for value in ["other", "", None, 1, True, [], {}]:
    reject_doc(f"lineage.lineage_authority {value!r}", lambda d, v=value: d["profile_lineage_hints"].__setitem__("lineage_authority", v))

def final_part(part, **fields):
    return lambda d: d[part].update(fields)

ok_final_rejections = []
for part in ["certificate", "key_pair", "identity", "trust_chain"]:
    ok_final_rejections.extend([
        (f"ok final {part} status fail", final_part(part, status="fail")),
        (f"ok final {part} status not_available", final_part(part, status="not_available")),
        (f"ok final {part} failure_class set", final_part(part, failure_class="identity_mismatch")),
    ])
ok_final_rejections.extend([
    ("ok final certificate expired true", final_part("certificate", expired=True)),
    ("ok final certificate expired null", final_part("certificate", expired=None)),
    ("ok final certificate not_yet_valid true", final_part("certificate", not_yet_valid=True)),
    ("ok final certificate not_yet_valid null", final_part("certificate", not_yet_valid=None)),
    ("ok final key_pair match false", final_part("key_pair", public_key_match=False)),
    ("ok final key_pair match null", final_part("key_pair", public_key_match=None)),
    ("ok final identity matches false", final_part("identity", matches_expected=False)),
    ("ok final identity matches null", final_part("identity", matches_expected=None)),
    ("ok final identity legacy true", final_part("identity", legacy_operator_uri_present=True)),
    ("ok final identity legacy null", final_part("identity", legacy_operator_uri_present=None)),
    ("ok final auth noninteractive_ready false", final_part("auth_posture", noninteractive_ready=False)),
])
for classification in sorted(m.IDENTITY_CLASSIFICATIONS):
    if classification != "expected_operator_local_identity":
        ok_final_rejections.append((
            f"ok final identity classification {classification}",
            final_part("identity", classification=classification),
        ))
ok_final_rejections.append((
    "ok final identity classification null",
    final_part("identity", classification=None),
))
for classification in sorted(m.TRUST_CLASSIFICATIONS):
    if classification != "trusted_by_fixed_ca":
        ok_final_rejections.append((
            f"ok final trust classification {classification}",
            final_part("trust_chain", classification=classification),
        ))
ok_final_rejections.append((
    "ok final trust classification null",
    final_part("trust_chain", classification=None),
))
for label, mutate in ok_final_rejections:
    reject_doc(label, mutate)

both_issuer_digests_null = copy.deepcopy(success_doc)
both_issuer_digests_null["certificate"]["issuer_digest_sha256"] = None
both_issuer_digests_null["trust_chain"]["issuer_digest_sha256"] = None
assert m.validate_final_document(both_issuer_digests_null) == m.canonical_json_bytes(both_issuer_digests_null)

ok_final_argument_rejections = [
    ("ok final key pair digests differ", final_part("key_pair", key_public_key_sha256="5" * 64)),
    (
        "ok final key pair digests both null",
        lambda d: d["key_pair"].update({"cert_public_key_sha256": None, "key_public_key_sha256": None}),
    ),
    (
        "ok final key pair cert digest differs from certificate",
        lambda d: d["key_pair"].update({"cert_public_key_sha256": "5" * 64, "key_public_key_sha256": "5" * 64}),
    ),
    (
        "ok final certificate not_after before not_before",
        lambda d: d["certificate"].__setitem__("not_after", "2025-01-01T00:00:00Z"),
    ),
    ("ok final certificate not_before null", lambda d: d["certificate"].__setitem__("not_before", None)),
    ("ok final certificate not_after null", lambda d: d["certificate"].__setitem__("not_after", None)),
    (
        "ok final certificate public_fingerprint null",
        lambda d: d["certificate"].__setitem__("public_fingerprint_sha256", None),
    ),
    ("ok final certificate file_sha null", lambda d: d["certificate"].__setitem__("file_sha256", None)),
    ("ok final certificate public_key_sha null", lambda d: d["certificate"].__setitem__("public_key_sha256", None)),
    ("ok final trust issuer digest differs", lambda d: d["trust_chain"].__setitem__("issuer_digest_sha256", "5" * 64)),
    ("ok final certificate issuer digest differs", lambda d: d["certificate"].__setitem__("issuer_digest_sha256", "5" * 64)),
    ("ok final certificate issuer digest null", lambda d: d["certificate"].__setitem__("issuer_digest_sha256", None)),
    ("ok final trust issuer digest null", lambda d: d["trust_chain"].__setitem__("issuer_digest_sha256", None)),
]
assert len(ok_final_argument_rejections) == 13
for label, mutate in ok_final_argument_rejections:
    reject_doc(label, mutate)

doc = copy.deepcopy(success_doc)
doc["failure_class"] = "identity_mismatch"
doc["result"]["summary"] = "identity_mismatch"
try:
    m.validate_final_document(doc)
except m.FinalSchemaError as exc:
    print(f"refused ok true with failure class: {type(exc).__name__}")
else:
    raise AssertionError("ok true with failure class accepted")
reject_named_doc("ok true status fail", success_doc, lambda d: d["result"].__setitem__("status", "fail"))
reject_named_doc("ok true unavailable", success_doc, lambda d: d.__setitem__("status_available", False))
reject_named_doc("ok true helper one", success_doc, lambda d: d["exit_codes"].__setitem__("helper_exit_code", 1))
valid_ok_helper_none = copy.deepcopy(success_doc)
valid_ok_helper_none["exit_codes"]["helper_exit_code"] = None
assert m.validate_final_document(valid_ok_helper_none) == m.canonical_json_bytes(valid_ok_helper_none)

def failure_missing(d):
    d["failure_class"] = None
    d["result"]["summary"] = "operator_healthcheck_tls_status_passed"

reject_named_doc("failure missing class", failure_doc, failure_missing)
reject_named_doc("failure status pass", failure_doc, lambda d: d["result"].__setitem__("status", "pass"))
reject_named_doc("failure available not available", failure_doc, lambda d: d.__setitem__("status_available", True))
reject_named_doc("local failure status fail", local_failure_doc, lambda d: d["result"].__setitem__("status", "fail"))
reject_named_doc("local failure helper code", local_failure_doc, lambda d: d["exit_codes"].__setitem__("helper_exit_code", 0))
reject_doc("nonlocal failure without contact", lambda d: d.update({
    "failure_class": "ssh_batch_mode_failed",
    "result": {"status": "not_available", "ok": False, "summary": "no_prompt_ssh_transport_failed"},
    "live_contact_attempted": False,
    "status_available": False,
    "exit_codes": {"facade_exit_code": None, "transport_exit_code": None, "helper_exit_code": None},
}))
reject_doc("scheduled route flag", lambda d: d["route"].__setitem__("scheduled_execution_allowed", True))

assert m.validate_source_revision(None) is None
for value in ["ABC", "a" * 40, 0, 1, True, [], {}]:
    refuse("validate source revision " + repr(value), m.FinalSchemaError, lambda value=value: m.validate_source_revision(value))
assert m.final_protocol_error_to_schema_error(lambda: 7) == 7

def raise_protocol():
    raise m.ProtocolError()

refuse("protocol error converts to schema error", m.FinalSchemaError, lambda: m.final_protocol_error_to_schema_error(raise_protocol))

def raise_value_error():
    raise ValueError("detail must not escape")

refuse("other final validation error propagates", ValueError, lambda: m.final_protocol_error_to_schema_error(raise_value_error))

saved_canonical = m.canonical_json_bytes
try:
    m.canonical_json_bytes = lambda document: b"-----BEGIN\n"
    refuse("final validation scans forbidden material", m.FinalSchemaError, lambda: m.validate_final_document(success_doc))
    m.canonical_json_bytes = lambda document: b"x" * (m.MAX_FINAL_JSON_BYTES + 1)
    refuse("final validation enforces final byte limit", m.FinalSchemaError, lambda: m.validate_final_document(success_doc))
finally:
    m.canonical_json_bytes = saved_canonical

print("ok")
`
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesForbiddenMaterialScan(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
def refuse(label, kind, fn):
    try:
        fn()
    except kind as exc:
        print(f"refused {label}: {type(exc).__name__}")
        return
    except Exception as exc:
        print(f"wrong refusal {label}: {type(exc).__name__}")
        raise
    raise AssertionError(f"accepted {label}")

for label, payload in [
    ("begin marker", b"-----BEGIN"),
    ("private key text", b"PRIVATE KEY"),
    ("begin certificate", b"BEGIN CERTIFICATE"),
    ("fixed etc path", b"/etc/execution-substrate/tls/operator-client-cert.pem"),
    ("users path", b"/Users/alice/file"),
    ("home path", b"/home/alice/file"),
    ("var folders path", b"/var/folders/ab/file"),
    ("private path", b"/private/tmp/file"),
    ("hvs token", b"hvs." + b"a" * 20),
    ("hvb token", b"hvb." + b"a" * 20),
    ("s token", b"s." + b"a" * 20),
    ("sk token", b"sk-" + b"a" * 20),
    ("token inside json", b'{"x":"hvs.' + b"a" * 20 + b'"}'),
]:
    refuse("forbidden scan " + label, m.ForbiddenMaterialError, lambda payload=payload: m.scan_forbidden_material(payload))

assert m.scan_forbidden_material(b"") is None
assert m.scan_forbidden_material(b"x" * m.MAX_FINAL_JSON_BYTES) is None
refuse(
    "forbidden scan one byte over final limit",
    m.ForbiddenMaterialError,
    lambda: m.scan_forbidden_material(b"x" * (m.MAX_FINAL_JSON_BYTES + 1)),
)
for label, payload in [
    ("short hvs token", b"hvs." + b"a" * 19),
    ("short hvb token", b"hvb." + b"a" * 19),
    ("short s token", b"s." + b"a" * 19),
    ("short sk token", b"sk-" + b"a" * 19),
    ("ordinary s host", b"s.example-host"),
    ("route vocabulary", b"operator-healthcheck-tls-status-noninteractive"),
    ("lowercase private key words", b"private key"),
    ("home without trailing slash", b"/home/alice"),
    ("four dash begin", b"----BEGIN"),
]:
    assert m.scan_forbidden_material(payload) is None
refuse("forbidden scan invalid utf8", UnicodeDecodeError, lambda: m.scan_forbidden_material(b"\xff"))
print("ok")
`
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesProcessHelpersCleanupAndPipeReads(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import errno
import subprocess

def refuse(label, kind, fn):
    try:
        fn()
    except kind as exc:
        print(f"refused {label}: {type(exc).__name__}")
        return
    except Exception as exc:
        print(f"wrong refusal {label}: {type(exc).__name__}")
        raise
    raise AssertionError(f"accepted {label}")

class PollStub:
    def __init__(self, value=None, exc=None):
        self.value = value
        self.exc = exc

    def poll(self):
        if self.exc is not None:
            raise self.exc
        return self.value

assert m.process_is_running(PollStub(None)) is True
assert m.process_is_running(PollStub(0)) is False
assert m.process_is_running(PollStub(-9)) is False
assert m.process_is_running(PollStub(exc=RuntimeError("detail"))) is True

class WaitStub:
    def __init__(self, result=None, exc=None, returncode=3):
        self.result = result
        self.exc = exc
        self.returncode = returncode
        self.waits = []

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if self.exc is not None:
            raise self.exc
        return self.result

stub = WaitStub(result=7)
assert m.reap_started_process(stub) == (True, 7)
assert stub.waits == [2.0]
stub = WaitStub(result=-9)
assert m.reap_started_process(stub, 0.25) == (True, -9)
assert stub.waits == [0.25]
stub = WaitStub(exc=subprocess.TimeoutExpired("fake", 0.1), returncode=4)
assert m.reap_started_process(stub) == (False, 4)
assert stub.waits == [2.0]
stub = WaitStub(exc=RuntimeError("detail"), returncode=5)
assert m.reap_started_process(stub) == (False, 5)
assert stub.waits == [2.0]

class GroupProc:
    def __init__(self, terminate_raises=False, kill_raises=False):
        self.pid = 4242
        self.terminate_raises = terminate_raises
        self.kill_raises = kill_raises
        self.terminations = 0
        self.kills = 0

    def terminate(self):
        self.terminations += 1
        if self.terminate_raises:
            raise RuntimeError("terminate detail")

    def kill(self):
        self.kills += 1
        if self.kill_raises:
            raise RuntimeError("kill detail")

def run_terminate(reap_results, killpg_effects, grace_arg=None, proc=None):
    events = []
    reap_graces = []
    if proc is None:
        proc = GroupProc()

    def fake_reap(p, grace_seconds=m.TERMINATION_GRACE_SECONDS):
        reap_graces.append(grace_seconds)
        events.append(("reap", grace_seconds))
        result = reap_results.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result

    def fake_killpg(pid, sig):
        events.append(("killpg", pid, sig))
        effect = killpg_effects.pop(0)
        if isinstance(effect, BaseException):
            raise effect
        return None

    saved_reap = m.reap_started_process
    saved_killpg = m.os.killpg
    m.reap_started_process = fake_reap
    m.os.killpg = fake_killpg
    try:
        if grace_arg is None:
            outcome = m.terminate_process_group(proc)
        else:
            outcome = m.terminate_process_group(proc, grace_arg)
    finally:
        m.reap_started_process = saved_reap
        m.os.killpg = saved_killpg
    return outcome, events, reap_graces, proc

outcome, events, graces, proc = run_terminate([(True, 0)], [])
assert outcome is True
assert events == [("reap", 0)]
assert graces == [0]
assert proc.terminations == 0 and proc.kills == 0

outcome, events, graces, proc = run_terminate([(False, None), (True, 0)], [None])
assert outcome is True
assert events == [("reap", 0), ("killpg", 4242, 15), ("reap", 2.0)]
assert proc.terminations == 0 and proc.kills == 0

outcome, events, graces, proc = run_terminate([(False, None), (True, 0)], [ProcessLookupError("gone")])
assert outcome is True
assert events == [("reap", 0), ("killpg", 4242, 15), ("reap", 2.0)]
assert proc.terminations == 0 and proc.kills == 0

outcome, events, graces, proc = run_terminate([(False, None), (True, 0)], [RuntimeError("detail")])
assert outcome is True
assert events == [("reap", 0), ("killpg", 4242, 15), ("reap", 2.0)]
assert proc.terminations == 1 and proc.kills == 0

proc = GroupProc(terminate_raises=True)
outcome, events, graces, proc = run_terminate(
    [(False, None), (False, None), (True, 0)],
    [RuntimeError("detail"), None],
    proc=proc,
)
assert outcome is True
assert events == [
    ("reap", 0),
    ("killpg", 4242, 15),
    ("reap", 2.0),
    ("killpg", 4242, 9),
    ("reap", 2.0),
]
assert proc.terminations == 1 and proc.kills == 0

outcome, events, graces, proc = run_terminate(
    [(False, None), (False, None), (True, 0)],
    [None, None],
)
assert outcome is True
assert events == [
    ("reap", 0),
    ("killpg", 4242, 15),
    ("reap", 2.0),
    ("killpg", 4242, 9),
    ("reap", 2.0),
]

outcome, events, graces, proc = run_terminate(
    [(False, None), (False, None), (True, 0)],
    [None, ProcessLookupError("gone")],
)
assert outcome is True
assert events == [
    ("reap", 0),
    ("killpg", 4242, 15),
    ("reap", 2.0),
    ("killpg", 4242, 9),
    ("reap", 2.0),
]
assert proc.terminations == 0 and proc.kills == 0

outcome, events, graces, proc = run_terminate(
    [(False, None), (False, None), (True, 0)],
    [None, RuntimeError("detail")],
)
assert outcome is True
assert events == [
    ("reap", 0),
    ("killpg", 4242, 15),
    ("reap", 2.0),
    ("killpg", 4242, 9),
    ("reap", 2.0),
]
assert proc.terminations == 0 and proc.kills == 1

proc = GroupProc(kill_raises=True)
outcome, events, graces, proc = run_terminate(
    [(False, None), (False, None), (False, None)],
    [None, RuntimeError("detail")],
    proc=proc,
)
assert outcome is False
assert events == [
    ("reap", 0),
    ("killpg", 4242, 15),
    ("reap", 2.0),
    ("killpg", 4242, 9),
    ("reap", 2.0),
]
assert proc.terminations == 0 and proc.kills == 1

outcome, events, graces, proc = run_terminate(
    [(False, None), (True, 0)],
    [None],
    grace_arg=0.25,
)
assert outcome is True
assert events == [("reap", 0), ("killpg", 4242, 15), ("reap", 0.25)]
assert graces == [0, 0.25]

class CleanupSelector:
    def __init__(self, events, fail_close=False):
        self.events = events
        self.fail_close = fail_close
        self.closed = False

    def unregister(self, fileobj):
        self.events.append(("unregister", fileobj.name))
        if fileobj.fail_unregister:
            raise KeyError(fileobj.name)

    def close(self):
        self.events.append(("selector_close",))
        if self.fail_close:
            raise RuntimeError("selector close detail")

class CleanupFile:
    def __init__(self, name, events, fail_close=False, fail_unregister=False):
        self.name = name
        self.events = events
        self.fail_close = fail_close
        self.fail_unregister = fail_unregister

    def close(self):
        self.events.append(("close", self.name))
        if self.fail_close:
            raise RuntimeError("file close detail")

events = []
files = [CleanupFile("a", events), CleanupFile("b", events)]
selector = CleanupSelector(events)
assert m.cleanup_registered_fileobjs(selector, files) is False
assert events == [
    ("unregister", "a"),
    ("close", "a"),
    ("unregister", "b"),
    ("close", "b"),
    ("selector_close",),
]

events = []
files = [
    CleanupFile("a", events, fail_unregister=True),
    CleanupFile("b", events, fail_close=True),
]
selector = CleanupSelector(events, fail_close=True)
assert m.cleanup_registered_fileobjs(selector, files) is True
assert events == [
    ("unregister", "a"),
    ("close", "a"),
    ("unregister", "b"),
    ("close", "b"),
    ("selector_close",),
]

events = []
files = [CleanupFile("a", events, fail_close=True)]
assert m.cleanup_registered_fileobjs(CleanupSelector(events), files) is True
events = []
files = [CleanupFile("a", events)]
assert m.cleanup_registered_fileobjs(CleanupSelector(events, fail_close=True), files) is True

class PipeFile:
    def __init__(self, fd):
        self.fd = fd

    def fileno(self):
        return self.fd

def run_read(result=None, exc=None, chunk_size=7, fd=123):
    calls = []

    def fake_read(real_fd, count):
        calls.append((real_fd, count))
        if exc is not None:
            raise exc
        return result

    saved_read = m.os.read
    m.os.read = fake_read
    try:
        read_result = m.read_pipe_chunk(PipeFile(fd), chunk_size)
    finally:
        m.os.read = saved_read
    return read_result, calls

result, calls = run_read(result=b"abc")
assert result == m.PipeReadResult(status="data", data=b"abc") and calls == [(123, 7)]
result, calls = run_read(result=b"")
assert result == m.PipeReadResult(status="eof", data=b"") and calls == [(123, 7)]
result, calls = run_read(exc=BlockingIOError(errno.EAGAIN, "again"))
assert result.status == "transient" and result.data == b"" and calls == [(123, 7)]
result, calls = run_read(exc=BlockingIOError(errno.EWOULDBLOCK, "again"))
assert result.status == "transient" and result.data == b""
result, calls = run_read(exc=BlockingIOError(errno.EINVAL, "other"))
assert result.status == "failed" and result.data == b""
result, calls = run_read(exc=InterruptedError("interrupted"))
assert result.status == "transient" and result.data == b""
result, calls = run_read(exc=OSError(errno.EIO, "detail"))
assert result.status == "failed" and result.data == b""
print("ok")
`
	runHealthcheckTLSOperatorRulesPython(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesBoundedSubprocessRealLimitsAndTimeout(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import hashlib
import inspect
import subprocess
import sys
import time

signature = inspect.signature(m.bounded_subprocess_run)
assert signature.parameters["timeout_seconds"].default == 20.0
assert signature.parameters["stdout_limit"].default == 65536
assert signature.parameters["stderr_limit"].default == 8192

stdin_data = bytes((index * 37) % 256 for index in range(20000))
stdin_code = (
    "import hashlib\n"
    "import sys\n"
    "data = sys.stdin.buffer.read()\n"
    "print(len(data), hashlib.sha256(data).hexdigest())\n"
)
expected_stdin = f"{len(stdin_data)} {hashlib.sha256(stdin_data).hexdigest()}\n".encode()
result = m.bounded_subprocess_run([sys.executable, "-c", stdin_code], stdin_data, timeout_seconds=60.0)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=expected_stdin, stderr=b"")
empty = m.bounded_subprocess_run([sys.executable, "-c", stdin_code], b"", timeout_seconds=60.0)
assert empty == m.ProcessResult(status="ok", returncode=0, stdout=b"0 " + hashlib.sha256(b"").hexdigest().encode() + b"\n", stderr=b"")
paired = m.bounded_subprocess_run(
    [sys.executable, "-c", "import sys\nsys.stdout.buffer.write(b'out')\nsys.stderr.buffer.write(b'err')"],
    b"",
    timeout_seconds=60.0,
)
assert paired == m.ProcessResult(status="ok", returncode=0, stdout=b"out", stderr=b"err")

stdout_exact = m.bounded_subprocess_run(
    [sys.executable, "-c", f"import sys\nsys.stdout.buffer.write(b'x' * {m.MAX_STDOUT_BYTES})"],
    b"",
    timeout_seconds=60.0,
)
assert stdout_exact.status == "ok"
assert stdout_exact.returncode == 0
assert stdout_exact.stdout == b"x" * m.MAX_STDOUT_BYTES
assert stdout_exact.stderr == b""
assert stdout_exact.child_started is True
assert stdout_exact.cleanup_failed is False

stdout_over = m.bounded_subprocess_run(
    [sys.executable, "-c", f"import sys\nsys.stdout.buffer.write(b'x' * {m.MAX_STDOUT_BYTES + 1})"],
    b"",
    timeout_seconds=60.0,
)
assert stdout_over.status == "stdout_overflow"
assert stdout_over.stdout == b""
assert stdout_over.stderr == b""
assert stdout_over.child_started is True

stderr_code = "import sys\nsys.stdout.buffer.write(b'hello')\nsys.stderr.buffer.write(b'e' * {})"
stderr_exact = m.bounded_subprocess_run(
    [sys.executable, "-c", stderr_code.format(m.MAX_STDERR_BYTES)],
    b"",
    timeout_seconds=60.0,
)
assert stderr_exact.status == "ok"
assert stderr_exact.returncode == 0
assert stderr_exact.stdout == b"hello"
assert stderr_exact.stderr == b"e" * m.MAX_STDERR_BYTES
assert stderr_exact.cleanup_failed is False

stderr_over = m.bounded_subprocess_run(
    [sys.executable, "-c", stderr_code.format(m.MAX_STDERR_BYTES + 1)],
    b"",
    timeout_seconds=60.0,
)
assert stderr_over.status == "stderr_overflow"
assert stderr_over.stdout == b""
assert stderr_over.stderr == b""
assert stderr_over.child_started is True

spawn = m.bounded_subprocess_run(["/definitely/not/present"], b"", timeout_seconds=60.0)
assert spawn == m.ProcessResult(status="spawn_failed", returncode=None, stdout=b"", stderr=b"", child_started=False)

started = time.monotonic()
timed = m.bounded_subprocess_run(
    [sys.executable, "-c", "import time\ntime.sleep(30)"],
    b"",
    timeout_seconds=0.5,
)
elapsed = time.monotonic() - started
assert timed.status == "timeout", timed
assert timed.stdout == b"" and timed.stderr == b"", timed
assert timed.child_started is True, timed
assert timed.cleanup_failed is False, timed
assert isinstance(timed.returncode, int), timed
assert timed.returncode < 0, timed
assert elapsed < 60.0, elapsed

timeout_result = m.bounded_subprocess_run(
    [sys.executable, "-c", "import time\ntime.sleep(30)"],
    b"",
    timeout_seconds=0.2,
)
assert timeout_result.status == "timeout"
assert timeout_result.stdout == b"" and timeout_result.stderr == b""
print("ok")
`
	runHealthcheckTLSOperatorRulesPythonIsolated(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesBoundedSubprocessFakeBranches(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import errno
import subprocess
import types
from collections import deque

STATE = {}

def event_name(value):
    if value == m.selectors.EVENT_WRITE:
        return "write"
    if value == m.selectors.EVENT_READ:
        return "read"
    return f"other:{value}"

class FakeFile:
    def __init__(self, name, events, fd):
        self.name = name
        self.events = events
        self.fd = fd
        self.closes = 0

    def fileno(self):
        return self.fd

    def close(self):
        self.events.append(("close", self.name, self.closes))
        self.closes += 1

class FakeProc:
    def __init__(self, events, stdin_pipe, poll_values, returncode):
        self.events = events
        self.stdin = FakeFile("stdin", events, 100) if stdin_pipe else None
        self.stdout = FakeFile("stdout", events, 101)
        self.stderr = FakeFile("stderr", events, 102)
        self.pid = 8888
        self.returncode = returncode
        self.poll_values = list(poll_values)

    def poll(self):
        self.events.append(("poll",))
        if len(self.poll_values) > 1:
            return self.poll_values.pop(0)
        return self.poll_values[0]

    def wait(self, timeout=None):
        self.events.append(("wait", timeout))
        return self.returncode

    def terminate(self):
        self.events.append(("fallback_terminate",))

    def kill(self):
        self.events.append(("fallback_kill",))

class Key:
    def __init__(self, fileobj, data):
        self.fileobj = fileobj
        self.data = data

class FakeSelector:
    def __init__(self, events, script, close_raises):
        self.events = events
        self.script = deque(script)
        self.registered = set()
        self.close_raises = close_raises
        self.select_timeouts = []

    def register(self, fileobj, events, data):
        self.registered.add(fileobj.name)
        self.events.append(("register", data, fileobj.name, event_name(events)))

    def unregister(self, fileobj):
        was_registered = fileobj.name in self.registered
        self.events.append(("unregister", fileobj.name, was_registered))
        if was_registered is False:
            raise KeyError(fileobj.name)
        self.registered.remove(fileobj.name)

    def select(self, timeout):
        self.select_timeouts.append(timeout)
        self.events.append(("select",))
        if self.script:
            item = self.script.popleft()
            if callable(item):
                return item(STATE["proc"])
            return item
        return []

    def close(self):
        self.events.append(("selector_close",))
        if self.close_raises:
            raise RuntimeError("selector close detail")

def fake_popen(argv, **kwargs):
    STATE["events"].append((
        "popen",
        kwargs.get("shell"),
        kwargs.get("start_new_session"),
        kwargs.get("stdin") == subprocess.PIPE,
        kwargs.get("stdout") == subprocess.PIPE,
        kwargs.get("stderr") == subprocess.PIPE,
    ))
    proc = STATE["proc_factory"]()
    STATE["proc"] = proc
    return proc

def fake_set_blocking(fd, blocking):
    fileobj = STATE["files"][fd]
    STATE["events"].append(("set_blocking", fileobj.name, blocking))
    if STATE.get("set_blocking_raises") == fileobj.name:
        raise RuntimeError("set_blocking detail")

def fake_read(fd, count):
    fileobj = STATE["files"][fd]
    STATE["events"].append(("read", fileobj.name, count))
    script = STATE["reads"].setdefault(fileobj.name, [])
    if not script:
        return b""
    item = script.pop(0)
    if isinstance(item, BaseException):
        raise item
    return item

def fake_write(fd, payload):
    fileobj = STATE["files"][fd]
    STATE["events"].append(("write", fileobj.name, len(payload)))
    return STATE["write_handler"](payload)

def run_fake(*, stdin_bytes=b"", timeout_seconds=None, stdin_pipe=True,
             poll_values=None, returncode=0, reads=None, select_script=None,
             write_handler=None, set_blocking_raises=None, selector_raises=False,
             terminate_result=True, close_raises=False, monotonic=None):
    events = []
    STATE.clear()
    STATE.update({
        "events": events,
        "files": {},
        "reads": {key: list(value) for key, value in (reads or {}).items()},
        "write_handler": write_handler if write_handler is not None else (lambda payload: len(payload)),
        "set_blocking_raises": set_blocking_raises,
        "selector_raises": selector_raises,
    })
    script = list(select_script or [])

    def proc_factory():
        proc = FakeProc(events, stdin_pipe, poll_values if poll_values is not None else [None], returncode)
        for fileobj in (proc.stdin, proc.stdout, proc.stderr):
            if fileobj is not None:
                STATE["files"][fileobj.fd] = fileobj
        return proc

    selector = FakeSelector(events, script, close_raises)
    STATE["proc_factory"] = proc_factory
    STATE["selector"] = selector
    saved = {
        "Popen": m.subprocess.Popen,
        "DefaultSelector": m.selectors.DefaultSelector,
        "set_blocking": m.os.set_blocking,
        "read": m.os.read,
        "write": m.os.write,
        "terminate": m.terminate_process_group,
        "time": m.time,
    }
    m.subprocess.Popen = fake_popen
    m.selectors.DefaultSelector = lambda: (_ for _ in ()).throw(RuntimeError("selector detail")) if selector_raises else selector
    m.os.set_blocking = fake_set_blocking
    m.os.read = fake_read
    m.os.write = fake_write

    def fake_terminate(proc, grace_seconds=m.TERMINATION_GRACE_SECONDS):
        events.append(("terminate_process_group", grace_seconds))
        return terminate_result

    m.terminate_process_group = fake_terminate
    if monotonic is not None:
        values = list(monotonic)

        def fake_monotonic():
            if not values:
                raise AssertionError("monotonic sequence exhausted")
            return values.pop(0)

        m.time = types.SimpleNamespace(monotonic=fake_monotonic)
    try:
        if timeout_seconds is None:
            result = m.bounded_subprocess_run(["/usr/bin/ssh"], stdin_bytes)
        else:
            result = m.bounded_subprocess_run(["/usr/bin/ssh"], stdin_bytes, timeout_seconds=timeout_seconds)
    finally:
        m.subprocess.Popen = saved["Popen"]
        m.selectors.DefaultSelector = saved["DefaultSelector"]
        m.os.set_blocking = saved["set_blocking"]
        m.os.read = saved["read"]
        m.os.write = saved["write"]
        m.terminate_process_group = saved["terminate"]
        m.time = saved["time"]
    return result, events, selector, STATE.get("written", [])

result, events, selector, written = run_fake(selector_raises=True, returncode=None)
assert result == m.ProcessResult(status="local_runtime_failed", returncode=None, stdout=b"", stderr=b"", child_started=True)
assert events == [
    ("popen", False, True, True, True, True),
    ("terminate_process_group", 2.0),
]

result, events, selector, written = run_fake(set_blocking_raises="stdout", returncode=None)
assert result == m.ProcessResult(status="local_runtime_failed", returncode=None, stdout=b"", stderr=b"", child_started=True)
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdin", False),
    ("register", "stdin", "stdin", "write"),
    ("set_blocking", "stdout", False),
    ("terminate_process_group", 2.0),
    ("unregister", "stdin", True),
    ("close", "stdin", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=60.0,
    poll_values=[0],
    reads={"stdout": [b""], "stderr": [b"err", b""]},
    select_script=[
        lambda proc: [(Key(proc.stdout, "stdout"), None)],
        lambda proc: [(Key(proc.stderr, "stderr"), None)],
        lambda proc: [(Key(proc.stderr, "stderr"), None)],
    ],
)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=b"", stderr=b"err")
assert ("read", "stderr", 4096) in events

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=5.0,
    poll_values=[None, 0],
    reads={"stdout": [b"hello", b""], "stderr": [b""]},
    select_script=[[], []],
)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=b"hello", stderr=b"")
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("read", "stderr", 4096),
    ("unregister", "stderr", True),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("unregister", "stdout", True),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdout", False),
    ("close", "stdout", 0),
    ("unregister", "stderr", False),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=5.0,
    poll_values=[None, 0],
    reads={"stdout": [b"x" * m.MAX_STDOUT_BYTES, b""], "stderr": [b"e" * m.MAX_STDERR_BYTES, b""]},
    select_script=[[], []],
)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=b"x" * m.MAX_STDOUT_BYTES, stderr=b"e" * m.MAX_STDERR_BYTES)
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("read", "stderr", 4096),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("unregister", "stdout", True),
    ("read", "stderr", 4096),
    ("unregister", "stderr", True),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdout", False),
    ("close", "stdout", 0),
    ("unregister", "stderr", False),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=5.0,
    poll_values=[None, 0],
    reads={"stdout": [b"x" * (m.MAX_STDOUT_BYTES + 1)]},
    select_script=[[]],
)
assert result == m.ProcessResult(status="stdout_overflow", returncode=0, stdout=b"", stderr=b"")
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdout", True),
    ("close", "stdout", 0),
    ("unregister", "stderr", True),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=5.0,
    poll_values=[None, 0],
    reads={"stdout": [b""], "stderr": [b"e" * (m.MAX_STDERR_BYTES + 1)]},
    select_script=[[]],
)
assert result == m.ProcessResult(status="stderr_overflow", returncode=0, stdout=b"", stderr=b"")
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("unregister", "stdout", True),
    ("read", "stderr", 4096),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdout", False),
    ("close", "stdout", 0),
    ("unregister", "stderr", True),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=5.0,
    poll_values=[None, 0],
    reads={"stdout": [b"data", OSError(errno.EIO, "detail")], "stderr": [b""]},
    select_script=[[], []],
)
assert result == m.ProcessResult(status="local_runtime_failed", returncode=0, stdout=b"", stderr=b"")
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("read", "stderr", 4096),
    ("unregister", "stderr", True),
    ("poll",),
    ("select",),
    ("poll",),
    ("read", "stdout", 4096),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdout", True),
    ("close", "stdout", 0),
    ("unregister", "stderr", False),
    ("close", "stderr", 0),
    ("selector_close",),
]

stdin_payload = bytes((index * 13) % 256 for index in range(9000))
written_bytes = []
blocking_not_sent = [True]
partial_remaining = [100]

def stdin_handler(payload):
    if blocking_not_sent[0]:
        blocking_not_sent[0] = False
        raise BlockingIOError(errno.EAGAIN, "again")
    if partial_remaining[0] > 0:
        amount = min(partial_remaining[0], len(payload))
        partial_remaining[0] -= amount
        written_bytes.extend(payload[:amount])
        return amount
    written_bytes.extend(payload)
    return len(payload)

result, events, selector, written = run_fake(
    stdin_bytes=stdin_payload,
    timeout_seconds=5.0,
    poll_values=[0],
    reads={"stdout": [b"hi"], "stderr": [b""]},
    select_script=[
        lambda proc: [(Key(proc.stdin, "stdin"), None)],
        lambda proc: [(Key(proc.stdin, "stdin"), None)],
        lambda proc: [(Key(proc.stdin, "stdin"), None)],
        lambda proc: [(Key(proc.stdin, "stdin"), None)],
        lambda proc: [(Key(proc.stdin, "stdin"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None), (Key(proc.stderr, "stderr"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None)],
    ],
    write_handler=stdin_handler,
)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=b"hi", stderr=b"")
assert bytes(written_bytes) == stdin_payload
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdin", False),
    ("register", "stdin", "stdin", "write"),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("write", "stdin", 8192),
    ("poll",),
    ("select",),
    ("write", "stdin", 8192),
    ("poll",),
    ("select",),
    ("write", "stdin", 8192),
    ("poll",),
    ("select",),
    ("write", "stdin", 708),
    ("poll",),
    ("select",),
    ("unregister", "stdin", True),
    ("close", "stdin", 0),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("read", "stderr", 4096),
    ("unregister", "stderr", True),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("unregister", "stdout", True),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdin", False),
    ("close", "stdin", 1),
    ("unregister", "stdout", False),
    ("close", "stdout", 0),
    ("unregister", "stderr", False),
    ("close", "stderr", 0),
    ("selector_close",),
]

def stdin_oserror_handler(payload):
    raise OSError(errno.EIO, "detail")

result, events, selector, written = run_fake(
    stdin_bytes=b"abc",
    timeout_seconds=5.0,
    poll_values=[0],
    reads={"stdout": [b"done"], "stderr": [b""]},
    select_script=[
        lambda proc: [(Key(proc.stdin, "stdin"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None), (Key(proc.stderr, "stderr"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None)],
    ],
    write_handler=stdin_oserror_handler,
)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=b"done", stderr=b"")
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdin", False),
    ("register", "stdin", "stdin", "write"),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("write", "stdin", 3),
    ("unregister", "stdin", True),
    ("close", "stdin", 0),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("read", "stderr", 4096),
    ("unregister", "stderr", True),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("unregister", "stdout", True),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdin", False),
    ("close", "stdin", 1),
    ("unregister", "stdout", False),
    ("close", "stdout", 0),
    ("unregister", "stderr", False),
    ("close", "stderr", 0),
    ("selector_close",),
]

def fail_if_write(payload):
    raise AssertionError("empty stdin must not be written")

result, events, selector, written = run_fake(
    stdin_bytes=b"",
    timeout_seconds=5.0,
    poll_values=[0],
    reads={"stdout": [b"ok"], "stderr": [b""]},
    select_script=[
        lambda proc: [(Key(proc.stdin, "stdin"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None), (Key(proc.stderr, "stderr"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None)],
    ],
    write_handler=fail_if_write,
)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=b"ok", stderr=b"")
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdin", False),
    ("register", "stdin", "stdin", "write"),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("unregister", "stdin", True),
    ("close", "stdin", 0),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("read", "stderr", 4096),
    ("unregister", "stderr", True),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("unregister", "stdout", True),
    ("poll",),
    ("wait", 2.0),
    ("unregister", "stdin", False),
    ("close", "stdin", 1),
    ("unregister", "stdout", False),
    ("close", "stdout", 0),
    ("unregister", "stderr", False),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_bytes=b"never sent",
    timeout_seconds=5.0,
    poll_values=[0],
    reads={"stdout": [b"early"], "stderr": [b""]},
    select_script=[
        lambda proc: [(Key(proc.stdout, "stdout"), None), (Key(proc.stderr, "stderr"), None)],
        lambda proc: [(Key(proc.stdout, "stdout"), None)],
    ],
    write_handler=fail_if_write,
)
assert result == m.ProcessResult(status="ok", returncode=0, stdout=b"early", stderr=b"")
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdin", False),
    ("register", "stdin", "stdin", "write"),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("read", "stderr", 4096),
    ("unregister", "stderr", True),
    ("poll",),
    ("select",),
    ("read", "stdout", 4096),
    ("unregister", "stdout", True),
    ("poll",),
    ("unregister", "stdin", True),
    ("close", "stdin", 0),
    ("wait", 2.0),
    ("unregister", "stdin", False),
    ("close", "stdin", 1),
    ("unregister", "stdout", False),
    ("close", "stdout", 0),
    ("unregister", "stderr", False),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=10.0,
    poll_values=[None],
    select_script=[],
    monotonic=[0.0, 0.0, 0.0, 9.95, 9.95, 10.0],
    returncode=None,
)
assert result == m.ProcessResult(status="timeout", returncode=None, stdout=b"", stderr=b"", child_started=True)
assert len(selector.select_timeouts) == 2
assert selector.select_timeouts[0] == 0.1
assert abs(selector.select_timeouts[1] - 0.05) < 1e-9
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("poll",),
    ("poll",),
    ("select",),
    ("poll",),
    ("poll",),
    ("terminate_process_group", 2.0),
    ("unregister", "stdout", True),
    ("close", "stdout", 0),
    ("unregister", "stderr", True),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=None,
    poll_values=[None],
    select_script=[],
    monotonic=[0.0, 0.0, 0.0, 19.0, 19.0, 19.999, 19.999, 20.0],
    returncode=None,
)
assert result == m.ProcessResult(status="timeout", returncode=None, stdout=b"", stderr=b"", child_started=True)
assert len(selector.select_timeouts) == 3
assert selector.select_timeouts[0] == 0.1
assert selector.select_timeouts[1] == 0.1
assert abs(selector.select_timeouts[2] - 0.001) < 1e-9
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("select",),
    ("poll",),
    ("poll",),
    ("select",),
    ("poll",),
    ("poll",),
    ("select",),
    ("poll",),
    ("poll",),
    ("terminate_process_group", 2.0),
    ("unregister", "stdout", True),
    ("close", "stdout", 0),
    ("unregister", "stderr", True),
    ("close", "stderr", 0),
    ("selector_close",),
]

result, events, selector, written = run_fake(
    stdin_pipe=False,
    timeout_seconds=0.0,
    poll_values=[None],
    select_script=[],
    terminate_result=False,
    returncode=None,
)
assert result == m.ProcessResult(status="local_runtime_failed", returncode=None, stdout=b"", stderr=b"", child_started=True)
assert events == [
    ("popen", False, True, True, True, True),
    ("set_blocking", "stdout", False),
    ("register", "stdout", "stdout", "read"),
    ("set_blocking", "stderr", False),
    ("register", "stderr", "stderr", "read"),
    ("poll",),
    ("terminate_process_group", 2.0),
    ("unregister", "stdout", True),
    ("close", "stdout", 0),
    ("unregister", "stderr", True),
    ("close", "stderr", 0),
    ("selector_close",),
]
print("ok")
`
	runHealthcheckTLSOperatorRulesPythonIsolated(t, code)
}

func TestRemoteAlphaOperatorHealthcheckTLSOperatorRulesRunRouteClockAndExitSemantics(t *testing.T) {
	t.Parallel()
	code := runHealthcheckTLSOperatorRulesModuleSetupCode() + `
import datetime
import hashlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import types

def refuse(label, kind, fn):
    try:
        fn()
    except kind as exc:
        print(f"refused {label}: {type(exc).__name__}")
        return
    except Exception as exc:
        print(f"wrong refusal {label}: {type(exc).__name__}")
        raise
    raise AssertionError(f"accepted {label}")

class TextCapture:
    def __init__(self):
        self.text = ""

    def write(self, text):
        self.text += text
        return len(text)

    def flush(self):
        return None

def call_startup(flags_obj, dont_write_bytecode):
    saved_sys = m.sys
    m.sys = types.SimpleNamespace(flags=flags_obj, dont_write_bytecode=dont_write_bytecode)
    try:
        return m.require_isolated_startup()
    finally:
        m.sys = saved_sys

assert call_startup(types.SimpleNamespace(isolated=1, no_site=1), True) is None
for label, flags_obj, dont_write in [
    ("isolated zero", types.SimpleNamespace(isolated=0, no_site=1), True),
    ("no_site zero", types.SimpleNamespace(isolated=1, no_site=0), True),
    ("missing isolated attribute", types.SimpleNamespace(no_site=1), True),
    ("missing no_site attribute", types.SimpleNamespace(isolated=1), True),
    ("bytecode writing enabled", types.SimpleNamespace(isolated=1, no_site=1), False),
]:
    refuse(
        "startup " + label,
        m.StartupIsolationError,
        lambda flags_obj=flags_obj, dont_write=dont_write: call_startup(flags_obj, dont_write),
    )

def capture_run_route(argv, runner, now_func=lambda: "2026-08-01T00:00:00Z", startup_flags=None):
    stdout_buffer = io.BytesIO()
    stderr_capture = TextCapture()
    saved_sys = m.sys
    flags = startup_flags if startup_flags is not None else types.SimpleNamespace(isolated=1, no_site=1)
    fake_sys = types.SimpleNamespace(
        flags=flags,
        dont_write_bytecode=True,
        stdout=types.SimpleNamespace(buffer=stdout_buffer),
        stderr=stderr_capture,
        argv=["runtime.py"] + list(argv),
    )
    m.sys = fake_sys
    try:
        exit_code = m.run_route(argv, runner=runner, now_func=now_func)
    finally:
        m.sys = saved_sys
    return exit_code, stdout_buffer.getvalue(), stderr_capture.text

def valid_remote(collector_hash, ok=True, failure=None, helper_exit=0, status_available=True,
                 noninteractive_auth_required=False, fixed_sudo_used=False):
    status = "pass" if ok else ("not_available" if not status_available else "fail")
    return {
        "protocol_version": m.REMOTE_PROTOCOL_VERSION,
        "collector_sha256": collector_hash,
        "helper_exit_code": helper_exit,
        "status_available": status_available,
        "result": {
            "status": status,
            "ok": ok,
            "summary_label": "remote_status_passed" if ok else "remote_status_blocked",
            "failure_class": failure,
        },
        "auth_posture": {
            "runs_as_root": False,
            "fixed_sudo_used": fixed_sudo_used,
            "noninteractive_auth_required": noninteractive_auth_required,
            "direct_read_succeeded": True,
            "sudo_prompt_allowed": False,
        },
        "certificate": {
            "status": "pass" if ok else "not_available",
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "expired": False,
            "not_yet_valid": False,
            "public_fingerprint_sha256": "1" * 64,
            "file_sha256": "2" * 64,
            "public_key_sha256": "3" * 64,
            "subject_label": "client_operator",
            "issuer_label": "issuer_present",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": failure,
        },
        "key_pair": {
            "status": "pass" if ok else "not_available",
            "public_key_match": True if ok else None,
            "cert_public_key_sha256": "3" * 64,
            "key_public_key_sha256": "3" * 64,
            "failure_class": failure,
        },
        "identity": {
            "status": "pass" if ok else "not_available",
            "expected_uri_label": "operator/local",
            "matches_expected": True if ok else None,
            "legacy_operator_uri_present": False if ok else None,
            "classification": "expected_operator_local_identity",
            "failure_class": failure,
        },
        "trust_chain": {
            "status": "pass" if ok else "not_available",
            "classification": "trusted_by_fixed_ca",
            "issuer_digest_sha256": "4" * 64,
            "failure_class": failure,
        },
        "file_posture": {
            "certificate": "owner_only_or_root_controlled",
            "key": "owner_only_or_root_controlled",
            "trust_bundle": "owner_only_or_root_controlled",
            "safe_mode_labels": [
                "fixed_operator_cert_path",
                "fixed_operator_key_path",
                "fixed_server_client_ca_path",
            ],
        },
        "redaction": {
            "private_key_pem_bodies_included": False,
            "certificate_pem_bodies_included": False,
            "raw_stdout_retained": False,
            "raw_stderr_retained": False,
            "raw_logs_retained": False,
            "env_values_included": False,
            "remote_paths_included": False,
            "endpoint_secrets_included": False,
            "raw_openssl_output_included": False,
            "raw_exceptions_included": False,
            "command_strings_included": False,
        },
    }

def protocol_bytes(collector_hash, **kwargs):
    return json.dumps(valid_remote(collector_hash, **kwargs), separators=(",", ":")).encode("utf-8") + b"\n"

original_parse_args = m.parse_args
saved_script_paths = m.script_paths
saved_require_supported_ssh = m.require_supported_ssh

def fail_if_called(*args, **kwargs):
    raise AssertionError("stand-in must not be called")

m.parse_args = fail_if_called
try:
    exit_code, stdout_bytes, stderr_text = capture_run_route(
        ["--bogus"],
        fail_if_called,
        startup_flags=types.SimpleNamespace(isolated=0, no_site=1),
    )
finally:
    m.parse_args = original_parse_args
assert exit_code == 2
assert stdout_bytes == b""
assert stderr_text == f"error: {m.SAFE_STARTUP_ERROR}\n"
print(f"startup refusal stderr: {stderr_text!r}")

m.script_paths = fail_if_called
calls = []
try:
    exit_code, stdout_bytes, stderr_text = capture_run_route(
        ["--ssh-target", "ds@m75q-test", "--format"],
        lambda argv, stdin: calls.append((argv, stdin)),
    )
finally:
    m.script_paths = saved_script_paths
assert exit_code == 2
assert stdout_bytes == b""
assert stderr_text == f"error: {m.SAFE_USAGE_ERROR}\n"
assert calls == []
assert "ds@m75q-test" not in stderr_text
assert "/" not in stderr_text
assert "Traceback" not in stderr_text
print(f"usage refusal stderr: {stderr_text!r}")

def raise_preflight():
    raise m.LocalPreflightError()

m.require_supported_ssh = raise_preflight
calls = []
exit_code, stdout_bytes, stderr_text = capture_run_route(
    ["--ssh-target", "ds@m75q-test", "--format", "json"],
    lambda argv, stdin: calls.append((argv, stdin)),
)
m.require_supported_ssh = saved_require_supported_ssh
assert exit_code == 2
assert stdout_bytes == b""
assert stderr_text == f"error: {m.SAFE_PREFLIGHT_ERROR}\n"
assert calls == []
assert "ds@m75q-test" not in stderr_text
assert "/" not in stderr_text
assert "Traceback" not in stderr_text
print(f"preflight refusal stderr: {stderr_text!r}")

with tempfile.TemporaryDirectory() as tmp_name:
    tmp = pathlib.Path(tmp_name)
    missing_runtime = tmp / "missing-runtime.py"
    present_collector = tmp / "collector.py"
    present_collector.write_bytes(b"collector")
    m.script_paths = lambda: (tmp, missing_runtime, present_collector)
    m.require_supported_ssh = lambda: None
    calls = []
    try:
        exit_code, stdout_bytes, stderr_text = capture_run_route(
            ["--ssh-target", "ds@m75q-test", "--format", "json"],
            lambda argv, stdin: calls.append((argv, stdin)),
        )
    finally:
        m.script_paths = saved_script_paths
        m.require_supported_ssh = saved_require_supported_ssh
    assert exit_code == 2
    assert stdout_bytes == b""
    assert stderr_text == f"error: {m.SAFE_PREFLIGHT_ERROR}\n"
    assert calls == []
    assert str(tmp) not in stderr_text
    assert "Traceback" not in stderr_text

    runtime_file = tmp / "runtime.py"
    runtime_bytes = b"runtime source body\n"
    runtime_file.write_bytes(runtime_bytes)
    collector_file = tmp / "collector.py"
    exact_collector_bytes = b"x" * m.MAX_COLLECTOR_SOURCE_BYTES
    collector_file.write_bytes(exact_collector_bytes)
    collector_hash = hashlib.sha256(exact_collector_bytes).hexdigest()
    m.script_paths = lambda: (tmp, runtime_file, collector_file)
    m.require_supported_ssh = lambda: None
    calls = []

    def exact_runner(argv, stdin):
        calls.append((list(argv), bytes(stdin)))
        return m.ProcessResult("ok", 0, protocol_bytes(hashlib.sha256(stdin).hexdigest()), b"")

    try:
        exit_code, stdout_bytes, stderr_text = capture_run_route(
            ["--ssh-target", "ds@m75q-test", "--format", "json"],
            exact_runner,
        )
    finally:
        m.script_paths = saved_script_paths
        m.require_supported_ssh = saved_require_supported_ssh
    assert exit_code == 0, (exit_code, stdout_bytes, stderr_text)
    payload = json.loads(stdout_bytes.decode("utf-8"))
    assert payload["provenance"]["route_runtime_sha256"] == hashlib.sha256(runtime_bytes).hexdigest()
    assert payload["provenance"]["remote_collector_sha256"] == collector_hash
    assert calls == [(m.build_ssh_argv("ds@m75q-test", collector_hash), exact_collector_bytes)]

    over_collector_bytes = b"x" * (m.MAX_COLLECTOR_SOURCE_BYTES + 1)
    collector_file.write_bytes(over_collector_bytes)
    m.script_paths = lambda: (tmp, runtime_file, collector_file)
    m.require_supported_ssh = lambda: None
    calls = []
    try:
        exit_code, stdout_bytes, stderr_text = capture_run_route(
            ["--ssh-target", "ds@m75q-test", "--format", "json"],
            lambda argv, stdin: calls.append((argv, stdin)),
        )
    finally:
        m.script_paths = saved_script_paths
        m.require_supported_ssh = saved_require_supported_ssh
    assert exit_code == 2
    assert stdout_bytes == b""
    assert stderr_text == f"error: {m.SAFE_PREFLIGHT_ERROR}\n"
    assert calls == []

m.require_supported_ssh = lambda: None
_, real_runtime_path, real_collector_path = m.script_paths()
real_runtime_bytes = real_runtime_path.read_bytes()
real_collector_bytes = real_collector_path.read_bytes()
real_runtime_hash = hashlib.sha256(real_runtime_bytes).hexdigest()
real_collector_hash = hashlib.sha256(real_collector_bytes).hexdigest()
target = "ds@m75q-test"
calls = []

def success_runner(argv, stdin):
    calls.append((list(argv), bytes(stdin)))
    return m.ProcessResult("ok", 0, protocol_bytes(hashlib.sha256(stdin).hexdigest()), b"")

exit_code, stdout_bytes, stderr_text = capture_run_route(
    ["--ssh-target", target, "--format", "json"],
    success_runner,
    now_func=lambda: "2026-09-02T03:04:05Z",
)
assert exit_code == 0, (exit_code, stdout_bytes, stderr_text)
assert stderr_text == ""
payload = json.loads(stdout_bytes.decode("utf-8"))
assert stdout_bytes == m.canonical_json_bytes(payload)
assert stdout_bytes.count(b"\n") == 1
assert stdout_bytes.endswith(b"\n")
assert calls == [(m.build_ssh_argv(target, real_collector_hash), real_collector_bytes)]
assert target.encode("utf-8") not in stdout_bytes
assert payload["generated_at"] == "2026-09-02T03:04:05Z"
assert payload["target"] == {"kind": "ssh_target_sha256", "sha256": m.target_sha256_label(target)}
assert payload["provenance"] == {
    "route_runtime_sha256": real_runtime_hash,
    "remote_collector_sha256": real_collector_hash,
    "internal_protocol_version": m.REMOTE_PROTOCOL_VERSION,
    "source_revision": None,
}
assert payload["live_contact_attempted"] is True
assert payload["status_available"] is True
assert payload["result"] == {"status": "pass", "ok": True, "summary": "operator_healthcheck_tls_status_passed"}
assert payload["failure_class"] is None
assert payload["exit_codes"] == {"facade_exit_code": None, "transport_exit_code": 0, "helper_exit_code": 0}
assert payload["auth_posture"] == {
    "ssh_batch_mode": "used",
    "tty_required": False,
    "pseudo_tty_created": False,
    "sudo_prompt_allowed": False,
    "password_prompt_observed": False,
    "noninteractive_ready": True,
    "fixed_sudo_used": False,
}

def dotted(payload, path):
    value = payload
    for part in path.split("."):
        value = value[part]
    return value

def process_case(label, runner_factory, expected, forbidden=()):
    calls = []
    runner = runner_factory(calls)
    exit_code, stdout_bytes, stderr_text = capture_run_route(
        ["--ssh-target", target, "--format", "json"],
        runner,
    )
    assert exit_code == 1, (label, exit_code, stdout_bytes, stderr_text)
    assert len(calls) == 1, (label, calls)
    assert stderr_text == "", (label, stderr_text)
    payload = json.loads(stdout_bytes.decode("utf-8"))
    for path, wanted in expected.items():
        assert dotted(payload, path) == wanted, (label, path, dotted(payload, path), wanted)
    for forbidden_text in forbidden:
        assert forbidden_text.encode("utf-8") not in stdout_bytes, (label, forbidden_text, stdout_bytes)
        assert forbidden_text not in stderr_text, (label, forbidden_text, stderr_text)
    assert target.encode("utf-8") not in stdout_bytes, (label, stdout_bytes)

def fixed_runner(process_result_factory, raise_error=None):
    def factory(calls):
        def runner(argv, stdin):
            calls.append((list(argv), bytes(stdin)))
            if raise_error is not None:
                raise raise_error
            return process_result_factory()
        return runner
    return factory

def protocol_runner_factory(**kwargs):
    returncode = kwargs.pop("returncode", 0)
    cleanup_failed = kwargs.pop("cleanup_failed", False)
    stderr = kwargs.pop("stderr", b"")
    def factory(calls):
        def runner(argv, stdin):
            calls.append((list(argv), bytes(stdin)))
            collector_hash = hashlib.sha256(stdin).hexdigest()
            data = protocol_bytes(collector_hash, **kwargs)
            return m.ProcessResult("ok", returncode, data, stderr, True, cleanup_failed)
        return runner
    return factory

assert m.failure_from_process_result(m.ProcessResult("timeout", 126, b"", b"")) == "ssh_batch_mode_failed"
assert m.failure_from_process_result(m.ProcessResult("timeout", 127, b"", b"")) == "ssh_batch_mode_failed"
process_case(
    "timeout",
    fixed_runner(lambda: m.ProcessResult("timeout", None, b"raw-secret-stdout", b"raw-secret-stderr", True)),
    {
        "failure_class": "ssh_batch_mode_failed",
        "result.status": "not_available",
        "result.ok": False,
        "result.summary": "no_prompt_ssh_transport_failed",
        "status_available": False,
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": None,
        "exit_codes.helper_exit_code": None,
        "exit_codes.facade_exit_code": None,
    },
    forbidden=("raw-secret-stdout", "raw-secret-stderr"),
)
process_case(
    "spawn failed",
    fixed_runner(lambda: m.ProcessResult("spawn_failed", None, b"raw-secret-stdout", b"raw-secret-stderr", False)),
    {
        "failure_class": "local_runtime_failed",
        "result.status": "not_available",
        "result.ok": False,
        "result.summary": "local_runtime_failed",
        "status_available": False,
        "live_contact_attempted": False,
        "exit_codes.transport_exit_code": None,
        "exit_codes.helper_exit_code": None,
    },
    forbidden=("raw-secret-stdout", "raw-secret-stderr"),
)
process_case(
    "local runtime failed after start",
    fixed_runner(lambda: m.ProcessResult("local_runtime_failed", 7, b"raw-secret-stdout", b"raw-secret-stderr", True)),
    {
        "failure_class": "local_runtime_failed",
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 7,
        "exit_codes.helper_exit_code": None,
    },
    forbidden=("raw-secret-stdout", "raw-secret-stderr"),
)
process_case(
    "stdout overflow",
    fixed_runner(lambda: m.ProcessResult("stdout_overflow", 0, b"raw-secret-stdout", b"raw-secret-stderr", True)),
    {
        "failure_class": "unexpected_output_shape",
        "result.summary": "remote_protocol_shape_invalid",
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 0,
        "exit_codes.helper_exit_code": None,
    },
    forbidden=("raw-secret-stdout", "raw-secret-stderr"),
)
process_case(
    "stderr overflow",
    fixed_runner(lambda: m.ProcessResult("stderr_overflow", 255, b"raw-secret-stdout", b"raw-secret-stderr", True)),
    {
        "failure_class": "unexpected_output_shape",
        "result.summary": "remote_protocol_shape_invalid",
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 255,
        "exit_codes.helper_exit_code": None,
    },
    forbidden=("raw-secret-stdout", "raw-secret-stderr"),
)
process_case(
    "transport failure",
    fixed_runner(lambda: m.ProcessResult("ok", 255, b"", b"", True)),
    {
        "failure_class": "ssh_batch_mode_failed",
        "result.summary": "no_prompt_ssh_transport_failed",
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 255,
        "exit_codes.helper_exit_code": None,
    },
)
process_case(
    "remote python exit 126",
    fixed_runner(lambda: m.ProcessResult("ok", 126, b"", b"", True)),
    {
        "failure_class": "remote_status_unavailable",
        "result.summary": "remote_status_unavailable",
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 126,
        "exit_codes.helper_exit_code": None,
    },
)
process_case(
    "remote python exit 127",
    fixed_runner(lambda: m.ProcessResult("ok", 127, b"", b"", True)),
    {
        "failure_class": "remote_status_unavailable",
        "result.summary": "remote_status_unavailable",
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 127,
        "exit_codes.helper_exit_code": None,
    },
)
def invalid_status_type_runner_factory(calls):
    def runner(argv, stdin):
        calls.append((list(argv), bytes(stdin)))
        payload = valid_remote(hashlib.sha256(stdin).hexdigest())
        payload["result"]["status"] = []
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8") + b"\n"
        return m.ProcessResult("ok", 0, data, b"")
    return runner

process_case(
    "invalid status type",
    invalid_status_type_runner_factory,
    {
        "failure_class": "unexpected_output_shape",
        "result.summary": "remote_protocol_shape_invalid",
        "status_available": False,
        "live_contact_attempted": True,
        "exit_codes.helper_exit_code": None,
    },
)
process_case(
    "malformed nonzero exit with output",
    fixed_runner(lambda: m.ProcessResult("ok", 127, b"{not-json\n", b"raw-secret-stderr", True)),
    {
        "failure_class": "unexpected_output_shape",
        "result.summary": "remote_protocol_shape_invalid",
        "exit_codes.transport_exit_code": 127,
        "exit_codes.helper_exit_code": None,
    },
    forbidden=("{not-json", "raw-secret-stderr"),
)
process_case(
    "empty answer exit zero",
    fixed_runner(lambda: m.ProcessResult("ok", 0, b"", b"", True)),
    {
        "failure_class": "unexpected_output_shape",
        "result.summary": "remote_protocol_shape_invalid",
        "status_available": False,
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 0,
        "exit_codes.helper_exit_code": None,
    },
)
process_case(
    "empty answer exit one",
    fixed_runner(lambda: m.ProcessResult("ok", 1, b"", b"", True)),
    {
        "failure_class": "ssh_batch_mode_failed",
        "result.summary": "no_prompt_ssh_transport_failed",
        "status_available": False,
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 1,
        "exit_codes.helper_exit_code": None,
    },
)
process_case(
    "exit code disagreement",
    protocol_runner_factory(returncode=1),
    {
        "failure_class": "unexpected_output_shape",
        "result.summary": "remote_protocol_shape_invalid",
        "status_available": False,
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 1,
        "exit_codes.helper_exit_code": None,
    },
)
process_case(
    "blocked valid protocol",
    protocol_runner_factory(
        returncode=1,
        ok=False,
        failure="noninteractive_auth_required",
        helper_exit=1,
        status_available=False,
        noninteractive_auth_required=True,
        fixed_sudo_used=True,
    ),
    {
        "failure_class": "noninteractive_auth_required",
        "result.status": "not_available",
        "result.ok": False,
        "result.summary": "noninteractive_auth_required",
        "status_available": False,
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 1,
        "exit_codes.helper_exit_code": 1,
        "auth_posture.noninteractive_ready": False,
        "auth_posture.fixed_sudo_used": True,
        "auth_posture.ssh_batch_mode": "used",
    },
)
process_case(
    "failed available valid protocol",
    protocol_runner_factory(
        returncode=1,
        ok=False,
        failure="cert_metadata_expired",
        helper_exit=1,
        status_available=True,
    ),
    {
        "failure_class": "cert_metadata_expired",
        "result.status": "fail",
        "result.ok": False,
        "result.summary": "certificate_expired",
        "status_available": True,
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 1,
        "exit_codes.helper_exit_code": 1,
        "profile_lineage_hints.profile_refresh_may_be_needed": True,
        "profile_lineage_hints.cp_diagnose_remote_profile_rerun_may_be_needed": True,
    },
)
process_case(
    "cleanup failed after success",
    protocol_runner_factory(returncode=0, cleanup_failed=True),
    {
        "failure_class": "local_runtime_failed",
        "result.status": "not_available",
        "result.ok": False,
        "result.summary": "local_runtime_failed",
        "status_available": False,
        "live_contact_attempted": True,
        "exit_codes.transport_exit_code": 0,
        "exit_codes.helper_exit_code": None,
    },
)
process_case(
    "cleanup failed after blocked",
    protocol_runner_factory(
        returncode=1,
        cleanup_failed=True,
        ok=False,
        failure="noninteractive_auth_required",
        helper_exit=1,
        status_available=False,
    ),
    {
        "failure_class": "noninteractive_auth_required",
        "result.status": "not_available",
        "result.summary": "noninteractive_auth_required",
        "exit_codes.transport_exit_code": 1,
        "exit_codes.helper_exit_code": 1,
    },
)
process_case(
    "runner exception",
    fixed_runner(lambda: None, raise_error=RuntimeError("raw-secret /Users/alice traceback")),
    {
        "failure_class": "local_runtime_failed",
        "result.status": "not_available",
        "result.summary": "local_runtime_failed",
        "status_available": False,
        "live_contact_attempted": False,
        "exit_codes.transport_exit_code": None,
        "exit_codes.helper_exit_code": None,
    },
    forbidden=("raw-secret", "/Users/alice", "RuntimeError", "Traceback"),
)

def final_emission_case(label, install, restore):
    calls = []
    install()
    try:
        exit_code, stdout_bytes, stderr_text = capture_run_route(
            ["--ssh-target", target, "--format", "json"],
            success_runner_with(calls),
        )
    finally:
        restore()
    assert exit_code == 1, (label, exit_code, stdout_bytes, stderr_text)
    assert stdout_bytes == b"", (label, stdout_bytes)
    assert stderr_text == f"error: {m.SAFE_FINAL_EMISSION_ERROR}\n", (label, stderr_text)
    assert len(calls) == 1, (label, calls)
    assert "schema_version" not in stderr_text, (label, stderr_text)
    assert target not in stderr_text, (label, stderr_text)
    assert "Traceback" not in stderr_text, (label, stderr_text)
    assert "raw-secret" not in stderr_text, (label, stderr_text)
    print(f"final emission refusal stderr: {stderr_text!r}")

def success_runner_with(calls):
    def runner(argv, stdin):
        calls.append((list(argv), bytes(stdin)))
        return m.ProcessResult("ok", 0, protocol_bytes(hashlib.sha256(stdin).hexdigest()), b"")
    return runner

saved_validate_final = m.validate_final_document
saved_scan = m.scan_forbidden_material
saved_max_final = m.MAX_FINAL_JSON_BYTES

def install_schema_failure():
    def reject(document):
        raise m.FinalSchemaError()
    m.validate_final_document = reject

def install_scan_failure():
    def reject(payload):
        raise m.ForbiddenMaterialError()
    m.scan_forbidden_material = reject

def install_size_failure():
    m.MAX_FINAL_JSON_BYTES = 1

def restore_validate_final():
    m.validate_final_document = saved_validate_final

def restore_scan():
    m.scan_forbidden_material = saved_scan

def restore_max_final():
    m.MAX_FINAL_JSON_BYTES = saved_max_final

final_emission_case("final schema failure", install_schema_failure, restore_validate_final)
final_emission_case("final scan failure", install_scan_failure, restore_scan)
final_emission_case("final size failure", install_size_failure, restore_max_final)

saved_run_route = m.run_route
try:
    def failing_run_route(argv):
        raise RuntimeError("raw-secret /Users/alice detail")

    m.run_route = failing_run_route
    stdout_buffer = io.BytesIO()
    stderr_capture = TextCapture()
    m.sys = types.SimpleNamespace(
        flags=types.SimpleNamespace(isolated=1, no_site=1),
        dont_write_bytecode=True,
        stdout=types.SimpleNamespace(buffer=stdout_buffer),
        stderr=stderr_capture,
        argv=["runtime.py"],
    )
    result = m.main()
    assert result == 1
    assert stdout_buffer.getvalue() == b""
    assert stderr_capture.text == f"error: {m.SAFE_RUNTIME_ERROR}\n"
    assert "raw-secret" not in stderr_capture.text
    assert "/Users/alice" not in stderr_capture.text
    assert "Traceback" not in stderr_capture.text
    print(f"runtime refusal stderr: {stderr_capture.text!r}")
    for exit_value in [0, 1, 2]:
        m.run_route = lambda argv, value=exit_value: value
        assert m.main() == exit_value
    seen_argv = []
    def capture_run_route(argv):
        seen_argv.append(list(argv))
        return 2
    m.run_route = capture_run_route
    m.sys.argv = ["runtime.py", "--ssh-target", "host", "--format", "json"]
    assert m.main() == 2
    assert seen_argv == [["--ssh-target", "host", "--format", "json"]]
finally:
    m.run_route = saved_run_route
    m.sys = sys

saved_tz = os.environ.get("TZ")
os.environ["TZ"] = "Pacific/Honolulu"
time.tzset()
try:
    before = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=2)
    stamp = m.utc_now()
    after = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)
finally:
    if saved_tz is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = saved_tz
    time.tzset()
assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", stamp), stamp
parsed_stamp = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
assert before <= parsed_stamp <= after, (before, stamp, after)

runtime_path = pathlib.Path(m.__file__).resolve()
base_env = dict(os.environ)
base_env.pop("PYTHONDONTWRITEBYTECODE", None)
for label, flags in [
    ("missing isolated", ["-B"]),
    ("missing no_site", ["-I", "-B"]),
    ("missing no_bytecode", ["-I", "-S"]),
]:
    completed = subprocess.run(
        [sys.executable] + flags + [str(runtime_path), "--ssh-target", "host", "--format", "json"],
        capture_output=True,
        text=True,
        env=base_env,
        cwd=str(runtime_path.parent.parent),
        timeout=60,
    )
    assert completed.returncode == 2, (label, completed.returncode, completed.stdout, completed.stderr)
    assert completed.stdout == "", (label, completed.stdout)
    assert completed.stderr == f"error: {m.SAFE_STARTUP_ERROR}\n", (label, completed.stderr)
    assert "Traceback" not in completed.stderr, (label, completed.stderr)
    assert "host" not in completed.stderr, (label, completed.stderr)
    print(f"script startup refusal {label}: {completed.stderr!r}")

print("ok")
`
	runHealthcheckTLSOperatorRulesPythonIsolated(t, code)
}
