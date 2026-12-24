package scripts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"execution-substrate/internal/testports"
)

const rotationStatOverride = `import os, runpy, sys
target = os.path.normpath(os.environ["ROTATION_STAT_TARGET"])
uid = os.environ.get("ROTATION_STAT_UID")
gid = os.environ.get("ROTATION_STAT_GID")
paths = {}
real_open, real_close = os.open, os.close
real_lstat, real_fstat = os.lstat, os.fstat
def absolute(path, dir_fd=None):
    p = os.fsdecode(path)
    if dir_fd is not None and not os.path.isabs(p):
        p = os.path.join(paths.get(dir_fd, ""), p)
    if not os.path.isabs(p):
        p = os.path.abspath(p)
    return os.path.normpath(p)
def fake_open(path, flags, *args, **kwargs):
    fd = real_open(path, flags, *args, **kwargs)
    paths[fd] = absolute(path, kwargs.get("dir_fd"))
    return fd
def fake_close(fd):
    paths.pop(fd, None)
    return real_close(fd)
def changed(st):
    values = list(st)
    if uid is not None:
        values[4] = int(uid)
    if gid is not None:
        values[5] = int(gid)
    return os.stat_result(tuple(values))
def fake_lstat(path, *args, **kwargs):
    st = real_lstat(path, *args, **kwargs)
    if kwargs.get("dir_fd") is None and absolute(path) == target:
        return changed(st)
    return st
def fake_fstat(fd):
    st = real_fstat(fd)
    if paths.get(fd) == target:
        return changed(st)
    return st
os.open, os.close = fake_open, fake_close
os.lstat, os.fstat = fake_lstat, fake_fstat
helper = sys.argv[1]
sys.argv = [helper] + sys.argv[2:]
runpy.run_path(helper, run_name="__main__")
`

const rotationRuleChecks = `import contextlib
import fcntl
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import types
import uuid

HELPER = sys.argv[1]


def load():
    module = types.ModuleType("rotation_rules_" + uuid.uuid4().hex)
    module.__file__ = os.path.abspath(HELPER)
    with open(HELPER, "rb") as handle:
        source = handle.read()
    exec(compile(source, HELPER, "exec"), module.__dict__)
    return module.__dict__


def clear_env():
    for key in list(os.environ):
        if key.startswith("SIGNING_KEY_ROTATION_TEST_"):
            del os.environ[key]


def write(path, data, mode=0o600):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode)


@contextlib.contextmanager
def env(**values):
    saved = {key: os.environ.get(key) for key in values}
    try:
        for key, value in values.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = str(value)
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def expect_refusal(m, call, want=None):
    try:
        result = call()
    except m["Refusal"] as exc:
        message = str(exc)
        if want is not None and want not in message:
            raise AssertionError("wrong refusal %r, want %r" % (message, want))
        return message
    except BaseException as exc:
        raise AssertionError("wanted Refusal, got %s: %s" % (type(exc).__name__, exc))
    raise AssertionError("wanted Refusal, got result %r" % (result,))


def expect_failed(m, call, want=None):
    try:
        result = call()
    except m["Failed"] as exc:
        message = str(exc)
        if want is not None and want not in message:
            raise AssertionError("wrong failure %r, want %r" % (message, want))
        return message
    except BaseException as exc:
        raise AssertionError("wanted Failed, got %s: %s" % (type(exc).__name__, exc))
    raise AssertionError("wanted Failed, got result %r" % (result,))


def expect_interrupted(m, call, want=None):
    try:
        result = call()
    except m["Interrupted"] as exc:
        message = str(exc)
        if want is not None and want not in message:
            raise AssertionError("wrong interruption %r, want %r" % (message, want))
        return message
    except BaseException as exc:
        raise AssertionError("wanted Interrupted, got %s: %s" % (type(exc).__name__, exc))
    raise AssertionError("wanted Interrupted, got result %r" % (result,))


def examples():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(HELPER))))
    docs = {}
    for name in ("ags", "egs", "es"):
        with open(os.path.join(root, ".examples", "config", name + ".json"), "rb") as handle:
            docs[name] = json.loads(handle.read())
    return docs


def check_wait_seconds_default(m):
    with env(SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=None):
        assert m["wait_seconds"](60) == 60


def check_finite_number_negative_infinity(m):
    try:
        m["finite_number"]("-1e400")
    except ValueError:
        return
    raise AssertionError("negative infinity was accepted")


def check_has_lone_surrogate_valid_non_ascii(m):
    assert m["has_lone_surrogate"]({"note": "caf\u00e9", "list": ["\u4e2d\u6587"]}) is False


def check_read_regular_file_exact_limit(m):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "exact")
        write(path, b"abc", 0o600)
        data, _ = m["read_regular_file"](path, limit=3)
        assert data == b"abc"


def check_read_regular_file_refuses_symlink(m):
    with tempfile.TemporaryDirectory() as folder:
        target = os.path.join(folder, "target")
        link = os.path.join(folder, "link")
        write(target, b"{}", 0o600)
        os.symlink(target, link)
        expect_refusal(m, lambda: m["read_regular_file"](link), "is a symbolic link")


@contextlib.contextmanager
def track_fsync():
    events = []
    paths = {}
    real_open, real_close = os.open, os.close
    real_fsync, real_rename = os.fsync, os.rename

    def fake_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        try:
            p = os.fsdecode(path)
            dir_fd = kwargs.get("dir_fd")
            if dir_fd is not None and not os.path.isabs(p):
                p = os.path.join(paths.get(dir_fd, ""), p)
            paths[fd] = os.path.normpath(p)
        except Exception:
            pass
        return fd

    def fake_close(fd):
        paths.pop(fd, None)
        return real_close(fd)

    def fake_fsync(fd):
        p = paths.get(fd)
        kind = "file"
        try:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                kind = "folder"
        except OSError:
            pass
        events.append(("fsync", kind, p))
        return real_fsync(fd)

    def fake_rename(src, dst, *args, **kwargs):
        events.append(("rename", src, dst))
        return real_rename(src, dst, *args, **kwargs)

    os.open, os.close = fake_open, fake_close
    os.fsync, os.rename = fake_fsync, fake_rename
    try:
        yield events
    finally:
        os.open, os.close = real_open, real_close
        os.fsync, os.rename = real_fsync, real_rename


def check_sync_dir_fsyncs_folder(m):
    with tempfile.TemporaryDirectory() as folder:
        with track_fsync() as events:
            m["sync_dir"](folder)
        assert any(event[0] == "fsync" and event[1] == "folder" and event[2] == folder for event in events), events


def check_write_new_file_mode_under_umask(m):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "new")
        old = os.umask(0o700)
        try:
            m["write_new_file"](path, b"x")
        finally:
            os.umask(old)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def check_replace_file_syncs_file_then_folder(m):
    with tempfile.TemporaryDirectory() as folder:
        with track_fsync() as events:
            dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:
                m["replace_file"](dir_fd, "target", b"new", os.getuid(), os.getgid(), 0o600)
            finally:
                os.close(dir_fd)
        file_sync = [i for i, e in enumerate(events) if e[0] == "fsync" and e[1] == "file"]
        rename = [i for i, e in enumerate(events) if e[0] == "rename"]
        folder_sync = [i for i, e in enumerate(events) if e[0] == "fsync" and e[1] == "folder"]
        assert file_sync and rename and folder_sync and folder in events[file_sync[0]][2] and events[folder_sync[-1]][2] == folder, events
        assert file_sync[0] < rename[0] < folder_sync[-1], events


def check_replace_file_removes_temp_after_failure(m):
    with tempfile.TemporaryDirectory() as folder:
        m["HOST_ROOT"] = folder
        target = os.path.join(folder, "target")
        write(target, b"old", 0o600)
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with env(SIGNING_KEY_ROTATION_TEST_FAIL_AT="failpoint"):
                try:
                    m["replace_file"](dir_fd, "target", b"new", os.getuid(), os.getgid(), 0o600, point="failpoint")
                except OSError:
                    pass
                else:
                    raise AssertionError("the failpoint did not fail")
        finally:
            os.close(dir_fd)
        assert os.path.exists(target) and os.path.basename(target) in os.listdir(folder)
        assert os.listdir(folder) == ["target"], os.listdir(folder)


def check_folder_chain_refuses_symlink_folder(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        write(os.path.join(root, "etc", "real", "keep"), b"", 0o644)
        os.symlink("real", os.path.join(root, "etc", "execution-substrate"))
        problems = m["folder_chain_problems"]("/etc/execution-substrate")
        assert any("is not a folder" in p for p in problems), problems


def _folder_write_bits(m, mode):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        folder = os.path.join(root, "etc", "execution-substrate")
        os.makedirs(folder)
        os.chmod(os.path.join(root, "etc"), 0o755)
        os.chmod(folder, mode)
        problems = m["folder_chain_problems"]("/etc/execution-substrate")
        assert any("writable by its group or others" in p for p in problems), problems


def check_folder_chain_refuses_group_write(m):
    _folder_write_bits(m, 0o720)


def check_folder_chain_refuses_others_write(m):
    _folder_write_bits(m, 0o702)


def check_leftover_temp_files_ignores_non_dot(m):
    with tempfile.TemporaryDirectory() as folder:
        write(os.path.join(folder, "x.signing-key-rotation.y"), b"", 0o600)
        write(os.path.join(folder, ".x.signing-key-rotation.y"), b"", 0o600)
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            files, folders = m["leftover_temp_files"](dir_fd, "/shown")
        finally:
            os.close(dir_fd)
        assert files == ["/shown/.x.signing-key-rotation.y"] and folders == [], (files, folders)


def check_leftover_temp_files_symlink_to_dir(m):
    with tempfile.TemporaryDirectory() as folder:
        os.mkdir(os.path.join(folder, "target"))
        os.symlink("target", os.path.join(folder, ".x.signing-key-rotation.link"))
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            files, folders = m["leftover_temp_files"](dir_fd, "/shown")
        finally:
            os.close(dir_fd)
        assert files == ["/shown/.x.signing-key-rotation.link"] and folders == [], (files, folders)


def check_remove_temp_files_unlinks_symlink(m):
    with tempfile.TemporaryDirectory() as folder:
        target = os.path.join(folder, "target")
        os.mkdir(target)
        link = os.path.join(folder, ".x.signing-key-rotation.link")
        os.symlink("target", link)
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            removed, kept = m["remove_temp_files"](dir_fd, [link])
        finally:
            os.close(dir_fd)
        assert removed == [link] and kept == [] and not os.path.lexists(link) and os.path.isdir(target), (removed, kept)


def check_remove_temp_files_keeps_folder(m):
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, ".x.signing-key-rotation.folder")
        os.mkdir(path)
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            removed, kept = m["remove_temp_files"](dir_fd, [path])
        finally:
            os.close(dir_fd)
        assert removed == [] and kept == [path] and os.path.isdir(path), (removed, kept)


def check_run_reports_missing_program(m):
    with tempfile.TemporaryDirectory() as folder:
        missing = os.path.join(folder, "missing")
        expect_refusal(m, lambda: m["run"]([missing]), "cannot run")


def check_units_active_unknown_for_short_answer(m):
    m["systemctl"] = lambda *args, **kwargs: "active\n"
    expected = {unit: ("active" if unit == "ars" else "unknown") for unit in m["UNITS"]}
    assert m["units_active"]() == expected


def check_exec_start_problems_no_command(m):
    m["systemctl"] = lambda *args, **kwargs: "ExecStart=\n"
    problems = m["exec_start_problems"]("ags")
    assert problems and "0 ExecStart commands" in problems[0], problems


def check_exec_start_problems_config_forms(m):
    binary = "/usr/local/lib/execution-substrate/bin/ags"
    config = "/etc/execution-substrate/ags.json"
    for argv in (
        binary + " -config " + config,
        binary + " --config " + config,
        binary + " -config=" + config,
        binary + " --config=" + config,
    ):
        line = "ExecStart={ path=%s ; argv[]=%s ; ignore_errors=no }\n" % (binary, argv)
        m["systemctl"] = lambda *args, _line=line, **kwargs: _line
        assert m["exec_start_problems"]("ags") == [], (argv, m["exec_start_problems"]("ags"))


def check_view_problems_retries_three_times(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        rel = "/etc/execution-substrate/ags.json"
        path = os.path.join(root, "etc", "execution-substrate", "ags.json")
        write(path, b"{}", 0o640)
        good = os.stat(path, follow_symlinks=False)
        values = list(good)
        values[1] += 1
        bad = os.stat_result(tuple(values))
        seen = iter([4199, 4199, 4104])
        calls = []

        def fake_pid(unit):
            calls.append(unit)
            return next(seen)

        m["main_pid"] = fake_pid
        m["stat_as_seen"] = lambda pid, p: bad if pid == 4199 else good
        old_sleep = time.sleep
        time.sleep = lambda seconds: None
        try:
            problems = m["view_problems"]("ags", [rel])
        finally:
            time.sleep = old_sleep
        assert problems == [] and len(calls) == 3, (problems, calls)


def _healthcheck_file(m, root, content, mode=0o640):
    m["HOST_ROOT"] = root
    path = os.path.join(root, "etc", "execution-substrate", "healthcheck.env")
    write(path, content, mode)
    return path


def check_healthcheck_env_ignores_comments(m):
    with tempfile.TemporaryDirectory() as root:
        _healthcheck_file(m, root, "#CA_CERT=/commented\n# OPERATOR_KEY=/commented\nCA_CERT=/ca\nOPERATOR_CERT=/cert\nOPERATOR_KEY=/key\n")
        assert m["healthcheck_env"]() == {"CA_CERT": "/ca", "OPERATOR_CERT": "/cert", "OPERATOR_KEY": "/key"}


def check_healthcheck_env_unquotes_values(m):
    with tempfile.TemporaryDirectory() as root:
        _healthcheck_file(m, root, "CA_CERT=\"/ca\"\nOPERATOR_CERT='/cert'\nOPERATOR_KEY=\"/key\"\n")
        assert m["healthcheck_env"]() == {"CA_CERT": "/ca", "OPERATOR_CERT": "/cert", "OPERATOR_KEY": "/key"}


def check_healthcheck_env_refuses_empty_value(m):
    with tempfile.TemporaryDirectory() as root:
        _healthcheck_file(m, root, "CA_CERT=\nOPERATOR_CERT=/cert\nOPERATOR_KEY=/key\n")
        expect_refusal(m, m["healthcheck_env"], "CA_CERT")


def _http_doc(address, port):
    return {"http": {"bind_address": address, "port": port}}


def check_http_address_refuses_boolean_port(m):
    expect_refusal(m, lambda: m["http_address"]("es", _http_doc("127.0.0.1", True)), "has no http.bind_address")


def check_http_address_refuses_colon_address(m):
    expect_refusal(m, lambda: m["http_address"]("es", _http_doc("127.0.0.1:8445", 8445)), "has no http.bind_address")


def check_http_address_refuses_string_port(m):
    expect_refusal(m, lambda: m["http_address"]("es", _http_doc("127.0.0.1", "8445")), "has no http.bind_address")


def _docs():
    return {
        "ars": _http_doc("127.0.0.1", 19001),
        "egs": _http_doc("127.0.0.1", 19002),
        "ags": _http_doc("127.0.0.1", 19003),
        "es": _http_doc("127.0.0.1", 19004),
    }


def check_health_urls_contract_path(m):
    assert m["health_urls"](_docs())[1] == "https://127.0.0.1:19004/v1/executions:contract"


def check_health_urls_ags_health_path(m):
    assert m["health_urls"](_docs())[2] == "https://127.0.0.1:19003/health"


def check_ready_answer_non_200_code(m):
    assert m["ready_answer"]('{"status":"healthy","ready":true}', "201") == "201"


def check_ready_answer_boolean_ready(m):
    for body in ('{"status":"healthy","ready":"true"}', '{"status":"healthy","ready":1}'):
        assert m["ready_answer"](body, "200") != "ready"


def _fake_health_env(m):
    m["healthcheck_env"] = lambda: {"CA_CERT": "/ca", "OPERATOR_CERT": "/cert", "OPERATOR_KEY": "/key"}


def check_health_passes_noproxy(m):
    _fake_health_env(m)
    calls = []

    def fake_run(args, data=None, timeout=None):
        calls.append(list(args))
        out = b'{"status":"healthy","ready":true}\n200' if args[-1].endswith("/health") else b"200"
        return subprocess.CompletedProcess(args, 0, out, b"")

    m["run"] = fake_run
    result = m["health"](_docs())
    assert result["https://127.0.0.1:19004/health"] == "ready" and result["https://127.0.0.1:19004/v1/executions:contract"] == "200"
    assert len(calls) == 3
    for args in calls:
        assert "--noproxy" in args and args[args.index("--noproxy") + 1] == "*", args


def check_health_reports_curl_failure(m):
    _fake_health_env(m)
    m["run"] = lambda args, data=None, timeout=None: subprocess.CompletedProcess(args, 1, b"", b"connection refused")
    result = m["health"](_docs())
    assert result and all("connection refused" in value for value in result.values()), result


def check_all_up_checks_egs_listens(m):
    m["units_active"] = lambda: {unit: "active" for unit in m["UNITS"]}
    m["listening"] = lambda address, port: port != 19002
    m["health"] = lambda docs: {url: ("ready" if url.endswith("/health") else "200") for url in m["health_urls"](docs)}
    ok, seen = m["all_up"](_docs())
    assert ok is False and seen["accepting_connections"].get("egs") is False, (ok, seen)


def check_wait_until_up_stops_on_signal(m):
    m["SIGNALS"]["armed"] = True
    m["SIGNALS"]["received"].append("SIGTERM")
    m["all_up"] = lambda docs: (True, {})
    expect_interrupted(m, lambda: m["wait_until_up"](_docs()), "SIGTERM")


def check_wait_listening_stops_on_signal(m):
    m["HOST_ROOT"] = tempfile.mkdtemp()
    m["SIGNALS"]["armed"] = True
    m["SIGNALS"]["received"].append("SIGTERM")
    m["listening"] = lambda address, port: False
    with env(SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=-1):
        expect_interrupted(m, lambda: m["wait_listening"]("ars", _docs()), "SIGTERM")


def check_openssl_der_reports_failure(m):
    m["run"] = lambda args, data=None, timeout=None: subprocess.CompletedProcess(args, 1, b"", b"boom")
    expect_refusal(m, lambda: m["openssl_der"](["genpkey"]), "openssl genpkey failed: boom")


def check_is_hex_checks_length(m):
    assert m["is_hex"]("a" * 3, 4) is False
    assert m["is_hex"]("ab" * 16, 64) is False


def _valid_signer(**changes):
    signer = {"algorithm": "ed25519", "key_id": "ags-key-1", "private_key_hex": "11" * 32, "public_key_hex": "22" * 32}
    signer.update(changes)
    return signer


def check_signer_problems_algorithm(m):
    problems = m["signer_problems"]("ags", _valid_signer(algorithm="rsa"))
    assert problems and any("algorithm" in p for p in problems), problems


def check_signer_problems_key_id(m):
    for key_id in ("", 5):
        problems = m["signer_problems"]("ags", _valid_signer(key_id=key_id))
        assert problems and any("key_id" in p for p in problems), (key_id, problems)


def check_seed_is_one_byte_uses_first_32_bytes(m):
    signer = _valid_signer(private_key_hex="11" * 32 + "22" * 32)
    assert m["seed_is_one_byte"](signer) is True


def check_grant_rules_absent_policy(m):
    assert m["grant_rules"]({}) == []
    assert m["grant_rules"]({"admission_policy": None}) == []


def check_grant_rules_absent_grants(m):
    assert m["grant_rules"]({"admission_policy": {}}) == []
    assert m["grant_rules"]({"admission_policy": {"workload_grants": None}}) == []


def check_grant_rules_refuses_non_object_grants(m):
    expect_refusal(m, lambda: m["grant_rules"]({"admission_policy": {"workload_grants": "x"}}), "workload_grants")


def check_grant_rules_refuses_non_object_rule(m):
    expect_refusal(m, lambda: m["grant_rules"]({"admission_policy": {"workload_grants": {"rules": ["x"]}}}), "workload_grants")


def _check_consistency(m, mutate):
    docs = examples()
    mutate(docs)
    return m["consistency_problems"](docs)


def check_consistency_problems_policy_may_omit_revoked(m):
    problems = _check_consistency(m, lambda d: d["egs"]["runtime_trust"]["signer_policy"].pop("revoked_signers"))
    assert problems == [], problems


def check_consistency_problems_refuses_nonstring_revoked(m):
    def mutate(docs):
        docs["egs"]["runtime_trust"]["signer_policy"]["revoked_signers"] = ["ok", 5]
    problems = _check_consistency(m, mutate)
    assert problems and any("revoked_signers" in p for p in problems), problems


def check_consistency_problems_refuses_boolean_revision(m):
    problems = _check_consistency(m, lambda d: d["egs"]["publication"].__setitem__("update_revision", True))
    assert problems and any("update_revision" in p for p in problems), problems


def check_consistency_problems_refuses_zero_revision(m):
    problems = _check_consistency(m, lambda d: d["egs"]["publication"].__setitem__("update_revision", 0))
    assert problems and any("update_revision" in p for p in problems), problems


def check_consistency_problems_refuses_float_revision(m):
    problems = _check_consistency(m, lambda d: d["egs"]["publication"].__setitem__("update_revision", 1.5))
    assert problems and any("update_revision" in p for p in problems), problems


def check_planned_changes_omits_workload_grants_when_none(m):
    docs = examples()
    docs["es"].pop("admission_policy")
    changes = m["planned_changes"](docs, {"path": "/var/lib/ars/index.json", "entries": 3})
    assert not any("workload_grants" in change for change in changes), changes


def _new_signers():
    return (
        {"algorithm": "ed25519", "key_id": "ags-new", "private_key_hex": "aa" * 32, "public_key_hex": "bb" * 32},
        {"algorithm": "ed25519", "key_id": "egs-new", "private_key_hex": "cc" * 32, "public_key_hex": "dd" * 32},
    )


def check_rotate_keeps_other_allowed_signers(m):
    docs = examples()
    docs["egs"]["runtime_trust"]["signer_policy"]["allowed_signers"] = ["ags-key-1", "other-signer"]
    ags_new, egs_new = _new_signers()
    rotated = m["rotate"](docs, ags_new, egs_new)
    policy = rotated["egs"]["runtime_trust"]["signer_policy"]
    assert policy["allowed_signers"] == ["ags-new", "other-signer"], policy["allowed_signers"]


def check_rotate_does_not_duplicate_revoked(m):
    docs = examples()
    docs["egs"]["runtime_trust"]["signer_policy"]["revoked_signers"] = ["older-revoked", "ags-key-1"]
    ags_new, egs_new = _new_signers()
    rotated = m["rotate"](docs, ags_new, egs_new)
    policy = rotated["egs"]["runtime_trust"]["signer_policy"]
    assert policy["revoked_signers"] == ["older-revoked", "ags-key-1"], policy["revoked_signers"]


def check_index_path_refuses_relative(m):
    expect_refusal(m, lambda: m["index_path"]({"storage": {"index_file": "var/lib/ars/index.json"}}), "normal form")


def check_index_path_refuses_double_slash(m):
    expect_refusal(m, lambda: m["index_path"]({"storage": {"index_file": "//var/lib/ars/index.json"}}), "normal form")


def check_index_path_refuses_root(m):
    expect_refusal(m, lambda: m["index_path"]({"storage": {"index_file": "/"}}), "normal form")


def check_open_index_folder_non_folder_parent(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        os.makedirs(os.path.join(root, "var"))
        write(os.path.join(root, "var", "lib"), b"file", 0o600)
        expect_refusal(m, lambda: m["open_index_folder"]("/var/lib/ars/index.json"), "not a folder")


def check_index_records_refuses_unreadable_json(m):
    expect_failed(m, lambda: m["index_records"](b"{bad", "/shown"), "not a JSON object")


def _index_root(root, data, mode=0o600, hard_link=False):
    folder = os.path.join(root, "var", "lib", "ars")
    os.makedirs(folder)
    os.chmod(os.path.join(root, "var"), 0o755)
    os.chmod(os.path.join(root, "var", "lib"), 0o755)
    os.chmod(folder, 0o750)
    path = os.path.join(folder, "index.json")
    write(path, data, mode)
    if hard_link:
        os.link(path, path + ".link")
    return path


def check_live_index_records_second_list_problem(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        _index_root(root, b'{"a":1}\n', hard_link=True)
        expect_failed(m, lambda: m["live_index_records"]("/var/lib/ars/index.json"), "2 links")


def check_index_state_ignores_other_temp_like_file(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        _index_root(root, b'{"a":1}\n')
        folder = os.path.join(root, "var", "lib", "ars")
        write(os.path.join(folder, ".other.signing-key-rotation.x"), b"", 0o600)
        write(os.path.join(folder, ".index.json.signing-key-rotation.y"), b"", 0o600)
        record, problems, leftovers = m["index_state"]({"storage": {"index_file": "/var/lib/ars/index.json"}})
        assert problems == [] and record["entries"] == 1, (problems, record)
        assert leftovers == (["/var/lib/ars/.index.json.signing-key-rotation.y"], []), leftovers


def check_index_state_reports_index_size(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        data = b'{"a":1}\n'
        _index_root(root, data)
        record, problems, _ = m["index_state"]({"storage": {"index_file": "/var/lib/ars/index.json"}})
        assert problems == [] and record["size"] == len(data) and record["sha256"] == m["sha256_hex"](data), (problems, record)


def check_read_config_reports_size(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        docs = examples()
        data = json.dumps(docs["es"], indent=2).encode()
        path = os.path.join(root, "etc", "execution-substrate", "es.json")
        write(path, data, 0o640)
        os.chmod(os.path.join(root, "etc"), 0o755)
        os.chmod(os.path.join(root, "etc", "execution-substrate"), 0o755)
        _, _, record, problems = m["read_config"]("es", "/etc/execution-substrate/es.json", "es")
        assert problems == [] and record["size"] == len(data) and record["sha256"] == m["sha256_hex"](data), (problems, record)


def check_read_config_refuses_mode_0600(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        docs = examples()
        path = os.path.join(root, "etc", "execution-substrate", "es.json")
        write(path, json.dumps(docs["es"]).encode(), 0o600)
        os.chmod(os.path.join(root, "etc"), 0o755)
        os.chmod(os.path.join(root, "etc", "execution-substrate"), 0o755)
        _, _, _, problems = m["read_config"]("es", "/etc/execution-substrate/es.json", "es")
        assert problems and any("0640" in p for p in problems), problems


def check_healthcheck_env_problems_owner(m):
    with tempfile.TemporaryDirectory() as root:
        _healthcheck_file(m, root, "CA_CERT=/ca\nOPERATOR_CERT=/cert\nOPERATOR_KEY=/key\n")
        with env(SIGNING_KEY_ROTATION_TEST_ROOT_UID=os.getuid() + 1):
            problems = m["healthcheck_env_problems"]()
        assert problems and any("healthcheck.env" in p for p in problems), problems


def _healthcheck_mode(m, mode):
    with tempfile.TemporaryDirectory() as root:
        _healthcheck_file(m, root, "CA_CERT=/ca\nOPERATOR_CERT=/cert\nOPERATOR_KEY=/key\n", mode)
        problems = m["healthcheck_env_problems"]()
        assert problems and any("healthcheck.env" in p for p in problems), problems


def check_healthcheck_env_problems_group_write(m):
    _healthcheck_mode(m, 0o620)


def check_healthcheck_env_problems_others_write(m):
    _healthcheck_mode(m, 0o602)


def check_backup_entries_reports_list_refusal(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        os.makedirs(os.path.join(root, "var", "backups"))
        write(os.path.join(root, "var", "backups", "execution-substrate-signing-keys"), b"not a folder", 0o600)
        expect_refusal(m, m["backup_entries"], "cannot list")


def check_recorded_refuses_dangling_record_symlink(m):
    with tempfile.TemporaryDirectory() as folder:
        os.symlink("/nonexistent-target", os.path.join(folder, "summary.json"))
        expect_refusal(m, lambda: m["recorded"](folder, "summary.json", "/shown"), "symbolic link")


def check_take_lock_is_exclusive(m):
    with tempfile.TemporaryDirectory() as folder:
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        m["LOCK_WAIT_SECONDS"] = 0
        try:
            expect_refusal(m, lambda: m["take_lock"](folder), "another apply or rollback")
        finally:
            if m["LOCK"]["fd"] is not None:
                os.close(m["LOCK"]["fd"])
                m["LOCK"]["fd"] = None
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def check_lock_problems_takes_shared_lock(m):
    with tempfile.TemporaryDirectory() as root:
        m["HOST_ROOT"] = root
        root_dir = os.path.join(root, "var", "backups", "execution-substrate-signing-keys")
        os.makedirs(root_dir)
        fd = os.open(root_dir, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        try:
            assert m["lock_problems"]() == []
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def check_backup_index_refuses_index_with_problems(m):
    with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as backup_dir:
        m["HOST_ROOT"] = root
        _index_root(root, b'{"a":1}\n', mode=0o620)
        folder_fd = os.open(os.path.join(root, "var", "lib", "ars"), os.O_RDONLY | os.O_DIRECTORY)
        try:
            expect_refusal(m, lambda: m["backup_index"](backup_dir, folder_fd, "/var/lib/ars/index.json"), "index.json")
        finally:
            os.close(folder_fd)
        assert os.listdir(backup_dir) == [], os.listdir(backup_dir)


def _checkout_root(mode=0o755):
    root = os.path.realpath(tempfile.mkdtemp())
    os.mkdir(os.path.join(root, "scripts"), 0o755)
    os.mkdir(os.path.join(root, "scripts", "internal"), 0o755)
    os.chmod(os.path.join(root, "scripts"), 0o755)
    os.chmod(os.path.join(root, "scripts", "internal"), 0o755)
    os.chmod(root, mode)
    return root


def check_checkout_problems_allows_sticky_parent(m):
    root = _checkout_root(0o1777)
    scripts = os.path.join(root, "scripts")
    problems = m["checkout_problems"](scripts, os.getuid())
    assert problems == [], problems


def check_checkout_problems_refuses_fifo(m):
    root = _checkout_root(0o755)
    scripts = os.path.join(root, "scripts")
    os.mkfifo(os.path.join(scripts, "internal", "pipe"), 0o600)
    problems = m["checkout_problems"](scripts, os.getuid())
    assert any("neither a folder nor a regular file" in p for p in problems), problems


def check_require_root_only_checkout_twenty(m):
    m["checkout_owner"] = lambda: 0
    m["checkout_problems"] = lambda scripts_dir, owner: ["problem %d" % i for i in range(20)]
    message = expect_refusal(m, m["require_root_only_checkout"], "someone other than root")
    assert "(and 0 more)" not in message, message


def _restore_setup(m, data=None, mode=0o600, folder_mode=0o750):
    root = tempfile.mkdtemp()
    m["HOST_ROOT"] = root
    folder = os.path.join(root, "var", "lib", "ars")
    os.makedirs(folder)
    os.chmod(os.path.join(root, "var"), 0o755)
    os.chmod(os.path.join(root, "var", "lib"), 0o755)
    os.chmod(folder, folder_mode)
    if data is not None:
        write(os.path.join(folder, "index.json"), data, mode)
    m["require_ars_stopped"] = lambda: None
    keep = tempfile.mkdtemp()
    record = {"path": "/var/lib/ars/index.json", "uid": os.getuid(), "gid": os.getgid(), "mode": "0600"}
    return root, keep, record


def check_restore_index_refuses_folder_problems(m):
    root, keep, record = _restore_setup(m, b'{"old":1}\n', folder_mode=0o777)
    copy = b'{"new":1}\n'
    try:
        expect_failed(m, lambda: m["restore_index"](record, copy, (keep, "ars-index.replaced-x.json")), "writable")
    finally:
        os.chmod(os.path.join(root, "var", "lib", "ars"), 0o750)
        os.remove(os.path.join(root, "var", "lib", "ars", "index.json")) if os.path.exists(os.path.join(root, "var", "lib", "ars", "index.json")) else None


def check_restore_index_creates_missing_index(m):
    root, keep, record = _restore_setup(m, None)
    copy = b"{}\n"
    assert m["restore_index"](record, copy, (keep, "ars-index.replaced-x.json")) is None
    path = os.path.join(root, "var", "lib", "ars", "index.json")
    assert open(path, "rb").read() == copy and stat.S_IMODE(os.stat(path).st_mode) == 0o600


def check_restore_index_keeps_only_different_index(m):
    root, keep, record = _restore_setup(m, b"{}\n")
    assert m["restore_index"](record, b"{}\n", (keep, "ars-index.replaced-x.json")) is None
    assert os.listdir(keep) == [], os.listdir(keep)


def check_restore_index_keeps_mode(m):
    root, keep, record = _restore_setup(m, b'{"old":1}\n', mode=0o600)
    record["mode"] = "0640"
    m["restore_index"](record, b'{"new":1}\n', (keep, "ars-index.replaced-x.json"))
    assert stat.S_IMODE(os.stat(os.path.join(root, "var", "lib", "ars", "index.json")).st_mode) == 0o640


def check_remove_leftovers_reports_every_folder(m):
    report = {}
    leftovers = [("/folder1", None, [], ["/folder1/left-a"]), ("/folder2", None, [], ["/folder2/left-b"])]
    m["remove_leftovers"](report, leftovers)
    assert report.get("folders_left_in_place") == ["/folder1/left-a", "/folder2/left-b"], report


def check_finish_reports_output_lost(m):
    m["OUTPUT"]["lost"] = True
    m["write_record"] = lambda folder, name, report: None
    m["say"] = lambda *args, **kwargs: None
    report = {"result": "rotated"}
    assert m["finish"](report, "/backup", "summary.json") is None
    assert report.get("output_lost") is True and report.get("signals_received") == [], report


RULES = [
    ("wait_seconds_default_60", check_wait_seconds_default),
    ("finite_number_refuses_negative_infinity", check_finite_number_negative_infinity),
    ("has_lone_surrogate_allows_valid_non_ascii", check_has_lone_surrogate_valid_non_ascii),
    ("read_regular_file_accepts_exact_limit", check_read_regular_file_exact_limit),
    ("read_regular_file_refuses_symlink", check_read_regular_file_refuses_symlink),
    ("sync_dir_fsyncs_folder", check_sync_dir_fsyncs_folder),
    ("write_new_file_mode_0600_under_umask", check_write_new_file_mode_under_umask),
    ("replace_file_syncs_file_then_folder", check_replace_file_syncs_file_then_folder),
    ("replace_file_removes_temp_after_failure", check_replace_file_removes_temp_after_failure),
    ("folder_chain_refuses_symlink_folder", check_folder_chain_refuses_symlink_folder),
    ("folder_chain_refuses_group_write", check_folder_chain_refuses_group_write),
    ("folder_chain_refuses_others_write", check_folder_chain_refuses_others_write),
    ("leftover_temp_files_ignores_non_dot", check_leftover_temp_files_ignores_non_dot),
    ("leftover_temp_files_symlink_to_dir_is_file", check_leftover_temp_files_symlink_to_dir),
    ("remove_temp_files_unlinks_symlink", check_remove_temp_files_unlinks_symlink),
    ("remove_temp_files_keeps_folder", check_remove_temp_files_keeps_folder),
    ("run_reports_missing_program", check_run_reports_missing_program),
    ("units_active_unknown_for_short_answer", check_units_active_unknown_for_short_answer),
    ("exec_start_problems_refuses_no_command", check_exec_start_problems_no_command),
    ("exec_start_problems_accepts_config_forms", check_exec_start_problems_config_forms),
    ("view_problems_retries_three_times", check_view_problems_retries_three_times),
    ("healthcheck_env_ignores_comments", check_healthcheck_env_ignores_comments),
    ("healthcheck_env_unquotes_values", check_healthcheck_env_unquotes_values),
    ("healthcheck_env_refuses_empty_value", check_healthcheck_env_refuses_empty_value),
    ("http_address_refuses_boolean_port", check_http_address_refuses_boolean_port),
    ("http_address_refuses_colon_address", check_http_address_refuses_colon_address),
    ("http_address_refuses_string_port", check_http_address_refuses_string_port),
    ("health_urls_uses_contract_path", check_health_urls_contract_path),
    ("health_urls_uses_ags_health_path", check_health_urls_ags_health_path),
    ("ready_answer_refuses_non_200_code", check_ready_answer_non_200_code),
    ("ready_answer_requires_boolean_ready", check_ready_answer_boolean_ready),
    ("health_passes_noproxy", check_health_passes_noproxy),
    ("health_reports_curl_failure", check_health_reports_curl_failure),
    ("all_up_checks_egs_listens", check_all_up_checks_egs_listens),
    ("wait_until_up_stops_on_signal", check_wait_until_up_stops_on_signal),
    ("wait_listening_stops_on_signal", check_wait_listening_stops_on_signal),
    ("openssl_der_reports_failure", check_openssl_der_reports_failure),
    ("is_hex_checks_length", check_is_hex_checks_length),
    ("signer_problems_checks_algorithm", check_signer_problems_algorithm),
    ("signer_problems_checks_key_id", check_signer_problems_key_id),
    ("seed_is_one_byte_uses_first_32_bytes", check_seed_is_one_byte_uses_first_32_bytes),
    ("grant_rules_absent_policy", check_grant_rules_absent_policy),
    ("grant_rules_absent_grants", check_grant_rules_absent_grants),
    ("grant_rules_refuses_non_object_grants", check_grant_rules_refuses_non_object_grants),
    ("grant_rules_refuses_non_object_rule", check_grant_rules_refuses_non_object_rule),
    ("consistency_problems_policy_may_omit_revoked", check_consistency_problems_policy_may_omit_revoked),
    ("consistency_problems_refuses_nonstring_revoked", check_consistency_problems_refuses_nonstring_revoked),
    ("consistency_problems_refuses_boolean_revision", check_consistency_problems_refuses_boolean_revision),
    ("consistency_problems_refuses_zero_revision", check_consistency_problems_refuses_zero_revision),
    ("consistency_problems_refuses_float_revision", check_consistency_problems_refuses_float_revision),
    ("planned_changes_omits_workload_grants_when_none", check_planned_changes_omits_workload_grants_when_none),
    ("rotate_keeps_other_allowed_signers", check_rotate_keeps_other_allowed_signers),
    ("rotate_does_not_duplicate_revoked", check_rotate_does_not_duplicate_revoked),
    ("index_path_refuses_relative", check_index_path_refuses_relative),
    ("index_path_refuses_double_slash", check_index_path_refuses_double_slash),
    ("index_path_refuses_root", check_index_path_refuses_root),
    ("open_index_folder_non_folder_parent", check_open_index_folder_non_folder_parent),
    ("index_records_refuses_unreadable_json", check_index_records_refuses_unreadable_json),
    ("live_index_records_second_list_problem", check_live_index_records_second_list_problem),
    ("index_state_ignores_other_temp_like_file", check_index_state_ignores_other_temp_like_file),
    ("index_state_reports_index_size", check_index_state_reports_index_size),
    ("read_config_reports_size", check_read_config_reports_size),
    ("read_config_refuses_mode_0600", check_read_config_refuses_mode_0600),
    ("healthcheck_env_problems_checks_owner", check_healthcheck_env_problems_owner),
    ("healthcheck_env_problems_refuses_group_write", check_healthcheck_env_problems_group_write),
    ("healthcheck_env_problems_refuses_others_write", check_healthcheck_env_problems_others_write),
    ("backup_entries_reports_list_refusal", check_backup_entries_reports_list_refusal),
    ("recorded_refuses_dangling_record_symlink", check_recorded_refuses_dangling_record_symlink),
    ("take_lock_is_exclusive", check_take_lock_is_exclusive),
    ("lock_problems_takes_shared_lock", check_lock_problems_takes_shared_lock),
    ("backup_index_refuses_index_with_problems", check_backup_index_refuses_index_with_problems),
    ("checkout_problems_allows_sticky_parent", check_checkout_problems_allows_sticky_parent),
    ("checkout_problems_refuses_fifo", check_checkout_problems_refuses_fifo),
    ("require_root_only_checkout_twenty", check_require_root_only_checkout_twenty),
    ("restore_index_refuses_folder_problems", check_restore_index_refuses_folder_problems),
    ("restore_index_creates_missing_index", check_restore_index_creates_missing_index),
    ("restore_index_keeps_only_different_index", check_restore_index_keeps_only_different_index),
    ("restore_index_keeps_mode", check_restore_index_keeps_mode),
    ("remove_leftovers_reports_every_folder", check_remove_leftovers_reports_every_folder),
    ("finish_reports_output_lost", check_finish_reports_output_lost),
]


def main():
    clear_env()
    results = []
    for name, check in RULES:
        m = load()
        saved = sys.stdout
        sys.stdout = io.StringIO()
        try:
            check(m)
            results.append({"name": name, "error": ""})
        except BaseException as exc:
            results.append({"name": name, "error": "%s: %s" % (type(exc).__name__, exc)})
        finally:
            sys.stdout = saved
    print(json.dumps(results))


if __name__ == "__main__":
    main()
`

// runWithStatOverride runs the helper with a stat wrapper that changes the
// uid or gid of one host path, to stand in for another account owning it.
func (h *rotationHost) runWithStatOverride(t *testing.T, target string, uid, gid *int, args ...string) (string, string, int) {
	t.Helper()
	wrapper := filepath.Join(h.bin, "rotation_stat_override.py")
	if err := os.WriteFile(wrapper, []byte(rotationStatOverride), 0o644); err != nil {
		t.Fatal(err)
	}
	saved := h.env
	h.env = append(append([]string{}, h.env...), "ROTATION_STAT_TARGET="+target)
	if uid != nil {
		h.env = append(h.env, fmt.Sprintf("ROTATION_STAT_UID=%d", *uid))
	}
	if gid != nil {
		h.env = append(h.env, fmt.Sprintf("ROTATION_STAT_GID=%d", *gid))
	}
	cmd := h.command(args...)
	h.env = saved
	cmd.Args = append([]string{"python3", "-I", "-B", wrapper}, cmd.Args[3:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("wrapper %v: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func editRotationBackupJSON(t *testing.T, backup, name string, change func(map[string]any)) {
	t.Helper()
	path := filepath.Join(backup, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	change(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *rotationHost) checkRefused(t *testing.T, want string) map[string]any {
	t.Helper()
	stdout, stderr, code := h.run("check")
	report := h.report(stdout, stderr, code)
	if code != 1 || !strings.Contains(rotationProblems(report), want) || strings.Contains(stderr, "Traceback") {
		t.Fatalf("check: exit %d problems %v, want %q\nstdout %s\nstderr %s", code, report["problems"], want, stdout, stderr)
	}
	return report
}

func (h *rotationHost) refused(t *testing.T, want string, args ...string) string {
	t.Helper()
	stdout, stderr, code := h.run(args...)
	if code != 1 || !strings.Contains(stderr, "refused") || !strings.Contains(stderr, want) || strings.Contains(stderr, "Traceback") {
		t.Fatalf("%v: exit %d, want refusal %q\nstdout %s\nstderr %s", args, code, want, stdout, stderr)
	}
	return stderr
}

// newRefusalRotationHost is the box without stand-in listeners, for checks
// that must refuse before the services matter.
func newRefusalRotationHost(t *testing.T) *rotationHost {
	t.Helper()
	base := t.TempDir()
	h := &rotationHost{t: t, root: filepath.Join(base, "root"), bin: filepath.Join(base, "bin"), state: filepath.Join(base, "state"),
		helper: repoPath(rotateSigningKeysPython)}
	for _, dir := range []string{h.bin, h.state, filepath.Join(h.root, "etc/execution-substrate"), filepath.Join(h.root, "var/backups"),
		filepath.Join(h.root, "var/lib/ars"), filepath.Join(h.root, "usr/bin"), filepath.Join(h.root, "run")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(h.root, "var/lib/ars"), 0o750); err != nil {
		t.Fatal(err)
	}
	arsPort := testports.Reserve(t, testports.Scripts)
	egsPort := testports.Reserve(t, testports.Scripts)
	var listeners []net.Listener
	for _, port := range []int{arsPort, egsPort} {
		listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
	}
	t.Cleanup(func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
		testports.Release(t, testports.Scripts, arsPort)
		testports.Release(t, testports.Scripts, egsPort)
	})
	for name, path := range rotationConfigPaths {
		data, err := os.ReadFile(repoPath(".examples/config/" + name + ".json"))
		if err != nil {
			t.Fatal(err)
		}
		h.write(path, data, 0o640)
	}
	h.edit("egs", func(d map[string]any) { d["http"].(map[string]any)["port"] = egsPort })
	h.writeJSON("etc/execution-substrate/ars.json", map[string]any{
		"http":    map[string]any{"bind_address": "127.0.0.1", "port": arsPort},
		"storage": map[string]any{"root_dir": "/var/lib/ars/blobs", "index_file": "/" + rotationIndex},
	}, 0o640)
	h.writeJSON(rotationIndex, map[string]any{"a": 1, "b": 2, "c": 3}, 0o600)
	h.write("etc/execution-substrate/healthcheck.env",
		[]byte("CA_CERT=/etc/execution-substrate/tls/ca.pem\nOPERATOR_CERT=/etc/x/op.pem\nOPERATOR_KEY=/etc/x/op-key.pem\n"), 0o640)
	for name, script := range map[string]string{
		"systemctl": fmt.Sprintf(rotationFakeSystemctl, h.state, h.root),
		"curl":      fmt.Sprintf(rotationFakeCurl, h.state),
	} {
		if err := os.WriteFile(filepath.Join(h.bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.fakeOpenSSL("")
	for _, pid := range []string{"4101", "4102", "4103", "4104"} {
		if err := os.MkdirAll(filepath.Join(h.state, "proc", pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/", filepath.Join(h.state, "proc", pid, "root")); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *rotationHost) signalPausedApply(t *testing.T, point string) (string, string, int, map[string]any) {
	t.Helper()
	marker := filepath.Join(h.state, "paused-"+strings.ReplaceAll(point, ":", "-"))
	saved := h.env
	h.env = append(append([]string{}, h.env...), "SIGNING_KEY_ROTATION_TEST_PAUSE_AT="+point,
		"SIGNING_KEY_ROTATION_TEST_PAUSE_MARKER="+marker)
	cmd := h.command("apply")
	h.env = saved
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Lstat(marker); err == nil {
			break
		}
		select {
		case err := <-exited:
			t.Fatalf("apply ended (%v) before %s\nstdout %s\nstderr %s", err, point, stdout.String(), stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("apply did not reach %s", point)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	code := 0
	if err := <-exited; err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	if strings.TrimSpace(stdout.String()) == "" {
		return stdout.String(), stderr.String(), code, nil
	}
	return stdout.String(), stderr.String(), code, h.report(stdout.String(), stderr.String(), code)
}

// TestSigningKeyRotationRulesPlainFunctions runs the plain-function rule rows
// in one Python process and names each row.
func TestSigningKeyRotationRulesPlainFunctions(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", rotationRuleChecks, repoPath(rotateSigningKeysPython))
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("the rule checks did not run: %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
	}
	var rows []struct {
		Name  string `json:"name"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil {
		t.Fatalf("the rule checks gave no rows: %v\nstdout %s\nstderr %s", err, stdout.String(), stderr.String())
	}
	if len(rows) == 0 {
		t.Fatal("the rule checks ran no rows")
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			if row.Error != "" {
				t.Fatal(row.Error)
			}
		})
	}
}

// TestSigningKeyRotationRulesCheckConfigParsing: strict parsing refuses
// deep nesting and a non-object cleanly.
func TestSigningKeyRotationRulesCheckConfigParsing(t *testing.T) {
	t.Parallel()

	t.Run("deep nesting", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.appendMember(rotationConfigPaths["ags"], `"deep": `+strings.Repeat("[", 200000)+strings.Repeat("]", 200000))
		before := h.snapshot()
		stdout, stderr, code := h.run("check")
		report := h.report(stdout, stderr, code)
		want := "ags.json is nested too deeply"
		if code != 1 || !strings.Contains(rotationProblems(report), want) || strings.Contains(stderr, "Traceback") {
			t.Fatalf("check with deep nesting: exit %d problems %v\nstdout %s\nstderr %s", code, report["problems"], stdout, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), before) {
			t.Fatal("check changed a file")
		}
	})

	t.Run("a config that is not an object", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.write(rotationConfigPaths["ags"], []byte("[1, 2, 3]\n"), 0o640)
		before := h.snapshot()
		stdout, stderr, code := h.run("check")
		report := h.report(stdout, stderr, code)
		want := "ags.json is not a JSON object"
		if code != 1 || !strings.Contains(rotationProblems(report), want) || strings.Contains(stderr, "Traceback") {
			t.Fatalf("check with an array config: exit %d problems %v\nstdout %s\nstderr %s", code, report["problems"], stdout, stderr)
		}
		if !reflect.DeepEqual(h.snapshot(), before) {
			t.Fatal("check changed a file")
		}
	})

}

// TestSigningKeyRotationRulesCheckTheConfigFolder: the config folder must
// belong to root.
func TestSigningKeyRotationRulesCheckTheConfigFolder(t *testing.T) {
	t.Parallel()

	t.Run("another owner", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		other := os.Getuid() + 1
		stdout, stderr, code := h.runWithStatOverride(t, h.path("etc/execution-substrate"), &other, nil, "check")
		report := h.report(stdout, stderr, code)
		if code != 1 || !strings.Contains(rotationProblems(report), "does not belong to root") || strings.Contains(stderr, "Traceback") {
			t.Fatalf("check with another folder owner: exit %d problems %v\n%s", code, report["problems"], stderr)
		}
	})

}

// TestSigningKeyRotationRulesManageTemporaryFiles: apply refuses a file
// already at a temporary name.
func TestSigningKeyRotationRulesManageTemporaryFiles(t *testing.T) {
	t.Parallel()

	t.Run("a regular file at the temporary name refuses apply", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_TEMP_SUFFIX=fixed"}
		stdout, stderr, code := h.runPausedAt("backup-written", func() {
			h.write("etc/execution-substrate/.egs.json.signing-key-rotation.fixed", []byte("planted"), 0o600)
		}, "apply")
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rolled_back" || !strings.Contains(fmt.Sprint(report["failure"]), "File exists") {
			t.Fatalf("apply over a planted temporary file: exit %d result %v failure %v\nstderr %s", code, report["result"], report["failure"], stderr)
		}
		if !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatal("the rollback did not put the configs and the index back")
		}
	})

}

// TestSigningKeyRotationRulesValidateHTTPAddress: an address without a port
// and a port in 1..65535 are required.
func TestSigningKeyRotationRulesValidateHTTPAddress(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"port 0", func(d map[string]any) { d["http"].(map[string]any)["port"] = 0 }},
		{"port 65536", func(d map[string]any) { d["http"].(map[string]any)["port"] = 65536 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			h.edit("es", tc.change)
			h.checkRefused(t, "es.json has no http.bind_address")
		})
	}
}

// TestSigningKeyRotationRulesValidateSignerFields: a signer must have
// exactly its four fields, a key ID and a lower-case hex private key.
func TestSigningKeyRotationRulesValidateSignerFields(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, want string
		change     func(map[string]any)
	}{
		{"upper-case private key", "private_key_hex is not a 32- or 64-byte key in lower-case hex", func(s map[string]any) {
			s["private_key_hex"] = strings.Repeat("AB", 32)
		}},
		{"a missing key ID field", "signer has the fields", func(s map[string]any) { delete(s, "key_id") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			h.edit("ags", func(d map[string]any) { tc.change(d["signer"].(map[string]any)) })
			h.checkRefused(t, tc.want)
		})
	}
}

// TestSigningKeyRotationRulesValidatePolicyAndRevision: update_revision has a
// boundary of 9007199254740989 for apply and rollback.
func TestSigningKeyRotationRulesValidatePolicyAndRevision(t *testing.T) {
	t.Parallel()

	t.Run("the highest revision apply and rollback can use", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		h.edit("egs", func(d map[string]any) {
			d["publication"].(map[string]any)["update_revision"] = 9007199254740989
		})
		h.requireReady()
		backup := h.apply()["backup_dir"].(string)
		revision := h.doc("egs")["publication"].(map[string]any)["update_revision"]
		if revision != float64(9007199254740990) {
			t.Fatalf("update_revision after apply = %v", revision)
		}
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		report := h.report(stdout, stderr, code)
		revision = h.doc("egs")["publication"].(map[string]any)["update_revision"]
		if code != 0 || report["result"] != "rolled_back" || revision != float64(9007199254740991) {
			t.Fatalf("rollback at the highest revision: exit %d result %v revision %v\n%s", code, report["result"], revision, stderr)
		}
	})
}

// TestSigningKeyRotationRulesCheckARSIndexOwnership: the index belongs to
// root or ARS's account, the last folder may belong to ARS's account, and
// others may not write the folder or the index.
func TestSigningKeyRotationRulesCheckARSIndexOwnership(t *testing.T) {
	t.Parallel()

	t.Run("another group owns the index", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.env = []string{fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_ROOT_GID=%d", os.Getgid()+1),
			fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_GID_ARS=%d", os.Getgid()+2)}
		h.checkRefused(t, "index.json belongs to")
	})

	t.Run("ARS's account owns the index folder", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_UID_ARS=54325"}
		arsUID := 54325
		stdout, stderr, code := h.runWithStatOverride(t, h.path("var/lib/ars"), &arsUID, nil, "check")
		report := h.report(stdout, stderr, code)
		if code != 0 || report["result"] != "ready" {
			t.Fatalf("check with an ARS-owned index folder: exit %d problems %v\n%s", code, report["problems"], stderr)
		}
	})

	for _, tc := range []struct {
		name string
		rel  string
		mode os.FileMode
		want string
	}{
		{"others can write the index folder", "var/lib/ars", 0o702, "the folder /var/lib/ars is writable by its group or others"},
		{"others can write the index", rotationIndex, 0o602, "index.json is writable by its group or others"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			if err := os.Chmod(h.path(tc.rel), tc.mode); err != nil {
				t.Fatal(err)
			}
			h.checkRefused(t, tc.want)
		})
	}
}

// TestSigningKeyRotationRulesRollbackRefusesABrokenBackup: every backup field
// and copy is checked before anything is restored.
func TestSigningKeyRotationRulesRollbackRefusesABrokenBackup(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	manifest := filepath.Join(backup, "ars-index.manifest.json")
	data, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		change     func(map[string]any)
	}{
		{"an index manifest with another owner", "the index manifest gives the index an owner or mode", func(m map[string]any) { m["uid"] = os.Getuid() + 12345 }},
		{"an index manifest with another group", "the index manifest gives the index an owner or mode", func(m map[string]any) { m["gid"] = os.Getgid() + 12345 }},
	} {
		editRotationBackupJSON(t, backup, "ars-index.manifest.json", tc.change)
		h.refused(t, tc.want, "rollback", "--backup-dir", backup)
		if err := os.WriteFile(manifest, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSigningKeyRotationRulesCheckLocksAndOwnership: the user identity lock
// belongs to this user and gives no other account any access.
func TestSigningKeyRotationRulesCheckLocksAndOwnership(t *testing.T) {
	t.Parallel()

	t.Run("the user identity lock belongs to another user", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.makeUserIdentityLockFile()
		other := os.Getuid() + 1
		stdout, stderr, code := h.runWithStatOverride(t, h.path(rotationUserIdentityLock), &other, nil, "apply")
		if code != 1 || stdout != "" || !strings.Contains(stderr, "is not a regular file owned by this user") ||
			!strings.Contains(stderr, "nothing was changed") {
			t.Fatalf("apply with another owner of the lock: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
	})

	for _, mode := range []os.FileMode{0o610, 0o601} {
		t.Run(fmt.Sprintf("the user identity lock gives execute access at %04o", mode), func(t *testing.T) {
			t.Parallel()

			h := newRefusalRotationHost(t)
			h.makeUserIdentityLockFile()
			if err := os.Chmod(h.path(rotationUserIdentityLock), mode); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := h.run("apply")
			want := fmt.Sprintf("can be opened by other accounts (mode %04o)", mode)
			if code != 1 || stdout != "" || !strings.Contains(stderr, want) || !strings.Contains(stderr, "nothing was changed") {
				t.Fatalf("apply with lock mode %04o: exit %d\nstdout %s\nstderr %s", mode, code, stdout, stderr)
			}
		})
	}

}

// TestSigningKeyRotationRulesCheckTheCheckout: loose access under scripts is
// refused, and the owner of every file under scripts must be the checkout
// owner.
func TestSigningKeyRotationRulesCheckTheCheckout(t *testing.T) {
	t.Parallel()

	owner := fmt.Sprintf("SIGNING_KEY_ROTATION_TEST_CHECKOUT_OWNER=%d", os.Getuid())

	for _, tc := range []struct {
		name string
		path func(*rotationClone) string
		mode os.FileMode
	}{
		{"the helper is writable by its group", func(c *rotationClone) string { return c.helper }, 0o775},
		{"the helper is writable by others", func(c *rotationClone) string { return c.helper }, 0o757},
		{"scripts is writable by its group", func(c *rotationClone) string { return c.scripts }, 0o775},
		{"scripts is writable by others", func(c *rotationClone) string { return c.scripts }, 0o757},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := newRotationClone(t)
			c.chmod(tc.path(c), tc.mode)
			h := newRefusalRotationHost(t)
			h.helper = c.helper
			h.env = []string{owner}
			h.refused(t, "is writable by its group or others", "check")
		})
	}

	t.Run("the helper belongs to another account", func(t *testing.T) {
		t.Parallel()

		c := newRotationClone(t)
		h := newRefusalRotationHost(t)
		h.helper = c.helper
		h.env = []string{owner}
		other := os.Getuid() + 1
		stdout, stderr, code := h.runWithStatOverride(t, filepath.Join(c.root, rotateSigningKeysPython), &other, nil, "check")
		if code != 1 || stdout != "" || !strings.Contains(stderr, "can change the code this rotation runs as root") ||
			!strings.Contains(stderr, fmt.Sprintf("%s belongs to uid %d", filepath.Join(c.root, rotateSigningKeysPython), other)) {
			t.Fatalf("check with another owner of the helper: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
		}
	})
}

// TestSigningKeyRotationRulesApplyOutputs: the backup name is UTC, the
// emptied index keeps its mode, and an ARS that is failed after its stop is
// still stopped.
func TestSigningKeyRotationRulesApplyOutputs(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	if err := os.Chmod(h.path(rotationIndex), 0o640); err != nil {
		t.Fatal(err)
	}
	h.markWith("stopped-state-ars", "failed")
	h.env = []string{"TZ=XXX-14"}
	stdout, stderr, code := h.run("apply")
	report := h.report(stdout, stderr, code)

	t.Run("backup_name_uses_utc", func(t *testing.T) {
		dirs := h.backupDirs()
		if len(dirs) != 1 {
			t.Fatalf("backups %v", dirs)
		}
		stamp := strings.SplitN(filepath.Base(dirs[0]), "-", 2)[0]
		parsed, err := time.Parse("20060102T150405Z", stamp)
		if err != nil {
			t.Fatal(err)
		}
		if delta := time.Since(parsed); delta < -10*time.Minute || delta > 10*time.Minute {
			t.Fatalf("backup timestamp %s is %v from now", stamp, delta)
		}
	})

	t.Run("emptied_index_keeps_mode", func(t *testing.T) {
		if code != 0 || report["result"] != "rotated" {
			t.Fatalf("apply: exit %d result %v\nstdout %s\nstderr %s", code, report["result"], stdout, stderr)
		}
		if mode := fileModeOf(t, h.path(rotationIndex)).Perm(); mode != 0o640 {
			t.Fatalf("index mode after apply: %04o, want 0640", mode)
		}
		if got := string(h.read(rotationIndex)); got != "{}\n" {
			t.Fatalf("index after apply is %q, want an empty object", got)
		}
	})

	t.Run("failed_ars_after_stop_is_stopped", func(t *testing.T) {
		if code != 0 || report["result"] != "rotated" {
			t.Fatalf("apply with ARS failed after its stop: exit %d result %v\nstdout %s\nstderr %s", code, report["result"], stdout, stderr)
		}
	})
}

// TestSigningKeyRotationRulesCheckReportAndServiceViews: check names the
// workload grant count, and does not compare service views when a unit is
// down.
func TestSigningKeyRotationRulesCheckReportAndServiceViews(t *testing.T) {
	t.Parallel()

	t.Run("service_views_not_compared_when_a_unit_is_down", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		h.mark("inactive-ars")
		stdout, stderr, code := h.run("check")
		report := h.report(stdout, stderr, code)
		problems := rotationProblems(report)
		if code != 1 || !strings.Contains(problems, "must all run") || strings.Contains(problems, "has no main process") {
			t.Fatalf("check with ARS inactive: exit %d problems %v\nstdout %s\nstderr %s", code, problems, stdout, stderr)
		}
		for _, call := range h.calls("systemctl") {
			if strings.Contains(call, "MainPID") {
				t.Fatalf("check compared service views while a unit was down: %q", call)
			}
		}
	})

	t.Run("check_report_names_workload_grant_rules_count", func(t *testing.T) {
		t.Parallel()

		h := newRefusalRotationHost(t)
		stdout, stderr, code := h.run("check")
		report := h.report(stdout, stderr, code)
		if code != 0 || report["result"] != "ready" || report["workload_grant_rules"] != float64(2) {
			t.Fatalf("check report: exit %d result %v grants %v\nstdout %s\nstderr %s", code, report["result"], report["workload_grant_rules"], stdout, stderr)
		}
	})
}

// TestSigningKeyRotationRulesRollbackRefusesOtherBrokenBackups: rollback
// checks the backup folder mode, manifest entries, copies and index mode
// before restoring anything.
func TestSigningKeyRotationRulesRollbackRefusesOtherBrokenBackups(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	manifest := filepath.Join(backup, "manifest.json")
	indexManifest := filepath.Join(backup, "ars-index.manifest.json")
	entryAt := func(m map[string]any, i int) map[string]any { return m["files"].([]any)[i].(map[string]any) }
	editFile := func(t *testing.T, path string, change func([]byte) []byte) func() {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, change(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name, want string
		break_     func(t *testing.T) func()
	}{
		{"backup_folder_mode", "the backup folder must be a 0700 folder root owns", func(t *testing.T) func() {
			if err := os.Chmod(backup, 0o710); err != nil {
				t.Fatal(err)
			}
			return func() { _ = os.Chmod(backup, 0o700) }
		}},
		{"manifest_fewer_configs", "does not list the three configs", func(t *testing.T) func() {
			return editFile(t, manifest, func(data []byte) []byte {
				var m map[string]any
				if err := json.Unmarshal(data, &m); err != nil {
					t.Fatal(err)
				}
				m["files"] = m["files"].([]any)[:2]
				out, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				return out
			})
		}},
		{"manifest_copy_name", "does not list the three configs in order", func(t *testing.T) func() {
			return editFile(t, manifest, func(data []byte) []byte {
				var m map[string]any
				if err := json.Unmarshal(data, &m); err != nil {
					t.Fatal(err)
				}
				entryAt(m, 0)["copy"] = "ags.json"
				out, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				return out
			})
		}},
		{"manifest_entry_group", "egs.json an owner or mode other than root:egs 0640", func(t *testing.T) func() {
			return editFile(t, manifest, func(data []byte) []byte {
				var m map[string]any
				if err := json.Unmarshal(data, &m); err != nil {
					t.Fatal(err)
				}
				entryAt(m, 0)["gid"] = os.Getgid() + 1
				out, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				return out
			})
		}},
		{"copy_same_length_changed", "the backup copy of /etc/execution-substrate/es.json does not match its manifest", func(t *testing.T) func() {
			return editFile(t, filepath.Join(backup, "es.json"), func(data []byte) []byte {
				changed := bytes.Replace(data, []byte("operator/local"), []byte("operator/locak"), 1)
				if bytes.Equal(data, changed) || len(data) != len(changed) {
					t.Fatalf("control: es.json copy has no operator/local to change")
				}
				return changed
			})
		}},
		{"index_manifest_mode", "the index manifest gives the index an owner or mode", func(t *testing.T) func() {
			return editFile(t, indexManifest, func(data []byte) []byte {
				var m map[string]any
				if err := json.Unmarshal(data, &m); err != nil {
					t.Fatal(err)
				}
				m["mode"] = "600"
				out, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				return out
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restore := tc.break_(t)
			defer restore()
			h.refused(t, tc.want, "rollback", "--backup-dir", backup)
		})
	}
}

// TestSigningKeyRotationRulesOutputLostAndSummaryFailure: closed output does
// not stop apply and is recorded, and a failed apply whose summary cannot be
// written says so.
func TestSigningKeyRotationRulesOutputLostAndSummaryFailure(t *testing.T) {
	t.Parallel()

	t.Run("closed_output_marks_output_lost", func(t *testing.T) {
		h := newRotationHost(t)
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := read.Close(); err != nil {
			t.Fatal(err)
		}
		cmd := h.command("apply")
		cmd.Stdout, cmd.Stderr = write, write
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if err := write.Close(); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("apply with closed output: %v", err)
		}
		dirs := h.backupDirs()
		if len(dirs) != 1 {
			t.Fatalf("backups %v", dirs)
		}
		data, err := os.ReadFile(filepath.Join(dirs[0], "summary.json"))
		if err != nil {
			t.Fatal(err)
		}
		var summary map[string]any
		if err := json.Unmarshal(data, &summary); err != nil {
			t.Fatal(err)
		}
		if summary["result"] != "rotated" || summary["output_lost"] != true {
			t.Fatalf("summary after closed output: %v", summary)
		}
	})

	t.Run("summary_failure_after_failed_apply", func(t *testing.T) {
		h := newRotationHost(t)
		h.mark("unhealthy-after-es-start-1")
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_WAIT_SECONDS=1", "SIGNING_KEY_ROTATION_TEST_FAIL_AT=write-summary.json"}
		stdout, stderr, code := h.run("apply")
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rolled_back" || !strings.Contains(stderr, "summary.json could not be written") ||
			!strings.Contains(stderr, "result rolled_back") || strings.Contains(stderr, "refused") {
			t.Fatalf("failed apply with no summary: exit %d result %v\nstdout %s\nstderr %s", code, report["result"], stdout, stderr)
		}
	})
}

// TestSigningKeyRotationRulesSignalsDuringApply: a signal before the backup
// is named changes nothing, and one between config writes rolls back without
// writing later configs.
func TestSigningKeyRotationRulesSignalsDuringApply(t *testing.T) {
	t.Parallel()

	t.Run("signal_before_backup_named", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		stdout, stderr, code, report := h.signalPausedApply(t, "backup-copied")
		want := "SIGTERM received before any change; nothing was changed"
		if code != 1 || stdout != "" || report != nil || !strings.Contains(stderr, want) {
			t.Fatalf("signal before the backup: exit %d report %v\nstdout %s\nstderr %s", code, report, stdout, stderr)
		}
		if len(h.backupDirs()) != 0 || len(h.serviceCalls()) != 0 || !reflect.DeepEqual(h.snapshot(), before) {
			t.Fatalf("before backup: backups %v calls %v snapshot changed %v", h.backupDirs(), h.serviceCalls(), !reflect.DeepEqual(h.snapshot(), before))
		}
	})

	t.Run("signal_between_config_writes", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		_, stderr, code, report := h.signalPausedApply(t, "config-temp-written:egs")
		if code != 1 || report == nil || report["result"] != "rolled_back" || !strings.Contains(stderr, "SIGTERM received") {
			t.Fatalf("signal during a config write: exit %d report %v\nstderr %s", code, report, stderr)
		}
		if !strings.Contains(stderr, "egs.json written") || strings.Contains(stderr, "ags.json written") || strings.Contains(stderr, "es.json written") {
			t.Fatalf("apply wrote a later config after the signal:\n%s", stderr)
		}
		if !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatal("the rollback did not put the configs and the index back")
		}
	})
}

// TestSigningKeyRotationRulesRestoreStepReport: a best-effort restore step
// that fails ends rollback_failed without waiting for services or adding a
// rollback_failure.
func TestSigningKeyRotationRulesRestoreStepReport(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	h.writeJSON(rotationIndex, map[string]any{"d": 4}, 0o600)
	withD := h.read(rotationIndex)
	wrapper := filepath.Join(h.bin, "full_disk_at_keep.py")
	if err := os.WriteFile(wrapper, []byte(rotationFullDiskAtKeep), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := h.command("rollback", "--backup-dir", backup)
	cmd.Args = append([]string{"python3", "-I", "-B", wrapper}, cmd.Args[3:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	report := h.report(stdout.String(), stderr.String(), code)
	if code != 1 || report["result"] != "rollback_failed" || !bytes.Equal(h.read(rotationIndex), withD) {
		t.Fatalf("rollback that cannot keep the index: exit %d result %v steps %v\nstderr %s", code, report["result"], report["rollback_steps"], stderr.String())
	}
	if _, ok := report["after_rollback"]; ok {
		t.Fatalf("rollback waited for services after a failed restore step: %v", report["after_rollback"])
	}
	if _, ok := report["rollback_failure"]; ok {
		t.Fatalf("rollback added rollback_failure after a failed restore step: %v", report["rollback_failure"])
	}
}

// TestSigningKeyRotationRulesRollbackRecords: an edited record of a finished
// rollback still lets rollback finish, and a rollback whose record cannot be
// written fails.
func TestSigningKeyRotationRulesRollbackRecords(t *testing.T) {
	t.Parallel()

	t.Run("edited_records_rolled_back_finishes", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		before := h.snapshot()
		backup := h.apply()["backup_dir"].(string)
		writeRecord := func(name string, doc map[string]any) {
			data, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(backup, name), append(data, '\n'), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		writeRecord("rollback-started.json", map[string]any{"rollback_id": "started-later"})
		writeRecord("rollback.json", map[string]any{"result": "rolled_back", "rollback_id": "finished-earlier"})
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		report := h.report(stdout, stderr, code)
		if code != 0 || report["result"] != "rolled_back" || !sameAfterRollback(t, h.snapshot(), before) {
			t.Fatalf("rollback with an edited unfinished record: exit %d result %v failure %v\n%s", code, report["result"], report["rollback_failure"], stderr)
		}
	})

	t.Run("rollback_record_write_failure_fails", func(t *testing.T) {
		t.Parallel()

		h := newRotationHost(t)
		backup := h.apply()["backup_dir"].(string)
		h.env = []string{"SIGNING_KEY_ROTATION_TEST_FAIL_AT=write-rollback.json"}
		stdout, stderr, code := h.run("rollback", "--backup-dir", backup)
		report := h.report(stdout, stderr, code)
		if code != 1 || report["result"] != "rolled_back" || !strings.Contains(stderr, "rollback.json could not be written") ||
			!strings.Contains(stderr, "the result is rolled_back, but") || strings.Contains(stderr, "refused") {
			t.Fatalf("rollback with no record: exit %d result %v\nstdout %s\nstderr %s", code, report["result"], stdout, stderr)
		}
		if _, err := os.Lstat(filepath.Join(backup, "rollback.json")); !os.IsNotExist(err) {
			t.Fatalf("rollback.json exists: %v", err)
		}
	})
}

// TestSigningKeyRotationRulesHiddenBackupFolder: a folder whose name starts
// with dot is not a backup folder under the backup root.
func TestSigningKeyRotationRulesHiddenBackupFolder(t *testing.T) {
	t.Parallel()

	h := newRotationHost(t)
	backup := h.apply()["backup_dir"].(string)
	hidden := filepath.Join(h.path(rotationBackupRoot), ".copied-backup")
	if err := os.Rename(backup, hidden); err != nil {
		t.Fatal(err)
	}
	before := h.snapshot()
	stdout, stderr, code := h.run("rollback", "--backup-dir", hidden)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "refused") ||
		!strings.Contains(stderr, "not a folder directly under") || strings.Contains(stderr, "Traceback") {
		t.Fatalf("rollback of a hidden folder: exit %d\nstdout %s\nstderr %s", code, stdout, stderr)
	}
	if !reflect.DeepEqual(h.snapshot(), before) {
		t.Fatal("a refused hidden-folder rollback changed a file")
	}
}

// TestSigningKeyRotationRulesRelativeHostRoot: a relative --host-root is
// refused with exit 2 before reading any config.
func TestSigningKeyRotationRulesRelativeHostRoot(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", repoPath(rotateSigningKeysPython), "--host-root", "relative", "check")
	cmd.Dir = t.TempDir()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		exitErr, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = exitErr.ExitCode()
	}
	if code != 2 || stdout.String() != "" || !strings.Contains(stderr.String(), "--host-root must be absolute") {
		t.Fatalf("relative --host-root: exit %d\nstdout %s\nstderr %s", code, stdout.String(), stderr.String())
	}
}
