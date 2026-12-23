package scripts_test

// Regression tests for the SPIRE agent helper's bundle refresh timer and
// refresh mode: the checks pin makes before it installs a root-run copy of
// itself, what status says about the installed timer and the definition
// systemd runs, the helper lock, and the bounds on the server bundle. Each
// subtest removes the need for one guard to be trusted untested. The helper
// runs against fake systemctl, setpriv, spire-server and spire-agent;
// openssl runs for real. No SPIRE binaries are needed.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const spireAgentGuardDriver = `import base64, contextlib, dataclasses, fcntl, importlib.util, io, json, os, socket, stat, sys, time
spec = importlib.util.spec_from_file_location("ra_spire_agent_guard", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
case, root = sys.argv[2], sys.argv[3]
cfg = json.load(open(os.path.join(root, "layout.json")))
L = mod.Layout(**{k: tuple(v) if isinstance(v, list) else v for k, v in cfg.items()})
rep = mod.Report(case, True)
r = mod.Runner(L, rep)
def seed(copy_mode):
    for d in L.installed_helper_dirs:
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o755)
    files = {L.installed_helper_path: open(mod.HELPER_SOURCE, "rb").read()}
    files.update(mod.refresh_unit_texts(L))
    for path, data in files.items():
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, copy_mode if path == L.installed_helper_path else 0o644)
out = {}
try:
    if case == "inspect":
        mod.TimerInstall(r, rep).inspect()
        out = {"ok": True, "plan": rep.plan}
    elif case == "inspect-seeded":
        seed(0o644)
        mod.TimerInstall(r, rep).inspect()
        out = {"ok": True, "plan": rep.plan}
    elif case == "install":
        ti = mod.TimerInstall(r, rep)
        ti.inspect()
        ti.apply()
        out = {"ok": True}
    elif case.startswith("timer-check-"):
        seed(int(case.rsplit("-", 1)[1], 8))
        mod.check_refresh_timer(r, rep)
        out = {"ok": True}
    elif case == "timer-check":
        mod.check_refresh_timer(r, rep)
        out = {"ok": True}
    elif case == "refresh-locked":
        os.makedirs(os.path.dirname(L.lock_path), mode=0o700, exist_ok=True)
        fd = os.open(L.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        sys.exit(mod.main(["--json", "refresh", "--apply"], L))
    elif case == "refresh":
        sys.exit(mod.main(["--json", "refresh", "--apply"], L))
    elif case == "status":
        sys.exit(mod.main(["--json", "status"], L))
    elif case == "rules":
        root, results = sys.argv[3], {}
        L = dataclasses.replace(L, agent_data_dir=root + "/agent-data", runtime_dirs=tuple(root + "/run/spire" + s for s in ("", "/server", "/server/private", "/sockets")), tmpfiles_root=root + "/tmpfiles", tmpfiles_path=root + "/tmpfiles/etc/tmpfiles.d/spire.conf", scratch_parent=root + "/scratch")
        os.makedirs(root + "/scratch", exist_ok=True)
        def rec(name, cond, detail=""): results[name] = {"ok": bool(cond), "detail": str(detail)}
        def put(path, data, mode=0o644):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "wb").write(data.encode() if isinstance(data, str) else data)
            os.chmod(path, mode)
        erase = lambda p: os.unlink(p) if os.path.lexists(p) else None
        td, user, group = "execution.internal", L.file_owner, L.file_group
        def reset():
            os.umask(0o022)
            for n in ("tmpfiles-ignore", "token-value", "agent-list.json", "entry-show.json"): erase(os.path.join(root, n))
            put(os.path.join(root, "healthcheck-rc"), "0"); put(os.path.join(root, "tmpfiles-create-control.json"), "{}"); put(os.path.join(root, "fixtures/fake-agent"), "valid")
            json.dump({"units": {}}, open(os.path.join(root, "systemd.json"), "w"))
        agent_list = lambda banned=False: json.dumps({"agents": [{"id": {"trust_domain": td, "path": "/spire/agent/join_token/0123"}, "x509svid_expires_at": "4102444800", "banned": banned, "can_reattest": True, "attestation_type": "join_token"}]})
        entries_json = lambda: json.dumps({"entries": [{"id": "entry-child", "spiffe_id": {"trust_domain": td, "path": "/workload"}, "parent_id": {"trust_domain": td, "path": "/spire-agent"}}]})
        def healthy():
            reset()
            put(os.path.join(L.agent_data_dir, "agent-data.json"), open(os.path.join(root, "fixtures/valid.json"), "rb").read())
            for d, mode in zip(L.runtime_dirs, (0o755, 0o755, 0o700, 0o750)): os.makedirs(d, exist_ok=True); os.chmod(d, mode)
            put(L.agent_config, 'agent {\n    data_dir = "' + L.agent_data_dir + '"\n    trust_domain = "' + td + '"\n    trust_bundle_path = "' + L.bundle_path + '"\n}\n')
            put(L.bundle_path, open(os.path.join(root, "server-bundle.pem"), "rb").read()); put(os.path.join(root, "agent-list.json"), agent_list())
            put(L.tmpfiles_path, "".join("d %s 0755 %s %s -\n" % (d, user, group) for d in L.runtime_dirs))
            put(L.installed_helper_path, mod.read_own_helper(L, for_install=False))
            os.chmod(os.path.dirname(L.installed_helper_path), 0o755); os.chmod(os.path.dirname(os.path.dirname(L.installed_helper_path)), 0o755)
            units = {L.server_unit: {"ActiveState": "active", "LoadState": "loaded"}, L.agent_unit: {"ActiveState": "active", "LoadState": "loaded"}, "es.service": {"ActiveState": "active", "LoadState": "loaded"}}
            for path, text in mod.refresh_unit_texts(L).items():
                put(path, text); units[os.path.basename(path)] = {"LoadState": "loaded", "Result": "success", "UnitFileState": "enabled", "ActiveState": "active", "FragmentPath": path, "DropInPaths": "", "NeedDaemonReload": "no"}
            json.dump({"units": units}, open(os.path.join(root, "systemd.json"), "w"))
        def run(args, L2):
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()): code = mod.main(args, L2)
            except BaseException as exc:
                return 99, "", {"result": "exception", "message": repr(exc), "checks": []}
            text = buf.getvalue()
            return code, text, (json.loads(text) if "--json" in args else None)
        check_of = lambda rpt, name: next((c for c in rpt.get("checks", []) if c.get("name") == name), {})
        def unit_props(unit, **props):
            st = json.load(open(os.path.join(root, "systemd.json"))); st["units"].setdefault(unit, {}).update(props); json.dump(st, open(os.path.join(root, "systemd.json"), "w"))
        def outcome(fn):
            try: return {"ok": True, "value": fn()}
            except (mod.Refusal, mod.Failure) as exc: return {"ok": False, "kind": type(exc).__name__, "reason": str(exc)}
        def with_stamp(value, fn):
            old, mod.stamp_utc = mod.stamp_utc, lambda: value
            try: return fn()
            finally: mod.stamp_utc = old
        units_now = lambda: json.load(open(os.path.join(root, "systemd.json"))).get("units", {})
        mod.Runner.unit = lambda self, unit: dict(units_now().get(unit, {}))
        mod.Runner.unit_props = lambda self, unit, props: {p: units_now().get(unit, {}).get(p, "") for p in props}
        mod.spire_confirms_pinned = lambda r: (True, "")
        rec("wait_for_timeout_returns_falsy", not mod.wait_for(lambda: False, 0.01, 0.01), "timeout returned truthy")
        def fake_spire_view(r, request, max_output):
            if request["op"] == "agent":
                delta = {"valid": 48 * 3600, "short": 3600}[open(os.path.join(root, "fixtures/fake-agent")).read().strip()]
                return {"state": "attested", "agent_id": "spiffe://" + td + "/spire/agent/join_token/0123", "not_after": time.time() + delta, "reattestable": True}
            server = {"ok": True, "pem": open(os.path.join(root, "server-bundle.pem")).read(), "count": 1} if request["fetch_server"] else None
            f = None
            if request["file"] is not None:
                pem = open(os.path.join(root, "server-bundle.pem"), "rb").read()
                f = {"state": "matches"} if base64.b64decode(request["file"]) == pem else {"state": "differs", "coverage": {"state": "ok", "detail": "differs from the server bundle only in expired CA certificates"}}
            return {"server": server, "file": f}
        mod.spire_view = fake_spire_view
        def pin_world(mode=0o644, config=None):
            reset()
            for n in os.listdir(os.path.dirname(L.agent_config)):
                if ".bak-" in n: erase(os.path.join(os.path.dirname(L.agent_config), n))
            erase(L.bundle_path); erase(L.tmpfiles_path); os.makedirs(os.path.dirname(L.tmpfiles_path), exist_ok=True)
            rd = os.path.join(root, "run/rules-dir"); os.makedirs(rd, exist_ok=True); os.chmod(rd, 0o755)
            put(L.agent_config, config if config is not None else 'agent {\n    data_dir = "/nonexistent"\n    trust_domain = "' + td + '"\n    insecure_bootstrap = true\n}\n', mode)
            return dataclasses.replace(L, runtime_dirs=(rd,))
        def pin_inspect(L3):
            rpt = mod.Report("pin", False); pin = mod.Pinning(mod.Runner(L3, rpt), rpt); pin.inspect(); return pin
        dirs = tuple(os.path.join(root, "run", p) for p in ("spire", "spire/sockets", "spire/100%", "spire/bad%X", "spire/weird", "other", "other/deep"))
        reset()
        L3 = dataclasses.replace(L, runtime_dir_root=os.path.join(root, "run"), runtime_dirs=dirs)
        put(L.tmpfiles_path, "# comment\nw %t/spire/weird - - - -\n" + "".join("%s %s %s %s %s -\n" % (t, p, m, user, group) for t, p, m in (("d", "%t/spire", "0755"), ("D", "%t/spire/sockets", "0750"), ("v", "%t/spire/100%%", "0755"), ("q", "%t/spire/bad%X", "0755"))))
        json.dump({"units": {L.server_unit: {"RuntimeDirectory": "spire/sockets other/deep"}}}, open(os.path.join(root, "systemd.json"), "w"))
        cov = mod.tmpfiles_coverage(mod.Runner(L3, mod.Report("status", False)))
        rec("tmpfiles_rules_cover_only_directory_rules_with_specifiers", cov["covered"] == {dirs[0]: "tmpfiles", dirs[1]: "tmpfiles", dirs[2]: "tmpfiles", dirs[3]: "", dirs[4]: "", dirs[5]: "RuntimeDirectory", dirs[6]: "RuntimeDirectory"} and cov["missing"] == [dirs[3], dirs[4]], cov)
        reset()
        valid = os.path.join(root, "run/good"); os.makedirs(valid); os.chmod(valid, 0o750)
        r = mod.Runner(L, mod.Report("status", False)); got = mod.tmpfiles_lines(r, [valid])
        rec("tmpfiles_lines_copies_owner_and_mode", len(got) == 1 and got[0][0] == "d %s 0750 %s %s -" % (valid, user, group) and got[0][2] == 0o750 and (got[0][3], got[0][4]) == (os.stat(valid).st_uid, os.stat(valid).st_gid), got)
        got = outcome(lambda: mod.tmpfiles_lines(r, [os.path.join(root, "run/missing")])); rec("tmpfiles_lines_refuses_missing_runtime_directory", not got["ok"] and "does not exist as a directory" in got["reason"], got)
        spaced = os.path.join(root, "run/with space"); os.makedirs(spaced); got = outcome(lambda: mod.tmpfiles_lines(r, [spaced])); rec("tmpfiles_lines_refuses_a_path_with_whitespace", not got["ok"] and "cannot hold" in got["reason"], got)
        L3 = pin_world(config='agent {\n    data_dir = "x"\n}\n'); got = outcome(lambda: pin_inspect(L3)); rec("pinning_refuses_unrecognized_config", not got["ok"] and "does not edit" in got["reason"], got)
        L3 = pin_world()
        def changed_config():
            pin = pin_inspect(L3); open(L.agent_config, "a").write("# changed during the run\n"); pin.apply_config()
        got = outcome(changed_config); rec("pinning_refuses_a_config_changed_during_the_run", not got["ok"] and "changed during this run" in got["reason"] and "# changed during the run" in open(L.agent_config).read(), got)
        L3 = pin_world(mode=0o600); original = open(L.agent_config, "rb").read(); pin_inspect(L3).apply_config()
        backups = [n for n in os.listdir(os.path.dirname(L.agent_config)) if ".bak-" in n]; written = open(L.agent_config, "rb").read()
        rec("pinning_keeps_config_and_backup_mode_and_contents", len(backups) == 1 and stat.S_IMODE(os.stat(L.agent_config).st_mode) == 0o600 and stat.S_IMODE(os.stat(os.path.join(os.path.dirname(L.agent_config), backups[0])).st_mode) == 0o600 and open(os.path.join(os.path.dirname(L.agent_config), backups[0]), "rb").read() == original and b"trust_bundle_path" in written and b"insecure_bootstrap" not in written, backups)
        for name, ctl, want in (("pinning_refuses_a_rule_systemd_tmpfiles_refuses", '{"fail": true}', "refused the new rule in a sandbox"), ("pinning_refuses_a_sandbox_directory_of_the_wrong_mode", '{"wrong_mode": "0700"}', "did not create")):
            L3 = pin_world(); put(os.path.join(root, "tmpfiles-create-control.json"), ctl)
            def apply_rule(): pin_inspect(L3).apply_tmpfiles()
            got = outcome(apply_rule); rec(name, not got["ok"] and want in got["reason"] and not os.path.exists(L.tmpfiles_path), got)
        L3 = pin_world(); put(os.path.join(root, "tmpfiles-ignore"), "")
        def apply_unread(): pin_inspect(L3).apply_tmpfiles()
        got = outcome(apply_unread); rec("pinning_removes_a_boot_rule_systemd_tmpfiles_does_not_read", not got["ok"] and "does not read the new" in got["reason"] and not os.path.exists(L.tmpfiles_path), got)
        reset(); L3 = dataclasses.replace(L, bundle_path=os.path.join(root, "view-bundle.pem")); old_text, mod._IN_SPIRE_VIEW = mod.Runner.text, True
        try:
            mod.Runner.text = lambda self, argv, **kwargs: (_ for _ in ()).throw(mod.CommandError("server down"))
            reply = mod.view_bundle(mod.Runner(L3, mod.Report("x", False)), {"op": "bundle", "fetch_server": True, "file": None}); rec("view_bundle_keeps_a_server_command_failure_as_command", reply["server"].get("kind") == "command", reply)
            mod.Runner.text = lambda self, argv, **kwargs: "not a pem bundle"
            reply = mod.view_bundle(mod.Runner(L3, mod.Report("x", False)), {"op": "bundle", "fetch_server": True, "file": None}); rec("view_bundle_keeps_a_refused_server_bundle_as_refusal", reply["server"].get("kind") == "refusal", reply)
        finally: mod.Runner.text, mod._IN_SPIRE_VIEW = old_text, False
        healthy(); code, text, rpt = run(["--json", "status"], L)
        rec("status_healthy_reports_ok_and_schema", code == 0 and rpt.get("result") == "ok" and rpt.get("schema_version") == "execution-substrate.remote-alpha.spire-agent.v1", (code, rpt.get("result"), rpt.get("message")))
        code, text, _ = run(["status"], dataclasses.replace(L, systemctl_bin=os.path.join(root, "missing-command")))
        rec("status_refusal_prints_the_text_report", code == 1 and text.startswith("SPIRE agent status (") and "Result: refused - required command " in text and "; nothing was changed" in text, text)
        healthy(); put(os.path.join(root, "healthcheck-rc"), "1"); code, _, rpt = run(["--json", "status"], L)
        rec("status_one_fail_makes_attention", code == 1 and rpt.get("result") == "attention" and check_of(rpt, "agent health").get("state") == "fail", (code, rpt.get("result")))
        healthy(); unit_props(L.agent_unit, ActiveState="inactive"); put(os.path.join(root, "fixtures/fake-agent"), "short"); put(os.path.join(root, "healthcheck-rc"), "1"); put(os.path.join(root, "agent-list.json"), agent_list(banned=True)); erase(L.bundle_path)
        code, _, rpt = run(["--json", "status"], L)
        for name, row, state, detail in (("status_inactive_unit_is_attention", L.agent_unit, "attention", "inactive"), ("status_svid_under_attention_seconds_is_attention", "agent identity", "attention", "not renewing"), ("status_banned_record_is_fail", "server agent record", "fail", "banned"), ("status_missing_bundle_for_pinned_config_is_attention", "bundle file", "attention", "is absent although agent.conf names it"), ("status_failing_healthcheck_is_fail_and_attention", "agent health", "fail", "healthcheck")):
            c = check_of(rpt, row); rec(name, code == 1 and rpt.get("result") == "attention" and c.get("state") == state and detail in str(c.get("detail", "")), (code, rpt.get("result"), c, rpt.get("message")))
        for name, setup, want_sub in (("refresh_refuses_an_inactive_server", lambda: unit_props(L.server_unit, ActiveState="inactive"), "is inactive; start it first"), ("refresh_refuses_a_non_utf8_config", lambda: open(L.agent_config, "wb").write(b"agent {\xff}\n"), "is not UTF-8")):
            healthy(); setup(); code, _, rpt = run(["--json", "refresh", "--apply"], L); rec(name, code == 1 and rpt.get("result") == "refused" and want_sub in str(rpt.get("message")), (code, rpt.get("result"), rpt.get("message")))
        healthy()
        def sock_check(name, L3, want):
            code, _, rpt = run(["--json", "refresh", "--apply"], L3); rec(name, code == 1 and rpt.get("result") == "refused" and want in str(rpt.get("message")), (code, rpt.get("message")))
        sock_check("socket_refuses_missing_admin_socket", dataclasses.replace(L, server_socket=os.path.join(root, "missing.sock")), "is missing")
        plain = os.path.join(root, "plain.sock"); put(plain, "x"); sock_check("socket_refuses_a_non_socket_path", dataclasses.replace(L, server_socket=plain), "is not a socket")
        sock_check("socket_refuses_another_group", dataclasses.replace(L, spire_group="not-the-socket-group"), "expected " + user + ":not-the-socket-group 0600")
        def make_socket(path):
            os.makedirs(os.path.dirname(path), exist_ok=True); s = socket.socket(socket.AF_UNIX); s.bind(path); os.chmod(path, 0o600); return s
        for name, rel in (("socket_refuses_an_admin_socket_outside_the_runtime_root", "other/api.sock"), ("socket_refuses_an_admin_socket_directly_under_the_runtime_root", "run/api.sock")):
            path = os.path.join(root, rel); s = make_socket(path)
            try: sock_check(name, dataclasses.replace(L, server_socket=path), "is not below")
            finally: s.close()
        for name, setup, want in (("pin_refuses_an_inactive_agent", lambda: unit_props(L.agent_unit, ActiveState="inactive"), "is not active; pin restarts a running agent"), ("pin_refuses_an_invalid_local_state", None, "local state is unattested"), ("pin_refuses_without_an_unbanned_record", lambda: put(os.path.join(root, "agent-list.json"), '{"agents": []}'), "no unbanned record"), ("pin_refuses_a_failing_healthcheck", lambda: put(os.path.join(root, "healthcheck-rc"), "1"), "healthcheck fails before any change")):
            healthy()
            if setup is None: os.unlink(os.path.join(L.agent_data_dir, "agent-data.json")); os.rmdir(L.agent_data_dir)
            else: setup()
            code, _, rpt = run(["--json", "pin", "--apply"], L); rec(name, code == 1 and rpt.get("result") == "refused" and want in str(rpt.get("message")), (code, rpt.get("result"), rpt.get("message")))
        healthy(); bad_data = os.path.join(root, "not-a-dir"); put(bad_data, "x"); code, _, rpt = run(["--json", "recover", "--apply"], dataclasses.replace(L, agent_data_dir=bad_data))
        rec("recover_refuses_unreadable_local_state", code == 1 and rpt.get("result") == "refused" and "cannot be read" in str(rpt.get("message")), (code, rpt.get("message")))
        for name, stamp, token, want in (("recover_failed_unattested_attestation_moves_new_data_dir_aside", "FAIL", None, "the attesting agent exited"), ("recover_refuses_a_token_that_is_not_a_uuid", "TOKEN", "not-a-uuid", "returned no token")):
            healthy(); os.unlink(os.path.join(L.agent_data_dir, "agent-data.json")); os.rmdir(L.agent_data_dir); put(os.path.join(root, "entry-show.json"), entries_json())
            if token is not None: put(os.path.join(root, "token-value"), token)
            code, _, rpt = with_stamp(stamp, lambda: run(["--json", "recover", "--apply"], L)); failed = L.agent_data_dir + ".failed-" + stamp
            rec(name, code == 1 and rpt.get("result") == "failed" and want in str(rpt.get("message")) and not os.path.exists(L.agent_data_dir) and os.path.isdir(failed) and stat.S_IMODE(os.stat(failed).st_mode) == 0o750, (code, rpt.get("result"), rpt.get("message")))
        out = {"ok": True, "results": results}
    elif case == "write-then-unreadable":
        # The bundle is written, then reading it back is refused: the run
        # must say that the file was written, never "nothing was changed".
        bundle = mod.ServerBundle(open(os.path.join(root, "server-bundle.pem"), "rb").read(), 1)
        def refuse(*args, **kwargs):
            raise mod.Refusal("cannot open it")
        real_atomic_write = mod.atomic_write
        def write_then_refuse(*args, **kwargs):
            real_atomic_write(*args, **kwargs)
            mod.read_regular_file = refuse
        mod.atomic_write = write_then_refuse
        mod.write_bundle(r, rep, bundle)
        out = {"ok": True}
    elif case == "write-checks":
        # write_bundle's own checks, past the reply checks: the size bound,
        # and the bytes read back after the write.
        out = {"ok": True}
        for name, pem in (("empty", b""), ("oversized", b"A" * (L.bundle_max_bytes + 1))):
            try:
                mod.write_bundle(r, rep, mod.ServerBundle(pem, 1))
                out[name] = "written"
            except mod.Failure as exc:
                out[name] = "failed: " + str(exc)
            out[name + "_file"] = os.path.lexists(L.bundle_path)
        real_atomic_write = mod.atomic_write
        def write_other(path, data, *args):
            real_atomic_write(path, data + b"#", *args)
        mod.atomic_write = write_other
        try:
            mod.write_bundle(r, rep, mod.ServerBundle(b"AAAA\n", 1))
            out["readback"] = "written"
        except mod.Failure as exc:
            out["readback"] = "failed: " + str(exc)
    elif case == "agent":
        out = {"ok": True, "agent": mod.read_local_agent(r)}
    elif case == "root-parse":
        # The parsers of SPIRE's data, called in root's process.
        out = {"ok": True}
        for name, call in (("pem", lambda: mod.parse_pem_certificates(open(os.path.join(root, "server-bundle.pem")).read())),
                           ("openssl", lambda: mod.openssl_cert_fields(r, b"", der=True))):
            try:
                call()
                out[name] = "ran"
            except AssertionError as exc:
                out[name] = "refused: " + str(exc)
    elif case == "check-replies":
        # Root's checks of replies from the SPIRE data check, one per entry
        # of replies.json.
        results = []
        for item in json.load(open(os.path.join(root, "replies.json"))):
            try:
                if item["kind"] == "bundle":
                    server, file_state = mod.check_bundle_reply(L, item["reply"], item["fetch_server"], item["sent_file"])
                    if "bundle" in server:
                        server = dict(server, bundle={"pem": server["bundle"].pem.decode("ascii"), "count": server["bundle"].count})
                    results.append({"ok": True, "server": server, "file": file_state})
                else:
                    results.append({"ok": True, "agent": mod.check_agent_reply(L, item["reply"])})
            except mod.CommandError as exc:
                results.append({"ok": False, "reason": str(exc)})
        out = {"ok": True, "results": results}
    elif case in ("list-agents", "list-entries"):
        try:
            if case == "list-agents":
                out = {"ok": True, "agents": mod.list_agents(r)}
            else:
                out = {"ok": True, "entries": mod.list_entries(r)}
        except mod.CommandError as exc:
            out = {"ok": False, "kind": "CommandError", "reason": str(exc)}
    elif case == "render":
        quoted = "a\x1b[2Jb\x07c\x9bd\x7fe\tf\ngh\ri\x0bj\x0ck\x00l\x9dm\u2028n\u202eo\\p\u00e9q\U0001F600r"
        rep.check("quoted", "info", quoted)
        rep.planned("plan " + quoted)
        rep.action("action " + quoted)
        rep.result, rep.message = "failed", "message " + quoted
        out = {"ok": True, "text": rep.render_text()}
    elif case == "view-other-account":
        # The SPIRE data check started for an account it is not running as
        # (the fake setpriv runs it as the test user).
        import dataclasses
        other = "nobody" if os.geteuid() == 0 else "root"
        try:
            mod.agent_view(mod.Runner(dataclasses.replace(L, spire_user=other), rep), b"{}")
            out = {"ok": True}
        except mod.CommandError as exc:
            out = {"ok": False, "kind": "CommandError", "reason": str(exc)}
except (mod.Refusal, mod.Failure) as exc:
    out = {"ok": False, "kind": type(exc).__name__, "reason": str(exc)}
out["checks"] = rep.checks
out["actions"] = rep.actions
print(json.dumps(out))
`

// The fake systemctl keeps unit properties in systemd.json. enable --now and
// disable --now set UnitFileState and ActiveState; daemon-reload appends a
// byte to "reload_mutates" when it names a file, and merges "on_reload" into
// the units' properties. When the file fail-show-at holds n, the nth show
// (counted in show-count) fails as systemctl does without a bus.
const spireAgentGuardSystemctl = `import json, os, sys
STATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "systemd.json")
st = json.load(open(STATE))
with open(STATE + ".log", "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\n")
args = sys.argv[1:]
units = st.setdefault("units", {})
if args == ["daemon-reload"]:
    if st.get("reload_mutates"):
        with open(st["reload_mutates"], "ab") as fh:
            fh.write(b"#")
    for name, props in (st.get("on_reload") or {}).items():
        units.setdefault(name, {}).update(props)
    json.dump(st, open(STATE, "w"))
    sys.exit(0)
if len(args) == 3 and args[1] == "--now" and args[0] in ("enable", "disable"):
    u = units.setdefault(args[2], {})
    u["UnitFileState"], u["ActiveState"] = ("enabled", "active") if args[0] == "enable" else ("disabled", "inactive")
    json.dump(st, open(STATE, "w"))
    sys.exit(0)
if len(args) == 2 and args[0] in ("start", "stop", "restart"):
    u = units.setdefault(args[1], {})
    u["ActiveState"] = "inactive" if args[0] == "stop" else "active"
    json.dump(st, open(STATE, "w"))
    sys.exit(0)
if args[0] == "show":
    fail_at = os.path.join(os.path.dirname(STATE), "fail-show-at")
    if os.path.exists(fail_at):
        count = os.path.join(os.path.dirname(STATE), "show-count")
        n = int(open(count).read()) + 1 if os.path.exists(count) else 1
        open(count, "w").write(str(n))
        if n == int(open(fail_at).read()):
            sys.stderr.write("Failed to connect to bus: No such file or directory\n")
            sys.exit(1)
    props = args[2].split("=", 1)[1].split(",")
    u = units.get(args[1], {})
    for p in props:
        print(p + "=" + str(u.get(p, "")))
    sys.exit(0)
sys.exit(1)
`

// The fake setpriv logs the first two words of each command it runs.
const spireAgentGuardSetpriv = `import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
i = sys.argv.index("--")
with open(os.path.join(ROOT, "setpriv.log"), "a") as log:
    log.write(json.dumps(sys.argv[i + 1:i + 3]) + "\n")
os.execv(sys.argv[i + 1], sys.argv[i + 1:])
`

const spireAgentGuardServer = `import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if os.path.exists(os.path.join(ROOT, "server-fail")):
    sys.stderr.write("injected spire-server failure\\n")
    sys.exit(1)
if sys.argv[1:3] == ["token", "generate"]:
    value = open(os.path.join(ROOT, "token-value")).read() if os.path.exists(os.path.join(ROOT, "token-value")) else "0f0f0f0f-1e1e-4d4d-8c8c-7b7b7b7b7b7b"
    sys.stdout.write(json.dumps({"value": value}))
    sys.exit(0)
if sys.argv[1:3] == ["bundle", "show"]:
    sys.stdout.write(open(os.path.join(ROOT, "server-bundle.pem")).read())
    sys.exit(0)
for words, name in ((["agent", "list"], "agent-list.json"), (["entry", "show"], "entry-show.json")):
    if sys.argv[1:3] == words and os.path.exists(os.path.join(ROOT, name)):
        sys.stdout.write(open(os.path.join(ROOT, name)).read())
        sys.exit(0)
sys.exit(1)
`

const spireAgentGuardAgent = `import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if sys.argv[1:2] == ["validate"]:
    sys.exit(int(open(os.path.join(ROOT, "validate-rc")).read()))
if sys.argv[1:2] == ["healthcheck"]:
    p = os.path.join(ROOT, "healthcheck-rc")
    sys.exit(int(open(p).read()) if os.path.exists(p) else 1)
sys.exit(1)
`

// Fake systemd-tmpfiles: --cat-config, --create, failure/wrong mode controls.
const spireAgentGuardTmpfiles = `import grp, json, os, pwd, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]
rootarg = next((a.split("=", 1)[1] for a in args if a.startswith("--root=")), "")
if "--cat-config" in args:
    d = os.path.join(rootarg, "etc/tmpfiles.d")
    if rootarg and rootarg != "/" and os.path.isdir(d) and not os.path.exists(os.path.join(ROOT, "tmpfiles-ignore")):
        for n in sorted(os.listdir(d)):
            if n.endswith(".conf"):
                sys.stdout.write(open(os.path.join(d, n)).read())
    sys.exit(0)
if "--create" in args:
    p = os.path.join(ROOT, "tmpfiles-create-control.json")
    c = json.load(open(p)) if os.path.exists(p) else {}
    if c.get("fail"):
        sys.stderr.write("injected systemd-tmpfiles failure\\n")
        sys.exit(1)
    for line in open(args[args.index("--create") + 1]):
        f = line.split()
        if len(f) < 5 or f[0] != "d":
            continue
        mode, dest = int(c.get("wrong_mode") or f[2], 8), rootarg + f[1]
        if not os.path.isdir(os.path.dirname(dest)):
            os.makedirs(os.path.dirname(dest), mode=0o755)
        os.mkdir(dest, mode)
        os.chmod(dest, mode)
        uid, gid = pwd.getpwnam(f[3]).pw_uid, grp.getgrnam(f[4]).gr_gid
        if (uid, gid) != (os.geteuid(), os.getegid()):
            os.chown(dest, uid, gid)
    sys.exit(0)
sys.exit(0)
`

type spireAgentGuardRoot struct {
	t      *testing.T
	root   string
	python string
	module string
	layout map[string]any
	units  map[string]map[string]string
	extra  map[string]any
}

func newSPIREAgentGuardRoot(t *testing.T, python, openssl string) *spireAgentGuardRoot {
	t.Helper()
	root, err := os.MkdirTemp("", "raa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	cur, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	grp, err := user.LookupGroupId(cur.Gid)
	if err != nil {
		t.Fatal(err)
	}
	a := &spireAgentGuardRoot{t: t, root: root, python: python, units: map[string]map[string]string{}, extra: map[string]any{}}
	for _, d := range []string{"bin", "mod", "usr/local", "etc/systemd/system", "etc/spire/agent", "run/s"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"usr", "usr/local", "etc", "etc/systemd", "etc/systemd/system", "etc/spire", "etc/spire/agent", "run"} {
		a.chmod(filepath.Join(root, d), 0o755)
	}
	a.chmod(filepath.Join(root, "run/s"), 0o700)
	a.module = filepath.Join(root, "mod", "remote_alpha_spire_agent.py")
	a.write(a.module, string(spireAgentHelperRead(t, spireAgentHelperModule)), 0o644)
	for name, body := range map[string]string{"systemctl": spireAgentGuardSystemctl, "setpriv": spireAgentGuardSetpriv, "spire-server": spireAgentGuardServer, "spire-agent": spireAgentGuardAgent, "tmpfiles": spireAgentGuardTmpfiles} {
		a.write(filepath.Join(root, "bin", name), "#!"+python+" -I\n"+body, 0o755)
	}
	sock := filepath.Join(root, "run/s/api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	a.chmod(sock, 0o600)
	bundle := filepath.Join(root, "etc/spire/agent/bootstrap-bundle.pem")
	a.layout = map[string]any{
		"spire_user": cur.Username, "spire_group": grp.Name, "file_owner": cur.Username, "file_group": grp.Name,
		"required_euid": os.Geteuid(), "server_socket": sock, "runtime_dir_root": filepath.Join(root, "run"),
		"agent_config": filepath.Join(root, "etc/spire/agent/agent.conf"), "bundle_path": bundle,
		"systemd_unit_dir":      filepath.Join(root, "etc/systemd/system"),
		"installed_helper_path": filepath.Join(root, "usr/local/libexec/es/remote_alpha_spire_agent.py"),
		"installed_helper_dirs": []string{filepath.Join(root, "usr/local/libexec"), filepath.Join(root, "usr/local/libexec/es")},
		"lock_path":             filepath.Join(root, "run/es-lock/lock"),
		"spire_server_bin":      filepath.Join(root, "bin/spire-server"), "spire_agent_bin": filepath.Join(root, "bin/spire-agent"),
		"systemctl_bin": filepath.Join(root, "bin/systemctl"), "setpriv_bin": filepath.Join(root, "bin/setpriv"),
		"openssl_bin": openssl, "tmpfiles_bin": filepath.Join(root, "bin/tmpfiles"),
		"command_path_env": filepath.Dir(python) + ":/usr/bin:/bin",
		"python_argv":      []string{python, "-I", "-B", "-S"},
	}
	a.setAgentConf(bundle)
	a.write(filepath.Join(root, "validate-rc"), "0", 0o644)
	ca := spireAgentHelperTestCert(t, true, "spiffe://"+spireAgentHelperTrustDomain, time.Now().Add(time.Hour))
	a.write(filepath.Join(root, "server-bundle.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca})), 0o644)
	a.units["spire-server.service"] = map[string]string{"ActiveState": "active", "LoadState": "loaded"}
	a.units[spireAgentHelperRefreshUnit+".service"] = map[string]string{"LoadState": "loaded", "Result": "success", "FragmentPath": a.unitPath(".service")}
	a.units[spireAgentHelperRefreshUnit+".timer"] = map[string]string{"LoadState": "loaded", "UnitFileState": "disabled", "ActiveState": "inactive", "FragmentPath": a.unitPath(".timer")}
	return a
}

func (a *spireAgentGuardRoot) unitPath(suffix string) string {
	return filepath.Join(a.root, "etc/systemd/system", spireAgentHelperRefreshUnit+suffix)
}

// enabledTimer marks the timer enabled and active, as after an install.
func (a *spireAgentGuardRoot) enabledTimer() {
	a.units[spireAgentHelperRefreshUnit+".timer"]["UnitFileState"] = "enabled"
	a.units[spireAgentHelperRefreshUnit+".timer"]["ActiveState"] = "active"
}

func (a *spireAgentGuardRoot) chmod(path string, mode os.FileMode) {
	a.t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		a.t.Fatal(err)
	}
}

func (a *spireAgentGuardRoot) write(path, content string, mode os.FileMode) {
	a.t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		a.t.Fatal(err)
	}
	a.chmod(path, mode)
}

func (a *spireAgentGuardRoot) setAgentConf(bundle string) {
	a.t.Helper()
	conf := a.layout["agent_config"].(string)
	a.write(conf, "agent {\n    data_dir = \"/nonexistent\"\n    trust_domain = \""+spireAgentHelperTrustDomain+"\"\n    trust_bundle_path = \""+bundle+"\"\n}\n", 0o644)
}

func (a *spireAgentGuardRoot) state() map[string]any {
	a.t.Helper()
	data, err := os.ReadFile(filepath.Join(a.root, "systemd.json"))
	if err != nil {
		a.t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(data, &st); err != nil {
		a.t.Fatal(err)
	}
	return st
}

func (a *spireAgentGuardRoot) run(c string) (int, map[string]any) {
	a.t.Helper()
	for path, value := range map[string]any{"layout.json": a.layout, "systemd.json": map[string]any{"units": a.units, "reload_mutates": a.extra["reload_mutates"], "on_reload": a.extra["on_reload"]}} {
		data, err := json.Marshal(value)
		if err != nil {
			a.t.Fatal(err)
		}
		a.write(filepath.Join(a.root, path), string(data), 0o644)
	}
	driver := filepath.Join(a.root, "driver.py")
	a.write(driver, spireAgentGuardDriver, 0o644)
	cmd := exec.Command(a.python, "-I", "-B", driver, a.module, c, a.root)
	cmd.Dir = executionSubstrateRepoRoot
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		a.t.Fatalf("driver %s: %v", c, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		a.t.Fatalf("driver %s printed %q (stderr %q): %v", c, out, stderr.String(), err)
	}
	return code, doc
}

func spireAgentGuardCheck(doc map[string]any, name string) (string, string) {
	checks, _ := doc["checks"].([]any)
	for _, c := range checks {
		m := c.(map[string]any)
		if m["name"] == name {
			return m["state"].(string), m["detail"].(string)
		}
	}
	return "", ""
}

// TestRemoteAlphaSPIREAgentPinRefusesACopyDirectoryAnotherAccountOwns runs
// pin as root, as on the box, against a copy directory that another account
// owns. Only root can give a directory another owner, so the test skips
// itself without root. .github/ci/environment-only-tests.txt lists it, and
// the step "Listed tests pass as root" of go.yml runs it as root;
// .github/ci/environment-only-tests-macos.txt lists it for the macOS runner.
// Without root, TestRemoteAlphaSPIREAgentTimerInstallChecks covers the same
// check by expecting root as the owner of directories the test user owns.
func TestRemoteAlphaSPIREAgentPinRefusesACopyDirectoryAnotherAccountOwns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give the directory another owner")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatalf("needs openssl: %v", err)
	}
	a := newSPIREAgentGuardRoot(t, python, openssl)
	d := filepath.Join(a.root, "usr/local/libexec")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(d, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	_, doc := a.run("inspect")
	if doc["ok"] != false || !strings.Contains(doc["reason"].(string), d+" is ") {
		t.Fatalf("want a refusal naming %q, got %v", d, doc)
	}
}

func TestRemoteAlphaSPIREAgentTimerAndRefreshGuards(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("needs openssl: %v", err)
	}
	refusal := func(t *testing.T, doc map[string]any, want string) {
		t.Helper()
		if doc["ok"] != false || !strings.Contains(doc["reason"].(string), want) {
			t.Fatalf("want a refusal naming %q, got %v", want, doc)
		}
	}

	t.Run("inspect_plans_an_install", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		_, doc := a.run("inspect")
		if doc["ok"] != true || !strings.Contains(strings.Join(func() []string {
			var s []string
			for _, p := range doc["plan"].([]any) {
				s = append(s, p.(string))
			}
			return s
		}(), " "), "install the bundle refresh timer") {
			t.Fatalf("inspect: %v", doc)
		}
	})
	t.Run("pin_refuses_its_own_file_when_group_writable", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.chmod(a.module, 0o664)
		_, doc := a.run("inspect")
		refusal(t, doc, "pin installs a copy of it for the refresh timer only when")
	})
	t.Run("pin_refuses_a_copy_directory_others_can_write", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		d := filepath.Join(a.root, "usr/local/libexec")
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		a.chmod(d, 0o775)
		_, doc := a.run("inspect")
		refusal(t, doc, d+" is ")
	})
	t.Run("pin_refuses_when_the_parent_of_the_copy_directories_is_writable", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.chmod(filepath.Join(a.root, "usr/local"), 0o775)
		_, doc := a.run("inspect")
		refusal(t, doc, filepath.Join(a.root, "usr/local")+" is ")
	})
	t.Run("status_flags_a_copy_others_can_write", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.enabledTimer()
		_, doc := a.run("timer-check-0666")
		if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, "remote_alpha_spire_agent.py is not as pin writes it") {
			t.Fatalf("status accepted a world-writable copy: %s %s", state, detail)
		}
	})
	t.Run("timer_check_ok", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.enabledTimer()
		_, doc := a.run("timer-check-0644")
		if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "ok" {
			t.Fatalf("status on an installed timer: %s %s", state, detail)
		}
	})
	t.Run("status_flags_a_disabled_timer", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		_, doc := a.run("timer-check-0644")
		if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, "is disabled and inactive") {
			t.Fatalf("status accepted a disabled timer: %s %s", state, detail)
		}
	})
	t.Run("status_flags_a_stopped_timer", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.units[spireAgentHelperRefreshUnit+".timer"]["UnitFileState"] = "enabled"
		_, doc := a.run("timer-check-0644")
		if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, "is enabled and inactive") {
			t.Fatalf("status accepted a stopped timer: %s %s", state, detail)
		}
	})
	t.Run("install_that_systemd_does_not_load_is_rolled_back_and_disabled", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.units[spireAgentHelperRefreshUnit+".service"] = map[string]string{"LoadState": "not-found"}
		_, doc := a.run("install")
		if doc["ok"] != false || doc["kind"] != "Failure" || !strings.Contains(doc["reason"].(string), "its files were put back as they were") ||
			!strings.Contains(doc["reason"].(string), "systemd reports "+spireAgentHelperRefreshUnit+".service as not-found, not loaded") {
			t.Fatalf("an install whose service did not load was not a failure naming its load state: %v", doc)
		}
		timer := a.state()["units"].(map[string]any)[spireAgentHelperRefreshUnit+".timer"].(map[string]any)
		if timer["UnitFileState"] != "disabled" || timer["ActiveState"] != "inactive" {
			t.Fatalf("rollback left the timer %v", timer)
		}
		for _, p := range []string{"usr/local/libexec", "etc/systemd/system/" + spireAgentHelperRefreshUnit + ".service"} {
			if _, err := os.Lstat(filepath.Join(a.root, p)); !os.IsNotExist(err) {
				t.Fatalf("rollback left %s (%v)", p, err)
			}
		}
	})
	t.Run("install_whose_files_change_before_the_check_fails", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.extra["reload_mutates"] = filepath.Join(a.root, "etc/systemd/system", spireAgentHelperRefreshUnit+".service")
		_, doc := a.run("install")
		if doc["ok"] != false || !strings.Contains(doc["reason"].(string), spireAgentHelperRefreshUnit+".service is not as pin writes it") {
			t.Fatalf("an install whose unit file changed was accepted: %v", doc)
		}
	})
	refreshDoc := func(t *testing.T, a *spireAgentGuardRoot, c string) (int, string, string) {
		t.Helper()
		code, doc := a.run(c)
		res, _ := doc["result"].(string)
		msg, _ := doc["message"].(string)
		return code, res, msg
	}
	t.Run("refresh_writes_the_server_bundle", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		code, res, msg := refreshDoc(t, a, "refresh")
		if code != 0 || res != "ok" || !strings.HasPrefix(msg, "refreshed") {
			t.Fatalf("refresh: %d %s %s", code, res, msg)
		}
		if got, want := spireAgentHelperRead(t, a.layout["bundle_path"].(string)), spireAgentHelperRead(t, filepath.Join(a.root, "server-bundle.pem")); string(got) != string(want) {
			t.Fatalf("bundle file %q, want %q", got, want)
		}
	})
	t.Run("refresh_waits_for_no_one_holding_the_lock", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		code, res, msg := refreshDoc(t, a, "refresh-locked")
		if code != 1 || res != "refused" || !strings.Contains(msg, "another run of this helper holds the lock") {
			t.Fatalf("refresh with the lock held: %d %s %s", code, res, msg)
		}
		if _, err := os.Lstat(a.layout["bundle_path"].(string)); !os.IsNotExist(err) {
			t.Fatalf("refresh with the lock held wrote the bundle file")
		}
	})
	t.Run("refresh_refuses_a_config_spire_does_not_confirm", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.write(filepath.Join(a.root, "validate-rc"), "1", 0o644)
		code, res, msg := refreshDoc(t, a, "refresh")
		if code != 1 || res != "refused" || !strings.Contains(msg, "SPIRE's own parser does not confirm it") {
			t.Fatalf("refresh with spire-agent validate refusing: %d %s %s", code, res, msg)
		}
	})
	t.Run("refresh_refuses_a_bundle_path_that_is_a_symlink", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		target := filepath.Join(a.root, "elsewhere.pem")
		a.write(target, "", 0o644)
		bundle := a.layout["bundle_path"].(string)
		if err := os.Symlink(target, bundle); err != nil {
			t.Fatal(err)
		}
		code, res, msg := refreshDoc(t, a, "refresh")
		if code != 1 || res != "refused" || !strings.Contains(msg, "is not a regular file") {
			t.Fatalf("refresh over a symlink: %d %s %s", code, res, msg)
		}
		if st, err := os.Lstat(bundle); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("refresh replaced the symlink (%v)", err)
		}
	})
	t.Run("refresh_refuses_a_missing_bundle_directory", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		bundle := filepath.Join(a.root, "etc/spire/missing/bootstrap-bundle.pem")
		a.layout["bundle_path"] = bundle
		a.setAgentConf(bundle)
		code, res, msg := refreshDoc(t, a, "refresh")
		if code != 1 || res != "refused" || !strings.Contains(msg, "is not a directory") {
			t.Fatalf("refresh with no bundle directory: %d %s %s", code, res, msg)
		}
	})

	// systemd must run the unit files pin wrote, and nothing else.
	t.Run("status_flags_a_drop_in", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.enabledTimer()
		dropin := a.unitPath(".service") + ".d/override.conf"
		a.units[spireAgentHelperRefreshUnit+".service"]["DropInPaths"] = dropin
		_, doc := a.run("timer-check-0644")
		if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, spireAgentHelperRefreshUnit+".service has drop-ins that change it: "+dropin) {
			t.Fatalf("status accepted a drop-in: %s %s", state, detail)
		}
	})
	t.Run("status_flags_a_unit_systemd_loads_from_elsewhere", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.enabledTimer()
		elsewhere := filepath.Join(a.root, "run/systemd/system", spireAgentHelperRefreshUnit+".timer")
		a.units[spireAgentHelperRefreshUnit+".timer"]["FragmentPath"] = elsewhere
		_, doc := a.run("timer-check-0644")
		if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, "systemd loads "+spireAgentHelperRefreshUnit+".timer from "+elsewhere+", not "+a.unitPath(".timer")) {
			t.Fatalf("status accepted a unit loaded from elsewhere: %s %s", state, detail)
		}
	})
	t.Run("status_flags_a_unit_systemd_has_not_reloaded", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.enabledTimer()
		a.units[spireAgentHelperRefreshUnit+".service"]["NeedDaemonReload"] = "yes"
		_, doc := a.run("timer-check-0644")
		if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, spireAgentHelperRefreshUnit+".service changed on disk since systemd last loaded it") {
			t.Fatalf("status accepted a unit systemd has not reloaded: %s %s", state, detail)
		}
	})
	t.Run("pin_refuses_to_install_around_a_drop_in", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.units[spireAgentHelperRefreshUnit+".timer"]["DropInPaths"] = a.unitPath(".timer") + ".d/x.conf"
		_, doc := a.run("inspect")
		refusal(t, doc, spireAgentHelperRefreshUnit+".timer has drop-ins")
	})
	t.Run("pin_refuses_a_unit_systemd_loads_from_elsewhere", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.units[spireAgentHelperRefreshUnit+".service"]["FragmentPath"] = filepath.Join(a.root, "run/systemd/transient", spireAgentHelperRefreshUnit+".service")
		_, doc := a.run("inspect")
		refusal(t, doc, "which pin does not manage")
	})
	t.Run("pin_reloads_systemd_when_it_has_not_loaded_the_files", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.enabledTimer()
		_, doc := a.run("inspect-seeded")
		if doc["ok"] != true || len(doc["plan"].([]any)) != 0 {
			t.Fatalf("an installed timer was not left alone: %v", doc)
		}
		a.units[spireAgentHelperRefreshUnit+".timer"]["NeedDaemonReload"] = "yes"
		_, doc = a.run("inspect-seeded")
		if doc["ok"] != true || len(doc["plan"].([]any)) != 1 || !strings.Contains(doc["plan"].([]any)[0].(string), "run systemctl daemon-reload") ||
			!strings.HasSuffix(doc["plan"].([]any)[0].(string), "; on a failure run systemctl daemon-reload again") {
			t.Fatalf("pin did not plan a daemon-reload for a unit systemd has not loaded: %v", doc)
		}
	})
	// The plan line's ending says what a failed install puts back: the files
	// this run writes, or the timer it enables when it writes none. The rest
	// of the line stays the same in every case, and names every file it writes.
	t.Run("plan_ending_matches_what_a_failed_install_puts_back", func(t *testing.T) {
		for _, c := range []struct {
			name, ending string
			setup        func(t *testing.T, a *spireAgentGuardRoot)
			writes       func(a *spireAgentGuardRoot) []string
		}{
			{
				name:   "two_or_more_files",
				ending: "; on a failure put these files back as they were",
				writes: func(a *spireAgentGuardRoot) []string {
					return []string{a.layout["installed_helper_path"].(string), a.unitPath(".service"), a.unitPath(".timer")}
				},
			},
			{
				name:   "exactly_two_files",
				ending: "; on a failure put these files back as they were",
				setup: func(t *testing.T, a *spireAgentGuardRoot) {
					if _, doc := a.run("inspect-seeded"); doc["ok"] != true {
						t.Fatalf("seeding the timer files: %v", doc)
					}
					a.chmod(a.layout["installed_helper_path"].(string), 0o664)
					if err := os.Remove(a.unitPath(".service")); err != nil {
						t.Fatal(err)
					}
				},
				writes: func(a *spireAgentGuardRoot) []string {
					return []string{a.layout["installed_helper_path"].(string), a.unitPath(".service")}
				},
			},
			{
				name:   "one_file",
				ending: "; on a failure put this file back as it was",
				setup: func(t *testing.T, a *spireAgentGuardRoot) {
					if _, doc := a.run("inspect-seeded"); doc["ok"] != true {
						t.Fatalf("seeding the timer files: %v", doc)
					}
					a.chmod(a.layout["installed_helper_path"].(string), 0o664)
				},
				writes: func(a *spireAgentGuardRoot) []string {
					return []string{a.layout["installed_helper_path"].(string)}
				},
			},
			{
				name:   "no_file",
				ending: "; on a failure disable " + spireAgentHelperRefreshUnit + ".timer again",
				setup: func(t *testing.T, a *spireAgentGuardRoot) {
					if _, doc := a.run("inspect-seeded"); doc["ok"] != true {
						t.Fatalf("seeding the timer files: %v", doc)
					}
				},
			},
			{
				name:   "no_file_enabled_but_not_active",
				ending: "; on a failure run systemctl daemon-reload again",
				setup: func(t *testing.T, a *spireAgentGuardRoot) {
					if _, doc := a.run("inspect-seeded"); doc["ok"] != true {
						t.Fatalf("seeding the timer files: %v", doc)
					}
					a.units[spireAgentHelperRefreshUnit+".timer"]["UnitFileState"] = "enabled"
					a.units[spireAgentHelperRefreshUnit+".timer"]["ActiveState"] = "inactive"
				},
			},
		} {
			t.Run(c.name, func(t *testing.T) {
				a := newSPIREAgentGuardRoot(t, python, openssl)
				if c.setup != nil {
					c.setup(t, a)
				}
				_, doc := a.run("inspect")
				if doc["ok"] != true {
					t.Fatalf("inspect: %v", doc)
				}
				plan, _ := doc["plan"].([]any)
				if len(plan) != 1 {
					t.Fatalf("inspect planned %v, want one line", plan)
				}
				line := plan[0].(string)
				middle := "run systemctl daemon-reload and enable --now " + spireAgentHelperRefreshUnit + ".timer, so that systemd runs refresh --apply from " +
					a.layout["installed_helper_path"].(string) + " at *-*-* 00/6:00:00"
				if !strings.Contains(line, middle) || !strings.HasSuffix(line, c.ending) {
					t.Fatalf("plan line %q does not keep %q and end with %q", line, middle, c.ending)
				}
				if c.writes != nil {
					writeStart := strings.Index(line, "write ")
					if writeStart < 0 {
						t.Fatalf("plan line %q does not say which files it writes", line)
					}
					writeEnd := len(line)
					if end := strings.Index(line[writeStart:], ", run systemctl daemon-reload"); end >= 0 {
						writeEnd = writeStart + end
					}
					written := line[writeStart:writeEnd]
					for _, path := range c.writes(a) {
						if !strings.Contains(written, path) {
							t.Fatalf("plan line %q does not name file %s that it writes", line, path)
						}
					}
				}
			})
		}
	})
	t.Run("install_whose_unit_gains_a_drop_in_is_rolled_back", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.extra["on_reload"] = map[string]any{spireAgentHelperRefreshUnit + ".service": map[string]string{"DropInPaths": "/run/systemd/system/x.service.d/y.conf"}}
		_, doc := a.run("install")
		if doc["ok"] != false || doc["kind"] != "Failure" || !strings.Contains(doc["reason"].(string), "has drop-ins that change it") || !strings.Contains(doc["reason"].(string), "its files were put back as they were") {
			t.Fatalf("an install whose unit gained a drop-in was accepted: %v", doc)
		}
		if _, err := os.Lstat(a.unitPath(".service")); !os.IsNotExist(err) {
			t.Fatalf("rollback left the service unit (%v)", err)
		}
		if timer := a.state()["units"].(map[string]any)[spireAgentHelperRefreshUnit+".timer"].(map[string]any); timer["UnitFileState"] != "disabled" {
			t.Fatalf("rollback left the timer %v", timer)
		}
	})
	t.Run("install_that_systemd_has_not_loaded_fails", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		a.extra["on_reload"] = map[string]any{spireAgentHelperRefreshUnit + ".timer": map[string]string{"NeedDaemonReload": "yes"}}
		_, doc := a.run("install")
		if doc["ok"] != false || !strings.Contains(doc["reason"].(string), spireAgentHelperRefreshUnit+".timer changed on disk since systemd last loaded it") {
			t.Fatalf("an install systemd had not loaded was accepted: %v", doc)
		}
	})
	// Whoever can write a directory that holds the copy can replace the file
	// root runs: status flags each one, as pin refuses it.
	for _, rel := range []string{"usr/local", "usr/local/libexec", "usr/local/libexec/es"} {
		t.Run("status_flags_a_writable_helper_directory_"+strings.ReplaceAll(rel, "/", "_"), func(t *testing.T) {
			a := newSPIREAgentGuardRoot(t, python, openssl)
			a.enabledTimer()
			if _, doc := a.run("timer-check-0644"); func() string { s, _ := spireAgentGuardCheck(doc, "refresh timer"); return s }() != "ok" {
				t.Fatalf("status on an installed timer: %v", doc)
			}
			d := filepath.Join(a.root, rel)
			a.chmod(d, 0o775)
			_, doc := a.run("timer-check")
			if state, detail := spireAgentGuardCheck(doc, "refresh timer"); state != "attention" || !strings.Contains(detail, d+" is ") || !strings.Contains(detail, "needs directories owned by") {
				t.Fatalf("status accepted a writable %s: %s %s", rel, state, detail)
			} else if !strings.Contains(detail, "pin refuses until this is fixed by hand: ") {
				// pin refuses on the same problem, so status must not
				// offer pin --apply alone as the fix.
				t.Fatalf("status sends a writable %s to pin --apply alone, which refuses it: %s", rel, detail)
			}
		})
	}
	// status's hint follows pin's timer step in each of its outcomes: where
	// pin refuses to install the timer, status names pin's own refusal as a
	// fix by hand before pin --apply; where pin would change nothing for the
	// timer, status asks for a hand check instead; where pin installs it,
	// status offers pin --apply alone.
	nothingHint := "; pin --apply would change nothing for the timer (its files are in place, no reload is pending and the timer is enabled and active), so check by hand why systemd reports the unit as above: systemctl status " +
		spireAgentHelperRefreshUnit + ".service " + spireAgentHelperRefreshUnit + ".timer"
	for _, c := range []struct {
		name, refusal string
		nothing       bool
		change        func(t *testing.T, a *spireAgentGuardRoot)
	}{
		{"unit_file_pin_did_not_write", "was not written by scripts/remote_alpha_spire_agent.sh; move it away by hand", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.write(a.unitPath(".timer"), "[Timer]\nOnCalendar=daily\n", 0o644)
		}},
		{"unit_file_that_is_not_a_regular_file", "exists and is not a regular file", false, func(t *testing.T, a *spireAgentGuardRoot) {
			if err := os.Remove(a.unitPath(".service")); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(a.unitPath(".service"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"drop_in", "that would change what the refresh timer runs; remove them by hand", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".service"]["DropInPaths"] = a.unitPath(".service") + ".d/override.conf"
		}},
		{"unit_loaded_from_elsewhere", "which pin does not manage; remove it by hand", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".timer"]["FragmentPath"] = filepath.Join(a.root, "run/systemd/system", spireAgentHelperRefreshUnit+".timer")
		}},
		{"copy_directory_others_can_write", "the refresh timer's helper copy needs directories owned by", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.chmod(filepath.Join(a.root, "usr/local/libexec/es"), 0o775)
		}},
		{"helper_pin_would_not_copy", "pin installs a copy of it for the refresh timer only when", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".timer"]["ActiveState"] = "inactive"
			a.chmod(a.module, 0o664)
		}},
		{"missing_unit_file", "", false, func(t *testing.T, a *spireAgentGuardRoot) {
			if err := os.Remove(a.unitPath(".timer")); err != nil {
				t.Fatal(err)
			}
		}},
		{"copy_not_as_pin_writes_it", "", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.chmod(filepath.Join(a.root, "usr/local/libexec/es/remote_alpha_spire_agent.py"), 0o664)
		}},
		{"unit_systemd_has_not_reloaded", "", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".timer"]["NeedDaemonReload"] = "yes"
		}},
		{"stopped_timer", "", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".timer"]["ActiveState"] = "inactive"
		}},
		{"unit_systemd_reports_as_bad_setting", "", true, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".service"]["LoadState"] = "bad-setting"
		}},
		{"unit_systemd_reports_as_error", "", true, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".timer"]["LoadState"] = "error"
		}},
		{"unit_systemd_reports_as_bad_setting_with_a_stopped_timer", "", false, func(t *testing.T, a *spireAgentGuardRoot) {
			a.units[spireAgentHelperRefreshUnit+".service"]["LoadState"] = "bad-setting"
			a.units[spireAgentHelperRefreshUnit+".timer"]["ActiveState"] = "inactive"
		}},
	} {
		t.Run("status_hint_follows_pin_"+c.name, func(t *testing.T) {
			a := newSPIREAgentGuardRoot(t, python, openssl)
			a.enabledTimer()
			if _, doc := a.run("timer-check-0644"); func() string { s, _ := spireAgentGuardCheck(doc, "refresh timer"); return s }() != "ok" {
				t.Fatalf("status on an installed timer: %v", doc)
			}
			c.change(t, a)
			_, doc := a.run("timer-check")
			state, detail := spireAgentGuardCheck(doc, "refresh timer")
			if state != "attention" {
				t.Fatalf("status: %s %s", state, detail)
			}
			_, pin := a.run("inspect")
			// status and pin's inspect only read systemd.
			if log, err := os.ReadFile(filepath.Join(a.root, "systemd.json.log")); err != nil {
				t.Fatal(err)
			} else {
				for _, call := range strings.Split(strings.TrimSpace(string(log)), "\n") {
					if !strings.HasPrefix(call, `["show",`) {
						t.Fatalf("status or pin's inspect ran systemctl %s", call)
					}
				}
			}
			if c.nothing {
				if plan, _ := pin["plan"].([]any); pin["ok"] != true || len(plan) != 0 || !strings.HasSuffix(detail, nothingHint) {
					t.Fatalf("pin changes nothing here, so status should ask for a hand check:\nstatus: %s\npin: %v", detail, pin)
				}
				return
			}
			if c.refusal == "" {
				if plan, _ := pin["plan"].([]any); pin["ok"] != true || len(plan) == 0 || !strings.HasSuffix(detail, "; run sudo scripts/remote_alpha_spire_agent.sh pin --apply") || strings.Contains(detail, "by hand") {
					t.Fatalf("pin installs here, so status should offer pin --apply alone:\nstatus: %s\npin: %v", detail, pin)
				}
				return
			}
			reason, _ := pin["reason"].(string)
			if pin["ok"] != false || !strings.Contains(reason, c.refusal) {
				t.Fatalf("want pin to refuse with %q, got %v", c.refusal, pin)
			}
			if !strings.HasSuffix(detail, "; pin refuses until this is fixed by hand: "+reason+"; then run sudo scripts/remote_alpha_spire_agent.sh pin --apply") {
				t.Fatalf("status does not name pin's refusal as a fix by hand:\nstatus: %s\npin: %s", detail, reason)
			}
		})
	}
	// A systemctl failure while status reads the timer, in its own read or in
	// the hint's read of pin's checks, makes the row fail with systemctl's
	// error; the check returns, so status goes on to its other rows.
	for _, c := range []struct {
		name   string
		failAt int
	}{{"status_read", 1}, {"hint_read", 3}} {
		t.Run("systemctl_failure_in_the_"+c.name+"_fails_the_timer_row", func(t *testing.T) {
			a := newSPIREAgentGuardRoot(t, python, openssl)
			a.enabledTimer()
			if _, doc := a.run("timer-check-0644"); func() string { s, _ := spireAgentGuardCheck(doc, "refresh timer"); return s }() != "ok" {
				t.Fatalf("status on an installed timer: %v", doc)
			}
			a.units[spireAgentHelperRefreshUnit+".timer"]["ActiveState"] = "inactive"
			a.write(filepath.Join(a.root, "fail-show-at"), strconv.Itoa(c.failAt), 0o644)
			_, doc := a.run("timer-check")
			state, detail := spireAgentGuardCheck(doc, "refresh timer")
			if doc["ok"] != true || state != "fail" || !strings.Contains(detail, "systemctl show ") || !strings.Contains(detail, "exited 1: Failed to connect to bus") ||
				strings.Contains(detail, "by hand") || strings.Contains(detail, "pin --apply") {
				t.Fatalf("a systemctl failure in the %s: ok=%v reason=%v state=%s detail=%s", c.name, doc["ok"], doc["reason"], state, detail)
			}
			if got, err := os.ReadFile(filepath.Join(a.root, "show-count")); err != nil || string(got) != strconv.Itoa(c.failAt) {
				t.Fatalf("status went on reading systemd after the failed show (count %q, %v)", got, err)
			}
			rows := 0
			for _, row := range doc["checks"].([]any) {
				if row.(map[string]any)["name"] == "refresh timer" {
					rows++
				}
			}
			if rows != 1 {
				t.Fatalf("a systemctl failure in the %s gave %d refresh timer rows, want 1: %v", c.name, rows, doc["checks"])
			}
		})
	}
	// The lock lives in a directory of its own (the refresh unit's
	// RuntimeDirectory=): refresh creates it 0700 and refuses one that is
	// not this user's or that others can write.
	t.Run("refresh_creates_its_lock_directory", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		if code, res, msg := refreshDoc(t, a, "refresh"); code != 0 || res != "ok" {
			t.Fatalf("refresh: %d %s %s", code, res, msg)
		}
		st, err := os.Lstat(filepath.Join(a.root, "run/es-lock"))
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
			t.Fatalf("lock directory after refresh: %v %v", st, err)
		}
	})
	t.Run("refresh_refuses_a_lock_directory_others_can_write", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		d := filepath.Join(a.root, "run/es-lock")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		a.chmod(d, 0o770)
		code, res, msg := refreshDoc(t, a, "refresh")
		if code != 1 || res != "refused" || !strings.Contains(msg, "lock directory "+d+" is ") {
			t.Fatalf("refresh with a group-writable lock directory: %d %s %s", code, res, msg)
		}
		if _, err := os.Lstat(a.layout["bundle_path"].(string)); !os.IsNotExist(err) {
			t.Fatalf("refresh wrote the bundle file without its lock")
		}
	})
	t.Run("refresh_refuses_a_lock_directory_that_is_a_symlink", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		target := filepath.Join(a.root, "elsewhere-dir")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(a.root, "run/es-lock")); err != nil {
			t.Fatal(err)
		}
		code, res, msg := refreshDoc(t, a, "refresh")
		if code != 1 || res != "refused" || !strings.Contains(msg, "lock directory") {
			t.Fatalf("refresh with a symlinked lock directory: %d %s %s", code, res, msg)
		}
		if entries, _ := os.ReadDir(target); len(entries) != 0 {
			t.Fatalf("refresh created %v through the symlink", entries)
		}
	})
	t.Run("a_bundle_file_written_but_unreadable_is_a_failure_that_says_so", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		_, doc := a.run("write-then-unreadable")
		if doc["ok"] != false || doc["kind"] != "Failure" || !strings.Contains(doc["reason"].(string), "was written but does not read back as the server bundle (cannot open it)") {
			t.Fatalf("a write that does not read back: %v", doc)
		}
	})
	// The bundle file: an oversized one is replaced, not a reason to refuse.
	t.Run("refresh_replaces_an_oversized_bundle_file", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		bundle := a.layout["bundle_path"].(string)
		a.write(bundle, strings.Repeat("#", 1<<20+1), 0o644)
		if code, res, msg := refreshDoc(t, a, "refresh"); code != 0 || res != "ok" {
			t.Fatalf("refresh over an oversized file: %d %s %s", code, res, msg)
		}
		if got, want := spireAgentHelperRead(t, bundle), spireAgentHelperRead(t, filepath.Join(a.root, "server-bundle.pem")); string(got) != string(want) {
			t.Fatalf("bundle file after refresh is %d bytes, want the server bundle", len(got))
		}
	})
	t.Run("refresh_refuses_more_certificates_than_it_accepts", func(t *testing.T) {
		a := newSPIREAgentGuardRoot(t, python, openssl)
		var b strings.Builder
		for i := 0; i < 17; i++ {
			der := spireAgentHelperTestCert(t, true, "spiffe://"+spireAgentHelperTrustDomain, time.Now().Add(time.Hour))
			b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		}
		a.write(filepath.Join(a.root, "server-bundle.pem"), b.String(), 0o644)
		code, res, msg := refreshDoc(t, a, "refresh")
		if code != 1 || res != "refused" || !strings.Contains(msg, "holds 17 certificates, more than the 16") {
			t.Fatalf("refresh with 17 server certificates: %d %s %s", code, res, msg)
		}
		if _, err := os.Lstat(a.layout["bundle_path"].(string)); !os.IsNotExist(err) {
			t.Fatalf("refresh wrote a bundle of 17 certificates")
		}
	})
}

// What a process answering the server's admin socket as spire can make
// refresh, which the timer runs as root, do with a huge server bundle: it
// is refused before anything is parsed or written, and the next run with a
// normal bundle succeeds.
func TestRemoteAlphaSPIREAgentServerBundleIsBounded(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("needs openssl: %v", err)
	}
	a := newSPIREAgentGuardRoot(t, python, openssl)
	// What a process answering the server's admin socket as spire could
	// print: many distinct CA certificates for the trust domain.
	const n = 2000
	var b strings.Builder
	for i := 0; i < n; i++ {
		der := spireAgentHelperTestCert(t, true, "spiffe://"+spireAgentHelperTrustDomain, time.Now().Add(time.Hour))
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	a.write(filepath.Join(a.root, "server-bundle.pem"), b.String(), 0o644)
	start := time.Now()
	code, doc := a.run("refresh")
	took := time.Since(start)
	res, _ := doc["result"].(string)
	msg, _ := doc["message"].(string)
	t.Logf("server bundle of %d CA certificates (%d bytes): exit %d, result %q, message %q, %s", n, b.Len(), code, res, msg, took.Round(time.Millisecond))
	st, err := os.Lstat(a.layout["bundle_path"].(string))
	if err == nil {
		t.Errorf("refresh wrote a %d-byte bootstrap bundle from a %d-certificate server bundle; want a refusal before any write", st.Size(), n)
		if strings.Contains(msg, "nothing was changed") {
			t.Errorf("the run reports %q although it replaced the bundle file", msg)
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if code != 1 || res != "refused" {
		t.Errorf("want exit 1 and result refused, got %d %q", code, res)
	}
	// The server answers normally again: the next timer run should put a
	// current bundle back.
	one := spireAgentHelperTestCert(t, true, "spiffe://"+spireAgentHelperTrustDomain, time.Now().Add(time.Hour))
	a.write(filepath.Join(a.root, "server-bundle.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: one})), 0o644)
	code, doc = a.run("refresh")
	res, _ = doc["result"].(string)
	msg, _ = doc["message"].(string)
	t.Logf("next run with a one-certificate server bundle: exit %d, result %q, message %q", code, res, msg)
	if code != 0 || res != "ok" {
		t.Errorf("the next refresh does not recover: exit %d, result %q, message %q", code, res, msg)
	}
}

// The output bound holds on its own: a server bundle of one certificate
// followed by more than 1 MiB of blank lines (which the PEM parser would
// accept) is refused while it is read, before anything is written.
func TestRemoteAlphaSPIREAgentServerBundleOutputIsBounded(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("needs openssl: %v", err)
	}
	a := newSPIREAgentGuardRoot(t, python, openssl)
	der := spireAgentHelperTestCert(t, true, "spiffe://"+spireAgentHelperTrustDomain, time.Now().Add(time.Hour))
	a.write(filepath.Join(a.root, "server-bundle.pem"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))+strings.Repeat("\n", 1<<20), 0o644)
	code, doc := a.run("refresh")
	if res, msg := doc["result"], doc["message"]; code != 1 || res != "refused" || !strings.Contains(msg.(string), "spire-server bundle show printed more than 1048576 bytes") {
		t.Fatalf("refresh with 1 MiB of server output: %d %v %v", code, res, msg)
	}
	if _, err := os.Lstat(a.layout["bundle_path"].(string)); !os.IsNotExist(err) {
		t.Fatalf("refresh wrote the bundle file")
	}
}

// The size of the file refresh would write is checked before writing. The
// server prints CA certificates with single-line base64 bodies, under the
// output bound; written in 64-character lines they would exceed the 1 MiB
// that the helper reads back, so refresh refuses and writes nothing.
func TestRemoteAlphaSPIREAgentBundleFileSizeIsCheckedBeforeWriting(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("needs openssl: %v", err)
	}
	a := newSPIREAgentGuardRoot(t, python, openssl)
	const limit = 1 << 20
	var printed strings.Builder
	rewritten := 0
	for i := 0; i < 12; i++ {
		body := base64.StdEncoding.EncodeToString(spireAgentGuardBigCACert(t, 64900))
		printed.WriteString("-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n")
		rewritten += len("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n") + len(body) + (len(body)+63)/64
	}
	if printed.Len() > limit || rewritten <= limit {
		t.Fatalf("test bundle sizes: printed %d, rewritten %d; want printed <= %d < rewritten", printed.Len(), rewritten, limit)
	}
	a.write(filepath.Join(a.root, "server-bundle.pem"), printed.String(), 0o644)
	code, doc := a.run("refresh")
	if res, msg := doc["result"], doc["message"]; code != 1 || res != "refused" || !strings.Contains(msg.(string), "the server bundle is larger than 1048576 bytes as a PEM file") {
		t.Fatalf("refresh with a bundle that grows past 1 MiB when written: %d %v %v", code, res, msg)
	}
	if _, err := os.Lstat(a.layout["bundle_path"].(string)); !os.IsNotExist(err) {
		t.Fatalf("refresh wrote the bundle file")
	}
}

// spireAgentGuardBigCACert is a CA certificate for the trust domain that
// carries a private extension of padding bytes, to reach a given size.
func spireAgentGuardBigCACert(t *testing.T, padding int) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("spiffe://" + spireAgentHelperTrustDomain)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		URIs:                  []*url.URL{u},
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions:       []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Value: make([]byte, padding)}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// status must not call the refresh timer ok when systemd could not load
// one of its units or has it masked: a drop-in that clears the timer's
// OnCalendar= leaves it LoadState=bad-setting, active, with no next run.
// (Re-check 26, S26-2, and re-check 25, N25-1.)
func TestRemoteAlphaSPIREAgentStatusFlagsAUnitSystemdDoesNotLoad(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("needs openssl: %v", err)
	}
	for _, suffix := range []string{".service", ".timer"} {
		for _, load := range []string{"bad-setting", "error", "masked"} {
			t.Run(suffix[1:]+"_"+load, func(t *testing.T) {
				a := newSPIREAgentGuardRoot(t, python, openssl)
				a.enabledTimer()
				a.units[spireAgentHelperRefreshUnit+suffix]["LoadState"] = load
				fragment := "/run/systemd/system.control/" + spireAgentHelperRefreshUnit + suffix
				a.units[spireAgentHelperRefreshUnit+suffix]["FragmentPath"] = fragment
				dropIn := a.unitPath(suffix) + ".d/o.conf"
				a.units[spireAgentHelperRefreshUnit+suffix]["DropInPaths"] = dropIn
				_, doc := a.run("timer-check-0644")
				state, detail := spireAgentGuardCheck(doc, "refresh timer")
				if state != "attention" || !strings.Contains(detail, load+", not loaded") {
					t.Fatalf("status calls a %s unit that systemd reports as %s: %s %s", suffix, load, state, detail)
				}
				// It still names where systemd loads the unit from and its
				// drop-ins, which say what masks or breaks it.
				if !strings.Contains(detail, "from "+fragment+", not ") || !strings.Contains(detail, "drop-ins that change it: "+dropIn) {
					t.Fatalf("status for a %s unit that systemd reports as %s does not name its fragment %s and drop-in %s: %s", suffix, load, fragment, dropIn, detail)
				}
			})
		}
	}
}

// Rules that no existing test held, one fake-command world per case.
func TestRemoteAlphaSPIREAgentGuardRules(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("needs python3: %v", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("needs openssl: %v", err)
	}
	a := newSPIREAgentGuardRoot(t, python, openssl)
	if err := os.MkdirAll(filepath.Join(a.root, "fixtures"), 0o755); err != nil {
		t.Fatal(err)
	}
	agentID := "spiffe://" + spireAgentHelperTrustDomain + "/spire/agent/join_token/0123"
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: spireAgentHelperTestCert(t, false, agentID, time.Now().Add(48*time.Hour))})
	data, err := json.Marshal(map[string]any{"svid": []string{base64.StdEncoding.EncodeToString(leaf)}, "reattestable": true})
	if err != nil {
		t.Fatal(err)
	}
	a.write(filepath.Join(a.root, "fixtures", "valid.json"), string(data), 0o644)
	code, doc := a.run("rules")
	if code != 0 || doc["ok"] != true {
		t.Fatalf("rules driver: %d %v", code, doc)
	}
	got, _ := doc["results"].(map[string]any)
	want := []string{
		"wait_for_timeout_returns_falsy", "tmpfiles_rules_cover_only_directory_rules_with_specifiers", "tmpfiles_lines_copies_owner_and_mode",
		"tmpfiles_lines_refuses_missing_runtime_directory", "tmpfiles_lines_refuses_a_path_with_whitespace",
		"pinning_refuses_unrecognized_config", "pinning_refuses_a_config_changed_during_the_run",
		"pinning_keeps_config_and_backup_mode_and_contents", "pinning_refuses_a_rule_systemd_tmpfiles_refuses",
		"pinning_refuses_a_sandbox_directory_of_the_wrong_mode", "pinning_removes_a_boot_rule_systemd_tmpfiles_does_not_read",
		"view_bundle_keeps_a_server_command_failure_as_command", "view_bundle_keeps_a_refused_server_bundle_as_refusal",
		"status_healthy_reports_ok_and_schema", "status_refusal_prints_the_text_report", "status_one_fail_makes_attention", "status_inactive_unit_is_attention",
		"status_svid_under_attention_seconds_is_attention", "status_banned_record_is_fail",
		"status_missing_bundle_for_pinned_config_is_attention", "status_failing_healthcheck_is_fail_and_attention",
		"refresh_refuses_an_inactive_server", "refresh_refuses_a_non_utf8_config",
		"socket_refuses_missing_admin_socket", "socket_refuses_a_non_socket_path", "socket_refuses_another_group",
		"socket_refuses_an_admin_socket_outside_the_runtime_root", "socket_refuses_an_admin_socket_directly_under_the_runtime_root",
		"pin_refuses_an_inactive_agent", "pin_refuses_an_invalid_local_state", "pin_refuses_without_an_unbanned_record",
		"pin_refuses_a_failing_healthcheck", "recover_refuses_unreadable_local_state",
		"recover_failed_unattested_attestation_moves_new_data_dir_aside", "recover_refuses_a_token_that_is_not_a_uuid",
	}
	if len(got) != len(want) {
		t.Fatalf("rules driver ran %d results, want %d", len(got), len(want))
	}
	for _, name := range want {
		t.Run(name, func(t *testing.T) {
			res, ok := got[name].(map[string]any)
			if !ok || res["ok"] != true {
				t.Fatalf("%s: %v", name, res)
			}
		})
	}
}
