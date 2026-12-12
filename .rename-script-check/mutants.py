import json, os, subprocess, sys
src = open(sys.argv[1]).read()
bash = sys.argv[2]
M = {
 "M1 one sed pass": ('-e "${rename_expr}" -e "${rename_expr}"', '-e "${rename_expr}"'),
 "M2 underscore not a name character": ("whole_name='(^|[^A-Za-z0-9_])OPERATOR_(CERT|KEY)([^A-Za-z0-9_]|$)'", "whole_name='(^|[^A-Za-z0-9])OPERATOR_(CERT|KEY)([^A-Za-z0-9]|$)'"),
 "M3 mv instead of writing through": ('cat "${new}" > "${file}"', 'mv "${new}" "${file}"'),
 "M4 no writable check": ('if [[ ! -w "${file}" ]]; then', 'if false; then'),
 "M5 no de-duplication": ('[[ "${seen}" == "${candidate}" ]] && return 0', ':'),
 "M6 no grep pre-check": ('if ! grep -Eq "${whole_name}" "${file}"; then', 'if false; then'),
 "M7 no C locale": ('export LC_ALL=C\n', '\n'),
 "M8 temp file left behind": ('  rm -f "${new}"\n  new=""\n', '  new=""\n'),
 "M9 backup without -p": ('cp -p "${file}" "${backup}"', 'cp "${file}" "${backup}"'),
 "M10 missing named file not counted": ('    problems=$((problems + 1))\n  fi\ndone', '  fi\ndone'),
}
for name, (a, b) in M.items():
    assert src.count(a) == 1, name
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mutant.sh")
    open(path, "w").write(src.replace(a, b))
    p = subprocess.run(["python3", "-I", "test_rename_script.py", bash, path], capture_output=True, text=True)
    fails = [l for l in p.stdout.splitlines() if l.startswith("FAIL")]
    print(f"{'KILLED' if p.returncode else 'SURVIVED'}  {name}  ({len(fails)} failing: {'; '.join(f[5:60] for f in fails[:2])})")
