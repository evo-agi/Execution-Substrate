#!/usr/bin/env bash
# Gives a throwaway test machine one egress lane, so that es/app's test of an
# agent run on a real lane does not skip itself. The lane is made by the same
# command as on a real host, scripts/egress_lanes.sh apply. ES's unit names the
# account that starts this script, because the test runs ES as that account.
#
# The service at the endpoint has an account of its own, as on a real host: the
# rules of the lanes say what that account may reach, and the tests have to
# reach more. It answers every request, and tells on 127.0.0.1, at the same
# port, which identity was shown to it last.
#
# Use it on a machine that is thrown away afterwards. It stops when the machine
# has lanes or an es.service already, and it takes nothing away at the end.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
account=$(id -un)
service=egress-lane-test
settings=/etc/execution-substrate/egress-lanes.json
program=/usr/local/libexec/egress-lane-test.py
units=/etc/systemd/system
for place in "$settings" "$units/es.service" "$units/$service.service" "$program"; do
  if [[ -e "$place" ]]; then
    echo "error: $place is there already; use a fresh test machine" >&2
    exit 1
  fi
done

sudo useradd --system --no-create-home --shell /usr/sbin/nologin "$service"
sudo install -d -m 0755 "${settings%/*}" "${program%/*}"
sudo tee "$settings" >/dev/null <<EOF
{"schema": {"name": "execution-substrate.egress-lanes", "version": "v1"}, "services": [
  {"account": "$service", "local_ports": [], "endpoints": [{"address": "10.231.0.1", "port": 18080, "subnet": "10.231.0.0/24"}]}]}
EOF
sudo tee "$units/es.service" >/dev/null <<EOF
[Service]
User=$account
ExecStart=/bin/true
EOF
sudo tee "$program" >/dev/null <<'EOF'
import http.server
import threading

shown = b""


class Endpoint(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global shown
        if self.server.server_address[0] == "127.0.0.1":
            answer = shown
        else:
            shown, answer = self.headers.get("X-Identity", "").encode(), b"the service at the endpoint"
        self.send_response(200)
        self.send_header("Content-Length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)


inside = http.server.ThreadingHTTPServer(("127.0.0.1", 18080), Endpoint)
threading.Thread(target=inside.serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("10.231.0.1", 18080), Endpoint).serve_forever()
EOF
sudo tee "$units/$service.service" >/dev/null <<EOF
[Service]
User=$service
ExecStart=/usr/bin/python3 -I -B $program
Restart=on-failure
EOF
sudo systemctl daemon-reload
sudo scripts/egress_lanes.sh apply
sudo scripts/egress_lanes.sh check
sudo systemctl start "$service.service"
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl --silent --fail --noproxy 127.0.0.1 --output /dev/null http://127.0.0.1:18080/; then exit 0; fi
  sleep 1
done
sudo systemctl status --no-pager "$service.service" >&2 || true
echo "error: the service at the endpoint does not answer; its state is above" >&2
exit 1
