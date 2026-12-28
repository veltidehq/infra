#!/bin/sh
# After an installation or an upgrade: a service that runs gets the new program, and no other one starts.
test -d /run/systemd/system || exit 0
systemctl daemon-reload
# A service that does not start must not leave a package that is half installed. `systemctl` says the cause.
systemctl try-restart infra-agent.service || true
