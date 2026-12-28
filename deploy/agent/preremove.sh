#!/bin/sh
# Before a removal: stops and disables the service. An upgrade comes here too, with `upgrade` (deb) or 1 (rpm).
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
test -d /run/systemd/system || exit 0
# Else a service that does not stop would keep the package on the Machine. `systemctl` says the cause.
systemctl disable --now infra-agent.service || true
