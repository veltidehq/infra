#!/bin/sh
# Starts the image /image.qcow2 as a virtual machine: start.sh <host name> <port for SSH>. Each change goes in a new disk.
set -eu
name="$1"
port="$2"

ssh-keygen -q -t ed25519 -N '' -f key
mkdir seed
printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" > seed/meta-data
cat > seed/user-data << END
#cloud-config
disable_root: false
users:
  - name: root
    ssh_authorized_keys:
      - $(cat key.pub)
END
qemu-img create -q -f qcow2 -b /image.qcow2 -F qcow2 disk.qcow2 40G
# Without KVM, QEMU translates each instruction, and the machine is some 10 times slower.
# NOTE: the limit is a little above the one of a test. It ends a machine whose test somebody stopped.
exec timeout 4000 qemu-system-x86_64 -machine q35,accel=kvm:tcg -cpu max -smp 4 -m 2048 \
	-uuid 6b1f0c52-7f5e-4c0a-9d43-2f8a51e7c690 \
	-nographic -serial file:console.log -monitor none \
	-drive file=disk.qcow2,if=virtio \
	-drive driver=vvfat,dir=seed,label=CIDATA,if=virtio,read-only=on \
	-nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" \
	-device virtio-rng-pci
