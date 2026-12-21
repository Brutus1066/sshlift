#!/bin/sh
# Throwaway virtual machines with real, older and newer OpenSSH servers.
#   lab.sh fetch | up [COPIES] | down | wipe
# With 2 copies there is a second set, on ports 100 higher, so that
# `fix_test.py --copies 2` can share out its work. Each machine takes 768 MB.
# Needs qemu-system-x86, qemu-utils, genisoimage and access to /dev/kvm.
# Each server listens on 127.0.0.1 of the lab machine only, and the guests
# cannot reach the network (QEMU "restrict").
set -eu
LAB="${SSHLIFT_LAB:-$HOME/sshlift-lab}"
mkdir -p "$LAB/images" "$LAB/run"
cd "$LAB"

# name  port  checksum-file  image
MACHINES="
ubuntu2004 2201 https://cloud-images.ubuntu.com/releases/focal/release/SHA256SUMS ubuntu-20.04-server-cloudimg-amd64.img
ubuntu2204 2202 https://cloud-images.ubuntu.com/releases/jammy/release/SHA256SUMS ubuntu-22.04-server-cloudimg-amd64.img
ubuntu2404 2203 https://cloud-images.ubuntu.com/releases/noble/release/SHA256SUMS ubuntu-24.04-server-cloudimg-amd64.img
debian12 2204 https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS debian-12-genericcloud-amd64.qcow2
debian13 2205 https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS debian-13-genericcloud-amd64.qcow2
"

each() {
    echo "$MACHINES" | while read -r name port sums image; do
        [ -z "$name" ] || "$1" "$name$2" "$((port + $3))" "$sums" "$image"
    done
}

fetch() {
    image="$4"; sums="$3"; base="${sums%/*}"
    [ -f "images/$image" ] || curl -fsSL -o "images/$image" "$base/$image"
    sum=sha256sum; case "$sums" in *SHA512SUMS) sum=sha512sum ;; esac
    curl -fsSL "$sums" | grep -E "[ *]$image\$" | sed 's/ \*/  /' > "images/$1.sum"
    (cd images && $sum -c "$1.sum")
}

up() {
    name="$1"; port="$2"; image="$4"
    if [ -f "run/$name.pid" ] && kill -0 "$(cat "run/$name.pid")" 2>/dev/null; then
        echo "$name already running"; return
    fi
    [ -f id_lab ] || ssh-keygen -q -t ed25519 -N '' -C sshlift-lab -f id_lab
    mkdir -p "run/$name-seed"
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$name" "$name" > "run/$name-seed/meta-data"
    cat > "run/$name-seed/user-data" <<EOF
#cloud-config
users:
  - name: lab
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ['$(cat id_lab.pub)']
EOF
    genisoimage -quiet -output "run/$name-seed.iso" -volid cidata -joliet -rock \
        "run/$name-seed/user-data" "run/$name-seed/meta-data"
    # A fresh disk on top of the downloaded image, every time.
    rm -f "run/$name.qcow2"
    qemu-img create -q -f qcow2 -F qcow2 -b "$LAB/images/$image" "run/$name.qcow2" 8G
    qemu-system-x86_64 -enable-kvm -cpu host -m 768 -smp 2 -display none \
        -drive "file=run/$name.qcow2,if=virtio" \
        -drive "file=run/$name-seed.iso,format=raw,if=virtio,readonly=on" \
        -nic "user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:$port-:22" \
        -serial "file:run/$name.console" -pidfile "run/$name.pid" -daemonize
    echo "$name starting on 127.0.0.1:$port"
}

down() {
    for pid in run/*.pid; do
        [ -f "$pid" ] || continue
        name="$(basename "$pid" .pid)"
        kill "$(cat "$pid")" 2>/dev/null && echo "$name stopped"
        rm -f "$pid" "run/$name.qcow2"
    done
}

case "${1:-}" in
    fetch) each fetch "" 0 ;;
    up)
        each up "" 0
        for copy in $(seq 2 "${2:-1}"); do each up "-$copy" "$((copy * 100 - 100))"; done
        ;;
    down) down ;;
    wipe) down; rm -rf "$LAB" ;;
    *) echo "usage: $0 fetch|up [COPIES]|down|wipe" >&2; exit 2 ;;
esac
