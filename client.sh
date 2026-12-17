#!/bin/sh

set -eu

TUN_DEVICE=tnet0
TUN_IP=10.0.3.2

MODULE=tnet

TUN_TABLE=51821
TUN_FWMARK=0x6e74

get_lan_subnets() {
    ip -o route show scope link | awk -v tundev="$TUN_DEVICE" '$3 != "lo" && $3 != tundev {print $1}'
}

check_sudo() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "run as root" >&2
        exit 1
    fi
}
check_interface() {
    ip link show "$TUN_DEVICE" > /dev/null 2>&1
}

add_rules() {
    ip address add "$TUN_IP"/24 dev "$TUN_DEVICE" || return 1
    ip link set "$TUN_DEVICE" up || return 1

    for subnet in $(get_lan_subnets); do
        ip rule add to "$subnet" table main priority 100 || :
    done

    ip route add default dev "$TUN_DEVICE" table "$TUN_TABLE" || return 1
    ip rule add not fwmark "$TUN_FWMARK" table "$TUN_TABLE" priority 200 || return 1
}

remove_rules() {
    ip rule del not fwmark "$TUN_FWMARK" table "$TUN_TABLE" priority 200 || :
    ip route del default dev "$TUN_DEVICE" table "$TUN_TABLE" || :
    for subnet in $(get_lan_subnets); do
        ip rule del to "$subnet" table main priority 100 || :
    done
}

check_vars() {
    empty_vars=""

    [ -z "$TUN_DEVICE" ] && empty_vars="$empty_vars TUN_DEVICE"
    [ -z "$TUN_IP" ]     && empty_vars="$empty_vars TUN_IP"
    [ -z "$MODULE" ]     && empty_vars="$empty_vars MODULE"
    [ -z "$TUN_TABLE" ]  && empty_vars="$empty_vars TUN_TABLE"
    [ -z "$TUN_FWMARK" ] && empty_vars="$empty_vars TUN_FWMARK"

    if [ -n "$empty_vars" ]; then
        echo "empty vars:$empty_vars"
        exit 1
    fi
}

check_sudo
check_vars

case "${1:-}" in
    "c")
        if check_interface; then
            echo "interface $TUN_DEVICE exists" >&2
            exit 1
        fi

        modprobe "$MODULE"

        if ! add_rules; then
            echo "unsuccess add_rules" >&2
            remove_rules
            modprobe -r "$MODULE"
            exit 1
        fi
        ;;

    "d")
        if ! check_interface; then
            echo "interface $TUN_DEVICE not exists" >&2
            exit 1
        fi

        remove_rules
        modprobe -r "$MODULE"
        ;;
    *)
        echo "usage: $0 {c|d}"
        ;;
esac
