#!/bin/bash
# Turns system mode on for a user on this machine, tries what has to hold
# while it is on, and turns it off again.
#
#     tests/system-mode.sh OWNER STRANGER
#
# For root, on a machine that can be thrown away afterwards: vaultd has to
# be installed (dist/install.sh), OWNER and STRANGER lose any store they
# have, and the password of the new ones is a word that is written down
# below. CI runs this; nothing else should without reading it first.
set -u

[ "$(id -u)" -eq 0 ] && [ $# -eq 2 ] || {
    sed -n '2,10s/^# \{0,1\}//p' "$0" >&2
    exit 2
}

owner=$1
stranger=$2
uid=$(id -u "$owner") || exit 2
other_uid=$(id -u "$stranger") || exit 2
# Each store's core runs as a user that is that store's alone.
core_user=vaultd-$uid
home=$(getent passwd "$owner" | cut -d: -f6)
own=$home/.local/share/vaultd
kept=/var/lib/vaultd/$uid
socket=/run/vaultd/$uid.sock
by_hand=$home/vaultd-by-hand.sock
failed=0

as() {
    local who=$1
    shift
    setpriv --reuid "$who" --regid "$(id -g "$who")" --init-groups -- \
        env HOME="$(getent passwd "$who" | cut -d: -f6)" "$@"
}

# vaultctl as the owner, with the store's password on its input.
with_password() {
    echo pw | as "$owner" vaultctl --password-fd 0 "$@"
}

say() {
    printf '\n== %s\n' "$*"
}

# check WHAT COMMAND...: the command has to succeed.
check() {
    local what=$1
    shift
    if "$@" > /dev/null 2>&1; then
        echo "ok    $what"
    else
        echo "FAIL  $what"
        failed=$((failed + 1))
    fi
}

# refused WHAT COMMAND...: the command has to fail.
refused() {
    local what=$1
    shift
    if "$@" > /dev/null 2>&1; then
        echo "FAIL  $what"
        failed=$((failed + 1))
    else
        echo "ok    $what"
    fi
}

# has WHAT TEXT COMMAND...: the command's output has to contain the text.
#
# Runs of spaces count as one on both sides, so a line of `vaultctl status`
# is found whatever width its labels are aligned to.
has() {
    local what=$1 text=$2 out
    shift 2
    out=$("$@" 2>&1)
    if printf '%s\n' "$out" | tr -s ' ' | grep -qF -- "$(printf '%s' "$text" | tr -s ' ')"; then
        echo "ok    $what"
    else
        echo "FAIL  $what: no \"$text\" in:"
        printf '%s\n' "$out" | sed 's/^/        /'
        failed=$((failed + 1))
    fi
}

# quiet WHAT COMMAND...: the command has to succeed, and vaultd-system
# must say nothing of its own but where a store went. What systemctl and
# useradd print is theirs.
quiet() {
    local what=$1 out
    shift
    if out=$("$@" 2>&1) && ! printf '%s\n' "$out" | grep '^vaultd-system: ' | grep -v '^vaultd-system: moved ' > /dev/null; then
        echo "ok    $what"
    else
        echo "FAIL  $what:"
        printf '%s\n' "$out" | sed 's/^/        /'
        failed=$((failed + 1))
    fi
}

# The owner's own core, started by hand: user mode without a session.
own_core() {
    as "$owner" vaultd --socket "$by_hand" --no-prompter 2> /dev/null &
    for _ in $(seq 50); do
        [ -S "$by_hand" ] && return
        sleep 0.1
    done
    echo "FAIL  the owner's own core did not start"
    failed=$((failed + 1))
}

stop_own_core() {
    pkill -u "$owner" -x vaultd
    for _ in $(seq 50); do
        pgrep -u "$owner" -x vaultd > /dev/null || break
        sleep 0.1
    done
    rm -f "$by_hand"
}

say "$owner keeps a store of their own"
vaultd-system off "$owner" > /dev/null 2>&1
vaultd-system off "$stranger" > /dev/null 2>&1
stop_own_core
as "$owner" rm -rf "$own"
own_core
create_store() {
    local who=$1
    shift
    echo pw | as "$who" sh -c 'umask 077; exec vaultctl --password-fd 0 --recovery-fd 3 "$@" init 3>"$HOME/test-recovery"' sh "$@"
}
check "a store is made" create_store "$owner" --socket "$by_hand"
has "it is the owner's own core" "Mode user" as "$owner" vaultctl --socket "$by_hand" status
printf 's3cret' | as "$owner" vaultctl --socket "$by_hand" item add --label moved -a app=system-mode > /dev/null
has "an item is in it" "Items 1" as "$owner" vaultctl --socket "$by_hand" status
stop_own_core

say "vaultd-system on $owner"
quiet "it is turned on, and says where the store went" vaultd-system on "$owner"
has "the store is the core's user's alone" "700 $core_user $core_user" stat -c '%a %U %G' "$kept"
check "it holds the store" test -f "$kept/store.db"
refused "nothing is left in the owner's home" test -e "$own"
has "the socket is the owner's to use" "600 $owner" stat -c '%a %U' "$socket"
has "and root's to make" "755 root" stat -c '%a %U' /run/vaultd
has "so is the socket it serves SSH keys on" "600 $owner" stat -c '%a %U' "/run/vaultd/$uid.ssh-agent.sock"
has "root is told who is kept" "system mode, store in" vaultd-system status "$owner"

say "$owner uses it as before"
has "clients find the system's core by themselves" "Mode system" as "$owner" vaultctl status
has "the store came over locked" "Vault locked" as "$owner" vaultctl status
check "the owner's password opens it" with_password unlock
has "what was in it is still there" "s3cret" with_password item get -a app=system-mode

say "the core"
core=$(systemctl show -p MainPID --value "vaultd@$uid.service")
core_uid=$(id -u "$core_user")
has "it runs as a user of its own" "$core_uid $core_uid $core_uid $core_uid" \
    sh -c "grep '^Uid:' /proc/$core/status | tr '\t' ' '"
for set in CapInh CapPrm CapEff CapAmb; do
    has "it holds no capability ($set)" "0000000000000000" grep "^$set:" "/proc/$core/status"
done
has "it can gain none" "1" grep '^NoNewPrivs:' "/proc/$core/status"
readers=0
for task in /proc/"$core"/task/*; do
    fsuid=$(awk '/^Uid:/ { print $5 }' "$task/status")
    case "$(cat "$task/comm"):$fsuid" in
        "reader:$uid") readers=$((readers + 1)) ;;
        "reader:"*) readers=-100 ;;
        *":$core_uid") ;;
        *) readers=-100 ;;
    esac
done
check "only its reading threads see files as the owner does" test "$readers" -eq 4

say "what $owner cannot do"
refused "read the store" as "$owner" cat "$kept/store.db"
refused "list the store" as "$owner" ls "$kept"
refused "see the core's files in /proc" as "$owner" readlink "/proc/$core/exe"
refused "open the core's memory" as "$owner" sh -c ": < /proc/$core/mem"
refused "signal the core" as "$owner" kill -0 "$core"
refused "put a socket where clients look" as "$owner" sh -c ": > /run/vaultd/x"
systemctl stop "vaultd@$uid.socket" "vaultd@$uid.service"
has "clients look nowhere else while the core is stopped" "$socket" as "$owner" vaultctl status
systemctl start "vaultd@$uid.socket"

say "what takes root as well as the password"
as_root() {
    echo pw | vaultctl --owner "$owner" --password-fd 0 "$@"
}
refused "$owner does not get a copy of the store with the password" \
    with_password export --plain "$home/copy.json"
printf 'pw\n' | as "$owner" sh -c "vaultctl --password-fd 0 policy show > '$home/policy.toml'"
refused "or change the policy" with_password policy set "$home/policy.toml"
refused "or get a word out of the socket for root" \
    as "$owner" vaultctl --socket "/run/vaultd/$uid.admin.sock" status
copy=$(mktemp -d)/copy.json
check "root takes the copy" as_root export --plain "$copy"
has "and it holds what the store does" "s3cret" cat "$copy"
rm -rf "$(dirname "$copy")"
check "root sets the policy" as_root policy set "$home/policy.toml"
refused "root is not let off the password" sh -c "echo wrong | vaultctl --owner '$owner' --password-fd 0 policy set '$home/policy.toml'"

say "the core signs with a key it made"
made=$(with_password ssh generate --label system-mode) || made=
has "a key is made in the store" "ssh-ed25519 " printf '%s\n' "$made"
if command -v ssh-add > /dev/null; then
    has "the agent socket offers it" "system-mode" \
        as "$owner" env SSH_AUTH_SOCK="/run/vaultd/$uid.ssh-agent.sock" ssh-add -l
    refused "another user is not answered there" \
        as "$stranger" env SSH_AUTH_SOCK="/run/vaultd/$uid.ssh-agent.sock" ssh-add -l
fi

say "$stranger is not answered"
refused "another user gets no word out of it" as "$stranger" vaultctl --socket "$socket" status

say "$stranger has a store with the system too, and the two are apart"
stranger_init() {
    create_store "$stranger"
}
check "it is turned on for them" vaultd-system on "$stranger"
check "a store is made" stranger_init
other_core=$(systemctl show -p MainPID --value "vaultd@$other_uid.service")
has "their core is another user again" "$(id -u "vaultd-$other_uid")" \
    sh -c "grep '^Uid:' /proc/$other_core/status"
refused "the two cores are not the same user" test "$core_uid" -eq "$(id -u "vaultd-$other_uid")"
refused "the one core's user cannot list the other's store" as "$core_user" ls "/var/lib/vaultd/$other_uid"
refused "or read it" as "$core_user" cat "/var/lib/vaultd/$other_uid/store.db"
refused "or remove it" as "$core_user" rm -f "/var/lib/vaultd/$other_uid/store.db"
refused "or signal the other core" as "$core_user" kill -0 "$other_core"
refused "or see its files in /proc" as "$core_user" readlink "/proc/$other_core/exe"
refused "and $owner is not answered by it" as "$owner" vaultctl --socket "/run/vaultd/$other_uid.sock" status
check "it is turned off for them" vaultd-system off "$stranger"
refused "and their core's user is gone" getent passwd "vaultd-$other_uid"
as "$stranger" rm -rf "$(getent passwd "$stranger" | cut -d: -f6)/.local/share/vaultd"

say "doctor, as $owner"
report=$(as "$owner" vaultctl doctor -v 2>&1)
printf '%s\n' "$report" | sed 's/^/    /'
for line in \
    "system mode, vaultd runs as vaultd-$uid" \
    "store files closed to other processes of uid $uid" \
    "memory and debugging closed to other processes of uid $uid" \
    "vaultd@$uid.socket is enabled"; do
    has "doctor: $line" "$line" printf '%s\n' "$report"
done
core_faults() {
    printf '%s\n' "$report" | grep -E '^problem +vaultd '
}
refused "doctor finds no fault with the core" core_faults

say "vaultd-system off, when it cannot act as the core's user"
# A setpriv that fails for the core's user and is the real one otherwise:
# a user database that lost the core's user looks like this. The store is
# then one vaultd-system cannot see, which is not one that is not there.
real_setpriv=$(command -v setpriv)
shim=$(mktemp -d)
{
    echo '#!/bin/sh'
    echo 'case " $* " in'
    echo '    *" --reuid vaultd-"*) echo "setpriv: no such user" >&2; exit 1 ;;'
    echo 'esac'
    echo "exec \"$real_setpriv\" \"\$@\""
} > "$shim/setpriv"
chmod 0755 "$shim" "$shim/setpriv"
refused "it does not turn off" env PATH="$shim:$PATH" vaultd-system off "$owner"
rm -rf -- "$shim"
check "the system still holds the store" test -f "$kept/store.db"
refused "and nothing was put in the owner's home" test -e "$own"
has "and still answers" "Mode system" as "$owner" vaultctl status

say "vaultd-system off $owner"
quiet "it is turned off, and says where the store went" vaultd-system off "$owner"
refused "the system keeps nothing of theirs" test -e "$kept"
refused "and listens for nobody" test -e "$socket"
refused "on either socket" test -e "/run/vaultd/$uid.ssh-agent.sock"
has "the store is the owner's again" "700 $owner" stat -c '%a %U' "$own"
has "root is told so" "user mode" vaultd-system status "$owner"
has "and nobody is left in system mode" "no user in system mode" vaultd-system status
refused "the core's user is gone" getent passwd "$core_user"
own_core
has "what was in it is still there" "s3cret" \
    with_password --socket "$by_hand" item get -a app=system-mode
stop_own_core

echo
if [ "$failed" -eq 0 ]; then
    echo "system mode: everything held"
else
    echo "system mode: $failed did not hold"
    journalctl -u "vaultd@$uid.service" --no-pager -o cat | tail -n 30
    exit 1
fi
