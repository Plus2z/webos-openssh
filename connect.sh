#!/usr/bin/env bash
# ==============================================================================
# Modern OpenSSH (incl. 10.x) client wrapper for legacy ARMv7 webOS devices
#
# Uses exact legacy algorithm lists (no leading '+') so SSH2_MSG_KEXINIT stays
# under 300 bytes and does not stall Dropbear 0.52, and probes ssh-dss support
# dynamically for OpenSSH 10.0+ compatibility.
# Compatible with both Linux (Bash 5) and macOS (Bash 3.2).
# ==============================================================================

set -euo pipefail

PORT=22
KEYFILE=""
KNOWN_HOSTS="${HOME}/.ssh/known_hosts_webos"
INSECURE=0
DRY_RUN=0
DEBUG=0

usage() {
    cat <<'EOF'
Usage:
  ./connect.sh [options] ssh  [user@]host [remote-cmd...]
  ./connect.sh [options] put  [user@]host <local_src> <remote_dest>
  ./connect.sh [options] get  [user@]host <remote_src> <local_dest>
  ./connect.sh [options] sftp [user@]host

Options:
  -p, --port <port>          SSH port on device (default: 22)
  -i, --identity <keyfile>   RSA private key path
      --known-hosts <path>   Custom known_hosts file (default: ~/.ssh/known_hosts_webos)
      --insecure             Disable StrictHostKeyChecking (UserKnownHostsFile=/dev/null)
      --dry-run              Print the ssh/scp/sftp command instead of executing it
  -v, --debug                Enable SSH LogLevel=DEBUG3
  -h, --help                 Show this help message
EOF
}

check_openssh_algo() {
    local qtype="$1"
    local qname="$2"
    ssh -F /dev/null -Q "$qtype" 2>/dev/null | grep -Fxq "$qname"
}

check_accept_new_supported() {
    ssh -F /dev/null -o StrictHostKeyChecking=accept-new -G localhost >/dev/null 2>&1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -p|--port)
            PORT="$2"
            shift 2
            ;;
        -i|--identity)
            KEYFILE="$2"
            shift 2
            ;;
        --known-hosts)
            KNOWN_HOSTS="$2"
            shift 2
            ;;
        --insecure)
            INSECURE=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -v|--debug)
            DEBUG=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "ERROR: Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            break
            ;;
    esac
done

if [[ $# -lt 2 ]]; then
    usage >&2
    exit 2
fi

SUBCMD="$1"
TARGET="$2"
shift 2

if [[ "$TARGET" != *@* ]]; then
    TARGET="root@${TARGET}"
fi

# Exact lists (NO leading '+') keep KEXINIT under 300 bytes for Dropbear 0.52.
KEX_ALGOS="diffie-hellman-group1-sha1,diffie-hellman-group14-sha1"
CIPHERS="aes128-ctr,aes128-cbc,3des-cbc,aes256-cbc"
MACS="hmac-sha1,hmac-sha1-96"

if check_openssh_algo HostKeyAlgorithms ssh-dss; then
    HOST_KEY_ALGOS="ssh-rsa,ssh-dss"
    PUBKEY_ALGOS="ssh-rsa,ssh-dss"
else
    HOST_KEY_ALGOS="ssh-rsa"
    PUBKEY_ALGOS="ssh-rsa"
fi

COMMON_OPTS=(
    -F /dev/null
    -o "KexAlgorithms=${KEX_ALGOS}"
    -o "HostKeyAlgorithms=${HOST_KEY_ALGOS}"
    -o "PubkeyAcceptedAlgorithms=${PUBKEY_ALGOS}"
    -o "PubkeyAcceptedKeyTypes=${PUBKEY_ALGOS}"
    -o "Ciphers=${CIPHERS}"
    -o "MACs=${MACS}"
)

if [[ "$INSECURE" -eq 1 ]]; then
    COMMON_OPTS+=(
        -o "StrictHostKeyChecking=no"
        -o "UserKnownHostsFile=/dev/null"
    )
else
    if [[ "$DRY_RUN" -eq 0 ]]; then
        mkdir -p "$(dirname "$KNOWN_HOSTS")" 2>/dev/null || true
    fi
    if check_accept_new_supported; then
        COMMON_OPTS+=(-o "StrictHostKeyChecking=accept-new")
    else
        COMMON_OPTS+=(-o "StrictHostKeyChecking=ask")
    fi
    COMMON_OPTS+=(-o "UserKnownHostsFile=${KNOWN_HOSTS}")
fi

if [[ "$DEBUG" -eq 1 ]]; then
    COMMON_OPTS+=(-o "LogLevel=DEBUG3")
fi

if [[ -n "$KEYFILE" ]]; then
    COMMON_OPTS+=(-i "$KEYFILE" -o "IdentitiesOnly=yes")
fi

run_or_print() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[DRY-RUN]'
        for arg in "$@"; do
            if [[ "$arg" =~ ^[a-zA-Z0-9_./:=,@+-]+$ ]]; then
                printf ' %s' "$arg"
            else
                printf ' %q' "$arg"
            fi
        done
        printf '\n'
        return 0
    fi
    exec "$@"
}

case "$SUBCMD" in
    ssh)
        if [[ $# -eq 0 ]]; then
            run_or_print ssh -p "$PORT" -t "${COMMON_OPTS[@]}" "$TARGET"
        else
            run_or_print ssh -p "$PORT" "${COMMON_OPTS[@]}" "$TARGET" "$@"
        fi
        ;;
    put)
        if [[ $# -lt 2 ]]; then
            echo "ERROR: put requires <local_src> <remote_dest>" >&2
            exit 2
        fi
        LOCAL_SRC="$1"
        REMOTE_DEST="$2"
        run_or_print scp -O -P "$PORT" -r -p "${COMMON_OPTS[@]}" "$LOCAL_SRC" "${TARGET}:${REMOTE_DEST}"
        ;;
    get)
        if [[ $# -lt 2 ]]; then
            echo "ERROR: get requires <remote_src> <local_dest>" >&2
            exit 2
        fi
        REMOTE_SRC="$1"
        LOCAL_DEST="$2"
        run_or_print scp -O -P "$PORT" -r -p "${COMMON_OPTS[@]}" "${TARGET}:${REMOTE_SRC}" "$LOCAL_DEST"
        ;;
    sftp)
        run_or_print sftp -P "$PORT" "${COMMON_OPTS[@]}" "$TARGET"
        ;;
    *)
        echo "ERROR: Unknown subcommand: ${SUBCMD}" >&2
        usage >&2
        exit 2
        ;;
esac
