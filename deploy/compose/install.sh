#!/usr/bin/env sh
#
# addy installer. Fetch and run:
#
#   curl -fsSL https://get.opsmaxx.dev/addy/install.sh | sh
#   curl -fsSL https://get.opsmaxx.dev/addy/install.sh | sh -s -- --yes --domain addy.example.com
#
# WHAT BREAKS IF THE PREFLIGHT IS SKIPPED
#
# certmagic obtains its certificate with an ACME HTTP-01 challenge, which needs
# (a) DNS for the domain already resolving to THIS box, publicly, and (b) port
# 80 reachable from the internet -- both AT INSTALL TIME, not eventually. A box
# that fails either gets a relay that starts, binds 443, and then serves a TLS
# error to every client forever, with the real cause four layers down in a log.
# The TURN server has the same shape of problem one layer further out: a
# default-denied UDP relay range gives a daemon that reports healthy and relays
# nothing, which is the worst possible first impression.
#
# So this script REFUSES WITH THE REASON. It does not warn and continue.
#
# THE TOP OF THIS FILE IS DELIBERATELY sh, NOT bash. A shebang is ignored when a
# script arrives on stdin, so `curl | sh` runs it under dash on every Debian
# derivative: no pipefail, no arrays, no [[. The prologue's only job is to land
# the real script on disk and re-exec it under bash -- which also fixes the
# other half of the problem, that a TRUNCATED download would otherwise execute
# whatever prefix arrived.

set -eu

ADDY_INSTALLER_URL="${ADDY_INSTALLER_URL:-https://get.opsmaxx.dev/addy/install.sh}"
# Where the compose bundle comes from. Empty means the GitHub release matching
# ADDY_VERSION -- see fetch_bundle.
ADDY_BUNDLE_URL="${ADDY_BUNDLE_URL:-}"
ADDY_RELEASES="${ADDY_RELEASES:-https://github.com/OpsMaxx/addy/releases}"

# The re-exec is UNCONDITIONAL, not "only when piped". Running this as
# `sh install.sh` from a file skips the pipe case but still leaves dash
# executing bash syntax two lines further down, which fails with a parse error
# that says nothing about why. So: if we are not already the re-executed bash,
# become it -- from the local file when there is one, and by downloading when
# there is not.
if [ -z "${ADDY_REEXEC:-}" ]; then
  command -v bash >/dev/null 2>&1 || { echo "addy: bash is required" >&2; exit 1; }
  if [ -f "$0" ]; then
    ADDY_REEXEC=1 exec bash "$0" "$@"
  fi
  tmp="$(mktemp)" || exit 1
  # Not retried: if the installer itself cannot be fetched there is nothing
  # sensible to fall back to, and curl's own error is the whole message.
  curl -fsSL "$ADDY_INSTALLER_URL" -o "$tmp" || {
    echo "addy: could not download the installer from $ADDY_INSTALLER_URL" >&2
    rm -f "$tmp"; exit 1
  }
  ADDY_REEXEC=1 exec bash "$tmp" "$@"
fi

# ---------------------------------------------------------------------------
# Everything below is bash, and everything below is inside a function. main is
# called on the very last line, so a partial file does nothing at all.
# ---------------------------------------------------------------------------

set -euo pipefail

ADDY_MIN_MEM_KB=450000         # ~512 MiB, allowing for what the kernel reserves
ADDY_MIN_CPUS=1
ADDY_MIN_DISK_KB=2097152       # 2 GiB on the Docker data root
INSTALL_DIR="${ADDY_INSTALL_DIR:-/opt/addy}"
COMPOSE=()                     # filled in by check_docker
PUBLIC_V4=""                   # filled in by check_dns

# Without the `v`. Git tags are v0.1.0; images, like `addy version`, are 0.1.0,
# and a v typed out of habit should not be a failed pull.
ADDY_VERSION_ASKED="${ADDY_VERSION:-}"
ADDY_VERSION="${ADDY_VERSION:-latest}"
ADDY_VERSION="${ADDY_VERSION#v}"

# `latest` or a version number, and nothing else. The value becomes an image
# tag, part of a download URL and a line in .env, and it used to reach a sed
# expression unchecked -- where a `/` broke the edit and GNU sed's `e` flag
# would have run whatever followed. The operator sets it, so this is not a
# privilege boundary; it is a typo that should fail here, in words, rather
# than as a mangled .env three steps later.
case "$ADDY_VERSION" in
  latest) ;;
  *)
    if ! printf '%s' "$ADDY_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
      echo "addy: ADDY_VERSION must be 'latest' or a version such as 0.1.7, not '$ADDY_VERSION'" >&2
      exit 1
    fi
    ;;
esac

# THE RELAY RANGE IS THE BINARY'S, and it is not a setting. internal/relay
# allocates from 61000-65535 -- clear of WireGuard's 51820 and of the
# 32768-60999 the kernel hands to outbound sockets -- and nothing passes it a
# different one. This used to name a narrower range and offer a flag to change
# it, which wrote two variables nothing read: every firewall this installer advised was
# open on ports the relay never used. Change it here only together with
# DefaultMinPort and DefaultMaxPort in internal/relay/relay.go.
ADDY_TURN_PORT=3478
ADDY_RELAY_MIN=61000
ADDY_RELAY_MAX=65535

# Rewrite ADDY_VERSION in .env, portably and atomically.
#
# Not `sed -i`: GNU and BSD disagree on its argument (BSD reads the next word
# as a backup suffix, so on macOS the expression became a file name and the
# upgrade failed with "invalid command code"). Not an in-place write either:
# .env holds the relay's secrets, and a crash halfway through must leave the
# old file, not half of a new one. So: a 0600 temporary file beside it, then a
# rename, which is atomic on one filesystem.
set_env_version() {
  local file="$1" version="$2" tmp
  tmp="$(umask 077; mktemp "$file.XXXXXX")" || return 1
  if awk -v v="$version" '/^ADDY_VERSION=/ { print "ADDY_VERSION=" v; next } { print }' "$file" > "$tmp" \
     && chmod 600 "$tmp" && mv -f "$tmp" "$file"; then
    return 0
  fi
  rm -f "$tmp"
  return 1
}

log()  { printf '==> %s\n' "$*"; }
warn() { printf '==> %s\n' "$*" >&2; }

# Every preflight failure comes through here, so they all read the same way and
# all name the fix.
refuse() {
  printf '\n' >&2
  printf 'addy: REFUSING TO INSTALL\n\n' >&2
  printf '  %s\n\n' "$1" >&2
  if [ "$#" -gt 1 ]; then printf '  Fix: %s\n\n' "$2" >&2; fi
  exit 1
}

# The same four attempts and 5s/15s/45s backoff as the sibling repo's
# net-retry.sh, and the same rule: the command's own output is never captured
# or silenced, because on the last attempt the underlying error is the only
# thing that explains what went wrong.
retry_network() {
  local what="$1"; shift
  local attempt=1 delay=5
  while :; do
    if "$@"; then return 0; fi
    if [ "$attempt" -ge 4 ]; then
      warn "$what failed four times; giving up"
      return 1
    fi
    warn "$what failed (attempt $attempt of 4); retrying in ${delay}s"
    sleep "$delay"
    attempt=$((attempt + 1))
    delay=$((delay * 3))
  done
}

# --- preflight: the box itself ---------------------------------------------

check_root() {
  [ "$(id -u)" -eq 0 ] || refuse \
    "This installer must run as root; it writes to $INSTALL_DIR and talks to the Docker socket." \
    "sudo sh -c \"curl -fsSL $ADDY_INSTALLER_URL | sh\""
}

check_docker() {
  command -v docker >/dev/null 2>&1 || refuse \
    "Docker is not installed." \
    "curl -fsSL https://get.docker.com | sh    (then re-run this installer)"

  docker info >/dev/null 2>&1 || refuse \
    "Docker is installed but the daemon is not reachable." \
    "systemctl start docker"

  # `docker compose` (the v2 plugin) and `docker-compose` (the retired Python
  # v1) are different programs with different schema support. v1 does not
  # understand the compose schema this bundle is written for, and gets parts
  # of it wrong silently rather than refusing -- which is the problem.
  if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
  else
    refuse \
      "The Docker Compose v2 plugin is missing. A standalone docker-compose binary is not a substitute: it reads this compose file differently and does not say so." \
      "apt-get install docker-compose-plugin    (or this distro's equivalent)"
  fi
}

check_size() {
  local mem cpus disk root
  mem="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
  cpus="$(nproc 2>/dev/null || echo 1)"
  # The Docker data root, not /, because that is where the volumes land.
  root="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || echo /var/lib/docker)"
  [ -d "$root" ] || root=/var
  disk="$(df -Pk "$root" | awk 'NR==2 {print $4}')"

  [ "$mem" -ge "$ADDY_MIN_MEM_KB" ] || refuse \
    "This box has $((mem/1024)) MiB of RAM. addy needs at least 512 MiB." \
    "Resize the VPS. addy holds relay buffers per session and a request body up to 8 MiB in memory; below 512 MiB a few concurrent uploads are enough to OOM it."

  [ "$cpus" -ge "$ADDY_MIN_CPUS" ] || refuse \
    "This box has $cpus vCPU. addy needs at least 1." \
    "Resize the VPS."

  [ "$disk" -ge "$ADDY_MIN_DISK_KB" ] || refuse \
    "Only $((disk/1024/1024)) GiB free on $root. addy needs at least 2 GiB." \
    "Attach or grow a volume at $root."
}

check_port_free() {
  local busy
  busy="$(ss -Hltn '( sport = :80 or sport = :443 )' 2>/dev/null || true)"
  [ -z "$busy" ] || refuse \
"Something is already listening on port 80 or 443:

$busy

addy is the only thing that binds 80 and 443 -- it runs an SNI router there and
reaches everything else over loopback." \
    "Stop the other service (nginx, caddy, apache and traefik are the usual four), then re-run."
}

# Informational, never a refusal: a local firewall that drops 80 is a cause we
# can name, but its absence proves nothing about the provider's.
check_local_firewall() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw status | grep -qE '(^80|^443|Anywhere.*(80|443))' \
      || warn "ufw is active with no rule for 80/443. The real check is below."
    ufw status | grep -q "^${ADDY_TURN_PORT}/udp" \
      || warn "ufw is active with no rule for ${ADDY_TURN_PORT}/udp (TURN)."
    ufw status | grep -q "${ADDY_RELAY_MIN}:${ADDY_RELAY_MAX}/udp" \
      || warn "ufw is active with no rule for ${ADDY_RELAY_MIN}:${ADDY_RELAY_MAX}/udp (the TURN relay range)."
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --list-ports 2>/dev/null | grep -q "${ADDY_TURN_PORT}/udp" \
      || warn "firewalld is active with no rule for ${ADDY_TURN_PORT}/udp (TURN)."
    firewall-cmd --list-ports 2>/dev/null | grep -q "${ADDY_RELAY_MIN}-${ADDY_RELAY_MAX}/udp" \
      || warn "firewalld is active with no rule for ${ADDY_RELAY_MIN}-${ADDY_RELAY_MAX}/udp (the TURN relay range)."
  fi
}

# --- preflight: DNS is live, publicly, and points here ----------------------
#
# Deliberately NOT `getent hosts`. The local resolver answers from /etc/hosts,
# from a stale cache, and from a split-horizon view -- all three of which say
# yes while the CA says no. The only question that matters is what a PUBLIC
# resolver sees, so ask one over DoH and compare it to what a public echo says
# this box's address is.

public_ip() {  # $1 = -4 or -6
  curl "$1" -fsS --max-time 10 https://www.cloudflare.com/cdn-cgi/trace \
    | awk -F= '/^ip=/ {print $2}'
}

# Prints the A or AAAA addresses, one per line, and NOTHING ELSE. The answer
# also carries the CNAME chain, whose "data" is a hostname: collected along
# with the addresses, it made every CNAME'd domain look as if it had an AAAA
# record, and the AAAA check below refused IPv4-only boxes over it. So only
# records of the asked-for type count -- 1 for A, 28 for AAAA.
#
# An empty answer SUCCEEDS. "No AAAA record" is an answer, not a failure, and
# reporting it as one sent a plain IPv4-only domain through four retries and
# over a minute of "failed (attempt n of 4)". Only curl failing is a failure.
doh_resolve() { # $1 = name, $2 = A|AAAA
  local type=1 body
  [ "$2" = AAAA ] && type=28
  body="$(curl -fsS --max-time 10 -H 'accept: application/dns-json' \
    "https://dns.google/resolve?name=$1&type=$2")" || return 1
  printf '%s' "$body" | grep -o "\"type\":$type,[^}]*\"data\":\"[^\"]*\"" \
    | grep -o '"data":"[^"]*"' | cut -d'"' -f4 || true
}

# Whether this box has an IPv6 default route. Without one, asking for its
# public IPv6 address can only fail, and retrying it only takes longer to.
# A box with no `ip` command is asked anyway.
has_ipv6_route() {
  command -v ip >/dev/null 2>&1 || return 0
  [ -n "$(ip -6 route show default 2>/dev/null)" ]
}

check_dns() {
  local domain="$1" v4 v6="" a aaaa
  v4="$(retry_network "detecting public IPv4" public_ip -4 || true)"
  if has_ipv6_route; then
    v6="$(retry_network "detecting public IPv6" public_ip -6 || true)"
  fi
  [ -n "$v4$v6" ] || refuse \
    "Could not determine this box's public IP address." \
    "Check that outbound HTTPS works, then re-run."
  # The TURN relay advertises this. IPv4 only, because the relay listens on
  # IPv4 only; an IPv6-only box gets no relay rather than a wrong one.
  PUBLIC_V4="$v4"

  a="$(retry_network "resolving A $domain" doh_resolve "$domain" A || true)"
  aaaa="$(retry_network "resolving AAAA $domain" doh_resolve "$domain" AAAA || true)"

  [ -n "$a$aaaa" ] || refuse \
    "$domain does not resolve from a public resolver. The HTTP-01 challenge needs DNS to be live AT INSTALL TIME, not eventually." \
    "Create an A record for $domain pointing at ${v4:-this box}, wait for the TTL, then re-run."

  if [ -n "$a" ] && [ -n "$v4" ] && ! printf '%s\n' "$a" | grep -qx "$v4"; then
    refuse \
      "$domain resolves to $(printf '%s' "$a" | tr '\n' ' ')but this box is $v4." \
      "Point the A record at $v4, or install on the box that owns that address."
  fi

  # An AAAA record is a POSITIVE STATEMENT that IPv6 works. Let's Encrypt
  # prefers AAAA when it exists and does not silently fall back to A when it
  # times out, so an AAAA left over from a previous host is a total ACME
  # failure whose error names neither IPv6 nor the stale record.
  if [ -n "$aaaa" ] && { [ -z "$v6" ] || ! printf '%s\n' "$aaaa" | grep -qx "$v6"; }; then
    refuse \
      "$domain has an AAAA record ($(printf '%s' "$aaaa" | tr '\n' ' ')) that this box does not answer on. Let's Encrypt prefers IPv6 and will not fall back to IPv4 when the AAAA times out." \
      "Delete the AAAA record, or give this box working IPv6 at that address."
  fi
  log "DNS for $domain is live and points here"
}

# --- the image exists and this box may have it -----------------------------
#
# Its own step, with its own error, BEFORE anything uses it. The ACME check
# below runs the image, and when the pull inside it failed, the refusal said
# port 80 was unreachable and sent the operator to their provider's firewall
# for a problem that was in the registry. docker's own output is left on the
# screen: "manifest unknown", "denied" and a timeout are three different
# answers, and it is the only thing that says which.
pull_image() {
  ADDY_IMAGE="ghcr.io/opsmaxx/addy:${ADDY_VERSION}"
  log "pulling $ADDY_IMAGE"
  retry_network "pulling $ADDY_IMAGE" docker pull "$ADDY_IMAGE" || refuse \
"Could not pull $ADDY_IMAGE. Nothing has been installed.

docker's error above says which of these it is:
  * \"manifest unknown\" or \"not found\": no release is published under
    that version. Check the releases page, or set ADDY_VERSION to one that is.
  * \"denied\" or \"unauthorized\": the package is not public. Log in with a
    token that can read it: docker login ghcr.io
  * a timeout or a DNS error: this box cannot reach ghcr.io." \
    "Fix the cause above, then re-run. Nothing needs undoing."
}

# --- preflight: port 80 is reachable FROM OUTSIDE --------------------------
#
# Stated honestly, because the alternative is a check that passes on a box
# where the product does not work: a shell HERE cannot prove inbound
# reachability. Everything above rules out the causes visible locally; this
# hands the actual proof to `addy preflight`, which orders a real certificate
# from Let's Encrypt's STAGING directory. That is the only test that exercises
# the path the real order will, and its error text is what distinguishes a
# provider firewall from wrong DNS from something else on :80.
check_acme_reachable() {
  local domain="$1"
  log "proving port 80 is reachable from the internet (a real staging order)"
  # Host-networked, so it really binds this box's port 80. --tmpfs because
  # preflight keeps a throwaway ACME account in /tmp, which images before the
  # Dockerfile created one did not have.
  if ! docker run --rm --network host --tmpfs /tmp "$ADDY_IMAGE" \
        preflight -domain "$domain"; then
    # preflight's own message, above, is the diagnosis: it says whether it
    # could not bind :80, could not resolve the name, could not even start, or
    # ordered a certificate and the CA could not reach it. This used to
    # replace all four with "your firewall", which was wrong for three.
    refuse \
"addy preflight did not pass for $domain. Its reason is printed above.

If the reason is a failed staging order, the cause a shell here cannot see
is usually the VPS PROVIDER's firewall, a separate layer from this host's
that lives in their control panel -- AWS security groups, Hetzner Cloud
firewalls, DigitalOcean cloud firewalls and Oracle Cloud's default-deny
ingress come up most -- or a network appliance in front of the box." \
      "Fix what preflight named, then re-run. Nothing has been installed."
  fi
}

# --- install ---------------------------------------------------------------

# THE COMPOSE FILE MATCHING THE IMAGE. Each release carries its own
# docker-compose.yml as a release file, so a box pinned to
# ADDY_VERSION=0.1.0 gets 0.1.0's compose file. This used to fetch one
# unversioned bundle whatever the version, so pinning an older release paired
# it with the newest compose file -- environment and flags it might not know.
fetch_bundle() {
  mkdir -p "$INSTALL_DIR"
  local f base="$ADDY_BUNDLE_URL"
  if [ -z "$base" ]; then
    if [ "$ADDY_VERSION" = latest ]; then
      base="$ADDY_RELEASES/latest/download"
    else
      base="$ADDY_RELEASES/download/v$ADDY_VERSION"
    fi
  fi
  f=docker-compose.yml
  retry_network "downloading $f" \
    curl -fsSL "$base/$f" -o "$INSTALL_DIR/$f.new" || refuse \
    "Could not download $f from $base." \
    "Check that release exists. A private repository's release files need a token; ADDY_BUNDLE_URL points the installer at a copy you host instead."
  mv "$INSTALL_DIR/$f.new" "$INSTALL_DIR/$f"
}

gen_env() {
  local domain="$1" email="$2" env_file="$INSTALL_DIR/.env"

  # THE re-runnability rule. .env is the source of truth and is never
  # regenerated: a regenerated ADDY_TURN_SECRET invalidates every credential
  # already issued to a connected client.
  if [ -f "$env_file" ]; then
    log "keeping the existing $env_file (this is a re-run)"
    return 0
  fi

  log "generating secrets"
  # umask, so the file is 0600 the moment it exists rather than 0600 after a
  # chmod that a crash between the two can miss.
  ( umask 077
    cat > "$env_file" <<EOF
ADDY_DOMAIN=$domain
ADDY_ACME_EMAIL=$email
ADDY_VERSION=$ADDY_VERSION

ADDY_TURN_SECRET=$(openssl rand -hex 32)
ADDY_TURN_PUBLIC_IP=$PUBLIC_V4

# The operator console. All three or none; docs/OPERATOR-SIGNIN.md.
ADDY_OIDC_ISSUER=
ADDY_OIDC_CLIENT_ID=
ADDY_OIDC_CLIENT_SECRET=
EOF
  )
  chmod 600 "$env_file"
}

start() {
  # Pulled separately and retried, so a registry flake is a retry rather than a
  # half-started stack.
  retry_network "pulling images" "${COMPOSE[@]}" -f "$INSTALL_DIR/docker-compose.yml" pull
  log "starting"
  "${COMPOSE[@]}" -f "$INSTALL_DIR/docker-compose.yml" up -d --remove-orphans
}

verify() {
  local domain="$1"
  log "waiting for the relay to answer"
  # A first boot includes a real certificate order, which is not instant.
  local attempt
  for attempt in $(seq 1 30); do
    # Over loopback, naming the domain: whether the provider routes this box's
    # own public address back to it is not what is being asked.
    if "${COMPOSE[@]}" -f "$INSTALL_DIR/docker-compose.yml" \
         exec -T addy /addy selftest -target "$domain" -connect 127.0.0.1:443 -quick >/dev/null 2>&1; then
      return 0
    fi
    sleep 5
  done
  refuse \
    "addy started but never answered on https://$domain." \
    "${COMPOSE[*]} -f $INSTALL_DIR/docker-compose.yml logs addy"
}

usage() {
  cat <<EOF
addy installer

  install.sh [--domain HOST] [--email ADDRESS] [--yes]

  --domain        The hostname this instance answers on. Required.
  --email         Contact address for the ACME account, so the CA can warn you
                  before a renewal fails.
  --yes, -y       Non-interactive. Requires --domain.

ADDY_DOMAIN and ADDY_ACME_EMAIL are read from the environment if the flags are
not given, for the configuration-management case where passing flags through
\`curl | sh -s --\` is awkward. ADDY_VERSION picks the release (default latest).

RUN IT AGAIN TO UPGRADE. On a box that already has $INSTALL_DIR/.env it keeps
that file, pulls the release, replaces the compose file and restarts. addy
copies its database aside before any schema change; docs/ADMIN.md says how to
roll back with that copy.
EOF
}

main() {
  local domain="" email="" assume_yes=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --domain) domain="${2:-}"; shift 2 ;;
      --email)  email="${2:-}";  shift 2 ;;
      --yes|-y) assume_yes=1; shift ;;
      --help|-h) usage; exit 0 ;;
      *) refuse "Unknown option: $1" "install.sh --help" ;;
    esac
  done

  domain="${domain:-${ADDY_DOMAIN:-}}"
  email="${email:-${ADDY_ACME_EMAIL:-}}"

  # An existing install is an upgrade, not a refusal. The fresh-install path
  # checks that 80 and 443 are free, and on this box they are held by addy.
  if [ -f "$INSTALL_DIR/.env" ]; then
    upgrade "$domain"
    return 0
  fi

  if [ -z "$domain" ]; then
    # --yes alone is not enough: without a domain there is nothing to ask a CA
    # for, so it refuses rather than prompting into a pipe with no reader.
    [ "$assume_yes" -eq 0 ] || refuse \
      "--yes was given without --domain." \
      "install.sh --yes --domain addy.example.com"
    # /dev/tty, not stdin: stdin is the installer script itself when piped.
    [ -e /dev/tty ] || refuse \
      "No domain was given and there is no terminal to ask on." \
      "install.sh --yes --domain addy.example.com"
    printf 'Domain for this addy instance: ' > /dev/tty
    read -r domain < /dev/tty
  fi
  [ -n "$domain" ] || refuse "A domain is required." "install.sh --domain addy.example.com"

  check_root
  check_docker
  check_size
  check_port_free
  check_local_firewall
  check_dns "$domain"
  pull_image
  check_acme_reachable "$domain"

  fetch_bundle
  gen_env "$domain" "$email"
  start
  verify "$domain"
  finished "$domain"
}

upgrade() {
  local asked="$1" env_file="$INSTALL_DIR/.env" domain
  check_root    # first: .env is 0600 root, so nothing below can read it otherwise
  domain="$(sed -n 's/^ADDY_DOMAIN=//p' "$env_file")"
  [ -z "$asked" ] || [ "$asked" = "$domain" ] || refuse \
    "This box already runs addy for $domain. --domain $asked would not change that." \
    "Run without --domain to upgrade. To move to a new name, set ADDY_DOMAIN in $env_file and re-run."

  check_docker
  log "upgrading the addy at $INSTALL_DIR ($domain)"

  # An .env from before the relay could be configured has no public IP in it,
  # and so no relay. Detected and added once; an existing value -- empty
  # included -- is the operator's and is left alone.
  if grep -q '^ADDY_TURN_PUBLIC_IP=' "$env_file"; then
    PUBLIC_V4="$(sed -n 's/^ADDY_TURN_PUBLIC_IP=//p' "$env_file")"
  else
    PUBLIC_V4="$(retry_network "detecting public IPv4" public_ip -4 || true)"
    printf '\nADDY_TURN_PUBLIC_IP=%s\n' "$PUBLIC_V4" >> "$env_file"
    log "added ADDY_TURN_PUBLIC_IP=$PUBLIC_V4 to $env_file"
  fi

  if [ -n "$ADDY_VERSION_ASKED" ]; then
    set_env_version "$env_file" "$ADDY_VERSION"
  else
    ADDY_VERSION="$(sed -n 's/^ADDY_VERSION=//p' "$env_file")"
    ADDY_VERSION="${ADDY_VERSION:-latest}"
  fi
  pull_image

  fetch_bundle
  start
  verify "$domain"
  log "upgraded to $(docker exec addy /addy version)"
  log "Rolling back: docs/ADMIN.md, \"Upgrades, backups and rollback\"."
  echo
  turn_advice
}

finished() {
  local domain="$1"
  log "done -- https://$domain"
  echo
  echo "Your first device: mint an invite on this box,"
  echo
  echo "    docker exec addy /addy invite"
  echo
  echo "then in OpsMaxx open Sync & devices, choose \"This is my first device\", and"
  echo "give it https://$domain and the invite. Every device after that is added by"
  echo "pairing with the first and needs no invite."
  echo
  turn_advice
}

turn_advice() {
  if [ -n "$PUBLIC_V4" ]; then
    echo "The TURN relay advertises $PUBLIC_V4. Open ${ADDY_TURN_PORT}/udp and"
    echo "${ADDY_RELAY_MIN}-${ADDY_RELAY_MAX}/udp inbound in the provider's firewall as well as"
    echo "this host's; nothing here can test that from inside the box."
  else
    echo "NO TURN RELAY: this box has no public IPv4 and the relay listens on IPv4"
    echo "only. Devices on networks that need a relay will not connect."
  fi
}

main "$@"
