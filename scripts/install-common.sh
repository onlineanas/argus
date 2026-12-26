# Shared by install-kali.sh, install-ubuntu.sh and install-parrot.sh, which set WANT_ID and WANT_NAME.
# shellcheck shell=bash
set -euo pipefail

usage() {
  cat <<EOF
Install Argus and the tools it runs on $WANT_NAME.

  $0 [options]

  --cli         the command line only
  --web         the web version only: open Argus in a browser, on this or another computer
  --both        the command line and the web version
                Without one of these three, the script asks.

  --dynamic     also Frida, objection, mitmproxy, Drozer, RMS and bagbak
  --docker      also MobSF, ohmyg0sh and AndroBugs, which run in Docker
  --advanced    also Ghidra, Appshark and Mariana Trench (about 1.5 GB)
  --all         everything above
  --minimal     only Argus itself; its built-in checks need nothing else
  --dry-run     show what would be done and change nothing
  --force       continue on a different distribution
  -h, --help    show this help

Running it again is safe: what is already there is kept.
EOF
}

say() { printf '\n==> %s\n' "$*"; }
run() {
  if [ "$DRY_RUN" = 1 ]; then
    printf '  would run: %s\n' "$*"
  else
    "$@"
  fi
}

DRY_RUN=0 FORCE=0 MINIMAL=0 EDITION=
GROUPS_WANTED=(core)
while [ $# -gt 0 ]; do
  case $1 in
    --cli) EDITION=cli ;;
    --web) EDITION=web ;;
    --both) EDITION=both ;;
    --dynamic) GROUPS_WANTED+=(dynamic) ;;
    --docker) GROUPS_WANTED+=(docker) ;;
    --advanced) GROUPS_WANTED+=(advanced) ;;
    --all) GROUPS_WANTED=(core docker dynamic advanced) ;;
    --minimal) MINIMAL=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --force) FORCE=1 ;;
    -h | --help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n\n' "$1" >&2; usage >&2; exit 1 ;;
  esac
  shift
done

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=/dev/null
distro=$(. /etc/os-release 2>/dev/null && echo "${ID:-unknown}")
if [ "$distro" != "$WANT_ID" ] && [ "$FORCE" = 0 ]; then
  echo "This script is for $WANT_NAME, but this system says it is \"$distro\"." >&2
  echo "Use the script for your distribution, or add --force to try anyway." >&2
  exit 1
fi

if [ -z "$EDITION" ]; then
  # What is there already is kept, unless the user says otherwise.
  EDITION=cli
  if [ -e "$HOME/.local/bin/argus-web" ]; then EDITION=both; fi
  if [ -t 0 ] && [ -t 1 ]; then
    cat <<'EOF'
How do you want to use Argus?

  1) Command line     guided scans and a console in the terminal
  2) Web              a page in your browser, on this or another computer
  3) Both

EOF
    while :; do
      read -r -p "Your choice [3]: " answer || answer=
      case $answer in
        1 | cli) EDITION=cli ;;
        2 | web) EDITION=web ;;
        3 | both | "") EDITION=both ;;
        *) echo "Please type 1, 2 or 3."; continue ;;
      esac
      break
    done
  fi
fi

wants() { [[ " ${GROUPS_WANTED[*]} " == *" $1 "* ]]; }

sudo=()
if [ "$(id -u)" != 0 ]; then
  command -v sudo >/dev/null || { echo "sudo is needed to install system packages." >&2; exit 1; }
  sudo=(sudo)
fi

packages=(python3 python3-venv ca-certificates)
if [ "$MINIMAL" = 0 ]; then
  # APKHunt draws PDFs with Pango and does not start without it.
  packages+=(git default-jre-headless apksigner zipalign adb libpangoft2-1.0-0)
  if wants dynamic; then packages+=(nodejs npm); fi
  # Docker's own packages (docker-ce) conflict with docker.io, so leave an existing Docker alone.
  if wants docker && ! command -v docker >/dev/null; then packages+=(docker.io); fi
fi
missing=()
for package in "${packages[@]}"; do
  dpkg-query -W -f '${Status}' "$package" 2>/dev/null | grep -q 'ok installed' || missing+=("$package")
done
if [ ${#missing[@]} -gt 0 ]; then
  say "Installing system packages: ${missing[*]}"
  run "${sudo[@]}" apt-get update -qq
  run "${sudo[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}"
else
  say "System packages are already installed"
fi

home=${ARGUS_HOME:-$HOME/.local/share/argus}
say "Installing Argus into $home/app"
# An environment made by an older Python stops working after a system upgrade.
if ! "$home/app/bin/python" -c '' 2>/dev/null; then
  run rm -rf "$home/app"
  run mkdir -p "$home"
  run python3 -m venv "$home/app"
fi
run "$home/app/bin/pip" install -q --disable-pip-version-check --upgrade "$here$([ "$EDITION" = cli ] || echo '[web]')"
run mkdir -p "$HOME/.local/bin"
run ln -sfn "$home/app/bin/argus-mobile" "$HOME/.local/bin/argus-mobile"
run ln -sfn "$home/app/bin/argus" "$HOME/.local/bin/argus"
if [ "$EDITION" = web ]; then run rm -f "$HOME/.local/bin/argus-cli"; else run ln -sfn "$home/app/bin/argus-cli" "$HOME/.local/bin/argus-cli"; fi
if [ "$EDITION" = cli ]; then run rm -f "$HOME/.local/bin/argus-web"; else run ln -sfn "$home/app/bin/argus-web" "$HOME/.local/bin/argus-web"; fi

failed=0
if [ "$MINIMAL" = 0 ]; then
  say "Installing the tools: ${GROUPS_WANTED[*]}"
  # One tool that cannot be fetched must not stop the others; its phase is skipped and says why.
  run "$home/app/bin/argus" install "${GROUPS_WANTED[@]}" || failed=1
fi

if [ "$DRY_RUN" = 1 ]; then
  say "Dry run finished; nothing was changed"
  exit 0
fi
say "Done: $("$home/app/bin/argus" --version)"
[ "$failed" = 0 ] || echo "Some tools are missing, see above. Try again later with: argus install"
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo "Add ~/.local/bin to your PATH:  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.profile && . ~/.profile" ;;
esac
if wants docker && [ "$MINIMAL" = 0 ]; then
  echo "Start MobSF with: argus mobsf start"
fi
[ "$EDITION" = web ] || echo "Start the command line with: argus-cli   (or: argus)"
[ "$EDITION" = cli ] || echo "Start the web version with:  argus-web   (then open https://localhost:8765)"
