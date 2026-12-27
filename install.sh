#!/usr/bin/env bash
# Install Argus on Ubuntu, Debian, Kali, Parrot and systems based on them. Run it with: bash install.sh
# shellcheck disable=SC2317,SC2329,SC2086  # functions are started by name; plain numbers need no quotes
if [ -z "${BASH_VERSION:-}" ]; then exec bash "$0" "$@"; fi  # started with "sh install.sh"
set -uo pipefail

usage() {
  cat <<'HELP'
Install Argus: the command line, the web version and the tools they run.

  bash install.sh [options]

  --dynamic     also Frida, objection, mitmproxy, Drozer, RMS and bagbak, for tests on a device
  --docker      also MobSF, ohmyg0sh and AndroBugs, which run in Docker
  --advanced    also Ghidra, Appshark, Mariana Trench and Retire.js (about 1.5 GB)
  --all         everything above
  --minimal     only Argus itself; its built-in checks need nothing else (for small virtual machines)
  --cli         without the web version
  --yes, -y     do not ask anything
  --uninstall   remove Argus and its tools; asks before it removes your scans
  --dry-run     show what would be done and change nothing
  -h, --help    show this help

Running it again is safe: what is already there is kept, and what is missing is tried again.
HELP
}

sudo=()  # filled when it is needed
DRY_RUN=0 MINIMAL=0 WEB=1 ASK=1 UNINSTALL=0
GROUPS_WANTED=(core)
arguments=("$@")
while [ $# -gt 0 ]; do
  case $1 in
    --dynamic) GROUPS_WANTED+=(dynamic) ;;
    --docker) GROUPS_WANTED+=(docker) ;;
    --advanced) GROUPS_WANTED+=(advanced) ;;
    --all) GROUPS_WANTED=(core docker dynamic advanced) ;;
    --minimal) MINIMAL=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --cli) WEB=0 ;;
    --web | --both | --force) ;;  # from older versions: now always so
    --yes | -y) ASK=0 ;;
    --dry-run) DRY_RUN=1 ASK=0 ;;
    -h | --help) usage; exit 0 ;;
    *) printf 'Unknown option: %s\n\n' "$1" >&2; usage >&2; exit 1 ;;
  esac
  shift
done
if [ ! -t 0 ] || [ ! -t 1 ]; then ASK=0; fi

# -- messages ------------------------------------------------------------------------------------------

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  bold=$'\e[1m' green=$'\e[32m' yellow=$'\e[33m' red=$'\e[31m' plain=$'\e[0m'
else
  bold='' green='' yellow='' red='' plain=''
fi
step() { printf '\n%s==> %s%s\n' "$bold" "$*" "$plain"; }
good() { printf '  %s[ok]%s   %s\n' "$green" "$plain" "$*"; }
note() { printf '  %s[!]%s    %s\n' "$yellow" "$plain" "$*"; }
need() { printf '  %s[need]%s %s\n' "$yellow" "$plain" "$*"; }
stop() {
  printf '\n%s[x] %s%s\n' "$red" "$1" "$plain" >&2
  shift
  [ $# = 0 ] || printf '    %s\n' "$@" >&2
  exit 1
}
yes_no() {  # question, default (y or n)
  local answer
  [ "$ASK" = 1 ] || { [ "$2" = y ]; return; }
  read -r -p "$1 $([ "$2" = y ] && echo '[Y/n]' || echo '[y/N]') " answer || answer=
  [[ ${answer:-$2} =~ ^[Yy] ]]
}
wants() { [[ " ${GROUPS_WANTED[*]} " == *" $1 "* ]]; }
run() { if [ "$DRY_RUN" = 1 ]; then printf '  would run: %s\n' "$*"; else "$@"; fi; }

# -- who and where ------------------------------------------------------------------------------------

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
[ -f "$here/pyproject.toml" ] || stop "Run this script from the Argus folder." \
  "git clone https://github.com/onlineanas/argus.git" "cd argus" "bash install.sh"

# "sudo bash install.sh" would install Argus for root. Go on as the person who typed it.
if [ "$(id -u)" = 0 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && [ -z "${ARGUS_HOME:-}" ] \
  && sudo -u "$SUDO_USER" test -r "$here/pyproject.toml" 2>/dev/null; then
  echo "No sudo is needed in front of this script. Continuing as $SUDO_USER; it asks for sudo where it has to."
  keep=()
  for name in https_proxy HTTPS_PROXY http_proxy HTTP_PROXY no_proxy NO_PROXY SSL_CERT_FILE REQUESTS_CA_BUNDLE CURL_CA_BUNDLE PIP_CERT; do
    [ -z "${!name:-}" ] || keep+=("$name=${!name}")
  done
  exec sudo -u "$SUDO_USER" -H env -u SUDO_USER "${keep[@]+"${keep[@]}"}" bash "$here/install.sh" "${arguments[@]+"${arguments[@]}"}"
fi

home=${ARGUS_HOME:-$HOME/.local/share/argus}
if [ $UNINSTALL = 1 ]; then
  if [ ! -d "$home" ]; then echo "Argus is not installed for the user $(id -un)."; exit 0; fi
  if [ ! -x "$home/app/bin/argus" ] && [ ! -e "$home/install.log" ]; then stop "$home does not look like Argus's folder, so nothing was removed."; fi
  yes_no "Remove Argus and its tools from $home?" y || exit 0
  if [ "$DRY_RUN" = 0 ] && [ -x "$home/app/bin/argus-web" ]; then "$home/app/bin/argus-web" disable; "$home/app/bin/argus-web" stop; fi
  for file in "$HOME/.local/bin" /usr/local/bin; do
    for name in argus argus-cli argus-mobile argus-web; do
      grep -qsF "$home/app/bin/$name" "$file/$name" || continue
      if [ -w "$file" ]; then run rm -f "$file/$name"; elif command -v sudo >/dev/null; then run sudo rm -f "$file/$name"; else note "Left behind: $file/$name"; fi
    done
  done
  run rm -rf "$home/app" "$home/bin" "$home/opt" "$home/venvs" "$home/python" "$home/logs" "$home/installed.json" "$home/updates.json" "$home/argus-test.keystore" "$home/install.log"
  if [ -d "$home/web" ]; then
    if yes_no "Also delete the web version's uploads, reports and password in $home/web?" n; then run rm -rf "$home/web"; else note "Kept: $home/web"; fi
  fi
  [ "$DRY_RUN" = 1 ] || rmdir "$home" 2>/dev/null
  echo "Argus is removed. Reports you made in the terminal, your settings in ~/.config/argus and system packages such as Java are still there."
  exit 0
fi

log=/dev/null
if [ "$DRY_RUN" = 0 ]; then
  if ! mkdir -p "$home" 2>/dev/null || [ ! -w "$home" ]; then
    stop "Your user cannot write to $home." "It may belong to root from an earlier try. Make it yours again, then run this script again:" \
      "sudo chown -R $(id -un) \"$HOME/.local\""
  fi
  log=$home/install.log
  : > "$log"
  chmod 600 "$log"
fi

# -- when a step fails: say why, say what to do, try again ----------------------------------------------

last_output() { awk '/^### / {text = ""} {text = text $0 "\n"} END {printf "%s", text}' "$log" 2>/dev/null; }
explain() {  # reads the end of the log and prints advice in plain words
  local text
  text=$(last_output | tail -n 60)
  case $text in
    *"not valid yet"* | *"certificate is not yet valid"*)
      echo "The clock of this computer is wrong. That is common in a virtual machine that was paused."
      echo "Set it with:  sudo timedatectl set-ntp true     and check it with:  date" ;;
    *"No space left"* | *"enough free space"*)
      echo "The disk is full. Free some space, or make the virtual disk bigger. See:  df -h /"
      echo "Only Argus's own checks need much less:  bash install.sh --minimal" ;;
    *NO_PUBKEY* | *EXPKEYSIG* | *"is not signed"*)
      if [ "${ID:-}" = kali ]; then
        echo "This Kali has an old signing key. Get the new one, then try again:"
        echo "sudo wget https://archive.kali.org/archive-keyring.gpg -O /usr/share/keyrings/kali-archive-keyring.gpg"
      else
        echo "A package source has an old or missing key. Its name is above. Remove it in /etc/apt/sources.list.d, or update its key."
      fi ;;
    *"Could not get lock"* | *"is another process using it"* | *"Unable to acquire"*)
      echo "Another program is installing updates. Wait until it is finished (new systems do this for some minutes), then try again." ;;
    *"unmet dependencies"* | *"held broken packages"* | *"fix-broken"*)
      echo "Some packages on this system do not fit together, often because it was not updated for long. Run, then try again:"
      echo "sudo apt --fix-broken install && sudo apt full-upgrade" ;;
    *"does not have a Release file"* | *"no longer has a Release file"*)
      echo "A package source does not exist any more. Its address is above. Remove it in /etc/apt/sources.list.d, then try again." ;;
    *"emporary failure"*resol* | *"ould not resolve"* | *"Name or service not known"* | *"Network is unreachable"* | *"onnection timed out"* | *"Unable to connect"* | *"onnection refused"* | *"NewConnectionError"* | *"Could not connect"*)
      echo "The internet, or one server, does not answer. Check it with:  ping -c 2 github.com"
      echo "In VirtualBox: Settings > Network > Attached to: NAT, and tick \"Cable connected\". Behind a proxy, set HTTPS_PROXY first." ;;
    *CERTIFICATE_VERIFY_FAILED* | *"ertificate verif"*)
      echo "The connection could not be verified. Check the clock with:  date"
      echo "If your company or school checks traffic, set SSL_CERT_FILE and REQUESTS_CA_BUNDLE to its certificate file." ;;
    *"annot allocate memory"* | *MemoryError* | *Killed*)
      echo "There is not enough memory. Close other programs, or give the virtual machine at least 2 GB." ;;
    *"not in the sudoers"* | *"password is required"* | *"incorrect password"*)
      echo "Your user may not use sudo. Become root with:  su -     go to $here and run:  bash install.sh" ;;
    *"404  Not Found"* | *"Unable to fetch some archives"*)
      echo "The package list was out of date or a server is busy. Trying again usually helps." ;;
    *) echo "Everything that was printed is in:  $log" ;;
  esac
}

spinner=
quiet_spinner() { if [ -n "$spinner" ]; then kill "$spinner" 2>/dev/null; wait "$spinner" 2>/dev/null; spinner=; printf '\r\e[K'; fi; }
trap quiet_spinner EXIT
trap 'quiet_spinner; echo; echo "Stopped. Run the script again to continue where it was."; exit 130' INT TERM

logged() {  # what, command...: run it with its output in the log
  local what=$1 code
  shift
  if [ "$DRY_RUN" = 1 ]; then printf '  would run: %s\n' "$*"; return 0; fi
  printf '\n### %s\n' "$*" >> "$log"
  if [ -t 1 ]; then
    ( s=0; while :; do printf '\r  [..]   %s (%d s)' "$what" "$s"; sleep 1; s=$((s + 1)); done ) &
    spinner=$!
  else
    printf '  [..]   %s\n' "$what"
  fi
  "$@" >> "$log" 2>&1
  code=$?
  quiet_spinner
  return $code
}

# What can be put right without the person. Reads the last error; true when something was done.
repair() {
  local text
  [ "$DRY_RUN" = 0 ] && { [ "$(id -u)" = 0 ] || [ ${#sudo[@]} != 0 ]; } || return 1
  text=$(last_output | tail -n 60)
  case $text in
    *"dpkg was interrupted"*)
      logged "Repair: finishing an interrupted installation" "${sudo[@]+"${sudo[@]}"}" env DEBIAN_FRONTEND=noninteractive dpkg --configure -a ;;
    *"unmet dependencies"* | *"fix-broken"*)
      logged "Repair: installing what other packages are missing" packages --no-remove --fix-broken install ;;
    *"not valid yet"* | *"not yet valid"*)
      command -v timedatectl >/dev/null && logged "Repair: setting the clock" "${sudo[@]+"${sudo[@]}"}" timedatectl set-ntp true && sleep 8 ;;
    *"Hash Sum mismatch"* | *"problem with MergeList"* | *"could not be parsed or opened"*)
      logged "Repair: fetching damaged package lists again" "${sudo[@]+"${sudo[@]}"}" sh -c 'rm -rf /var/lib/apt/lists/*' && logged "Reading the package lists" refresh ;;
    *"No space left"* | *"enough free space"*)
      logged "Repair: removing downloaded packages that are not needed any more" packages clean ;;
    *) return 1 ;;
  esac
}

# attempt must|may, what, command...: two tries, then advice and a question. 1 means it was skipped.
attempt() {
  local kind=$1 what=$2 answer
  shift 2
  while :; do
    if logged "$what" "$@"; then [ "$DRY_RUN" = 1 ] || good "$what"; return 0; fi
    repair || sleep 3
    if logged "$what, second try" "$@"; then good "$what"; return 0; fi
    printf '\n  %s[x]    This did not work: %s%s\n\n' "$red" "$what" "$plain"
    grep -v '^$' "$log" | tail -n 4 | cut -c1-200 | sed 's/^/         | /'
    printf '\n  %sWhat to do%s\n' "$bold" "$plain"
    explain | sed 's/^/         /'
    echo
    if [ "$ASK" = 0 ]; then
      [ "$kind" = may ] && return 1
      stop "Argus is not installed yet." "Fix the problem above, then run:  bash install.sh"
    fi
    if [ "$kind" = may ]; then
      read -r -p "  Press Enter to try again, s to go on without it, q to stop: " answer || answer=q
    else
      read -r -p "  Press Enter to try again, q to stop: " answer || answer=q
    fi
    case $answer in
      [Qq]*) echo "  Stopped. Run  bash install.sh  again when it is fixed; it continues where it was."; exit 1 ;;
      [Ss]*) [ "$kind" = may ] && return 1 ;;
    esac
  done
}

# -- 1. look at this computer ---------------------------------------------------------------------------

step "1 of 5  Checking this computer"
ID='' ID_LIKE='' PRETTY_NAME=''
# shellcheck source=/dev/null
[ -r /etc/os-release ] && . /etc/os-release
if ! command -v apt-get >/dev/null; then
  stop "${PRETTY_NAME:-This system} does not use apt." \
    "This script is for Ubuntu, Debian, Kali, Parrot, Linux Mint and similar systems." \
    "On Windows or macOS, install one of them in VirtualBox first."
fi
machine=$(uname -m)
[ "$(getconf LONG_BIT 2>/dev/null)" != 32 ] || stop "This is a 32-bit system." "The tools exist for 64-bit systems only. Install a 64-bit Ubuntu, Debian or Kali."
case " $ID $ID_LIKE " in
  *" ubuntu "* | *" debian "* | *" kali "* | *" parrot "*) good "${PRETTY_NAME:-$ID} ($machine)" ;;
  *) note "${PRETTY_NAME:-$ID} is not one of the tested systems. Trying anyway" ;;
esac
case $machine in
  x86_64 | aarch64) ;;
  *) MINIMAL=1; note "The other tools do not exist for $machine, so only Argus's own checks are installed" ;;
esac

free=$(df -Pk "$HOME" | awk 'NR==2 {print int($4 / 1048576)}')
if [ "$MINIMAL" = 0 ] && [ "$free" -lt 4 ] && [ ! -d "$home/app" ]; then
  note "Only $([ "$free" = 0 ] && echo "part of a" || echo "$free") GB of disk space is free; Argus with its tools needs about 4 GB"
  if yes_no "         Install only Argus itself? Its built-in checks work without the other tools." y; then MINIMAL=1; fi
else
  good "$free GB of disk space free"
fi
memory=$(awk '/^MemTotal/ {print int($2 / 1024)}' /proc/meminfo)
if [ "$memory" -lt 1800 ]; then
  note "$memory MB of memory. Small apps work; for larger ones give the virtual machine 4 GB"
else
  good "$(((memory + 512) / 1024)) GB of memory"
fi

usable() { "$1" -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; }
find_python() {
  local name
  for name in "$home/python/bin/python3" python3 python3.14 python3.13 python3.12 python3.11 python3.10; do
    if usable "$name"; then echo "$name"; return 0; fi
  done
  return 1
}
installed() { dpkg-query -W -f '${Status}' "$1" 2>/dev/null | grep -q 'ok installed'; }
missing=()
wanted() {  # package, what it is for
  if ! installed "$1"; then need "$1: $2"; missing+=("$1"); fi
}

if python=$(find_python); then
  good "Python $("$python" -c 'import platform; print(platform.python_version())')"
elif command -v python3 >/dev/null; then
  if python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    wanted python3-venv "keeps Argus's Python packages apart from the system's"
  else
    need "a newer Python: this system has $(python3 -c 'import platform; print(platform.python_version())'). Argus gets its own; the system's stays as it is"
  fi
else
  need "Python: Argus gets its own"
fi
wanted ca-certificates "secure downloads"
command -v curl >/dev/null || wanted curl "downloads"
if [ "$MINIMAL" = 0 ]; then
  if java=$(command -v java) && major=$(LC_ALL=C "$java" -version 2>&1 | sed -n 's/.*version "\(1\.\)\{0,1\}\([0-9]*\).*/\2/p' | head -1) && [ "${major:-0}" -ge 11 ]; then
    good "Java $major"
  else
    [ -z "${java:-}" ] || need "a newer Java: this system has ${major:-an unknown version}, and 11 is the oldest that works"
    wanted default-jre-headless "Java, which reads the code of Android apps"
  fi
  wanted apksigner "checks the signature of Android apps"
  wanted zipalign "prepares changed Android apps"
  wanted adb "talks to Android phones"
  wanted libpangoft2-1.0-0 "used by APKHunt"
  if wants dynamic || wants advanced; then
    # A newer Node.js, fetched where the system's is too old, needs libatomic.
    wanted nodejs "runs RMS, bagbak and Retire.js"; wanted npm "installs them"; wanted libatomic1 "used by Node.js"
  fi
  # Docker's own packages (docker-ce) conflict with docker.io, so leave an existing Docker alone.
  if wants docker && ! command -v docker >/dev/null; then wanted docker.io "runs MobSF"; fi
fi

# -- 2. system packages ---------------------------------------------------------------------------------

become_root() {
  [ "$(id -u)" != 0 ] || return 0
  if ! command -v sudo >/dev/null; then
    stop "System packages are missing, and sudo is not installed." "Become root, then run the script again:" "su -" "cd $here && bash install.sh"
  fi
  sudo=(sudo)
  [ "$DRY_RUN" = 1 ] || sudo -n true 2>/dev/null || {
    echo "  Your password is needed for this. Nothing is shown while you type it."
    sudo -v || stop "Your user may not use sudo, or the password was wrong." \
      "Run the script again to retry. If your user has no sudo rights (common on Debian):" "su -" "cd $here && bash install.sh"
  }
}
packages() { "${sudo[@]+"${sudo[@]}"}" env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a LC_ALL=C apt-get -y -o DPkg::Lock::Timeout=300 -o Acquire::Retries=3 -o Dpkg::Options::=--force-confold "$@"; }
refresh() {  # apt calls it a success when no server answered
  packages update && ! last_output | grep -q '^W: Failed to fetch'
}
available() { LC_ALL=C apt-cache policy "$1" 2>/dev/null | grep -q 'Candidate: [^(]'; }

# When a release gets old, Debian removes its security packages but leaves them in the lists. The main archive still has a
# version of everything. The lists for this go into a folder of their own, so the system's settings do not change.
without_security() {
  local work=$home/apt-main
  local only=(-o "Dir::Etc::sourcelist=$work/sources.list" -o "Dir::Etc::sourceparts=$work/parts" -o "Dir::State::Lists=$work/lists")
  if [ ! -d "$work" ]; then
    mkdir -p "$work/lists/partial" "$work/parts"
    grep -hsE '^deb ' /etc/apt/sources.list /etc/apt/sources.list.d/*.list | grep -v security > "$work/sources.list"
    [ -s "$work/sources.list" ] && packages "${only[@]}" update || return 1
  fi
  packages "${only[@]}" install --no-install-recommends "$@"
}
gone() { [ "$ID" = debian ] && tail -n 40 "$log" | grep -q ' 404 '; }
one_package() {
  [ -d "$home/apt-main" ] || packages install --no-install-recommends "$1" || gone || return 1
  installed "$1" || without_security "$1"
}

absent=()
step "2 of 5  System packages"
if [ ${#missing[@]} = 0 ]; then
  good "Everything is there"
elif ! yes_no "  Install these with apt? ${missing[*]}" y; then
  note "Going on without them. Phases that need them are skipped"
  absent=("${missing[@]}")
else
  become_root
  if [ "$DRY_RUN" = 0 ]; then
    # Left behind when a virtual machine was switched off in the middle of an update.
    [ -z "$(dpkg --audit 2>/dev/null)" ] || logged "Finishing an interrupted installation" "${sudo[@]+"${sudo[@]}"}" env DEBIAN_FRONTEND=noninteractive dpkg --configure -a
    # Debian installed from a disc keeps asking for that disc.
    if grep -qs '^deb cdrom:' /etc/apt/sources.list; then
      logged "Turning off the installation disc as a package source" "${sudo[@]+"${sudo[@]}"}" sed -i.before-argus 's/^deb cdrom:/# &/' /etc/apt/sources.list
    fi
  fi
  # One dead source must not stop everything; what counts is whether the packages can be had.
  if ! logged "Reading the package lists" refresh; then
    known=0
    for package in "${missing[@]}"; do available "$package" && known=1; done
    [ $known = 1 ] || attempt must "Reading the package lists" refresh
  fi
  if [ "$ID" = ubuntu ] && [ "$MINIMAL" = 0 ] && [ "$DRY_RUN" = 0 ] && ! available apksigner && command -v add-apt-repository >/dev/null; then
    logged "Turning on Ubuntu's universe packages" "${sudo[@]+"${sudo[@]}"}" add-apt-repository -y universe && logged "Reading the package lists" refresh
  fi
  if ! logged "Installing ${#missing[@]} packages" packages install --no-install-recommends "${missing[@]}" \
    && ! { gone && note "$PRETTY_NAME is no longer supported by Debian; a newer release is safer" \
      && logged "Installing them from the main archive instead" without_security "${missing[@]}"; }; then
    repaired=0
    if repair && logged "Installing ${#missing[@]} packages again" packages install --no-install-recommends "${missing[@]}"; then
      repaired=1
      good "Installed: ${missing[*]}"
    fi
    [ "$DRY_RUN" = 1 ] || [ $repaired = 1 ] || note "Not everything could be installed together. Trying one package at a time"
    [ $repaired = 1 ] || for package in "${missing[@]}"; do
      attempt may "$package" one_package "$package" || absent+=("$package")
    done
  elif [ "$DRY_RUN" = 0 ]; then
    good "Installed: ${missing[*]}"
  fi
  "${sudo[@]+"${sudo[@]}"}" rm -rf "$home/apt-main"
fi

# -- 3. Argus ------------------------------------------------------------------------------------------

PYTHON_BUILD=20261215 PYTHON_VERSION=3.12.16
fetch_python() {  # a Python that runs on any Linux since 2014, from the project that uv and others use
  local sum file=cpython-$PYTHON_VERSION+$PYTHON_BUILD-$machine-unknown-linux-gnu-install_only_stripped.tar.gz work=$home/python.new
  case $machine in
    x86_64) sum=482ab7e324d42b0701f9ae88a8a86e9591b84a9a89d69e91d760796474609aad ;;
    aarch64) sum=377068f63325422b75679c9c1b3f9a73d5630ea545b289cfe4bc6b969dfd1c20 ;;
    *) echo "There is no ready-made Python for $machine"; return 1 ;;
  esac
  rm -rf "$work" && mkdir -p "$work" || return 1
  curl -fL --retry 3 -sS -o "$work/python.tar.gz" "https://github.com/astral-sh/python-build-standalone/releases/download/$PYTHON_BUILD/${file/+/%2B}" || return 1
  echo "$sum  $work/python.tar.gz" | sha256sum -c - || return 1
  tar -xzf "$work/python.tar.gz" -C "$work" || return 1
  rm -rf "$home/python" && mv "$work/python" "$home/python" && rm -rf "$work"
}
# From a copy, so that nothing is left in this folder and it may be read-only.
install_argus() {
  local copy code extra=
  [ $WEB = 0 ] || extra='[web]'
  copy=$(mktemp -d) || return 1
  cp -r "$here/src" "$here/pyproject.toml" "$here/README.md" "$here/LICENSE" "$copy/" \
    && "$home/app/bin/python" -m pip install -q --disable-pip-version-check --upgrade "$copy$extra"
  code=$?
  rm -rf "$copy"
  return $code
}
new_environment() { rm -rf "$home/app" && "$python" -m venv "$home/app"; }

step "3 of 5  Argus"
if ! python=$(find_python); then
  if [ "$DRY_RUN" = 0 ] && ! command -v curl >/dev/null; then stop "curl is needed to download Python." "Solve the problem with the system packages above, then run:  bash install.sh"; fi
  attempt must "Python $PYTHON_VERSION, for Argus only" fetch_python
  python=$home/python/bin/python3
fi
# An environment made by an older Python stops working after a system upgrade.
if ! usable "$home/app/bin/python" || ! "$home/app/bin/python" -m pip --version >/dev/null 2>&1; then
  if ! logged "A place for Argus's Python packages" new_environment; then
    attempt must "Python $PYTHON_VERSION, for Argus only" fetch_python
    python=$home/python/bin/python3
    attempt must "A place for Argus's Python packages" new_environment
  fi
fi
attempt must "Argus and its Python packages" install_argus

# -- 4. commands ---------------------------------------------------------------------------------------

commands=(argus argus-cli argus-mobile)
[ $WEB = 0 ] || commands+=(argus-web)
MARK="# Started by Argus, the mobile app scanner"
launcher() {  # the person's own copy first, then the one this script installed
  cat <<LAUNCHER
#!/bin/sh
$MARK
own="\${ARGUS_HOME:-\$HOME/.local/share/argus}/app/bin/$1"
[ -x "\$own" ] || own="$home/app/bin/$1"
if [ ! -x "\$own" ]; then
  echo "Argus is not installed for the user \$(id -un). Go to the argus folder and run: bash install.sh" >&2
  exit 127
fi
exec "\$own" "\$@"
LAUNCHER
}
place() {  # folder, prefix command...
  local folder=$1 name code=0 part
  shift
  part=$(mktemp -d) || return 1
  for name in "${commands[@]}"; do
    if [ -e "$folder/$name" ] && [ ! -L "$folder/$name" ] && ! grep -q "$MARK" "$folder/$name" 2>/dev/null; then
      echo "$folder/$name belongs to another program and was left alone"
      continue
    fi
    launcher "$name" > "$part/$name"
    "$@" install -m 755 -T --remove-destination "$part/$name" "$folder/$name" 2>/dev/null || { "$@" rm -f "$folder/$name"; "$@" install -m 755 -T "$part/$name" "$folder/$name"; } || code=1
  done
  rm -rf "$part"
  return $code
}
on_path() { case ":$PATH:" in *":$1:"*) return 0 ;; *) return 1 ;; esac; }

step "4 of 5  Commands"
everywhere=0
if [ "$DRY_RUN" = 1 ]; then
  run place /usr/local/bin
elif [ "$(id -u)" = 0 ]; then
  mkdir -p /usr/local/bin && logged "Commands in /usr/local/bin" place /usr/local/bin env && everywhere=1
elif command -v sudo >/dev/null && { sudo -n true 2>/dev/null || { [ "$ASK" = 1 ] && echo "  Your password is needed to add the commands to /usr/local/bin." && sudo -v; }; }; then
  sudo mkdir -p /usr/local/bin && logged "Commands in /usr/local/bin" place /usr/local/bin sudo && everywhere=1
fi
if [ "$DRY_RUN" = 0 ]; then
  # Older versions put links here; they must not point to something else.
  mkdir -p "$HOME/.local/bin" && place "$HOME/.local/bin" env >> "$log" 2>&1
  if [ $everywhere = 1 ] && on_path /usr/local/bin; then
    good "${commands[*]}: these work in every terminal, right away"
  elif on_path "$HOME/.local/bin"; then
    good "${commands[*]}"
  else
    # shellcheck disable=SC2016  # written into the file as it is
    line='export PATH="$HOME/.local/bin:$PATH"  # Argus'
    for file in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
      if [ "$file" = "$HOME/.profile" ] || [ -e "$file" ]; then grep -qsF "$line" "$file" || printf '\n%s\n' "$line" >> "$file"; fi
    done
    note "Close this terminal and open a new one, so that it finds: ${commands[*]}"
  fi
  others=$(type -aP argus 2>/dev/null | grep -vxF -e /usr/local/bin/argus -e "$HOME/.local/bin/argus" | sort -u | while read -r file; do
    [ "$(readlink -f "$file")" = "$(readlink -f /usr/local/bin/argus)" ] || echo "$file"; done | head -1)
  if [ -n "$others" ]; then
    note "Another program with the name argus is installed: $others. It is a network monitor"
    note "To be sure to get this one, type argus-cli. In terminals that are open already, type  hash -r  once"
  fi
fi

# -- 5. tools ------------------------------------------------------------------------------------------

failed=0
if [ "$MINIMAL" = 0 ]; then
  step "5 of 5  The tools (a few minutes)"
  # Ubuntu 18.04 ships apksigner as a bare Java archive that does not start by itself.
  signer=$(command -v apksigner || true)
  if [ "$DRY_RUN" = 0 ] && [ -n "$signer" ] && [ "$(head -c 2 "$signer")" = PK ]; then
    mkdir -p "$home/bin" && printf '#!/bin/sh\nexec java -jar "%s" "$@"\n' "$signer" > "$home/bin/apksigner" && chmod 755 "$home/bin/apksigner"
  fi
  while ! run "$home/app/bin/argus" install "${GROUPS_WANTED[@]}"; do
    failed=1
    [ "$ASK" = 1 ] || break
    echo
    echo "  Argus works without the tools named above, but their phases are skipped."
    yes_no "  Try the missing ones again?" y || break
    failed=0
  done
else
  step "5 of 5  The tools: left out"
fi

if [ "$DRY_RUN" = 1 ]; then
  step "Dry run finished; nothing was changed"
  exit 0
fi

# -- does it work? -------------------------------------------------------------------------------------

step "Testing"
version=$("$home/app/bin/argus" --version 2>> "$log") || stop "Argus was installed but does not start." "The reason is at the end of $log" "Please open an issue with it: https://github.com/onlineanas/argus/issues"
good "$version starts"
if [ $WEB = 1 ]; then
  if "$home/app/bin/argus-web" --version >> "$log" 2>&1; then good "The web version starts"; else note "The web version does not start; see $log"; fi
fi
check=$(mktemp -d)
if "$home/app/bin/argus" scan "$here/README.md" --type file --authorized --non-interactive --fail-on none --output "$check/run" >> "$log" 2>&1; then
  good "A test scan finished"
else
  note "The test scan failed; see $log"
fi
rm -rf "$check"
[ ${#absent[@]} = 0 ] || note "Not installed: ${absent[*]}. Try again later by running this script again"
[ $failed = 0 ] || note "Some tools are missing. Try again later with: argus-cli install"

prefix=
if [ $everywhere = 0 ] && ! on_path "$HOME/.local/bin"; then prefix="$HOME/.local/bin/"; fi
cat <<DONE

${green}${bold}Argus is ready.${plain}

  In the terminal      ${bold}${prefix}argus-cli${plain}                 then type: help
  In the browser       ${bold}${prefix}argus-web start${plain}           shows the address and how to sign in
  After a restart      ${bold}${prefix}argus-web start${plain}           or once: ${prefix}argus-web enable, and it starts by itself
  Something wrong?     ${bold}${prefix}argus-cli doctor${plain}
DONE
if wants docker && [ "$MINIMAL" = 0 ]; then echo "  MobSF                ${bold}${prefix}argus-cli mobsf start${plain}"; fi
echo
echo "  Beginner's guide: docs/GETTING_STARTED.md"
if [ $WEB = 1 ] && [ "$ASK" = 1 ]; then
  echo
  if yes_no "Start the web version now?" y; then
    "$home/app/bin/argus-web" start
    if [ -d /run/systemd/system ]; then
      echo
      if yes_no "Start it by itself whenever this computer starts?" n; then "$home/app/bin/argus-web" enable; fi
    fi
  fi
fi
exit 0
