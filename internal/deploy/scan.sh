# frpdeck pre-deploy probe: READ-ONLY detection of an existing frps on this host.
# Runs on the target through "bash -lc <script>" (root when available). Only reads state:
# nothing is written, started, stopped or installed. Detected binaries are never executed;
# they are recognised by an embedded path string unique to frps builds, so renamed binaries
# are caught too.
# Emits one record per line: KIND<US>field<US>...   (US = 0x1f, tabs/newlines are sanitized)
export LC_ALL=C
U=$'\037'
T=$'\t'
clean() { printf '%s' "$1" | tr '\037\036\011\012\015' '     '; }
emit() { local o=$1 f; shift; for f in "$@"; do f=$(clean "$f"); o="$o$U$f"; done; printf '%s\n' "$o"; }
lc() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }
# Build signature: a source path compiled into every frps binary (and not into frpc). It is
# assembled from two halves so that this script, embedded in frpdeck, does not match itself.
SIG='cmd/frp''s/'
sig_bin() { grep -a -q -m1 -F "$SIG" "$1" 2>/dev/null; }
has() { command -v "$1" >/dev/null 2>&1; }

REQ="__PORTS__"
DASH=__DASH__
INSTALL="__INSTALL__"
UNIT="__UNIT__"
UNIT_EXTRA=(__UNIT_EXTRA__)
FIND_TIMEOUT=__FIND_TIMEOUT__

emit BEGIN frps-scan 1
emit meta user "$(id -un 2>/dev/null)" uid "$(id -u 2>/dev/null)"

# ---------- 1. processes (by name; by binary content signature for port owners) ----------
checked=" "
frps_pids=" "
IS_FRPS=0
declare -A PROC_UNIT PROC_USER PROC_EXEC
ctr_of() {
  local r
  r=$(printf '%s' "$1" | grep -o -E -i '(docker|containerd|kubepods|libpod|podman|lxc|incus|nspawn|buildkit)[-/][0-9a-f]{12,64}' | head -n1 | tr 'A-Z/' 'a-z-')
  [ -n "$r" ] || r=$(printf '%s' "$1" | grep -o -E 'pod[0-9a-f-]{36}' | head -n1 | sed 's/^/k8s:/')
  printf '%s' "${r/-/:}"
}
# The container this whole system runs in (where PID 1 is): on such a machine every process
# cgroup carries its id. It is the machine itself, not a container of this machine to stop.
SELF_CTR=$(ctr_of "$(tr '\032\012' '  ' < /proc/1/cgroup 2>/dev/null)")
# Container and systemd unit of a process, from its cgroup lines, separated by US.
proc_refs() {
  local ctr un
  ctr=$(ctr_of "$1"); un=$(unit_of "$1")
  [ -n "$SELF_CTR" ] && [ "$ctr" = "$SELF_CTR" ] && ctr=""
  printf '%s%s%s' "$ctr" "$U" "$un"
}
unit_of() {
  local line p last scope
  for line in $1; do
    p=${line#*:}; p=${p#*:}
    # A unit is a .service under systemd's slices, whatever encloses them: the slices of a
    # system container's own systemd sit below the container's cgroup.
    case "$p" in */user.slice/*) scope=user;; */system.slice/*) scope=system;; *) continue;; esac
    last=${p##*/}
    case "$last" in *.service) printf '%s:%s' "$scope" "$last"; return;; esac
  done
}
check_pid() {
  IS_FRPS=0
  local pid=$1 via=$2 d comm argv0 exe cmd sig low named=0 cg uid
  case "$checked" in *" $pid "*) case "$frps_pids" in *" $pid "*) IS_FRPS=1;; esac; return 0;; esac
  [ "$pid" -gt 0 ] 2>/dev/null || return 0
  d=/proc/$pid
  [ -r "$d/cmdline" ] || return 0
  comm=""; read -r comm < "$d/comm" 2>/dev/null
  argv0=""; IFS= read -r -d '' argv0 < "$d/cmdline" 2>/dev/null
  low="${comm##*/} ${argv0##*/}"; low=${low,,}
  case "$low" in *frps*) named=1;; esac
  [ "$named" = 1 ] || [ -n "$via" ] || return 0
  checked="$checked$pid "
  exe=$(readlink "$d/exe" 2>/dev/null)
  cmd=$(tr '\000' ' ' < "$d/cmdline" 2>/dev/null | cut -c1-240)
  low="${exe##*/}"; low=${low,,}
  case "$low" in *frps*) named=1;; esac
  case "$via" in hint:*) case "$(lc "$exe $cmd")" in *frp*) ;; *) return 0;; esac;; esac
  sig=unknown
  if sig_bin "$d/exe"; then sig=frps
  elif [ -r "$d/exe" ]; then sig=no
  fi
  [ "$named" = 1 ] || [ "$sig" = frps ] || return 0
  if [ "$sig" = frps ]; then IS_FRPS=1; frps_pids="$frps_pids$pid "; fi
  cg=$(tr '\032\012' '  ' < "$d/cgroup" 2>/dev/null)
  uid=$(awk '/^Uid:/{print $2; exit}' "$d/status" 2>/dev/null)
  refs=$(proc_refs "$cg"); ctr=${refs%%"$U"*}; un=${refs#*"$U"}
  emit proc "$pid" "$(id -nu "$uid" 2>/dev/null)" "$uid" "${exe:-?}" "$cmd" "$sig" "$ctr" "$un" "${via:-name}"
  # A local server process ties its unit to frps even when nothing else does (section 3).
  # Inside a container of this host the unit belongs to a systemd frpdeck cannot reach.
  if [ -n "$un" ] && [ -z "$ctr" ]; then PROC_UNIT[$pid]=$un; PROC_USER[$pid]=$(id -nu "$uid" 2>/dev/null); PROC_EXEC[$pid]=$cmd; fi
}
for d in /proc/[0-9]*; do check_pid "${d#/proc/}" ""; done
# Then every running executable that is the size of an frps build, whatever it is called and
# wherever it was started from: a renamed frps on an unusual port is visible no other way.
# Larger executables are never frps (a build is about 25 MB at most) and would cost GBs to read;
# each distinct executable (same inode and size) is read once, not once per process.
# (Not a pipeline: check_pid keeps state in this shell.)
declare -A EXE_DONE
BIGEXE=$(ls -liL /proc/[0-9]*/exe 2>/dev/null | awk '$6 ~ /^[0-9]+$/ && $6 >= 3000000 && $6 <= 80000000 && $NF ~ /^\/proc\/[0-9]+\/exe$/ { print $1 ":" $6 "\t" $NF }')
while IFS=$T read -r key exe; do
  [ -n "$exe" ] || continue
  [ -n "${EXE_DONE[$key]:-}" ] || EXE_DONE[$key]=$(sig_bin "$exe" && echo frps || echo no)
  [ "${EXE_DONE[$key]}" = frps ] || continue
  pid=${exe#/proc/}; check_pid "${pid%/exe}" "content"
done <<< "$BIGEXE"

# ---------- 2. listening TCP sockets (ss / netstat / /proc fallback) ----------
ls_ss() {
  ( ss -H -lntp 2>/dev/null || ss -lntp 2>/dev/null | tail -n +2 ) | awk '
    { n = split($4, a, ":"); port = a[n]; out = ""
      if (match($0, /users:.*/)) { s = substr($0, RSTART + 7)
        while (match(s, /\("[^"]*",pid=[0-9]+/)) { t = substr(s, RSTART, RLENGTH); split(t, b, "\""); sub(/.*pid=/, "", t)
          out = out port "\t" t "\t" b[2] "\t" $4 "\n"; s = substr(s, RSTART + RLENGTH) } }
      if (out == "") out = port "\t\t\t" $4 "\n"
      printf "%s", out }'
}
ls_netstat() {
  netstat -lntp 2>/dev/null | awk '$1 ~ /^tcp/ { n = split($4, a, ":"); p = $NF
    if (p ~ /^[0-9]+\//) { split(p, b, "/"); printf "%s\t%s\t%s\t%s\n", a[n], b[1], b[2], $4 } else printf "%s\t\t\t%s\n", a[n], $4 }'
}
hexport() { awk -v want="$1" '$4 == "0A" { h = substr($2, index($2, ":") + 1); v = 0
    for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789ABCDEF", substr(h, i, 1)) - 1
    if (want == "") printf "%d\t\t\t%s\n", v, $2; else if (v == want) print $10 }'; }
ls_proc() {
  local all p ino fd pid
  all=$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null)
  printf '%s\n' "$all" | hexport "" | sort -u
  for p in $REQ; do
    for ino in $(printf '%s\n' "$all" | hexport "$p"); do
      for fd in /proc/[0-9]*/fd/*; do
        [ "$(readlink "$fd" 2>/dev/null)" = "socket:[$ino]" ] || continue
        pid=${fd#/proc/}; pid=${pid%%/*}
        printf '%s\t%s\t\t\n' "$p" "$pid"
        break 2
      done
    done
  done
}
LINES=()
out=""; src=""
if has ss; then out=$(ls_ss); [ -n "$out" ] && src=ss; fi
if [ -z "$out" ] && has netstat; then out=$(ls_netstat); [ -n "$out" ] && src=netstat; fi
case "$src" in
  ss) emit check ss ok;;
  netstat) emit check netstat ok;;
  *) emit check listeners ok "ss/netstat unavailable, used /proc/net/tcp"; out=$(ls_proc);;
esac
while IFS= read -r line; do LINES+=("$line"); done <<< "$out"
n=0
for line in "${LINES[@]}"; do
  port=${line%%$T*}
  case " $REQ 7000 7500 " in *" $port "*) ;; *) continue;; esac
  rest=${line#*$T}; pid=${rest%%$T*}
  if [ -n "$pid" ]; then
    case " $REQ " in *" $port "*) [ "$n" -lt 8 ] || continue; n=$((n+1)); check_pid "$pid" "port:$port";;
      *) [ "$n" -lt 24 ] || continue; n=$((n+1)); check_pid "$pid" "hint:$port";; esac
  fi
done
for line in "${LINES[@]}"; do
  port=${line%%$T*}
  pid=${line#*$T}; pid=${pid%%$T*}
  rest=${line#*$T}; rest=${rest#*$T}; name=${rest%%$T*}; addr=${rest#*$T}
  case " $REQ 7000 7500 " in *" $port "*) ;; *) case "$frps_pids" in *" $pid "*) ;; *) continue;; esac;; esac
  emit listen "$port" "${pid:-0}" "$name" "$addr"
done

# ---------- helpers for ExecStart / config ----------
cfg_of() {
  local w out="" cand="" want=0 txt
  txt=$(printf '%s' "$1" | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p')
  [ -n "$txt" ] || txt=$(printf '%s' "$1" | sed 's/^[^=/]*=//')
  set -- $(printf '%s' "$txt" | sed -e 's/[{}"]//g')
  for w in "$@"; do
    if [ "$want" = 1 ]; then out=$w; want=0; continue; fi
    case "$w" in -c|--config) want=1;; *.toml|*.ini|*.yaml|*.yml|*.json|*.conf) cand=$w;; esac
  done
  [ -n "$out" ] || out=$cand
  printf '%s' "$out"
}
cfg_ports() {
  [ -n "$1" ] && [ -f "$1" ] || return 0
  grep -E -i '^[[:space:]]*(bind_port|bindPort|dashboard_port|port|webServer\.port|vhost_http_port|vhostHTTPPort|vhost_https_port|vhostHTTPSPort)[[:space:]]*=' "$1" 2>/dev/null \
    | tr -d ' \t' | cut -c1-60 | head -n 8 | tr '\n' ','
}
unit_cfg() { local c; c=$(cfg_of "$1"); printf '%s|%s' "$c" "$(cfg_ports "$c")"; }

# ---------- 3. systemd units: system + user, by name/description and by ExecStart content ----------
declare -A UF
shopt -s nullglob
if has systemctl; then
  emit check systemd ok
  SU=" $(systemctl list-units --all --type=service --plain --no-legend --no-pager 2>/dev/null | awk 'tolower($0) ~ /frp/ {print $1}') "
  SU="$SU $(systemctl list-unit-files --type=service --plain --no-legend --no-pager 2>/dev/null | awk 'tolower($1) ~ /frp/ {print $1}') "
  for f0 in $(grep -RIl -i -F 'frps' /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system /usr/lib/systemd/system /lib/systemd/system "${UNIT_EXTRA[@]}" 2>/dev/null | head -n 200); do
    for f in "$f0" "$(readlink -f "$f0")"; do
      case "$f" in
        *.service) u=${f##*/}; [ -n "${UF[$u]}" ] || UF[$u]=$f;;
        *.service.d/*.conf) u=${f%/*}; u=${u%.d}; u=${u##*/}; [ -n "${UF[$u]}" ] || UF[$u]=$f;;
        *) continue;;
      esac
      SU="$SU$u "
    done
  done
  # Units that run a server process although neither their name nor their file says frp (a
  # renamed binary under a service of another name): only the process cgroup ties them together.
  for pid in "${!PROC_UNIT[@]}"; do
    case "${PROC_UNIT[$pid]}" in system:*) ;; *) continue;; esac
    u=${PROC_UNIT[$pid]#system:}
    case "$SU" in *" $u "*) ;; *) SU="$SU$u ";; esac
  done
  for u in $(printf '%s\n' $SU | sort -u); do
    [ -n "$u" ] || continue
    info=$(systemctl show "$u" -p LoadState -p ActiveState -p UnitFileState -p FragmentPath -p Description -p ExecStart -p MainPID --no-pager 2>/dev/null)
    v() { printf '%s\n' "$info" | sed -n "s/^$1=//p" | head -n1; }
    ld=$(v LoadState); act=$(v ActiveState); fs=$(v UnitFileState); fr=$(v FragmentPath); ex=$(v ExecStart); de=$(v Description); mp=$(v MainPID)
    case "$ld" in loaded) ;; *)
      # Not loaded (written but never daemon-reloaded, or systemd has no answer): read the unit file.
      uf=${UF[$u]}
      if [ -f "$uf" ]; then
        fr=${fr:-$uf}
        [ -n "$ex" ] || ex="ExecStart=$(grep -m1 -F 'ExecStart=' "$uf" | cut -c11-400)"
        # systemd describes a unit it has not loaded by its name: the file says what it is.
        de=$(grep -m1 -F 'Description=' "$uf" | cut -c13-200)
        [ -n "$ld" ] || { ld=unknown; act=unknown; fs=unknown; }
      fi;;
    esac
    # MainPID says whether the unit is this server itself or a parent that merely hosts it.
    emit unit system "$u" "$ld" "$act" "$fs" "$fr" "$ex" "$de" - "$(unit_cfg "$ex")" "${mp:-0}"
  done
  # The service name this deploy is about to register, whatever it runs: an unrelated
  # service of that name would be replaced by the new unit. An frps of that name is
  # already among the units above.
  ns=${UNIT%.service}.service
  if [ -n "$UNIT" ] && ! printf '%s' "$SU" | grep -q -F " $ns "; then
    info=$(systemctl show "$ns" -p LoadState -p ActiveState -p UnitFileState -p FragmentPath -p Description -p ExecStart --no-pager 2>/dev/null)
    v() { printf '%s\n' "$info" | sed -n "s/^$1=//p" | head -n1; }
    ld=$(v LoadState); act=$(v ActiveState); fs=$(v UnitFileState); fr=$(v FragmentPath); ex=$(v ExecStart); de=$(v Description)
    if [ -z "$ld" ] || [ "$ld" = not-found ]; then
      # systemd has no answer (no bus, or drop-ins only): look for the unit file itself.
      ld=""; act=""; fs=""; ex=""; de=""
      for f in /etc/systemd/system/$ns /run/systemd/system/$ns /usr/local/lib/systemd/system/$ns /usr/lib/systemd/system/$ns /lib/systemd/system/$ns; do
        [ -e "$f" ] || continue
        ld=unknown; fr=$(readlink -f "$f"); break
      done
      if [ -n "$ld" ] && [ -f "$fr" ]; then
        ex="ExecStart=$(grep -m1 -F 'ExecStart=' "$fr" | cut -c11-400)"; de=$(grep -m1 -F 'Description=' "$fr" | cut -c13-200)
      fi
      if [ -d "/etc/systemd/system/$ns.d" ]; then ld=${ld:-unknown}; fr=${fr:-/etc/systemd/system/$ns.d}; fi
    fi
    [ -n "$ld" ] && emit namesake system "$ns" "$ld" "$act" "$fs" "$fr" "$ex" "$de"
  fi
  # user units: unit files under every home + system-wide user dirs (runtime state only for the probing user)
  HOMES=" $(getent passwd 2>/dev/null | cut -d: -f6 | sort -u) "
  UDIRS="/etc/systemd/user /usr/lib/systemd/user /usr/local/lib/systemd/user"
  for h in $HOMES; do [ -d "$h/.config/systemd/user" ] && UDIRS="$UDIRS $h/.config/systemd/user"; done
  for f in $(grep -RIl -i -F 'frps' $UDIRS 2>/dev/null | head -n 100); do
    f=$(readlink -f "$f")
    case "$f" in
      *.service) base=$f;;
      *.service.d/*.conf) base=${f%/*}; base=${base%.*};;
      *) continue;;
    esac
    u=${base##*/}; owner=-
    for h in $HOMES; do case "$base" in "$h"/*) owner=$(stat -c %U "$h" 2>/dev/null);; esac; done
    en=unknown
    for w in "$(dirname "$base")"/*.target.wants; do [ -e "$w/$u" ] && en=enabled; done
    ex=$(grep -h -m1 -F 'ExecStart=' "$base" "$f" 2>/dev/null | head -n1 | cut -c11-400)
    de=$(grep -h -m1 -F 'Description=' "$base" "$f" 2>/dev/null | head -n1 | cut -c13-200)
    emit unit user "$u" - - "$en" "$base" "$ex" "$de" "$owner" "$(unit_cfg "$ex")"
  done
  if [ -n "${XDG_RUNTIME_DIR:-}" ] && systemctl --user list-units --no-legend --no-pager >/dev/null 2>&1; then
    UU_DONE=" "
    UU=" $(systemctl --user list-units --all --type=service --plain --no-legend --no-pager 2>/dev/null | awk 'tolower($0) ~ /frp/ {print $1}') "
    UU="$UU $(systemctl --user list-unit-files --type=service --plain --no-legend --no-pager 2>/dev/null | awk 'tolower($1) ~ /frp/ {print $1}') "
    for u in $(printf '%s\n' $UU | sort -u); do
      [ -n "$u" ] || continue
      UU_DONE="$UU_DONE$u "
      info=$(systemctl --user show "$u" -p LoadState -p ActiveState -p UnitFileState -p FragmentPath -p Description -p ExecStart --no-pager 2>/dev/null)
      v() { printf '%s\n' "$info" | sed -n "s/^$1=//p" | head -n1; }
      ld=$(v LoadState); act=$(v ActiveState); fs=$(v UnitFileState); fr=$(v FragmentPath); ex=$(v ExecStart); de=$(v Description)
      emit unit user "$u" "$ld" "$act" "$fs" "$fr" "$ex" "$de" "$(id -un 2>/dev/null)" "$(unit_cfg "$ex")"
    done
  else UU_DONE=" "; fi
  # User units that run a server process and say nothing of frp otherwise: asked through the
  # owner's own session, because a user manager answers only for its own user.
  PU_DONE=" "
  for pid in "${!PROC_UNIT[@]}"; do
    case "${PROC_UNIT[$pid]}" in user:*) ;; *) continue;; esac
    u=${PROC_UNIT[$pid]#user:}; o=${PROC_USER[$pid]:-}
    case "$o" in ""|-|*[!A-Za-z0-9_-]*) continue;; esac
    case "$PU_DONE" in *" $o|$u "*) continue;; esac
    [ "$o" = "$(id -un 2>/dev/null)" ] && case "$UU_DONE" in *" $u "*) continue;; esac
    PU_DONE="$PU_DONE$o|$u "
    uid=$(id -u "$o" 2>/dev/null) || continue
    [ -S "/run/user/$uid/bus" ] || continue
    me=$(id -u)
    if [ "$me" = "$uid" ]; then
      info=$(env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user show "$u" -p LoadState -p ActiveState -p UnitFileState -p FragmentPath -p Description -p ExecStart -p MainPID --no-pager 2>/dev/null)
    elif [ "$me" = 0 ] && has runuser; then
      info=$(runuser -u "$o" -- env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" systemctl --user show "$u" -p LoadState -p ActiveState -p UnitFileState -p FragmentPath -p Description -p ExecStart -p MainPID --no-pager 2>/dev/null)
    else continue; fi
    [ -n "$info" ] || continue
    v() { printf '%s\n' "$info" | sed -n "s/^$1=//p" | head -n1; }
    ld=$(v LoadState); act=$(v ActiveState); fs=$(v UnitFileState); fr=$(v FragmentPath); ex=$(v ExecStart); de=$(v Description); mp=$(v MainPID)
    [ -n "$ex" ] || ex="ExecStart=${PROC_EXEC[$pid]:-}"
    emit unit user "$u" "$ld" "$act" "$fs" "$fr" "$ex" "$de" "$o" "$(unit_cfg "$ex")" "${mp:-0}"
  done
else
  emit check systemd skip "systemctl not found"
fi

# ---------- 4. containers (docker / podman / nerdctl) ----------
for rt in docker podman nerdctl; do
  if ! has $rt; then emit check $rt skip "not installed"; continue; fi
  ids=$($rt ps -aq 2>/dev/null) || { emit check $rt fail "$($rt ps -q 2>&1 | tr '\n' ' ' | cut -c1-200)"; continue; }
  emit check $rt ok
  [ -n "$ids" ] || continue
  $rt inspect --format '{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.HostConfig.RestartPolicy.Name}}|{{json .NetworkSettings.Ports}}|{{.Path}} {{json .Args}}' $ids 2>/dev/null \
    | grep -i frp | while IFS='|' read -r id name image state restart ports cmd; do
        emit container "$rt" "$id" "${name#/}" "$image" "$state" "$restart" "$ports" "$cmd"
      done
done

# ---------- 5. packages ----------
if has dpkg-query; then emit check dpkg ok
  dpkg-query -W -f='${Package}\t${Version}\n' 2>/dev/null | awk 'tolower($1) ~ /^frp/' | while IFS=$T read -r n v; do emit package dpkg "$n" "$v"; done; fi
if has rpm; then emit check rpm ok
  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null | awk 'tolower($1) ~ /^frp/' | while IFS=$T read -r n v; do emit package rpm "$n" "$v"; done; fi
if has pacman; then emit check pacman ok
  pacman -Q 2>/dev/null | awk 'tolower($1) ~ /^frp/' | while read -r n v; do emit package pacman "$n" "$v"; done; fi
if has apk; then emit check apk ok
  apk info 2>/dev/null | awk 'tolower($1) ~ /^frp/' | while read -r n; do emit package apk "$n" ""; done; fi
if has snap; then emit check snap ok
  snap list 2>/dev/null | awk 'NR > 1 && tolower($1) ~ /^frp/' | while read -r n v rest; do emit package snap "$n" "$v"; done; fi
if has qlist; then emit check portage ok
  qlist -I 2>/dev/null | awk 'tolower($1) ~ /\/frp[cs]?(-|$)/' | while read -r n; do emit package portage "$n" ""; done; fi

# ---------- 6. files: binaries / configs in standard paths + a time-bounded filesystem walk ----------
declare -A SEEN
bins=0
ver_of() { printf '%s' "$1" | grep -o -E -i 'frp[_-]?v?[0-9]+\.[0-9]+\.[0-9]+' | head -n1 | grep -o -E '[0-9]+\.[0-9]+\.[0-9]+'; }
add_file() {
  local f=$1 force=${2:-} b kb t="" sig="" st ports="" pkg="" vext=""
  [ -e "$f" ] || return 0
  [ -z "${SEEN[$f]}" ] || return 0
  SEEN[$f]=1
  b=${f##*/}; kb=$(lc "$b")
  if [ -d "$f" ]; then
    case "$kb" in frps*) emit dir "$f";; esac
    for f in "$f"/* "$f"/*/* "$f"/*/*/*; do add_file "$f"; done
    return 0
  fi
  [ -f "$f" ] || return 0
  case "$kb" in
    frps|frps.exe) t=bin;;
    frps.toml|frps.ini|frps.yaml|frps.yml|frps.json|frps.conf|frps.cfg|frps_full.ini|frps_min.ini|frps_full.toml|frps_min.toml) t=config;;
    frp*.service) t=unitfile;;
    frps.*) [ -x "$f" ] && t=bin;;
  esac
  [ -n "$t" ] || t=$force
  [ -n "$t" ] || return 0
  st=$(stat -c '%s %Y' "$f" 2>/dev/null)
  if [ "$t" = bin ]; then
    sig=no
    if sig_bin "$f"; then sig=frps
    elif [ "$kb" = frps ] || [ "$kb" = frps.exe ]; then sig=unknown
    else return 0
    fi
    vext=$(ver_of "$f")
    if [ "$bins" -lt 12 ]; then bins=$((bins+1))
      if has dpkg-query; then pkg=$(dpkg -S "$f" 2>/dev/null | cut -d: -f1 | head -n1); fi
      if [ -z "$pkg" ] && has rpm; then pkg=$(rpm -qf --qf '%{NAME}' "$f" 2>/dev/null | head -n1); fi
    fi
  elif [ "$t" = config ]; then
    ports=$(cfg_ports "$f"); vext=$(ver_of "$(dirname "$f")")
  fi
  emit file "$t" "$f" "$sig" "${st:-0 0}" "$ports" "${pkg:--}" "$vext"
}
for g in /usr/local/bin/frps* /usr/local/sbin/frps* /usr/bin/frps* /usr/sbin/frps* /bin/frps* /sbin/frps* /snap/bin/frps* \
         /usr/local/frp* /usr/local/frp*/* /opt/frp* /opt/frp*/* /opt/*/frps* /opt/*/*/frps* /opt/*/bin/frps* \
         /etc/frp* /etc/frp*/* /etc/default/frps* /etc/opt/frp* \
         /root/frp* /root/frp*/* /root/*/frps* \
         /home/*/frp* /home/*/frp*/* /home/*/frp*/*/* /home/*/*/frps* /home/*/.local/bin/frps* /home/*/bin/frps* /home/*/.config/frp* /home/*/.config/frp*/* \
         /srv/frp* /srv/*/frps* /srv/frp*/* /data/frp* /data/*/frps* /data/*/*/frps* /app/frps* /app/*/frps* /app/frp* \
         /usr/local/share/frp* /usr/local/share/frp*/* /usr/share/frp* /usr/share/frp*/* /var/lib/frp* /var/lib/frp*/* \
         /home/*/go/bin/frps* /home/linuxbrew/.linuxbrew/bin/frps* /home/*/.linuxbrew/bin/frps* /nix/var/nix/profiles/default/bin/frps* /home/*/.nix-profile/bin/frps* \
         "$INSTALL" "$INSTALL"/* "$(command -v frps 2>/dev/null)"; do
  add_file "$g"
done
# Directory caches, package-manager trees and the like hold no hand-installed frps.
PN="-name .cache -o -name node_modules -o -name .npm -o -name .cargo -o -name .m2 -o -name .gradle -o -name .venv -o -name site-packages -o -name .rustup -o -name .Trash -o -name .steam -o -name .mozilla -o -name .thunderbird -o -name containers -o -name containerd -o -name docker"
PR="\( -path /var/lib -o -path /var/cache -o -path /var/log -o -path /usr/lib -o -path /usr/share -o -path /usr/src -o -path /usr/include -o -path /usr/libexec -o -path /usr/lib64 -o -path /usr/local/go -o -path /usr/local/lib -o $PN \) -prune -o"
EXPR="\( -type f \( -name frps -o -name frps.toml -o -name frps.ini -o -name frps_full.ini -o -name frps.yaml -o -name frps.yml -o -name frps.json -o -name 'frp*.service' \) -o \
    -type d \( -name frps -o -name frp -o -name 'frp_*' -o -name 'frp-*' -o -name 'frps-*' \) \)"
NI=""; has nice && NI="nice -n 19"
# Class of a find exit status: 0 complete, 1 incomplete, 2 broken expression.
walk_status() {
  case "$1" in
    0) echo 0;;
    3) echo 2;;
    *) if [ "$1" = 124 ] || [ "$(id -u)" = 0 ]; then echo 1; else echo 0; fi;;
  esac
}
# Unprivileged walks always hit unreadable directories; that is not a failure.
emit_status() {
  case "$2" in
    0) emit check "$1" ok;;
    1) emit check "$1" partial "incomplete: ${FIND_TIMEOUT}s budget or unreadable paths";;
    *) emit check "$1" fail "find rejected the search expression";;
  esac
}
if [ "$FIND_TIMEOUT" -gt 0 ] 2>/dev/null && has find && has timeout; then
  # The expressions are passed as data and eval'd with their quoting intact: expanding
  # them unquoted in an argument list would let nullglob drop the glob patterns.
  WALK=$(cat <<'XWALK'
pr=$1; ex=$2; rc=0
walk() { eval "find \"$1\" -xdev $pr $ex -print" 2>/dev/null || rc=1; }
# Validate the expression without walking anywhere, so a broken one cannot pass as "nothing found".
eval "find / -maxdepth 0 $pr $ex -print" >/dev/null 2>&1 || exit 3
for r in /etc /opt /usr/local /srv /data /app /root /home /var /usr; do [ -d "$r" ] && walk "$r"; done
for r in / /*/; do
  case "$r" in /|//|/etc/|/opt/|/usr/|/srv/|/data/|/app/|/root/|/home/|/var/|/proc/|/sys/|/dev/|/run/|/tmp/|/boot/|/bin/|/sbin/|/lib/|/lib64/|/nix/|/mnt/|/media/|/lost+found/) continue;; esac
  walk "${r%/}"
done
exit $rc
XWALK
)
  ( timeout "$FIND_TIMEOUT" $NI bash -c "$WALK" _ "$PR" "$EXPR" | head -n 400; echo "FIND_STATUS $(walk_status "${PIPESTATUS[0]}")" ) \
    | while IFS= read -r p; do
        case "$p" in
          FIND_STATUS*) emit_status find "${p#FIND_STATUS }";;
          *) [ -n "$p" ] && add_file "$p";;
        esac
      done
else
  emit check find skip "find/timeout unavailable"
fi

# Renamed frps binaries (recognised by their content) in the usual manual-install locations.
SWEEP=""
for d in /usr/local/bin /usr/local/sbin /usr/local/lib /usr/local/share /opt /root/bin /root/sbin /srv /data /app /snap/bin \
         /home/*/bin /home/*/.local/bin /home/*/.local/sbin /home/*/go/bin; do [ -d "$d" ] && SWEEP="$SWEEP $d"; done
if [ -z "$SWEEP" ]; then emit check sweep skip "no candidate directories"
elif ! has timeout || ! has find; then emit check sweep skip "find/timeout unavailable"
else
  XSWEEP=$(cat <<'XSWEEP'
pr=$1; shift
eval "find / -maxdepth 0 \( $pr \) -prune -o -type f -size +3M -size -80M -perm -u+x -print" >/dev/null 2>&1 || exit 3
find "$@" -xdev -maxdepth 5 \( $pr \) -prune -o -type f -size +3M -size -80M -perm -u+x -print 2>/dev/null || { [ "$(id -u)" != 0 ]; }
XSWEEP
)
  ( timeout "$FIND_TIMEOUT" $NI bash -c "$XSWEEP" _ "$PN" $SWEEP | head -n 400; echo "SWEEP_STATUS $(walk_status "${PIPESTATUS[0]}")" ) \
    | while IFS= read -r f; do
        case "$f" in
          SWEEP_STATUS*) emit_status sweep "${f#SWEEP_STATUS }";;
          *) [ -n "$f" ] && sig_bin "$f" && add_file "$f" bin;;
        esac
      done
fi

# ---------- 7. other init / supervisors / autostart ----------
emit_boot() { emit boot "$2" "$1" "$([ -x "$1" ] && echo executable || echo -)" "$(grep -m1 -i -F 'frps' "$1" 2>/dev/null | cut -c1-160)"; }
if has rc-update; then emit check openrc ok
  rc-update show 2>/dev/null | awk 'tolower($1) ~ /frp/' | while read -r svc lvl; do emit boot openrc "$svc" "$lvl" ""; done
else emit check openrc skip "not installed"; fi
for f in /etc/init.d/frp* /etc/rc.d/init.d/frp* /etc/init.d/*/frp* /usr/local/etc/rc.d/frp*; do emit_boot "$f" sysv; done
for l in /etc/rc.d/rc[0-9S].d/*frp* /etc/rc.d/rc[0-9S].d/*frp* /etc/runlevels/*/*frp*; do [ -e "$l" ] || continue; emit boot rc "$l" "$(readlink -f "$l" 2>/dev/null)" ""; done
if has supervisorctl; then emit check supervisor ok
  supervisorctl status 2>/dev/null | grep -i frp | while read -r l; do emit boot supervisor "$l" "" ""; done
else emit check supervisor skip "not installed"; fi
for f in /etc/supervisor/supervisord.conf /etc/supervisord.conf /etc/supervisord.ini /etc/supervisor/conf.d/* /etc/supervisord.d/*; do
  [ -f "$f" ] || continue
  grep -q -i -F 'frps' "$f" 2>/dev/null && emit boot supervisor-conf "$f" - "$(grep -m1 -i -F 'frps' "$f" | cut -c1-160)"
done
for f in /etc/rc.local /etc/rc.d/rc.local /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [ -f "$f" ] || continue
  grep -q -i -F 'frps' "$f" 2>/dev/null || continue
  emit boot cron "$f" "$(grep -m1 -i -F 'frps' "$f" | grep -c -F '@reboot')" "$(grep -m1 -i -F 'frps' "$f" | cut -c1-160)"
done
# runit / s6: enabled services are symlinks in the current runlevel directory
for l in /etc/service/* /service/* /etc/runit/runsvdir/current/* /run/runit/service/* /etc/s6/service/*; do
  [ -e "$l" ] || continue
  case "$l" in *frp*) emit boot runit "$l" "$(readlink -f "$l" 2>/dev/null)" "";; esac
done

# ---------- 8. frps dashboard HTTP fingerprint on loopback ----------
fp() {
  local p=$1 code="" auth="" body="" hdr
  if has curl; then
    hdr=$(curl -s -m 3 -o /dev/null -D - "http://127.0.0.1:$p/api/serverinfo" 2>/dev/null | tr -d '\r')
    code=$(printf '%s\n' "$hdr" | awk 'NR == 1 {print $2}')
    auth=$(printf '%s\n' "$hdr" | awk 'tolower($1) == "www-authenticate:" {print substr($0, index($0, $2)); exit}')
    [ "$code" = 200 ] && body=$(curl -s -m 3 "http://127.0.0.1:$p/api/serverinfo" 2>/dev/null | tr -d '\n\r' | cut -c1-160)
  elif has timeout; then
    hdr=$(timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$p && printf 'GET /api/serverinfo HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n' >&3 && head -n 20 <&3" 2>/dev/null | tr -d '\r')
    code=$(printf '%s\n' "$hdr" | awk 'NR == 1 {print $2}')
    auth=$(printf '%s\n' "$hdr" | awk 'tolower($1) == "www-authenticate:" {print substr($0, index($0, $2)); exit}')
    body=$(printf '%s\n' "$hdr" | tail -n +5 | tr -d '\n' | cut -c1-160)
  else
    emit check http skip "curl unavailable"; return 0
  fi
  [ -n "$code" ] && emit http local "$p" "$code" "$auth" "$body"
}
emit check http ok
for p in $(printf '%s\n' $DASH 7500 | sort -un); do fp "$p"; done

# ---------- 9. frpdeck-hub presence (units, processes, config/state files, health) ----------
if has systemctl; then
  for u in $(systemctl list-units --all --type=service --plain --no-legend --no-pager 2>/dev/null | awk 'tolower($1) ~ /(frpdeck|hub)/ && tolower($0) ~ /frp/ {print $1}'; \
            systemctl list-unit-files --type=service --plain --no-legend --no-pager 2>/dev/null | awk 'tolower($1) ~ /(frpdeck|hub)/ && tolower($1) ~ /frp/ {print $1}'); do
    [ -n "$u" ] || continue
    case "$u" in *-hub.service|*frpdeck-hub*.service)
      st=$(systemctl show -p LoadState -p ActiveState -p FragmentPath -p ExecStart -p Description --value "$u" 2>/dev/null | tr '\n' '\t')
      IFS=$T read -r hl ha hf he hd <<< "$st"
      [ "$hl" = "not-found" ] && continue
      emit hubunit "$u" "${ha:-unknown}" "${hf:--}" "${he:--}" "${hd:--}"
    ;; esac
  done
fi
for uf in /etc/systemd/system/*-hub.service /etc/systemd/system/frpdeck-hub*.service; do
  [ -f "$uf" ] || continue
  grep -qi 'frpdeck' "$uf" 2>/dev/null || continue
  un=${uf##*/}
  exec_line=$(grep -m1 '^ExecStart=' "$uf" 2>/dev/null | cut -d= -f2-)
  desc_line=$(grep -m1 '^Description=' "$uf" 2>/dev/null | cut -d= -f2-)
  emit hubunit "$un" "unitfile" "$uf" "${exec_line:--}" "${desc_line:--}"
done
for d in /proc/[0-9]*; do
  pid=${d#/proc/}
  [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue
  [ -r "$d/cmdline" ] || continue
  argv0=""; argv1=""
  { IFS= read -r -d '' argv0; IFS= read -r -d '' argv1; } < "$d/cmdline" 2>/dev/null
  base0=${argv0##*/}
  case "$base0" in
    frpdeck|frpdeck-*)
      case "$argv1" in
        hub)
          cmd=$(tr '\000\n\r' '   ' < "$d/cmdline" 2>/dev/null | cut -c1-240)
          exe=$(readlink "$d/exe" 2>/dev/null)
          emit hubproc "$pid" "${exe:-?}" "$cmd"
        ;;
      esac
    ;;
  esac
done
for hf in "$INSTALL/hub/hub.json" "$INSTALL/hub/hub-state.json" "/opt/frpdeck-frps/hub/hub.json" "/opt/frpdeck-frps/hub/hub-state.json"; do
  [ -f "$hf" ] || continue
  laddr=$(grep -m1 '"listenAddr"' "$hf" 2>/dev/null | sed -n 's/.*"listenAddr"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
  emit hubfile "$hf" "${laddr:-}"
done
if has curl; then
  for p in $(printf '%s\n' $DASH 7500 | sort -un); do
    hb=$(curl -sk -m 2 "https://127.0.0.1:$p/hub/api/v1/health" 2>/dev/null || curl -s -m 2 "http://127.0.0.1:$p/hub/api/v1/health" 2>/dev/null)
    case "$hb" in *frpdeck-hub*) emit hubhttp "$p" "$(printf '%s' "$hb" | cut -c1-160)";; esac
  done
fi

emit END
