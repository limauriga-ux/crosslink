#!/bin/sh
set -eu

VERSION="0.3.0-beta.15-overview-layout"
DMG_NAME="CrossLink-v${VERSION}-darwin-arm64.dmg"
DMG_SHA256="b2dbf40465ce809e3a297c45275187a3835f01821b6711c54dcd1cc2cae09435"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname "$0")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"
LOCAL_DMG="$REPO_ROOT/dist/$DMG_NAME"

APP_PATH="/Applications/CrossLink.app"
DATA_DIR="$HOME/.crosslink"
STATE_ROOT="$HOME/.crosslink-switch-independent"
SERVICE_LABEL="io.github.limauriga.crosslink.daemon"
SERVICE_PLIST="/Library/LaunchDaemons/${SERVICE_LABEL}.plist"
PRIVILEGED_HELPER="/Library/PrivilegedHelperTools/${SERVICE_LABEL}"
DAEMON_PROCESS_PATTERN='(^|/)(crosslink-daemon|io\.github\.limauriga\.crosslink\.daemon)( |$)'

YES=0
BACKUP_ARG=""
TMP_DIR=""
MOUNT_POINT=""
APP_STAGE=""
BACKUP_DIR=""

log() { printf '\n==> %s\n' "$*" >&2; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die() {
  printf 'error: %s\n' "$*" >&2
  if [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ]; then
    printf 'backup retained at: %s\n' "$BACKUP_DIR" >&2
    printf 'rollback with: %s rollback --backup %s\n' "$0" "$BACKUP_DIR" >&2
  fi
  exit 1
}

cleanup() {
  if [ -n "$MOUNT_POINT" ] && [ -d "$MOUNT_POINT" ]; then
    hdiutil detach "$MOUNT_POINT" >/dev/null 2>&1 || true
  fi
  if [ -n "$APP_STAGE" ]; then
    sudo rm -rf "$APP_STAGE" >/dev/null 2>&1 || true
  fi
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

usage() {
  cat <<EOF
Usage:
  $0 install [--yes]
  $0 rollback [--backup PATH] [--yes]
  $0 status

install replaces /Applications/CrossLink.app with the pinned local build:
  $LOCAL_DMG
  SHA-256 $DMG_SHA256

It stops the running GUI and root helper, backs up the app and ~/.crosslink,
then launches the new app. The new GUI installs its own helper. OpenVPN
authentication does not survive the helper restart.

rollback restores the backup created by this script. It does not use backups
created by scripts/switch_local_release.sh.
EOF
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

confirm() {
  if [ "$YES" -eq 1 ]; then
    return 0
  fi
  if [ ! -t 0 ]; then
    die "interactive confirmation unavailable; rerun with --yes"
  fi
  printf '%s [y/N] ' "$1" >&2
  read -r answer || exit 1
  case "$answer" in
    y|Y|yes|YES) ;;
    *) printf 'cancelled\n' >&2; exit 0 ;;
  esac
}

app_version() {
  plist="$1/Contents/Info.plist"
  if [ ! -f "$plist" ]; then
    printf 'not installed\n'
    return
  fi
  /usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist" 2>/dev/null || printf 'unknown\n'
}

validate_local_paths() {
  home_real="$(cd "$HOME" && pwd -P)"
  if [ -L "$STATE_ROOT" ]; then
    die "backup state root must not be a symlink: $STATE_ROOT"
  fi
  mkdir -p "$STATE_ROOT"
  state_real="$(cd "$STATE_ROOT" && pwd -P)"
  [ "$state_real" = "$home_real/.crosslink-switch-independent" ] || die "backup state root escaped HOME: $state_real"
  if [ -L "$DATA_DIR" ]; then
    die "CrossLink data root must not be a symlink: $DATA_DIR"
  fi
  if [ -L "$APP_PATH" ]; then
    die "CrossLink app path must not be a symlink: $APP_PATH"
  fi
  if [ -L "$LOCAL_DMG" ]; then
    die "local DMG must not be a symlink: $LOCAL_DMG"
  fi
}

wait_for_process_exit() {
  count=0
  while pgrep -x "$1" >/dev/null 2>&1; do
    count=$((count + 1))
    [ "$count" -lt 50 ] || return 1
    sleep 0.1
  done
}

wait_for_daemon_exit() {
  count=0
  while pgrep -f "$DAEMON_PROCESS_PATTERN" >/dev/null 2>&1; do
    count=$((count + 1))
    [ "$count" -lt 150 ] || return 1
    sleep 0.1
  done
}

quit_app() {
  if ! pgrep -x crosslink-gui >/dev/null 2>&1; then
    return 0
  fi
  log "Quitting CrossLink GUI"
  osascript -e 'tell application id "io.github.limauriga.crosslink" to quit' >/dev/null 2>&1 || true
  wait_for_process_exit crosslink-gui || die "CrossLink GUI is still running; quit it manually and rerun"
}

stop_service() {
  log "Stopping CrossLink launch daemon"
  sudo launchctl bootout "system/${SERVICE_LABEL}" >/dev/null 2>&1 || true
  if ! wait_for_daemon_exit; then
    die "a CrossLink daemon process is still running; refusing to signal an unverified PID"
  fi
  sudo rm -f "$SERVICE_PLIST" "$PRIVILEGED_HELPER"
  sudo rm -f "$DATA_DIR/daemon.sock" "$DATA_DIR/crosslink.pid" 2>/dev/null || true
}

verify_app_bundle() {
  app="$1"
  [ -d "$app" ] || die "CrossLink.app missing from mounted DMG"
  version="$(app_version "$app")"
  [ "$version" = "$VERSION" ] || die "app version is $version, expected $VERSION"
  codesign --verify --deep --strict "$app" >/dev/null 2>&1 || die "app signature verification failed"
  file "$app/Contents/MacOS/crosslink-gui" | grep -q 'arm64' || die "app is not an arm64 executable"
  [ -f "$app/Contents/Resources/NOTICE" ] || die "packaged NOTICE is missing"
  grep -q '^go-pkcs12$' "$app/Contents/Resources/NOTICE" || die "packaged go-pkcs12 notice is missing"
}

create_backup() {
  timestamp="$(date +%Y%m%d-%H%M%S)"
  chmod 700 "$STATE_ROOT"
  BACKUP_DIR="$STATE_ROOT/$timestamp"
  mkdir -m 700 "$BACKUP_DIR"
  if [ -d "$DATA_DIR" ]; then
    log "Backing up $DATA_DIR"
    sudo ditto "$DATA_DIR" "$BACKUP_DIR/data"
  fi
  if [ -d "$APP_PATH" ]; then
    log "Backing up $APP_PATH"
    sudo ditto "$APP_PATH" "$BACKUP_DIR/CrossLink.app"
  fi
  cat > "$BACKUP_DIR/manifest" <<EOF
created_at=$timestamp
previous_app_version=$(app_version "$APP_PATH")
release_version=$VERSION
EOF
  sudo chown -R "$(id -u):$(id -g)" "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  printf '%s\n' "$BACKUP_DIR" > "$STATE_ROOT/latest"
  chmod 600 "$STATE_ROOT/latest"
  log "Backup complete: $BACKUP_DIR"
}

replace_app() {
  APP_STAGE="/Applications/.CrossLink.app.new.$$"
  sudo rm -rf "$APP_STAGE"
  sudo ditto "$1" "$APP_STAGE"
  verify_app_bundle "$APP_STAGE"
  sudo rm -rf "$APP_PATH"
  sudo mv "$APP_STAGE" "$APP_PATH"
  APP_STAGE=""
}

install_build() {
  for command in awk shasum hdiutil ditto codesign file grep pgrep osascript open sudo; do
    need_cmd "$command"
  done
  [ "$(uname -s)" = "Darwin" ] || die "this script supports macOS only"
  [ "$(uname -m)" = "arm64" ] || die "this build supports Apple Silicon arm64 only"
  validate_local_paths
  [ -f "$LOCAL_DMG" ] || die "local DMG not found: $LOCAL_DMG"

  actual="$(shasum -a 256 "$LOCAL_DMG" | awk '{print $1}')"
  [ "$actual" = "$DMG_SHA256" ] || die "DMG SHA-256 mismatch: got $actual"

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/crosslink-independent.XXXXXX")"
  MOUNT_POINT="$TMP_DIR/mount"
  mkdir "$MOUNT_POINT"
  log "Mounting and validating $LOCAL_DMG"
  hdiutil attach -readonly -nobrowse -mountpoint "$MOUNT_POINT" "$LOCAL_DMG" >/dev/null
  verify_app_bundle "$MOUNT_POINT/CrossLink.app"

  printf '\nInstalled version: %s\nNew version:       %s\n' "$(app_version "$APP_PATH")" "$VERSION" >&2
  confirm "Stop CrossLink, back up its app/data, and install this build?"
  sudo -v
  quit_app
  stop_service
  create_backup
  replace_app "$MOUNT_POINT/CrossLink.app"

  log "Launching CrossLink v$VERSION"
  open "$APP_PATH"
  cat >&2 <<EOF

Installed CrossLink v$VERSION.
Backup: $BACKUP_DIR

The GUI should request administrator permission to install the new helper.
After it starts, the Overview page has independent switches for the public
proxy, CorpLink, and OpenVPN. OpenVPN must be authenticated again.

Roll back with:
  $0 rollback --backup "$BACKUP_DIR"
EOF
}

resolve_backup() {
  candidate="$BACKUP_ARG"
  if [ -z "$candidate" ]; then
    [ -f "$STATE_ROOT/latest" ] || die "no latest backup record at $STATE_ROOT/latest"
    candidate="$(sed -n '1p' "$STATE_ROOT/latest")"
  fi
  [ -d "$candidate" ] || die "backup directory not found: $candidate"
  state_real="$(cd "$STATE_ROOT" && pwd -P)"
  candidate_real="$(cd "$candidate" && pwd -P)"
  case "$candidate_real" in
    "$state_real"/*) ;;
    *) die "backup must be below $state_real" ;;
  esac
  [ -f "$candidate_real/manifest" ] || die "backup manifest missing: $candidate_real"
  BACKUP_DIR="$candidate_real"
}

restore_previous_app() {
  backup_app="$BACKUP_DIR/CrossLink.app"
  if [ ! -d "$backup_app" ]; then
    warn "backup contains no previous app; removing the current app"
    sudo rm -rf "$APP_PATH"
    return
  fi
  APP_STAGE="/Applications/.CrossLink.app.rollback.$$"
  sudo rm -rf "$APP_STAGE"
  sudo ditto "$backup_app" "$APP_STAGE"
  codesign --verify --deep --strict "$APP_STAGE" >/dev/null 2>&1 || die "backup app signature verification failed"
  sudo rm -rf "$APP_PATH"
  sudo mv "$APP_STAGE" "$APP_PATH"
  APP_STAGE=""
}

rollback_build() {
  for command in ditto codesign pgrep osascript open sudo sed; do
    need_cmd "$command"
  done
  [ "$(uname -s)" = "Darwin" ] || die "this script supports macOS only"
  validate_local_paths
  resolve_backup
  previous="not installed"
  if [ -d "$BACKUP_DIR/CrossLink.app" ]; then
    previous="$(app_version "$BACKUP_DIR/CrossLink.app")"
  fi
  printf '\nCurrent version:  %s\nRestore version:  %s\nBackup:           %s\n' \
    "$(app_version "$APP_PATH")" "$previous" "$BACKUP_DIR" >&2
  confirm "Stop CrossLink and restore this backup?"
  sudo -v
  quit_app
  stop_service
  timestamp="$(date +%Y%m%d-%H%M%S)"
  if [ -d "$DATA_DIR" ]; then
    preserved="$BACKUP_DIR/replaced-data-$timestamp"
    log "Preserving current data at $preserved"
    mv "$DATA_DIR" "$preserved"
  fi
  if [ -d "$BACKUP_DIR/data" ]; then
    log "Restoring previous data"
    ditto "$BACKUP_DIR/data" "$DATA_DIR"
    chmod 700 "$DATA_DIR"
  fi
  restore_previous_app
  if [ -d "$APP_PATH" ]; then
    log "Launching restored CrossLink $(app_version "$APP_PATH")"
    open "$APP_PATH"
    printf '\nThe restored GUI will reinstall its matching system service.\n' >&2
  else
    printf '\nRollback complete; no previous app was present in the backup.\n' >&2
  fi
}

show_status() {
  printf 'Installed app version: %s\n' "$(app_version "$APP_PATH")"
  printf 'Pinned build:          %s\n' "$VERSION"
  printf 'Pinned DMG:            %s\n' "$LOCAL_DMG"
  if [ -f "$SERVICE_PLIST" ]; then
    printf 'Launch daemon plist:   %s\n' "$SERVICE_PLIST"
  else
    printf 'Launch daemon plist:   not installed\n'
  fi
  if [ -e "$PRIVILEGED_HELPER" ]; then
    stat -f 'Privileged helper:      %Su:%Sg %Sp %N' "$PRIVILEGED_HELPER"
  else
    printf 'Privileged helper:      not installed\n'
  fi
  if [ -f "$STATE_ROOT/latest" ]; then
    printf 'Latest backup:          %s\n' "$(sed -n '1p' "$STATE_ROOT/latest")"
  else
    printf 'Latest backup:          none\n'
  fi
}

COMMAND="${1:-}"
[ "$#" -gt 0 ] && shift || true
while [ "$#" -gt 0 ]; do
  case "$1" in
    --yes) YES=1 ;;
    --backup)
      shift
      [ "$#" -gt 0 ] || die "--backup requires a path"
      BACKUP_ARG="$1"
      ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
if [ -n "$BACKUP_ARG" ] && [ "$COMMAND" != "rollback" ]; then
  die "--backup is valid only with rollback"
fi

case "$COMMAND" in
  install) install_build ;;
  rollback) rollback_build ;;
  status) show_status ;;
  -h|--help|help|"") usage ;;
  *) usage >&2; exit 2 ;;
esac
