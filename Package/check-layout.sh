#!/bin/bash
# Checks the install layout the package promises, from the sources alone:
# one executable, inside Managed Encryption Escrow.app; nothing installed,
# copied or linked under /Library/Crypt; PATH from /etc/paths.d/crypt. Then
# runs the install scripts against a throwaway root with every privileged
# command replaced by a stub, to prove an upgrade removes the old checkin and
# leaves the authorization plugin and everything else in /Library/Crypt alone.
#
# Usage: Package/check-layout.sh
# Changes nothing outside a temporary folder and needs no privileges.
set -euo pipefail

cd "$(dirname "$0")/.."
APP="/Applications/Utilities/Managed Encryption Escrow.app"
APP_BIN="$APP/Contents/MacOS"
EXECUTABLE="$APP_BIN/managedencryptionescrow"
fail() { echo "FAIL: $*" >&2; exit 1; }

zsh -n Package/preinstall
zsh -n Package/postinstall
bash -n Package/build-unsigned-pkg.sh

[[ "$(cat Package/paths.d/crypt)" == "$APP_BIN" ]] || fail "Package/paths.d/crypt must hold the one line $APP_BIN"
[[ "$(wc -l < Package/paths.d/crypt | tr -d ' ')" == 1 ]] || fail "Package/paths.d/crypt must be a single line"

for label in com.grahamgilbert.crypt com.grahamgilbert.crypt.helper; do
    plutil -lint "Package/$label.plist" >/dev/null
    [[ "$(/usr/libexec/PlistBuddy -c 'Print :Label' "Package/$label.plist")" == "$label" ]] || fail "$label has the wrong label"
    [[ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "Package/$label.plist")" == "$EXECUTABLE" ]] ||
        fail "$label must run $EXECUTABLE"
done
[[ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:1' Package/com.grahamgilbert.crypt.plist)" == "--cli" ]] ||
    fail "the escrow LaunchDaemon must pass --cli"
[[ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:1' Package/com.grahamgilbert.crypt.helper.plist)" == "--helper" ]] ||
    fail "the helper LaunchDaemon must pass --helper"

# The build path a release uses. The root Makefile is the upstream luggage
# build, which no release of this fork runs, and is left as upstream has it.
BUILD_FILES=(Package/build-unsigned-pkg.sh ManagedEncryptionEscrow/Makefile)
if grep -nE '(ROOT|WORK_D\})/Library/Crypt|Library/Crypt/checkin' "${BUILD_FILES[@]}" Package/*.plist; then
    fail "the package must not install or run anything under /Library/Crypt"
fi
if grep -nE '(^|[^[:alnum:]_])ln[[:space:]]+-|symlink' "${BUILD_FILES[@]}" Package/preinstall Package/postinstall; then
    fail "the package must not create links"
fi

# --- Dry run of the install scripts -----------------------------------------
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STUBS="$WORK/stubs"
mkdir -p "$STUBS"

# Each stub records its call. launchctl keeps the loaded jobs as files, and
# prints the program and arguments from the plist it was given, as launchd
# would, with the throwaway root in front of the program.
cat > "$STUBS/launchctl" <<'STUB'
#!/bin/bash
echo "launchctl $*" >> "$CALLS"
jobs="$STATE/jobs"; mkdir -p "$jobs"
case "$1" in
    bootout) rm -f "$jobs/${2#system/}" ;;
    enable) ;;
    bootstrap)
        label="$(/usr/libexec/PlistBuddy -c 'Print :Label' "$3")"
        {
            echo "system/$label = {"
            echo "	program = $STUB_ROOT$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$3")"
            echo "	arguments = {"
            echo "		$STUB_ROOT$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$3")"
            i=1
            while arg="$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:$i" "$3" 2>/dev/null)"; do
                echo "		$arg"; i=$((i + 1))
            done
            echo "	}"
            echo "}"
        } > "$jobs/$label"
        ;;
    print) cat "$jobs/${2#system/}" 2>/dev/null || exit 113 ;;
esac
STUB
for tool in chown pkgutil lsregister sleep; do
    printf '#!/bin/bash\necho "%s $*" >> "$CALLS"\n[[ "%s" == pkgutil ]] && exit 1\nexit 0\n' "$tool" "$tool" > "$STUBS/$tool"
done
cat > "$STUBS/codesign" <<'STUB'
#!/bin/bash
echo "codesign $*" >> "$CALLS"
exit "${STUB_CODESIGN_STATUS:-0}"
STUB
cat > "$STUBS/sw_vers" <<'STUB'
#!/bin/bash
echo "${STUB_OS_VERSION:-15.5}"
STUB
chmod 755 "$STUBS"/*

# The scripts name every tool and install location by absolute path. Point the
# privileged tools at the stubs and the locations at the throwaway root; the
# rest of each script runs as written.
stage_script() {
    sed -e "s#/bin/launchctl#$STUBS/launchctl#g" \
        -e "s#/usr/sbin/chown#$STUBS/chown#g" \
        -e "s#/usr/sbin/pkgutil#$STUBS/pkgutil#g" \
        -e "s#/usr/bin/codesign#$STUBS/codesign#g" \
        -e "s#/usr/bin/sw_vers#$STUBS/sw_vers#g" \
        -e "s#/bin/sleep#$STUBS/sleep#g" \
        -e "s#/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister#$STUBS/lsregister#g" \
        -e "s#^TARGET=.*#TARGET=\"\"#" \
        -e "s#\"/Library/#\"$1/Library/#g" \
        -e "s#\\\${TARGET}\\\${APP_INSTALL_PATH}#$1\\\${APP_INSTALL_PATH}#g" \
        -e "s#\\\${TARGET}/#$1/#g" \
        -e "s# /Library/Crypt/# $1/Library/Crypt/#g" \
        -e "s#/private/var/root/#$1/private/var/root/#g" \
        -e "s#=/usr/local/crypt#=$1/usr/local/crypt#g" \
        "Package/$2" > "$WORK/$2"
    chmod 755 "$WORK/$2"
}

# A root as an earlier build left it: the old checkin, other content beside
# it, the authorization plugin, and the payload this package lays down.
new_root() {
    local root="$1"
    mkdir -p "$root/Library/Crypt" "$root/Library/LaunchDaemons" "$root/private/etc/paths.d" \
        "$root/Library/Security/SecurityAgentPlugins/Crypt.bundle/Contents/MacOS" "$root$APP_BIN"
    printf 'old binary\n' > "$root/Library/Crypt/checkin"
    chmod 755 "$root/Library/Crypt/checkin"
    printf 'state\n' > "$root/Library/Crypt/keep-me.plist"
    printf 'plugin\n' > "$root/Library/Security/SecurityAgentPlugins/Crypt.bundle/Contents/MacOS/Crypt"
    # Stands in for the app's executable: records its arguments and answers
    # the keychain probe. It never touches the authorization database.
    cat > "$root$EXECUTABLE" <<'STUB'
#!/bin/bash
echo "managedencryptionescrow $*" >> "$CALLS"
if [[ "$1" == keychain-access ]]; then echo "${STUB_KEYCHAIN:-readable}"; fi
exit 0
STUB
    chmod 755 "$root$EXECUTABLE"
    cp Package/com.grahamgilbert.crypt.plist Package/com.grahamgilbert.crypt.helper.plist "$root/Library/LaunchDaemons/"
    cp Package/paths.d/crypt "$root/private/etc/paths.d/crypt"
}

snapshot() { (cd "$1" && find . -path './Library/Security' -prune -o -type f -print | sort); }

run_case() {
    local name="$1" expect="$2"; shift 2
    local root="$WORK/$name/root"
    export CALLS="$WORK/$name/calls" STATE="$WORK/$name/state" STUB_ROOT="$root"
    mkdir -p "$root" "$STATE"; : > "$CALLS"
    new_root "$root"
    stage_script "$root" preinstall
    stage_script "$root" postinstall
    local plugin_before status=0
    plugin_before="$(cd "$root/Library/Security" && find . -type f -exec shasum {} + | sort)"
    env "$@" "$WORK/preinstall" pkg "$root" "" / > "$WORK/$name/out" 2>&1 &&
        env "$@" "$WORK/postinstall" pkg "$root" "" / >> "$WORK/$name/out" 2>&1 || status=$?
    [[ "$(cd "$root/Library/Security" && find . -type f -exec shasum {} + | sort)" == "$plugin_before" ]] ||
        fail "$name: the authorization plugin bundle changed"
    [[ "$(cat "$root/Library/Crypt/keep-me.plist")" == state ]] || fail "$name: other content of /Library/Crypt was touched"
    [[ -z "$(find "$root" -type l)" ]] || fail "$name: a link was created"
    if [[ "$expect" == ok ]]; then
        [[ $status == 0 ]] || { cat "$WORK/$name/out" >&2; fail "$name: the scripts failed with status $status"; }
    else
        [[ $status != 0 ]] || { cat "$WORK/$name/out" >&2; fail "$name: the scripts should have refused"; }
    fi
    ROOT="$root"
}

# 1. An upgrade over an earlier build.
run_case upgrade ok
[[ ! -e "$ROOT/Library/Crypt/checkin" ]] || fail "upgrade: /Library/Crypt/checkin was not removed"
[[ -d "$ROOT/Library/Crypt" ]] || fail "upgrade: the /Library/Crypt folder was removed"
[[ "$(cat "$ROOT/private/etc/paths.d/crypt")" == "$APP_BIN" ]] || fail "upgrade: /etc/paths.d/crypt is wrong"
grep -qx "managedencryptionescrow auth-mechs install" "$CALLS" || fail "upgrade: the app did not run auth-mechs install"
if grep -v '^codesign ' "$CALLS" | grep -q checkin; then fail "upgrade: something ran or named checkin"; fi
for label in com.grahamgilbert.crypt com.grahamgilbert.crypt.helper; do
    grep -q "program = $ROOT$EXECUTABLE" "$STATE/jobs/$label" || fail "upgrade: $label is not loaded with the app's executable"
done
echo "ok: upgrade removes checkin, keeps other /Library/Crypt content and the plugin, writes paths.d, loads both daemons from the app"

# 2. A second run finds nothing to remove and still succeeds.
"$WORK/postinstall" pkg "$ROOT" "" / > "$WORK/upgrade/out2" 2>&1 ||
    { cat "$WORK/upgrade/out2" >&2; fail "rerun: postinstall failed without a checkin to remove"; }
echo "ok: postinstall is repeatable"

# 3. A paths.d file that was removed is written again.
run_case repair ok
rm "$ROOT/private/etc/paths.d/crypt"
"$WORK/postinstall" pkg "$ROOT" "" / > /dev/null 2>&1
[[ "$(cat "$ROOT/private/etc/paths.d/crypt")" == "$APP_BIN" ]] || fail "repair: /etc/paths.d/crypt was not rewritten"
echo "ok: a missing paths.d entry is rewritten"

# 4. An app that is not signed as the escrow engine requires: refuse, and
#    leave the old checkin and the loaded schedule alone.
run_case unsigned refuse STUB_CODESIGN_STATUS=1
[[ -e "$ROOT/Library/Crypt/checkin" ]] || fail "unsigned: checkin was removed although the app cannot take over"
[[ ! -e "$STATE/jobs/com.grahamgilbert.crypt" ]] || fail "unsigned: the schedule was changed"
echo "ok: an app with the wrong signature is refused before the schedule or checkin is touched"

# 5. An app that cannot read the System Keychain item: the same refusal.
run_case keychain refuse STUB_KEYCHAIN=unavailable
[[ -e "$ROOT/Library/Crypt/checkin" ]] || fail "keychain: checkin was removed although the app cannot read the key"
[[ ! -e "$STATE/jobs/com.grahamgilbert.crypt" ]] || fail "keychain: the schedule was changed"
echo "ok: an app that cannot read the recovery key item is refused the same way"

# 6. macOS 13 cannot run the app: postinstall stops before it runs anything.
run_case macos13 refuse STUB_OS_VERSION=13.7
[[ -e "$ROOT/Library/Crypt/checkin" ]] || fail "macos13: checkin was removed"
[[ ! -s "$CALLS" ]] || fail "macos13: something ran after the refusal: $(cat "$CALLS")"
grep -q '<os-version min="14.0.0" />' Package/Distribution-Template || fail "the distribution must refuse macOS 13"
echo "ok: macOS 13 is refused by the distribution, and by postinstall before it runs anything"

echo "Install layout checks passed"
