#!/bin/bash
# Builds an unsigned, unnotarised Crypt-<version>.pkg, the package a release
# publishes: the authorisation plugin, the
# Managed Encryption Escrow app, whose one executable is the window, the
# scheduled escrow run and the privileged helper, both LaunchDaemons, the log
# rotation rule, the PATH entry and the install scripts. Whoever deploys it
# signs every binary inside, innermost first, and then the package itself.
#
# Usage: Package/build-unsigned-pkg.sh <version> <build-number> [output-dir]
#   version       the package version, e.g. 2026.10.06.1800
#   build-number  Crypt.bundle's CFBundleVersion, digits only and above any
#                 build already installed, e.g. 202610061800
set -euo pipefail

VERSION="${1:?usage: build-unsigned-pkg.sh <version> <build-number> [output-dir]}"
BUILD_NUMBER="${2:?usage: build-unsigned-pkg.sh <version> <build-number> [output-dir]}"
OUT_DIR="${3:-build/pkg}"

if ! [[ "$BUILD_NUMBER" =~ ^[0-9]+$ ]]; then
    echo "build number must be digits only: $BUILD_NUMBER" >&2
    exit 1
fi

cd "$(dirname "$0")/.."
REPO_ROOT="$(pwd)"
WORK="$REPO_ROOT/build/unsigned-pkg"
ROOT="$WORK/root"
SCRIPTS="$WORK/scripts"
IDENTIFIER="com.grahamgilbert.Crypt"
PLUGIN_NAME="Crypt.bundle"

rm -rf "$WORK"
mkdir -p "$ROOT" "$SCRIPTS" "$OUT_DIR"

echo "Building the authorisation plugin"
# The project's build phase stamps CFBundleVersion into the source Info.plist,
# which the copy step has already read, so the stamp only lands on the next
# build. Leave the script sandbox off so that phase can still run, and stamp
# the built bundle directly below.
xcodebuild -project Crypt.xcodeproj -configuration Release -scheme Crypt \
    -derivedDataPath "$WORK/xcode" -arch arm64 ONLY_ACTIVE_ARCH=NO \
    CODE_SIGN_IDENTITY=- CODE_SIGN_STYLE=Manual DEVELOPMENT_TEAM= \
    ENABLE_USER_SCRIPT_SANDBOXING=NO CRYPT_BUILD_NUMBER="$BUILD_NUMBER" \
    build >"$WORK/xcodebuild.log" 2>&1 || { tail -40 "$WORK/xcodebuild.log" >&2; exit 1; }
git checkout -- Crypt/Info.plist 2>/dev/null || true

PLUGIN_SRC="$WORK/xcode/Build/Products/Release/$PLUGIN_NAME"
PLUGIN_EXECUTABLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$PLUGIN_SRC/Contents/Info.plist")"
[[ "$(lipo -archs "$PLUGIN_SRC/Contents/MacOS/$PLUGIN_EXECUTABLE")" == arm64 ]] || {
    echo "The authorization plugin must be arm64-only" >&2
    exit 1
}
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $BUILD_NUMBER" "$PLUGIN_SRC/Contents/Info.plist"
codesign --force --sign - "$PLUGIN_SRC"

echo "Building Managed Encryption Escrow"
# The app's executable carries the escrow engine, so stamp the version it
# reports before the app is built.
SHORT_VERSION=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" Crypt/Info.plist)
/usr/bin/sed -i '' "s/^let cryptVersion = .*/let cryptVersion = \"${SHORT_VERSION}\"/" Sources/checkin/Version.swift
ESCROW_APP_PATH="Applications/Utilities/Managed Encryption Escrow.app"
make -C ManagedEncryptionEscrow app VERSION="$VERSION" || {
    git checkout -- Sources/checkin/Version.swift 2>/dev/null || true
    exit 1
}
git checkout -- Sources/checkin/Version.swift 2>/dev/null || true
ESCROW_APP="ManagedEncryptionEscrow/build/pkg-root/$ESCROW_APP_PATH"
# Every build names the upstream release it is based on.
UPSTREAM_TAG="$(/usr/bin/plutil -extract tag raw -o - .agents/upstream.json)"
[[ "$(/usr/libexec/PlistBuddy -c 'Print :UpstreamVersion' "$ESCROW_APP/Contents/Info.plist")" == "$UPSTREAM_TAG" ]] || {
    echo "The app's Info.plist does not carry UpstreamVersion $UPSTREAM_TAG" >&2
    exit 1
}
bin="$ESCROW_APP/Contents/MacOS/managedencryptionescrow"
archs="$(lipo -archs "$bin")"
[[ "$archs" == arm64 ]] || { echo "$bin is not arm64-only: $archs" >&2; exit 1; }

echo "Staging the payload"
install -d -m 755 "$ROOT/Library/Security/SecurityAgentPlugins" "$ROOT/Library/LaunchDaemons" \
    "$ROOT/private/etc/newsyslog.d" "$ROOT/private/etc/paths.d" "$ROOT/Applications/Utilities"
ditto "$PLUGIN_SRC" "$ROOT/Library/Security/SecurityAgentPlugins/$PLUGIN_NAME"
install -m 644 Package/com.grahamgilbert.crypt.plist "$ROOT/Library/LaunchDaemons/com.grahamgilbert.crypt.plist"
ditto "$ESCROW_APP" "$ROOT/$ESCROW_APP_PATH"
install -m 644 Package/com.grahamgilbert.crypt.helper.plist "$ROOT/Library/LaunchDaemons/com.grahamgilbert.crypt.helper.plist"
install -m 644 Package/newsyslog.d/crypt.conf "$ROOT/private/etc/newsyslog.d/crypt.conf"
# Puts the app's executable on PATH by its real location: no link, no wrapper.
install -m 644 Package/paths.d/crypt "$ROOT/private/etc/paths.d/crypt"
[[ "$(cat "$ROOT/private/etc/paths.d/crypt")" == "/$ESCROW_APP_PATH/Contents/MacOS" ]] || {
    echo "Package/paths.d/crypt does not name the app's executable folder" >&2
    exit 1
}
install -m 755 Package/preinstall Package/postinstall "$SCRIPTS/"
/usr/bin/xattr -cr "$ROOT"

# Never let the installer skip the plugin or the app because the bundle on the
# Mac has a higher CFBundleVersion, and never relocate either to wherever a
# copy was moved.
pkgbuild --analyze --root "$ROOT" "$WORK/component.plist" >/dev/null
i=0
while plutil -extract "$i" xml1 -o /dev/null "$WORK/component.plist" 2>/dev/null; do
    plutil -replace "$i.BundleIsVersionChecked" -bool NO "$WORK/component.plist"
    plutil -replace "$i.BundleIsRelocatable" -bool NO "$WORK/component.plist"
    i=$((i + 1))
done

COPYFILE_DISABLE=1 pkgbuild --root "$ROOT" --component-plist "$WORK/component.plist" --scripts "$SCRIPTS" \
    --identifier "$IDENTIFIER" --version "$VERSION" --ownership recommended \
    --info Package/PackageInfo "$WORK/Crypt.pkg"

sed "s/replace_version/${VERSION}/g" Package/Distribution-Template > "$WORK/Distribution"
productbuild --distribution "$WORK/Distribution" --package-path "$WORK" "$OUT_DIR/Crypt-${VERSION}.pkg"

# Fail the release if the stamp did not land where the installer reads it.
expanded="$WORK/check"
pkgutil --expand "$OUT_DIR/Crypt-${VERSION}.pkg" "$expanded"
grep -q "CFBundleVersion=\"$BUILD_NUMBER\"" "$expanded/Crypt.pkg/PackageInfo" || {
    echo "Crypt.bundle does not carry build number $BUILD_NUMBER" >&2
    exit 1
}
# Fail the release if any part of the escrow window is missing.
payload="$(pkgutil --payload-files "$OUT_DIR/Crypt-${VERSION}.pkg")"
app_executables="$(grep '/Managed Encryption Escrow.app/Contents/MacOS/' <<<"$payload")"
[[ "$app_executables" == "./$ESCROW_APP_PATH/Contents/MacOS/managedencryptionescrow" ]] || {
    echo "Expected one managedencryptionescrow executable in the app bundle" >&2
    exit 1
}
# One app, one executable: nothing under /Library/Crypt, and no link anywhere.
if grep -q '^\./Library/Crypt' <<<"$payload"; then
    echo "payload must not install anything under /Library/Crypt" >&2
    exit 1
fi
links="$(find "$ROOT" -type l)"
[[ -z "$links" ]] || { echo "payload must not contain a symbolic link: $links" >&2; exit 1; }
grep -qxF "./private/etc/paths.d/crypt" <<<"$payload" || {
    echo "payload is missing the PATH entry /etc/paths.d/crypt" >&2
    exit 1
}
for label in com.grahamgilbert.crypt com.grahamgilbert.crypt.helper; do
    grep -qxF "./Library/LaunchDaemons/$label.plist" <<<"$payload" || {
        echo "payload is missing the service definition for $label" >&2
        exit 1
    }
    [[ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$ROOT/Library/LaunchDaemons/$label.plist")" == "/$ESCROW_APP_PATH/Contents/MacOS/managedencryptionescrow" ]] || {
        echo "$label does not run the app's executable" >&2
        exit 1
    }
    grep -qxF "./$ESCROW_APP_PATH/Contents/Library/LaunchDaemons/$label.plist" <<<"$payload" || {
        echo "payload is missing the bundled service definition for $label" >&2
        exit 1
    }
done
echo "Built $OUT_DIR/Crypt-${VERSION}.pkg (Crypt.bundle $BUILD_NUMBER)"
