#!/bin/sh
# Builds your organization's managed Claude Code .deb from the agentdesktop
# packaging recipe.
#
# The agentdesktop project never distributes the Claude Code binary or a built
# package. This script runs on your own infrastructure: it fetches the pinned
# Claude Code version from Anthropic's official release bucket, verifies its
# SHA256 against the release manifest.json (and, when a vendor public key is
# given, the manifest's detached GPG signature first), renders the launcher
# and the managed-settings drop-in from the templates, and builds the package
# with dpkg-deb.
#
# Without a GPG key the SHA256 comes from a manifest fetched from the same
# origin as the binary, so it proves transport integrity, not authenticity.
#
# The package installs:
#   /opt/anthropic/claude-code/claude                 the vendor binary, not on PATH
#   /opt/anthropic/claude-code/agentdesktop-package.json   name and version
#   /usr/local/bin/claude                             the launcher
#   /etc/claude-code/managed-settings.d/40-agentdesktop-package.json
#                                                     turns the self-updater off
#
# Not part of the package, but needed on every device before a wrapped launch
# works: agentdesktop itself, the MXC executor (lxc-exec) at the path
# daemon.containment.executor names, bubblewrap and slirp4netns. See
# docs/sandboxed-launch-linux.md.
#
# Usage:
#   build-package.sh --claude-code-version 2.1.98 [options]
#
#   --claude-code-version V   the pinned version, three numeric fields (required)
#   --package-revision N      this package's own revision (default 0); raise it
#                             to ship a launcher or recipe fix for the same
#                             Claude Code version
#   --architecture A          amd64 or arm64 (default: this machine's)
#   --agentdesktop-path P     absolute path of the agentdesktop binary on your
#                             devices (default /usr/bin/agentdesktop); fixed
#                             into the launcher, which never searches PATH
#   --windows-client-path P   build the launcher for a WSL distro: the launch
#                             is asked from the Windows agentdesktop daemon
#                             through the Windows client at this path as the
#                             distro sees it (for example
#                             /mnt/c/Program Files/agentdesktop/agentdesktop.exe).
#                             --agentdesktop-path then names the Linux
#                             agentdesktop binary in the distro
#   --claude-path F           an already obtained claude binary to package
#                             instead of downloading one; verified the same way
#   --vendor-public-key F     Anthropic's release-signing GPG public key
#   --maintainer M            the package's Maintainer field
#   --out-dir D               output directory; must be empty or absent
#                             (default ./out next to this script)
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
version=
revision=0
architecture=
agentdesktop_path=/usr/bin/agentdesktop
windows_client_path=
claude_path=
vendor_key=
maintainer='Your organization <root@localhost>'
out_dir=$here/out

fail() {
  echo "build-package.sh: $*" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || fail "$1 needs a value"
  case $1 in
    --claude-code-version) version=$2 ;;
    --package-revision) revision=$2 ;;
    --architecture) architecture=$2 ;;
    --agentdesktop-path) agentdesktop_path=$2 ;;
    --windows-client-path) windows_client_path=$2 ;;
    --claude-path) claude_path=$2 ;;
    --vendor-public-key) vendor_key=$2 ;;
    --maintainer) maintainer=$2 ;;
    --out-dir) out_dir=$2 ;;
    *) fail "unknown option $1" ;;
  esac
  shift 2
done

echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' ||
  fail "--claude-code-version must be a three-field numeric version (e.g. 2.1.98), got '$version'"
echo "$revision" | grep -Eq '^[0-9]+$' ||
  fail "--package-revision must be a number, got '$revision'"
# The path goes into a double-quoted word of the launcher and into a sed
# replacement.
case $agentdesktop_path in
  /*) ;;
  *) fail "--agentdesktop-path must be an absolute path: '$agentdesktop_path'" ;;
esac
if printf '%s' "$agentdesktop_path" | grep -q '["$`\\|&]' ||
  [ "$(printf '%s' "$agentdesktop_path" | wc -l)" -ne 0 ]; then
  fail "--agentdesktop-path must not contain \" \$ \` \\ | & or a newline: '$agentdesktop_path'"
fi
# The same rules for the Windows client path, which must name an .exe.
if [ -n "$windows_client_path" ]; then
  case $windows_client_path in
    /*) ;;
    *) fail "--windows-client-path must be an absolute path: '$windows_client_path'" ;;
  esac
  if printf '%s' "$windows_client_path" | grep -q '["$`\\|&]' ||
    [ "$(printf '%s' "$windows_client_path" | wc -l)" -ne 0 ]; then
    fail "--windows-client-path must not contain \" \$ \` \\ | & or a newline: '$windows_client_path'"
  fi
  if [ "$(printf '%s' "$windows_client_path" | tr -d '\r')" != "$windows_client_path" ]; then
    fail "--windows-client-path must not contain a carriage return"
  fi
  case $(printf '%s' "$windows_client_path" | tr 'A-Z' 'a-z') in
    *.exe) ;;
    *) fail "--windows-client-path must end in .exe: '$windows_client_path'" ;;
  esac
fi
if printf '%s' "$maintainer" | grep -q . && [ "$(printf '%s' "$maintainer" | wc -l)" -ne 0 ]; then
  fail "--maintainer must be one line"
fi

for tool in curl sha256sum dpkg-deb; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done
[ -n "$architecture" ] || architecture=$(dpkg --print-architecture)
case $architecture in
  amd64) platform=linux-x64 ;;
  arm64) platform=linux-arm64 ;;
  *) fail "--architecture must be amd64 or arm64, got '$architecture'" ;;
esac

release_base=https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases
templates=$here/templates

if [ -e "$out_dir" ] && [ -n "$(ls -A "$out_dir")" ]; then
  fail "refusing to build into the non-empty directory '$out_dir'"
fi
umask 022
staging=$out_dir/staging
root=$staging/root
mkdir -p "$root/DEBIAN" "$root/opt/anthropic/claude-code" "$root/usr/local/bin" \
  "$root/etc/claude-code/managed-settings.d"

manifest=$staging/release-manifest.json
curl -fsSL -o "$manifest" "$release_base/$version/manifest.json"

if [ -n "$vendor_key" ]; then
  command -v gpg >/dev/null 2>&1 ||
    fail "--vendor-public-key was given but gpg is not on PATH; install gpg or drop the option"
  curl -fsSL -o "$manifest.sig" "$release_base/$version/manifest.json.sig"
  keyring=$staging/vendor-keyring.gpg
  gpg --batch --no-default-keyring --keyring "$keyring" --import "$vendor_key" ||
    fail "importing the vendor public key failed"
  gpg --batch --no-default-keyring --keyring "$keyring" --verify "$manifest.sig" "$manifest" ||
    fail "GPG verification of the release manifest failed"
  rm -f "$keyring" "$keyring~"
else
  echo "build-package.sh: warning: release manifest GPG signature NOT verified (no --vendor-public-key)." \
    "The SHA256 then comes from the same origin as the binary and proves transport integrity only." >&2
fi

# The manifest is small, regular JSON; the checksum of one platform is read
# without a JSON tool so the recipe needs nothing beyond coreutils and curl.
expected=$(tr -d '\n' <"$manifest" |
  sed -n "s/.*\"$platform\"[[:space:]]*:[[:space:]]*{[^}]*\"checksum\"[[:space:]]*:[[:space:]]*\"\([0-9a-fA-F]\{64\}\)\".*/\1/p" |
  tr 'A-F' 'a-f')
[ -n "$expected" ] || fail "the release manifest has no '$platform' checksum"

claude=$root/opt/anthropic/claude-code/claude
if [ -n "$claude_path" ]; then
  cp -- "$claude_path" "$claude"
else
  curl -fsSL -o "$claude" "$release_base/$version/$platform/claude"
fi
actual=$(sha256sum "$claude" | cut -d' ' -f1)
[ "$actual" = "$expected" ] ||
  fail "claude SHA256 '$actual' does not match the release manifest's '$expected'"
chmod 755 "$claude"

if [ -n "$windows_client_path" ]; then
  sed -e "s|{{agentdesktopPath}}|$agentdesktop_path|g" \
    -e "s|{{windowsClientPath}}|$windows_client_path|g" \
    "$templates/claude-wsl.tmpl" >"$root/usr/local/bin/claude"
else
  sed "s|{{agentdesktopPath}}|$agentdesktop_path|g" "$templates/claude.tmpl" >"$root/usr/local/bin/claude"
fi
chmod 755 "$root/usr/local/bin/claude"
cp "$templates/managed-settings-dropin.json.tmpl" \
  "$root/etc/claude-code/managed-settings.d/40-agentdesktop-package.json"
printf '{\n  "name": "claude-code",\n  "version": "%s"\n}\n' "$version" \
  >"$root/opt/anthropic/claude-code/agentdesktop-package.json"
chmod 644 "$root/etc/claude-code/managed-settings.d/40-agentdesktop-package.json" \
  "$root/opt/anthropic/claude-code/agentdesktop-package.json"

cat >"$root/DEBIAN/control" <<EOF
Package: claude-code-managed
Version: $version-$revision
Architecture: $architecture
Maintainer: $maintainer
Section: devel
Priority: optional
Description: Claude Code behind the agentdesktop launcher
 The Claude Code binary in a directory that is not on PATH, and a launcher
 named claude that starts it in an agentdesktop box. Built by your
 organization from the agentdesktop packaging recipe.
EOF
echo /etc/claude-code/managed-settings.d/40-agentdesktop-package.json >"$root/DEBIAN/conffiles"

package=$out_dir/claude-code-managed_${version}-${revision}_${architecture}.deb
dpkg-deb --root-owner-group --build "$root" "$package" >/dev/null
echo "built $package"
