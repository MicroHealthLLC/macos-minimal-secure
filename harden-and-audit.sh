#!/bin/bash
# Tueri Core macOS security guide: harden-and-audit.sh
#
# Applies what checks.json sets, and prints one line per check. Run by the
# Tueri Core agent as root, with macOS's own /bin/bash, when a person presses
# Harden in Fleet. Tueri Core restarts the Mac afterwards and runs the
# benchmark again.
#
#   checks.json  Tueri Core's CIS-aligned check set for macOS. It is not the
#                CIS benchmark itself and is not certified by CIS. Keep it as
#                shipped: the agent's benchmark reads its own copy, so a check
#                changed here is applied but still measured the shipped way.
#   local.json   Your changes: checks to skip, and values to use instead.
#                {"skip": ["check-id", ...], "set": {"check-id": value}}
#
# What this script never does (and the agent holds it to):
#   - It never blocks outbound traffic. The application firewall filters
#     inbound connections only, so the Mac always reaches Tueri Core
#     (AI_RULES rule 18).
#   - It never stops, unloads or changes a Tueri Core launchd job
#     (com.microhealth.*).
#   - It never turns off Remote Login (SSH): an administrator's way in stays.
#   - It never turns on FileVault, and never changes SIP: those need a person
#     at the Mac or MDM.
#
# Supported: macOS 14 or later on Apple silicon. Anything else is refused
# before anything changes (exit 2). Exit 0 = the guide ran (each check's own
# outcome is in the output; the score is read from the benchmark afterwards);
# 1 = it could not run. It uses only tools macOS ships with.

set -u
readonly SCRIPT_VERSION="1.0.0"
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/libexec
export PATH

here=$(cd "$(dirname "$0")" && pwd)
checks="$here/checks.json"
local_file="$here/local.json"

say() { printf '%-12s %-28s %s\n' "$1" "$2" "$3"; }
field() { plutil -extract "$1" raw -o - "$checks" 2>/dev/null; }

if [ "$(uname -m)" != "arm64" ]; then
  echo "refused: this Mac has an Intel processor; the macOS security guide supports Apple silicon only."
  exit 2
fi
ver=$(sw_vers -productVersion)
major=${ver%%.*}
min=$(field supported.min_major)
min=${min:-14}
case "$major" in
  ''|*[!0-9]*) echo "refused: macOS reported a version this guide cannot read ($ver)."; exit 2 ;;
esac
if [ "$major" -lt "$min" ]; then
  echo "refused: macOS $ver is older than macOS $min."
  exit 2
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "cannot run: the guide needs root (the Tueri Core agent runs it as root)."
  exit 1
fi

echo "Tueri Core macOS security guide v${SCRIPT_VERSION} (checks $(field version)) on macOS $ver."
echo "Aligned with: $(field follows.workstation). Not certified by CIS."
echo

skipped_by_local() {
  [ -f "$local_file" ] || return 1
  plutil -extract skip json -o - "$local_file" 2>/dev/null | grep -q "\"$1\""
}
override() {
  [ -f "$local_file" ] || return 1
  plutil -extract "set.$1" raw -o - "$local_file" 2>/dev/null
}

applied=0
skipped=0
failed=0
ok() { say applied "$1" "$2"; applied=$((applied + 1)); }
bad() { say failed "$1" "$2"; failed=$((failed + 1)); }

# The actions for checks of type "command", by check id. A fixed list: the
# guide runs nothing that checks.json or local.json names.
apply_command() {
  id=$1
  case "$id" in
    firewall-on) socketfilterfw --setglobalstate on >/dev/null ;;
    firewall-stealth) socketfilterfw --setstealthmode on >/dev/null ;;
    firewall-logging) socketfilterfw --setloggingmode on >/dev/null ;;
    sharing-screen)
      launchctl disable system/com.apple.screensharing &&
        { launchctl bootout system/com.apple.screensharing 2>/dev/null || true; } ;;
    sharing-file)
      launchctl disable system/com.apple.smbd &&
        { launchctl bootout system/com.apple.smbd 2>/dev/null || true; } ;;
    sharing-remote-events) systemsetup -setremoteappleevents off >/dev/null 2>&1 ||
      launchctl disable system/com.apple.AEServer ;;
    sharing-printer) cupsctl --no-share-printers ;;
    sharing-internet)
      defaults write /Library/Preferences/SystemConfiguration/com.apple.nat NAT -dict Enabled -int 0 ;;
    time-network) systemsetup -setusingnetworktime on >/dev/null ;;
    wake-network) pmset -a womp 0 ;;
    admin-for-system-prefs)
      tmp=$(mktemp) || return 1
      security authorizationdb read system.preferences >"$tmp" 2>/dev/null &&
        /usr/libexec/PlistBuddy -c "Set :shared false" "$tmp" &&
        security authorizationdb write system.preferences <"$tmp" >/dev/null 2>&1
      rc=$?
      rm -f "$tmp"
      return $rc ;;
    gatekeeper) spctl --global-enable 2>/dev/null || spctl --master-enable ;;
    audit-flags | audit-retention)
      f=/etc/security/audit_control
      [ -f "$f" ] || cp /etc/security/audit_control.example "$f" || return 1
      if [ "$id" = audit-flags ]; then
        if grep -q '^flags:' "$f"; then
          sed -i '' 's/^flags:.*/flags:lo,aa,ad,fd,fm,-all/' "$f"
        else
          echo 'flags:lo,aa,ad,fd,fm,-all' >>"$f"
        fi
      else
        if grep -q '^expire-after:' "$f"; then
          sed -i '' 's/^expire-after:.*/expire-after:60d OR 5G/' "$f"
        else
          echo 'expire-after:60d OR 5G' >>"$f"
        fi
      fi
      audit -s >/dev/null 2>&1 || true ;;
    http-server-off)
      launchctl disable system/org.apache.httpd &&
        { launchctl bootout system/org.apache.httpd 2>/dev/null || true; } ;;
    nfs-server-off)
      nfsd disable 2>/dev/null || true
      # The exports are kept beside, never deleted: a person may want them back.
      if [ -s /etc/exports ]; then mv /etc/exports "/etc/exports.disabled-by-tueri-guide"; fi ;;
    *) return 3 ;;
  esac
}

n=$(field checks)
i=0
while [ "$i" -lt "${n:-0}" ]; do
  id=$(field "checks.$i.id")
  type=$(field "checks.$i.check.type")
  apply=$(field "checks.$i.apply")
  i=$((i + 1))
  if [ "$apply" = "false" ]; then
    say reported "$id" "measured by the benchmark, not set by the guide"
    continue
  fi
  if skipped_by_local "$id"; then
    say skipped "$id" "local.json skips it"
    skipped=$((skipped + 1))
    continue
  fi
  case "$type" in
    defaults)
      j=$((i - 1))
      domain=$(field "checks.$j.check.domain")
      key=$(field "checks.$j.check.key")
      op=$(field "checks.$j.check.op")
      kind=$(field "checks.$j.check.kind")
      value=$(override "$id") || value=$(field "checks.$j.check.set") || value=$(field "checks.$j.check.value") || value=""
      if [ "$op" = absent ]; then
        defaults delete "$domain" "$key" >/dev/null 2>&1
        ok "$id" "$key removed"
        continue
      fi
      if [ -z "$value" ]; then
        say "not applied" "$id" "no value to set: set one in local.json"
        skipped=$((skipped + 1))
        continue
      fi
      case "$kind" in
        int) flag=-int ;;
        bool) flag=-bool ;;
        *) flag=-string ;;
      esac
      if defaults write "$domain" "$key" "$flag" "$value"; then
        ok "$id" "$key = $value"
      else
        bad "$id" "defaults write $domain $key failed"
      fi
      ;;
    command)
      apply_command "$id"
      rc=$?
      if [ "$rc" -eq 0 ]; then
        ok "$id" "applied"
      elif [ "$rc" -eq 3 ]; then
        say "not applied" "$id" "the guide has no action for this check"
        skipped=$((skipped + 1))
      else
        bad "$id" "exit $rc"
      fi
      ;;
    *)
      say reported "$id" "measured by the benchmark, not set by the guide"
      ;;
  esac
done

echo
echo "Applied $applied, skipped $skipped, failed $failed. Tueri Core restarts the Mac and runs the benchmark again for the score."
exit 0
