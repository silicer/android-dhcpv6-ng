#!/system/bin/sh
# customize.sh - Installer for DHCPv6 Client NG (Magisk / KernelSU / APatch)

SKIPUNZIP=1

if [ "$BOOTMODE" != "true" ]; then
  abort "! Please install inside Magisk, KernelSU, or APatch Manager."
fi

DATA_DIR="/data/adb/dhcpv6_ng"
WORK_TMP="${TMPDIR:-/data/local/tmp}/dhcpv6_ng_install"
rm -rf "$WORK_TMP"
mkdir -p "$WORK_TMP"

ui_print "- Extracting module files..."
unzip -qo "$ZIPFILE" -x 'META-INF/*' -d "$MODPATH" || abort "! Failed to extract module files."

# Preserve user configuration, persistent DUID, and custom manual binary across upgrades
if [ -f "$DATA_DIR/dhcp6.conf" ]; then
  cp -f "$DATA_DIR/dhcp6.conf" "$WORK_TMP/dhcp6.conf.bak"
  ui_print "- Preserved existing dhcp6.conf"
fi
if [ -f "$DATA_DIR/duid" ]; then
  cp -f "$DATA_DIR/duid" "$WORK_TMP/duid.bak"
  ui_print "- Preserved existing persistent DUID"
fi
if [ -f "$DATA_DIR/bin/dhcp6na" ]; then
  cp -f "$DATA_DIR/bin/dhcp6na" "$WORK_TMP/dhcp6na.bak"
  ui_print "- Preserved custom dhcp6na binary (overrides bundled ABI binary)"
fi

# Clean replace runtime data directory (removes obsolete v1 scripts & prevents nested dirs)
rm -rf "$DATA_DIR/bin" "$DATA_DIR/scripts"
mkdir -p "$DATA_DIR/bin" "$DATA_DIR/scripts" "$DATA_DIR/run"

if [ -d "$MODPATH/bin" ]; then
  cp -rf "$MODPATH/bin/"* "$DATA_DIR/bin/" 2>/dev/null
fi
if [ -d "$MODPATH/scripts" ]; then
  cp -rf "$MODPATH/scripts/"* "$DATA_DIR/scripts/" 2>/dev/null
fi

if [ -f "$WORK_TMP/dhcp6.conf.bak" ]; then
  mv -f "$WORK_TMP/dhcp6.conf.bak" "$DATA_DIR/dhcp6.conf"
elif [ -f "$MODPATH/dhcp6.conf" ]; then
  cp -f "$MODPATH/dhcp6.conf" "$DATA_DIR/dhcp6.conf"
fi

if [ -f "$WORK_TMP/duid.bak" ]; then
  mv -f "$WORK_TMP/duid.bak" "$DATA_DIR/duid"
fi

if [ -f "$WORK_TMP/dhcp6na.bak" ] && [ ! -f "$DATA_DIR/bin/dhcp6na" ]; then
  mv -f "$WORK_TMP/dhcp6na.bak" "$DATA_DIR/bin/dhcp6na"
fi

rm -rf "$WORK_TMP"

# Detect device ABI and verify binary availability
ABI="$(getprop ro.product.cpu.abi)"
ui_print "- Device ABI: $ABI"
if [ ! -f "$DATA_DIR/bin/dhcp6na-$ABI" ] && [ ! -f "$DATA_DIR/bin/dhcp6na" ]; then
  ui_print "! Warning: No prebuilt dhcp6na binary found for $ABI."
  ui_print "! Please build the project and place dhcp6na at $DATA_DIR/bin/dhcp6na"
fi

# Set clean permissions (including KernelSU WebUI under $MODPATH/webroot)
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
[ -d "$MODPATH/webroot" ] && set_perm_recursive "$MODPATH/webroot" 0 0 0755 0644

set_perm_recursive "$DATA_DIR" 0 0 0755 0644
set_perm_recursive "$DATA_DIR/bin" 0 0 0755 0755
set_perm_recursive "$DATA_DIR/scripts" 0 0 0755 0755

ui_print "- Installation complete. Data directory: $DATA_DIR"
