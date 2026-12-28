#!/bin/sh
export LC_ALL=C
have() { command -v "$1" >/dev/null 2>&1; }
sec()  { printf '\n=== %s ===\n' "$1"; }
rd()   { [ -r "$1" ] && tr -d '\0' < "$1" 2>/dev/null; }
kv()   { printf '%-16s %s\n' "$1" "$2"; }

sec "System"
kv Hostname   "$(hostname 2>/dev/null || rd /proc/sys/kernel/hostname)"
[ -r /etc/os-release ] && kv OS "$(. /etc/os-release; echo "$PRETTY_NAME")"
kv Kernel     "$(uname -sr)  ($(uname -v))"
kv Arch       "$(uname -m)"
kv Uptime     "$(uptime 2>/dev/null | sed 's/^ *//')"
kv Virt       "$(have systemd-detect-virt && systemd-detect-virt 2>/dev/null || true)"
kv Cmdline    "$(rd /proc/cmdline)"

sec "Board / Firmware"
if [ -r /proc/device-tree/model ]; then
    kv Model      "$(rd /proc/device-tree/model)"
    kv Compatible "$(tr '\0' ' ' < /proc/device-tree/compatible 2>/dev/null)"
    [ -r /proc/device-tree/serial-number ] && kv Serial "$(rd /proc/device-tree/serial-number)"
fi
for f in sys_vendor product_name product_version board_vendor board_name bios_vendor bios_version bios_date; do
    v=$(rd /sys/class/dmi/id/$f); [ -n "$v" ] && kv "$f" "$v"
done
[ -d /sys/firmware/efi ] && kv Boot "UEFI" || kv Boot "non-UEFI / device-tree"

sec "CPU"
if have lscpu; then
    lscpu 2>/dev/null | grep -Ev '^(Vulnerability|Flags)'
else
    grep -m1 -E 'model name|uarch|cpu model' /proc/cpuinfo
    kv CPUs "$(grep -c '^processor' /proc/cpuinfo)"
fi
echo "-- cpuinfo (first core) --"
awk 'BEGIN{RS="";FS="\n"} NR==1{print}' /proc/cpuinfo
echo "-- cpufreq --"
for c in /sys/devices/system/cpu/cpu[0-9]*; do
    [ -r "$c/cpufreq/scaling_cur_freq" ] || continue
    printf '%s: cur=%s kHz  max=%s kHz  gov=%s\n' "${c##*/}" \
        "$(rd $c/cpufreq/scaling_cur_freq)" "$(rd $c/cpufreq/cpuinfo_max_freq)" "$(rd $c/cpufreq/scaling_governor)"
done
echo "-- caches (cpu0) --"
for i in /sys/devices/system/cpu/cpu0/cache/index*; do
    [ -d "$i" ] && printf 'L%s %s %s\n' "$(rd $i/level)" "$(rd $i/type)" "$(rd $i/size)"
done

sec "Memory"
grep -E '^(MemTotal|MemAvailable|SwapTotal|Hugepagesize)' /proc/meminfo

sec "Storage"
echo "-- block devices [table] --"
if have lsblk; then
    lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL 2>/dev/null
else
    for b in /sys/block/*; do
        printf '%s %s sectors  %s\n' "${b##*/}" "$(rd $b/size)" "$(rd $b/device/model)"
    done
fi
echo "-- filesystems [table] --"
df -h -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null

sec "Network"
echo "-- addresses [table] --"
if have ip; then
    ip -br addr 2>/dev/null; ip route 2>/dev/null
else
    for n in /sys/class/net/*; do printf '%s %s %s\n' "${n##*/}" "$(rd $n/operstate)" "$(rd $n/address)"; done
fi
echo "-- link --"
for n in /sys/class/net/*; do
    printf '%-10s state=%-8s mac=%s speed=%s\n' "${n##*/}" "$(rd $n/operstate)" "$(rd $n/address)" "$(rd $n/speed 2>/dev/null)"
done

sec "USB"
echo "-- devices [table] --"
if have lsusb; then lsusb; else
    for d in /sys/bus/usb/devices/*; do
        [ -r "$d/idVendor" ] || continue
        printf '%s %s:%s %s %s\n' "${d##*/}" "$(rd $d/idVendor)" "$(rd $d/idProduct)" "$(rd $d/manufacturer)" "$(rd $d/product)"
    done
fi
echo "-- serial ports --"
ls /dev/ttyUSB* /dev/ttyACM* /dev/ttyS[0-9]* /dev/ttyAMA* 2>/dev/null | tr '\n' ' '; echo

sec "PCI"
echo "-- devices [table] --"
if have lspci; then lspci; else
    for d in /sys/bus/pci/devices/*; do
        [ -r "$d/vendor" ] || continue
        printf '%s vendor=%s device=%s class=%s driver=%s\n' "${d##*/}" "$(rd $d/vendor)" "$(rd $d/device)" "$(rd $d/class)" \
            "$( [ -L $d/driver ] && basename "$(readlink $d/driver)")"
    done
fi
[ -d /sys/bus/pci/devices ] && [ -z "$(ls /sys/bus/pci/devices 2>/dev/null)" ] && echo "(no PCI devices)"

sec "GPU / Display / Accelerators"
ls -l /dev/dri 2>/dev/null | tail -n +2
for c in /sys/class/drm/card[0-9]; do
    [ -d "$c" ] && printf '%s driver=%s\n' "${c##*/}" "$( [ -L $c/device/driver ] && basename "$(readlink $c/device/driver)")"
done
have nvidia-smi && nvidia-smi -L 2>/dev/null
ls /dev/video* /dev/accel* /dev/npu* /dev/mobilint* 2>/dev/null | tr '\n' ' '; echo

sec "Thermal / Power"
found=0
for z in /sys/class/thermal/thermal_zone*; do
    [ -r "$z/temp" ] || continue; found=1
    printf '%s %s %s mC\n' "${z##*/}" "$(rd $z/type)" "$(rd $z/temp)"
done
for h in /sys/class/hwmon/hwmon*; do
    [ -d "$h" ] && { found=1; printf '%s %s\n' "${h##*/}" "$(rd $h/name)"; }
done
[ $found = 0 ] && echo "(no thermal sensors exposed)"
for b in /sys/class/power_supply/*; do
    [ -d "$b" ] && printf '%s %s %s%%\n' "${b##*/}" "$(rd $b/status)" "$(rd $b/capacity)"
done

sec "Load / Top processes"
rd /proc/loadavg
echo "-- top processes [table] --"
ps -eo pid,pcpu,pmem,etime,comm --sort=-pcpu 2>/dev/null | head -8

sec "Software"
for t in gcc g++ clang cmake make python3 git docker; do
    have $t && printf '%-8s %s\n' "$t" "$($t --version 2>&1 | head -1)"
done
have colcon && printf '%-8s %s\n' colcon "$(pip3 show colcon-core 2>/dev/null | sed -n 's/^Version: //p')"
[ -d /opt/ros ] && kv ROS "$(ls /opt/ros | tr '\n' ' ')"
kv Modules "$(wc -l < /proc/modules 2>/dev/null) loaded"
