#!/usr/bin/env bash
# Tests the app on the connected phone, then uses it and takes pictures.
set -euo pipefail

app=com.vijyvj.vantivirus
mkdir -p screens
gradle --console=plain testDebugUnitTest connectedDebugAndroidTest
# The tests remove the app when they finish, so install it again.
gradle --console=plain installDebug

picture() { adb exec-out screencap -p > "screens/$1.png"; }

# Taps the middle of the first thing on screen with this text.
tap() {
  adb exec-out uiautomator dump /dev/tty > screens/last.xml
  local box
  box=$(grep -oiE "text=\"$1\"[^>]*bounds=\"[^\"]*\"" screens/last.xml | head -1 \
    | grep -oE '[0-9]+' | tail -4 | tr '\n' ' ')
  [ -n "$box" ] || { echo "No \"$1\" on screen"; cat screens/last.xml; return 1; }
  read -r left top right bottom <<< "$box"
  adb shell input tap $(((left + right) / 2)) $(((top + bottom) / 2))
}

wait_for() {
  for _ in $(seq 60); do
    adb exec-out uiautomator dump /dev/tty > screens/last.xml || true
    grep -qiE "$1" screens/last.xml && return 0
    sleep 2
  done
  echo "Never saw \"$1\""; cat screens/last.xml; picture stuck; return 1
}

adb shell pm grant $app android.permission.POST_NOTIFICATIONS || true
adb shell appops set --uid $app MANAGE_EXTERNAL_STORAGE allow
# The harmless EICAR test text, in two halves so that no scanner flags this file.
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' \
  'ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/eicar.txt
adb push /tmp/eicar.txt /sdcard/Download/eicar.txt

adb shell am start -W -n $app/.MainActivity
wait_for "Ready to scan"
picture 1-ready
tap "Scan apps"
wait_for "apps checked"
picture 2-apps
tap "Scan files"
wait_for "1 threat found"
picture 3-files
tap "eicar.txt"
wait_for "Delete file"
picture 4-choice
tap "Delete file"
sleep 2
if adb shell ls /sdcard/Download/eicar.txt; then
  echo "The file is still there"; exit 1
fi

# Run the daily job now.
adb shell cmd jobscheduler run -f $app 1
sleep 20
adb logcat -d -b crash | tee screens/crashes.txt
if grep -q "$app" screens/crashes.txt; then exit 1; fi
echo "All good"
