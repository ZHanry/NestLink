#!/usr/bin/env bash
# No Gradle, remote Java dependencies or signing credentials in the build job.
set -euo pipefail
cd "$(dirname "$0")"
version=$(cat ../../VERSION)
[[ $version =~ ^([0-9]{1,3})\.([0-9]{1,2})\.([0-9]{1,2})$ ]]
code=$((10#${BASH_REMATCH[1]} * 10000 + 10#${BASH_REMATCH[2]} * 100 + 10#${BASH_REMATCH[3]}))
out=${1:?output directory required}
mkdir -p "$out"
out=$(realpath "$out")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
sdk=${ANDROID_HOME:?Android SDK required}
tools=$sdk/build-tools/35.0.0
platform=$sdk/platforms/android-35/android.jar
mkdir -p "$tmp"/{generated,classes,dex,tests}
javac --release 8 -encoding UTF-8 -d "$tmp/tests" src/org/nestlink/client/ConsoleOrigin.java tests/ConsoleOriginTest.java
java -cp "$tmp/tests" org.nestlink.client.ConsoleOriginTest
"$tools/aapt2" compile --dir res -o "$tmp/resources.zip"
"$tools/aapt2" link --manifest AndroidManifest.xml --java "$tmp/generated" \
    --min-sdk-version 29 --target-sdk-version 35 --version-code "$code" --version-name "$version" \
    -I "$platform" -o "$tmp/linked.apk" "$tmp/resources.zip"
javac --release 8 -encoding UTF-8 -cp "$platform" -d "$tmp/classes" \
    src/org/nestlink/client/*.java "$tmp/generated/org/nestlink/client/R.java"
"$tools/d8" --min-api 29 --lib "$platform" --output "$tmp/dex" "$tmp/classes/org/nestlink/client/"*.class
zip -q -j "$tmp/linked.apk" "$tmp/dex/classes.dex"
apk="$out/NestLink-$version-android-unsigned.apk"
"$tools/zipalign" -f 4 "$tmp/linked.apk" "$apk"
"$tools/zipalign" -c 4 "$apk"
"$tools/aapt2" dump badging "$apk" > "$tmp/badging"
grep -F "package: name='org.nestlink.client' versionCode='$code' versionName='$version'" "$tmp/badging"
grep -F "launchable-activity: name='org.nestlink.client.MainActivity'" "$tmp/badging"
sha256sum "$apk"
