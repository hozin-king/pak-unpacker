#!/bin/bash
# Build manual pak-unpacker tanpa Gradle (daemon Gradle diblokir sandbox:
# koneksi TCP antar-proses Java ditolak). Langkah: aapt2 -> kotlinc/javac
# -> d8 -> zipalign -> apksigner. Setara dengan ./gradlew assembleDebug.
# VERIFIKASI SAJA: APK hasil tidak berisi libpakunpacker.so native
# (butuh NDK/CMake) — jalur PUBGM akan melaporkan engine gagal dimuat,
# jalur pak standar (Kotlin murni) tetap jalan.
set -e
export JAVA_HOME=/home/hatch/tools/jdk-21.0.13.1+2
export PATH=$JAVA_HOME/bin:$PATH
ROOT=/home/hatch/workspace/pak-unpacker
SDK=/home/hatch/tools/android-sdk
BT=$SDK/build-tools/35.0.0
AAPT2=$BT/aapt2
ANDROID_JAR=$SDK/platforms/android-35/android.jar
KOTLINC=/home/hatch/tools/kotlinc/bin/kotlinc
M=$ROOT/build-manual
LIBS=$M/libs
W=$M/work
rm -rf $W && mkdir -p $W/{aar,res,gen,classes,dex}
cd $ROOT

AARS=(
  androidx.appcompat-appcompat-1.7.0.aar
  androidx.appcompat-appcompat-resources-1.7.0.aar
  androidx.activity-activity-1.7.0.aar
  androidx.annotation-annotation-experimental-1.4.0.aar
  androidx.arch.core-core-runtime-2.2.0.aar
  androidx.core-core-1.13.1.aar
  androidx.core-core-ktx-1.13.1.aar
  androidx.cursoradapter-cursoradapter-1.0.0.aar
  androidx.customview-customview-1.2.0.aar
  androidx.customview-customview-poolingcontainer-1.0.0.aar
  androidx.coordinatorlayout-coordinatorlayout-1.2.0.aar
  androidx.constraintlayout-constraintlayout-2.1.4.aar
  androidx.cardview-cardview-1.0.0.aar
  androidx.documentfile-documentfile-1.0.1.aar
  androidx.drawerlayout-drawerlayout-1.2.0.aar
  androidx.emoji2-emoji2-1.3.0.aar
  androidx.emoji2-emoji2-views-helper-1.2.0.aar
  androidx.fragment-fragment-1.5.4.aar
  androidx.interpolator-interpolator-1.0.0.aar
  androidx.lifecycle-lifecycle-livedata-core-2.6.1.aar
  androidx.lifecycle-lifecycle-runtime-2.6.1.aar
  androidx.lifecycle-lifecycle-runtime-ktx-2.6.1.aar
  androidx.lifecycle-lifecycle-viewmodel-2.6.1.aar
  androidx.lifecycle-lifecycle-viewmodel-savedstate-2.6.1.aar
  androidx.loader-loader-1.0.0.aar
  androidx.profileinstaller-profileinstaller-1.3.1.aar
  androidx.recyclerview-recyclerview-1.3.2.aar
  androidx.savedstate-savedstate-1.2.1.aar
  androidx.tracing-tracing-1.0.0.aar
  androidx.versionedparcelable-versionedparcelable-1.1.1.aar
  androidx.viewpager-viewpager-1.0.0.aar
  androidx.vectordrawable-vectordrawable-1.1.0.aar
  androidx.vectordrawable-vectordrawable-animated-1.1.0.aar
  material-1.12.0.aar
)
JARS=(
  androidx.annotation-annotation-1.6.0.jar
  androidx.arch.core-core-common-2.2.0.jar
  androidx.collection-collection-1.1.0.jar
  androidx.concurrent-concurrent-futures-1.1.0.jar
  androidx.lifecycle-lifecycle-common-2.6.1.jar
  androidx.resourceinspection-resourceinspection-annotation-1.0.1.jar
  com.google.guava-listenablefuture-1.0.jar
  kotlinx-coroutines-android-1.8.1.jar
  kotlinx-coroutines-core-jvm-1.8.1.jar
  org.jetbrains-annotations-13.0.jar
)

# 1. extract AARs: classes.jar + res
CP=""
i=0
for a in "${AARS[@]}"; do
  d=$W/aar/$i; mkdir -p $d
  unzip -q -o $LIBS/$a -d $d
  CP="$CP:$d/classes.jar"
  i=$((i+1))
done
for j in "${JARS[@]}"; do CP="$CP:$LIBS/$j"; done
STDLIB=/home/hatch/tools/kotlinc/lib/kotlin-stdlib.jar
CP="$CP:$STDLIB"
echo "classpath entries: $(echo $CP | tr ':' '\n' | wc -l)"

# 2. aapt2 compile: app res + tiap AAR res
$AAPT2 compile --dir app/src/main/res -o $W/res/app.zip
i=0
RES_ARGS=(-R $W/res/app.zip)
for a in "${AARS[@]}"; do
  d=$W/aar/$i
  if [ -d "$d/res" ] && [ -n "$(ls -A $d/res 2>/dev/null)" ]; then
    $AAPT2 compile --dir $d/res -o $W/res/lib$i.zip 2>/dev/null || echo "compile res skip: $a"
    [ -f $W/res/lib$i.zip ] && RES_ARGS+=(-R $W/res/lib$i.zip)
  fi
  i=$((i+1))
done

# 3. aapt2 link (manifest repo memakai namespace AGP, tanpa atribut
# package — aapt2 butuh package di manifest, jadi pakai salinan temp).
sed 's|<manifest xmlns:android="http://schemas.android.com/apk/res/android">|<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.hozinking.pakunpacker">|' \
  app/src/main/AndroidManifest.xml > $W/AndroidManifest.xml
$AAPT2 link -o $W/app-unaligned.apk \
  --manifest $W/AndroidManifest.xml \
  -I $ANDROID_JAR \
  --auto-add-overlay \
  --java $W/gen \
  --min-sdk-version 24 --target-sdk-version 35 --version-code 2 --version-name 1.0.1 \
  "${RES_ARGS[@]}"
echo "--- R.java ---"; find $W/gen -name 'R.java' | head

# 3b. ActivityMainBinding stub (AGP viewBinding tidak jalan di build
# manual — stub ini meniru kelas hasil generate: inflate + semua view
# yang dipakai MainActivity. Hanya scaffolding verifikasi, bukan source app.)
mkdir -p $W/gen/com/hozinking/pakunpacker/databinding
cat > $W/gen/com/hozinking/pakunpacker/databinding/ActivityMainBinding.java <<'JAVA'
package com.hozinking.pakunpacker.databinding;

import android.view.LayoutInflater;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.recyclerview.widget.RecyclerView;
import com.google.android.material.chip.ChipGroup;
import com.hozinking.pakunpacker.R;

/** Stub verifikasi build-manual untuk kelas hasil generate viewBinding. */
public final class ActivityMainBinding {
    public final View root;
    public final TextView tvEngineVersion;
    public final TextView tvPakInfo;
    public final Button btnPickPak;
    public final Button btnPickObb;
    public final Button btnList;
    public final Button btnExtract;
    public final Button btnSort;
    public final Button btnSummary;
    public final TextView tvHeaderInfo;
    public final EditText etSearch;
    public final TextView tvCount;
    public final ChipGroup chipGroupKategori;
    public final RecyclerView rvEntries;
    public final ProgressBar progressBar;
    public final TextView tvProgress;
    public final ScrollView scrollLog;
    public final TextView tvLog;
    public final TextView tvResult;

    private ActivityMainBinding(View root) {
        this.root = root;
        tvEngineVersion = root.findViewById(R.id.tvEngineVersion);
        tvPakInfo = root.findViewById(R.id.tvPakInfo);
        btnPickPak = root.findViewById(R.id.btnPickPak);
        btnPickObb = root.findViewById(R.id.btnPickObb);
        btnList = root.findViewById(R.id.btnList);
        btnExtract = root.findViewById(R.id.btnExtract);
        btnSort = root.findViewById(R.id.btnSort);
        btnSummary = root.findViewById(R.id.btnSummary);
        tvHeaderInfo = root.findViewById(R.id.tvHeaderInfo);
        etSearch = root.findViewById(R.id.etSearch);
        tvCount = root.findViewById(R.id.tvCount);
        chipGroupKategori = root.findViewById(R.id.chipGroupKategori);
        rvEntries = root.findViewById(R.id.rvEntries);
        progressBar = root.findViewById(R.id.progressBar);
        tvProgress = root.findViewById(R.id.tvProgress);
        scrollLog = root.findViewById(R.id.scrollLog);
        tvLog = root.findViewById(R.id.tvLog);
        tvResult = root.findViewById(R.id.tvResult);
    }

    public View getRoot() { return root; }

    public static ActivityMainBinding inflate(LayoutInflater inflater) {
        View root = inflater.inflate(R.layout.activity_main, null, false);
        return new ActivityMainBinding(root);
    }
}
JAVA

# 4. compile R.java + binding stub + kotlin sources
find $W/gen -name '*.java' > $W/java-sources.txt
javac -cp "$ANDROID_JAR$CP" -d $W/classes @${W}/java-sources.txt
$KOTLINC -cp "$ANDROID_JAR$CP:$W/classes" -d $W/classes \
  app/src/main/java/com/hozinking/pakunpacker/*.kt
echo "--- classes ---"; find $W/classes -name '*.class' | wc -l

# 5. dex with d8 (classes di-jar dulu: d8 menolak file non-.class
# seperti META-INF/*.kotlin_module di dalam direktori).
jar cf $W/classes.jar -C $W/classes .
D8_INPUTS="$W/classes.jar"
for d in $W/aar/*/; do D8_INPUTS="$D8_INPUTS $d/classes.jar"; done
for j in "${JARS[@]}"; do D8_INPUTS="$D8_INPUTS $LIBS/$j"; done
D8_INPUTS="$D8_INPUTS $STDLIB"
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 \
  --lib $ANDROID_JAR --min-api 24 --output $W/dex \
  $D8_INPUTS
ls -la $W/dex/

# 6. masukkan dex ke apk, align, sign
python3 - "$W/app-unaligned.apk" "$W/dex/classes.dex" <<'PYEOF'
import sys, zipfile
apk, dex = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk, 'a', zipfile.ZIP_DEFLATED) as z:
    z.write(dex, 'classes.dex')
print("dex added")
PYEOF
$BT/zipalign -f 4 $W/app-unaligned.apk $W/app-aligned.apk
if [ ! -f $M/debug.keystore ]; then
  keytool -genkeypair -keystore $M/debug.keystore -alias androiddebugkey \
    -storepass android -keypass android -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" -noprompt
fi
$BT/apksigner sign --ks $M/debug.keystore --ks-pass pass:android \
  --key-pass pass:android --out $M/app-verify.apk $W/app-aligned.apk
$BT/apksigner verify --verbose $M/app-verify.apk
$AAPT2 dump badging $M/app-verify.apk | head -8
ls -la $M/app-verify.apk
echo BUILD_OK
