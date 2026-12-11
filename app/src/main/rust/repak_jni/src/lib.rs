//! repak_jni — JNI bridge tipis: repak 0.2.3 (Rust) <-> Kotlin.
//!
//! Satu-satunya logika .pak di sini adalah menerjemahkan panggilan JNI
//! ke API publik repak dan mengembalikan JSON string. TIDAK ADA parser
//! .pak sendiri di file ini — format ditangani repak sepenuhnya
//! (baca v2–v11, tulis v2–v9 + v11; v1/v6/v10 tidak pasti di repak).
//!
//! Aturan keras (prinsip SDE + mandat "all files" user 2026-12-11):
//! - SEMUA entri diekstrak / dikemas — tidak ada yang dilewati
//!   diam-diam. Setiap entri yang gagal dilaporkan beserta alasannya.
//! - Extract MENYUSUN PER PATH: file hasil ekstrak diletakkan di
//!   folder mengikuti persis path-nya di dalam .pak
//!   (`Game/Content/x.uasset` -> `<folder>/Game/Content/x.uasset`),
//!   tanpa mengubah nama/path. Struktur folder itulah yang dipakai
//!   ulang Repack dari Folder.
//! - Keamanan path: path absolut dan `..` DITOLAK sebelum menulis
//!   ke disk. (Catatan: guard anti-parent-directory ada di repak_cli,
//!   BUKAN di library repak — jadi guard diimplementasikan di sini
//!   di `safe_join`, dan diuji.)
//! - Tidak ada panic yang melewati JNI: setiap fungsi JNI dibungkus
//!   catch_unwind dan mengembalikan JSON error.
//! - Tidak ada muat-seluruh-.pak ke RAM: repak hanya parse index
//!   dulu, data dibaca per entri. BATAS YANG DIKETAHUI (repak API):
//!   `Entry::read_file` membaca SATU entri terkompresi utuh ke RAM
//!   native sebelum didekompresi, dan `PakWriter::write_file`
//!   menerima SATU file utuh. Jadi puncak RAM native ~= ukuran
//!   entri/file tunggal terbesar, BUKAN ukuran .pak. Itu dicatat
//!   di notes.md, bukan disembunyikan.
//! - Oodle TIDAK BISA dibaca di Android (oodle_loader tanpa cabang
//!   cfg android; tidak ada binary Oodle Android di OodleUE Sdk
//!   2.9.10). Entri Oodle dilaporkan gagal dengan alasan jelas.
//! - Tulis terenkripsi TIDAK didukung repak 0.2.3 (`Pak::write`
//!   mengabaikan kunci — parameter `_key`). Hasil repack dari .pak
//!   terenkripsi SELALU tidak terenkripsi, dan itu diperingatkan.
//!
//! JNI: fungsi-fungsi di bawah HARUS cocok persis dengan
//! `external fun` di `RepakEngine.kt`:
//!   Java_com_hozinking_pakunpacker_gtade_RepakEngine_repak*

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use aes::Aes256;
use aes::cipher::KeyInit;
use jni::objects::{JObject, JString, JValue};
use jni::sys::{jboolean, jint, jstring};
use jni::JNIEnv;
use repak::{Compression, PakBuilder, PakReader, Version};
use serde_json::{json, Value};

/// Nama file manifest yang ditulis Unpack Semua ke akar folder hasil
/// ekstrak. Berisi versi/mount/kompresi .pak asal + daftar SEMUA entri
/// beserta statusnya — dipakai Repack dari Folder untuk membangun
/// kembali .pak yang sama dan untuk mendeteksi folder yang tidak
/// lengkap (mis. ada entri Oodle yang gagal diekstrak).
const MANIFEST_NAME: &str = ".repak-manifest.json";

/// Versi pak default saat tidak ada manifest (GTA DE = UE 4.26 = v11).
const DEFAULT_VERSION: u32 = 11;

/// Mount point default saat tidak ada manifest.
const DEFAULT_MOUNT: &str = "../../../";

/// Batas ukuran SATU file saat pack (fs::read memuat utuh ke RAM
/// native — batas ini BISA ditegakkan karena kita stat file dulu).
/// File yang lebih besar ditolak dengan pesan jelas, bukan crash.
const MAX_PACK_FILE_BYTES: u64 = 1 << 30; // 1 GiB

/// Versi repak yang dipakai (dari repak/Cargo.toml di tag v0.2.3).
const REPAK_VERSION: &str = "repak 0.2.3";

/// Tanda batal untuk operasi panjang (di-set dari Kotlin).
static CANCEL: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// Util JNI
// ---------------------------------------------------------------------------

fn jstring_to_string(env: &mut JNIEnv, s: JString) -> String {
    if s.is_null() {
        return String::new();
    }
    match env.get_string(&s) {
        Ok(js) => js.to_str().unwrap_or("").to_string(),
        Err(_) => {
            let _ = env.exception_clear();
            String::new()
        }
    }
}

fn new_jstring(env: &mut JNIEnv, text: &str) -> jstring {
    match env.new_string(text) {
        Ok(s) => s.into_raw(),
        Err(_) => {
            let _ = env.exception_clear();
            match env.new_string("{\"ok\":false,\"error\":\"out of memory\"}") {
                Ok(s) => s.into_raw(),
                Err(_) => std::ptr::null_mut(),
            }
        }
    }
}

fn json_err(message: &str) -> String {
    json!({"ok": false, "error": message}).to_string()
}

/// Pembungkus JNI: jalankan closure (yang menerima &mut JNIEnv),
/// tangkap panic (catch_unwind) maupun Err, kembalikan jstring
/// berisi JSON. Tidak ada panic yang boleh menyeberang ke JVM.
fn run_jni<F>(env: &mut JNIEnv, f: F) -> jstring
where
    F: FnOnce(&mut JNIEnv) -> Result<String, String>,
{
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut *env)));
    let text = match result {
        Ok(Ok(t)) => t,
        Ok(Err(msg)) => json_err(&msg),
        Err(_) => json_err("Kesalahan internal native (panic).").to_string(),
    };
    let _ = env.exception_clear();
    new_jstring(env, &text)
}

/// Panggil balik progres ke Kotlin (`RepakEngine.onNativeProgress`).
/// Best-effort: gagal panggil = diabaikan, operasi tetap jalan.
fn call_progress(env: &mut JNIEnv, done: i64, total: i64, name: &str) {
    let cls = match env.find_class("com/hozinking/pakunpacker/gtade/RepakEngine") {
        Ok(c) => c,
        Err(_) => {
            let _ = env.exception_clear();
            return;
        }
    };
    let jname = match env.new_string(name) {
        Ok(s) => s,
        Err(_) => {
            let _ = env.exception_clear();
            return;
        }
    };
    let _ = env.call_static_method(
        cls,
        "onNativeProgress",
        "(JJLjava/lang/String;)V",
        &[
            JValue::Long(done),
            JValue::Long(total),
            JValue::Object(&jname),
        ],
    );
    let _ = env.exception_clear();
}

// ---------------------------------------------------------------------------
// Pemetaan repak <-> JSON
// ---------------------------------------------------------------------------

fn version_number(v: Version) -> u32 {
    match v {
        Version::V0 => 0,
        Version::V1 => 1,
        Version::V2 => 2,
        Version::V3 => 3,
        Version::V4 => 4,
        Version::V5 => 5,
        Version::V6 => 6,
        Version::V7 => 7,
        Version::V8A | Version::V8B => 8,
        Version::V9 => 9,
        Version::V10 => 10,
        Version::V11 => 11,
    }
}

fn version_from_number(n: u32) -> Result<Version, String> {
    match n {
        2 => Ok(Version::V2),
        3 => Ok(Version::V3),
        4 => Ok(Version::V4),
        5 => Ok(Version::V5),
        6 => Err("Versi pak 6 tidak didukung tulis oleh repak (status tidak pasti).".to_string()),
        7 => Ok(Version::V7),
        8 => Ok(Version::V8B),
        9 => Ok(Version::V9),
        10 => Err("Versi pak 10 tidak didukung tulis oleh repak (status tidak pasti).".to_string()),
        11 => Ok(Version::V11),
        _ => Err(format!("Versi pak {n} tidak didukung tulis oleh repak (didukung 2–9 dan 11).")),
    }
}

fn compression_name(c: Compression) -> &'static str {
    match c {
        Compression::Zlib => "Zlib",
        Compression::Gzip => "Gzip",
        Compression::Oodle => "Oodle",
        Compression::Zstd => "Zstd",
        Compression::LZ4 => "LZ4",
    }
}

/// Nama kompresi -> Option<Compression> untuk PakBuilder.
/// Ok(None) = simpan mentah tanpa kompresi ("none").
/// Oodle ditolak tegas saat menulis (tidak ada library di Android).
fn compression_from_name(s: &str) -> Result<Option<Compression>, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "none" | "" => Ok(None),
        "zlib" => Ok(Some(Compression::Zlib)),
        "gzip" => Ok(Some(Compression::Gzip)),
        "zstd" => Ok(Some(Compression::Zstd)),
        "lz4" => Ok(Some(Compression::LZ4)),
        "oodle" => Err(
            "Kompresi Oodle tidak didukung saat menulis di HP (butuh library Oodle resmi; tidak tersedia untuk Android)."
                .to_string(),
        ),
        other => Err(format!(
            "Kompresi tidak dikenal: {other} (pilih: none, zlib, gzip, zstd, lz4)."
        )),
    }
}

/// Kunci AES-256 dari hex 64 karakter (format KeyStoreDb). Awalan "0x"
/// ditoleransi. BUKAN base64 — Kotlin sudah menormalkan ke hex.
fn parse_key_hex(hex: &str) -> Result<Aes256, String> {
    let h = hex.trim().strip_prefix("0x").unwrap_or(hex.trim());
    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Kunci AES harus 64 karakter hex (AES-256).".to_string());
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Kunci AES bukan hex yang valid.".to_string())?;
    }
    Aes256::new_from_slice(&bytes)
        .map_err(|e| format!("Kunci AES tidak valid (harus 32 byte): {e}"))
}

fn open_reader(
    pak_path: &str,
    key_hex: Option<&str>,
) -> Result<(BufReader<File>, PakReader), String> {
    let file = File::open(pak_path)
        .map_err(|e| format!("Tidak bisa membuka file .pak: {e}"))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut builder = PakBuilder::new()
        .compression([Compression::Zlib, Compression::Gzip, Compression::Zstd, Compression::LZ4]);
    if let Some(hex) = key_hex {
        let key = parse_key_hex(hex)?;
        builder = builder.key(key);
    }
    // repak bisa PANIC saat mem-parse index corrupt — terutama saat
    // mendekripsi index terenkripsi yang ukurannya bukan kelipatan 16
    // (GenericArray::from_mut_slice di repak/src/pak.rs). Tangkap di
    // sini supaya panic tidak menyeberang ke JNI / crash aplikasi,
    // dan supaya satu kunci yang salah tidak menggagalkan try-keys
    // (parse_ok=false, lanjut ke kunci berikut).
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        builder.reader(&mut reader)
    }));
    let pak = match result {
        Ok(Ok(pak)) => pak,
        Ok(Err(e)) => return Err(friendly_repak_error(&e)),
        Err(_) => {
            return Err("repak gagal mem-parse index .pak (file mungkin corrupt, atau format index terenkripsi tidak sesuai standar UE — ukuran index bukan kelipatan 16).".to_string())
        }
    };
    Ok((reader, pak))
}

/// Baca satu entri dengan perlindungan panic: repak bisa panic saat
/// mendekripsi data entri corrupt (chunk bukan kelipatan 16). Ubah
/// panic jadi Err supaya satu entri rusak tidak menggagalkan seluruh
/// Unpack Semua — entri itu dicatat gagal beserta alasannya.
fn read_entry_guarded(
    reader: &PakReader,
    reader_file: &mut BufReader<File>,
    path: &str,
    writer: &mut BufWriter<File>,
) -> Result<(), String> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        reader.read_file(path, reader_file, writer)
    }));
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(friendly_repak_error(&e)),
        Err(_) => Err(
            "Entri corrupt: repak gagal membaca/mendekripsi entri ini (data tidak sesuai standar UE)."
                .to_string(),
        ),
    }
}

/// Pesan error repak -> Bahasa Indonesia yang jujur. Khusus Oodle:
/// jelaskan KENAPA tidak bisa (bukan sekadar "gagal").
fn friendly_repak_error(e: &repak::Error) -> String {
    match e {
        repak::Error::Oodle => "Entri ini memakai kompresi Oodle — belum didukung di HP (butuh library Oodle resmi; tidak tersedia untuk Android, dan oodle_loader tidak mendukung target Android).".to_string(),
        repak::Error::Encrypted => "Pak/entri ini terenkripsi — kunci AES salah atau belum dimasukkan.".to_string(),
        repak::Error::Aes => "Kunci AES tidak valid (harus kunci 256-bit sebagai hex/base64).".to_string(),
        repak::Error::Encryption => "Pak ini terenkripsi tapi dukungan enkripsi tidak aktif.".to_string(),
        repak::Error::Compression => "Pak ini terkompresi tapi dukungan kompresi tidak aktif.".to_string(),
        repak::Error::MissingEntry(p) => format!("Entri tidak ada di index .pak: {p}"),
        repak::Error::Magic(found) => format!("Bukan file .pak Unreal (magic {found:#x} bukan 0x5A6F12E1)."),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Keamanan path (guard anti-parent-directory — milik lapisan ini,
// BUKAN library repak; repak_cli punya guard sendiri, library tidak)
// ---------------------------------------------------------------------------

/// Gabung `rel` (path entri di dalam .pak) ke `out_dir` dengan aman.
/// Tolak: path kosong, absolut, mengandung komponen `..`, atau NUL.
/// Kembalikan path hasil; JANGAN PERNAH menulis di luar `out_dir`.
fn safe_join(out_dir: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err("path entri kosong / tidak valid".to_string());
    }
    let p = Path::new(rel);
    if p.is_absolute() || rel.starts_with('/') || rel.starts_with('\\') {
        return Err("path absolut ditolak".to_string());
    }
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => {
                return Err("path mengandung '..' (keluar dari folder tujuan) — ditolak".to_string())
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err("path absolut ditolak".to_string())
            }
        }
    }
    Ok(out_dir.join(p))
}

/// Normalisasi path relatif untuk manifest/pack: pakai '/' sebagai
/// pemisah, tanpa awalan "./".
fn normalize_rel(rel: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            parts.push(os.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

/// Jalan rekursif semua file di bawah `root` (kecuali manifest).
/// Kembalikan (path-relatif-dengan-'/', path-absolut), terurut.
fn walk_files(root: &Path) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) -> Result<(), String> {
        let entries = fs::read_dir(dir)
            .map_err(|e| format!("Tidak bisa membaca folder {}: {e}", dir.display()))?;
        let mut items: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        items.sort();
        for path in items {
            let md = fs::symlink_metadata(&path)
                .map_err(|e| format!("Tidak bisa membaca {}: {e}", path.display()))?;
            if md.file_type().is_symlink() {
                return Err(format!(
                    "Symlink ditolak saat pack (keamanan): {}",
                    path.display()
                ));
            }
            if md.is_dir() {
                walk(&path, root, out)?;
            } else if md.is_file() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| "path file di luar folder".to_string())?;
                let rel_s = normalize_rel(rel);
                if rel_s == MANIFEST_NAME {
                    continue; // manifest tidak ikut dikemas ke .pak
                }
                if rel_s.is_empty() {
                    continue;
                }
                out.push(rel_s);
            }
        }
        Ok(())
    }
    walk(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Operasi repak (dipanggil dari JNI; mengembalikan serde_json::Value)
// ---------------------------------------------------------------------------

/// Info .pak: versi, mount point, jumlah entri, ukuran file, metode
/// kompresi yang dipakai, status enkripsi. TIDAK membaca data entri.
fn repak_info(pak_path: &str, key_hex: Option<&str>) -> Result<Value, String> {
    let file_size = fs::metadata(pak_path)
        .map_err(|e| format!("Tidak bisa membaca file .pak: {e}"))?
        .len();
    let (_reader_file, reader) = open_reader(pak_path, key_hex)?;
    let compression: Vec<&str> = reader
        .used_compression()
        .iter()
        .map(|c| compression_name(*c))
        .collect();
    Ok(json!({
        "ok": true,
        "version": version_number(reader.version()),
        "mountPoint": reader.mount_point(),
        "numEntries": reader.files().len(),
        "fileSize": file_size,
        "compression": compression,
        "encryptedIndex": reader.encrypted_index(),
        "encryptionGuid": reader.encryption_guid().map(|g| format!("{g:032x}")),
        "pathHashSeed": reader.path_hash_seed(),
    }))
}

/// Daftar SEMUA path entri di dalam .pak.
///
/// BATAS YANG DIKETAHUI (repak 0.2.3): API publik repak TIDAK
/// menyediakan metadata per entri (ukuran/hash/kompresi per entri —
/// `Entry` bersifat pub(crate)). Jadi daftar ini hanya berisi path.
/// Ukuran per entri didapat dari filesystem SESUDAH extract (manifest
/// mencatatnya), atau dari daftar C++ Single Engine (v8–v11) bila
/// pak itu bisa dibaca jalur lama. Ini TIDAK mengurangi jaminan
/// "all files": extract/pack tetap menangani semua entri.
fn repak_list(pak_path: &str, key_hex: Option<&str>) -> Result<Value, String> {
    let (_reader_file, reader) = open_reader(pak_path, key_hex)?;
    let mut files = reader.files();
    files.sort();
    Ok(json!({
        "ok": true,
        "total": files.len(),
        "entries": files.iter().map(|p| json!({"path": p})).collect::<Vec<_>>(),
    }))
}

struct ManifestEntry {
    path: String,
    size: u64,
    status: &'static str,
    reason: String,
}

/// Tulis manifest `.repak-manifest.json` ke akar `out_dir`.
/// Manifest mencatat .pak asal (versi/mount/kompresi/enkripsi) +
/// SEMUA entri beserta statusnya — dipakai Repack dari Folder.
fn write_manifest(
    out_dir: &Path,
    source_pak_name: &str,
    pak_version: u32,
    mount_point: &str,
    compression: &[String],
    aes_encrypted: bool,
    entries: &[ManifestEntry],
) -> Result<(), String> {
    let doc = json!({
        "format": "pak-unpacker-repak-manifest",
        "version": 1,
        "sourcePak": source_pak_name,
        "pakVersion": pak_version,
        "mountPoint": mount_point,
        "compression": compression,
        "aesEncrypted": aes_encrypted,
        "entries": entries.iter().map(|e| json!({
            "path": e.path, "size": e.size, "status": e.status, "reason": e.reason,
        })).collect::<Vec<_>>(),
    });
    let text = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("Gagal menyusun manifest: {e}"))?;
    fs::write(out_dir.join(MANIFEST_NAME), text)
        .map_err(|e| format!("Tidak bisa menulis manifest: {e}"))?;
    Ok(())
}

/// Unpack Semua: ekstrak SEMUA entri ke `out_dir`, disusun per path
/// persis seperti di dalam .pak. Progres via callback JNI per entri;
/// batal via `repakCancel()` (diperiksa antar entri).
/// Entri yang gagal (mis. Oodle) dilaporkan di `failed` beserta
/// alasannya — TIDAK PERNAH dilewati diam-diam.
fn repak_extract_all(
    env: &mut JNIEnv,
    pak_path: &str,
    out_dir: &str,
    key_hex: Option<&str>,
) -> Result<Value, String> {
    CANCEL.store(false, Ordering::SeqCst);
    let out_path = Path::new(out_dir);
    fs::create_dir_all(out_path)
        .map_err(|e| format!("Tidak bisa membuat folder tujuan: {e}"))?;
    let (mut reader_file, reader) = open_reader(pak_path, key_hex)?;
    let pak_version = version_number(reader.version());
    let mount_point = reader.mount_point().to_string();
    let compression: Vec<String> = reader
        .used_compression()
        .iter()
        .map(|c| compression_name(*c).to_string())
        .collect();
    let aes_encrypted = reader.encrypted_index();
    let mut files = reader.files();
    files.sort();
    let total = files.len() as i64;

    let source_name = Path::new(pak_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.pak".to_string());

    let mut written: i64 = 0;
    let mut failed: Vec<Value> = Vec::new();
    let mut manifest_entries: Vec<ManifestEntry> = Vec::with_capacity(files.len());

    for (i, path) in files.iter().enumerate() {
        if CANCEL.load(Ordering::SeqCst) {
            return Ok(json!({
                "ok": false, "cancelled": true,
                "error": "Unpack dibatalkan pengguna.",
                "total": total, "written": written,
                "failed": failed,
            }));
        }
        call_progress(env, i as i64, total, path);
        let dest = match safe_join(out_path, path) {
            Ok(d) => d,
            Err(reason) => {
                failed.push(json!({"path": path, "reason": reason}));
                manifest_entries.push(ManifestEntry {
                    path: path.clone(),
                    size: 0,
                    status: "failed",
                    reason: "path tidak aman — ditolak".to_string(),
                });
                continue;
            }
        };
        if let Some(parent) = dest.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                let reason = format!("Tidak bisa membuat folder: {e}");
                failed.push(json!({"path": path, "reason": reason}));
                manifest_entries.push(ManifestEntry {
                    path: path.clone(),
                    size: 0,
                    status: "failed",
                    reason: "tidak bisa membuat folder".to_string(),
                });
                continue;
            }
        }
        let result = (|| -> Result<u64, String> {
            let out_file = File::create(&dest)
                .map_err(|e| format!("Tidak bisa membuat file: {e}"))?;
            let mut writer = BufWriter::with_capacity(64 * 1024, out_file);
            read_entry_guarded(&reader, &mut reader_file, path, &mut writer)?;
            writer
                .flush()
                .map_err(|e| format!("Gagal menulis file: {e}"))?;
            drop(writer);
            let size = fs::metadata(&dest)
                .map_err(|e| format!("Tidak bisa membaca hasil: {e}"))?
                .len();
            Ok(size)
        })();
        match result {
            Ok(size) => {
                written += 1;
                manifest_entries.push(ManifestEntry {
                    path: path.clone(),
                    size,
                    status: "ok",
                    reason: String::new(),
                });
            }
            Err(reason) => {
                let _ = fs::remove_file(&dest); // hapus file setengah jadi
                failed.push(json!({"path": path, "reason": reason}));
                manifest_entries.push(ManifestEntry {
                    path: path.clone(),
                    size: 0,
                    status: "failed",
                    reason: "gagal diekstrak".to_string(),
                });
            }
        }
    }
    call_progress(env, total, total, "");

    let manifest_result = write_manifest(
        out_path,
        &source_name,
        pak_version,
        &mount_point,
        &compression,
        aes_encrypted,
        &manifest_entries,
    );
    let (manifest_ok, manifest_error) = match manifest_result {
        Ok(()) => (true, Value::Null),
        Err(e) => (false, Value::String(e)),
    };
    Ok(json!({
        "ok": true,
        "total": total,
        "written": written,
        "failed": failed,
        "manifest": manifest_ok,
        "manifestError": manifest_error,
        "pakVersion": pak_version,
        "mountPoint": mount_point,
        "compression": compression,
        "aesEncrypted": aes_encrypted,
    }))
}

/// Ekstrak SATU entri ke file `out_file` (dipakai Export satu entri).
fn repak_extract_one(
    pak_path: &str,
    entry_path: &str,
    out_file: &str,
    key_hex: Option<&str>,
) -> Result<Value, String> {
    let (mut reader_file, reader) = open_reader(pak_path, key_hex)?;
    let out = Path::new(out_file);
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Tidak bisa membuat folder tujuan: {e}"))?;
    }
    let f = File::create(out).map_err(|e| format!("Tidak bisa membuat file: {e}"))?;
    let mut writer = BufWriter::with_capacity(64 * 1024, f);
    read_entry_guarded(&reader, &mut reader_file, entry_path, &mut writer)?;
    writer
        .flush()
        .map_err(|e| format!("Gagal menulis file: {e}"))?;
    drop(writer);
    let size = fs::metadata(out)
        .map_err(|e| format!("Tidak bisa membaca hasil: {e}"))?
        .len();
    Ok(json!({"ok": true, "path": entry_path, "size": size}))
}

// ---------------------------------------------------------------------------
// Pembuktian kunci AES (SHA-1 index) — cerminan persis aturan C++ v1.4.0
// (gtade_repack.cpp LoadEpicPak):
//   - index terenkripsi: SHA-1 CIPHERTEXT dan SHA-1 PLAINTEXT
//     (sesudah dekripsi AES-256-ECB) dicoba; salah satu harus cocok
//     dengan hash footer — tool pembuat pak berbeda konvensi.
//   - index polos: SHA-1 index harus cocok dengan footer.
//   - kunci HANYA terbukti bila SHA-1 cocok DAN repak berhasil
//     mem-parse index dengan kunci itu. repak sendiri TIDAK
//     memverifikasi hash index saat baca (ada "TODO verify hash"
//     di kodenya), jadi SHA-1 diperiksa di sini.
// ---------------------------------------------------------------------------

use sha1::{Digest, Sha1};

struct FooterInfo {
    version: u32,
    index_offset: u64,
    index_size: u64,
    index_hash_hex: String,
    index_encrypted: bool,
}

fn read_u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn read_u64le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse footer Epic dari tail file — cerminan ParseStdFooter C++.
/// Footer WAJIB berakhir tepat di EOF.
fn read_footer(pak_path: &str) -> Result<FooterInfo, String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open(pak_path).map_err(|e| format!("Tidak bisa membuka file .pak: {e}"))?;
    let file_size = f
        .metadata()
        .map_err(|e| format!("Tidak bisa membaca file .pak: {e}"))?
        .len();
    if file_size < 61 {
        return Err("File terlalu kecil untuk menjadi .pak Unreal.".to_string());
    }
    let tail_len = file_size.min(512) as usize;
    let mut tail = vec![0u8; tail_len];
    f.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|e| format!("Tidak bisa membaca footer .pak: {e}"))?;
    f.read_exact(&mut tail)
        .map_err(|e| format!("Tidak bisa membaca footer .pak: {e}"))?;

    const MAGIC: [u8; 4] = [0xE1, 0x12, 0x6F, 0x5A];
    let mut i = 0usize;
    while i + 4 <= tail_len {
        if tail[i..i + 4] != MAGIC {
            i += 1;
            continue;
        }
        // Butuh GUID (16) + flag enkripsi (1) sebelum magic.
        if i < 17 {
            i += 1;
            continue;
        }
        if i + 4 + 4 + 8 + 8 + 20 > tail_len {
            i += 1;
            continue;
        }
        let p = i + 4;
        let version = read_u32le(&tail[p..p + 4]);
        if !(1..=99).contains(&version) {
            i += 1;
            continue;
        }
        let index_offset = read_u64le(&tail[p + 4..p + 12]);
        let index_size = read_u64le(&tail[p + 12..p + 20]);
        let index_hash_hex = hex_of(&tail[p + 20..p + 40]);
        let footer_size = (tail_len - i) + 17;
        let mut q = p + 40;
        if version == 9 {
            if footer_size != 222 {
                i += 1;
                continue;
            }
            q += 1; // byte frozen
        } else if version == 8 {
            if footer_size != 189 && footer_size != 221 {
                i += 1;
                continue;
            }
        } else if footer_size < 61 {
            i += 1;
            continue;
        }
        let slot_count = if version == 8 && footer_size == 189 { 4 } else { 5 };
        if version >= 8 {
            if q + slot_count * 32 > tail_len {
                i += 1;
                continue;
            }
            q += slot_count * 32;
        }
        if q != tail_len {
            i += 1;
            continue;
        }
        return Ok(FooterInfo {
            version,
            index_offset,
            index_size,
            index_hash_hex,
            index_encrypted: tail[i - 1] == 1,
        });
    }
    Err("Footer .pak Unreal tidak ditemukan (magic/footer tidak ditemukan).".to_string())
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    hex_of(&h.finalize())
}

fn aes_ecb_decrypt_in_place(key: &Aes256, data: &mut [u8]) -> Result<(), String> {
    use aes::cipher::BlockDecrypt;
    if data.len() % 16 != 0 {
        return Err("Panjang data bukan kelipatan 16 byte (AES-256-ECB).".to_string());
    }
    // ECB: tiap blok 16 byte didekripsi independen (sama seperti C++).
    for chunk in data.chunks_mut(16) {
        let mut block = aes::Block::clone_from_slice(chunk);
        key.decrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }
    Ok(())
}

struct VerifyOutcome {
    proven: bool,
    reason: String,
    cipher_matches: bool,
    plain_matches: bool,
    parse_ok: bool,
}

/// Buktikan SATU kunci AES untuk satu .pak.
/// Mengembalikan proven=true hanya bila SHA-1 cocok DAN repak
/// berhasil mem-parse index dengan kunci itu.
fn verify_key_internal(pak_path: &str, key_hex: &str) -> Result<VerifyOutcome, String> {
    let footer = read_footer(pak_path)?;
    if footer.index_size > 64 * 1024 * 1024 {
        return Err("Index pak terlalu besar (> 64 MB). File ditolak.".to_string());
    }
    if footer.index_offset == 0
        || footer.index_size == 0
        || footer.index_offset + footer.index_size
            > fs::metadata(pak_path)
                .map_err(|e| format!("Tidak bisa membaca file .pak: {e}"))?
                .len()
    {
        return Err("Index pak di luar ukuran file. File corrupt.".to_string());
    }
    // Baca index utuh (dibatasi 64 MB — sama seperti C++).
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open(pak_path).map_err(|e| format!("Tidak bisa membuka file .pak: {e}"))?;
    f.seek(SeekFrom::Start(footer.index_offset))
        .map_err(|e| format!("Tidak bisa membaca index pak: {e}"))?;
    let mut index = vec![0u8; footer.index_size as usize];
    f.read_exact(&mut index)
        .map_err(|e| format!("Tidak bisa membaca index pak: {e}"))?;

    let cipher_matches: bool;
    let plain_matches: bool;
    if footer.index_encrypted {
        let key = parse_key_hex(key_hex)?;
        cipher_matches = sha1_hex(&index) == footer.index_hash_hex;
        if index.len() % 16 != 0 {
            return Err("Index terenkripsi ukurannya bukan kelipatan 16 byte. File corrupt.".to_string());
        }
        let mut plain = index.clone();
        aes_ecb_decrypt_in_place(&key, &mut plain)?;
        plain_matches = sha1_hex(&plain) == footer.index_hash_hex;
    } else {
        plain_matches = sha1_hex(&index) == footer.index_hash_hex;
        cipher_matches = plain_matches;
    }
    let sha_ok = cipher_matches || plain_matches;

    // Gerbang kedua: repak harus bisa mem-parse index dengan kunci ini.
    // Kunci salah -> dekripsi menghasilkan sampah -> parse gagal.
    // (Untuk pak tidak terenkripsi, kunci tidak relevan — parse tanpa kunci.)
    let key_for_parse = if footer.index_encrypted { Some(key_hex) } else { None };
    let parse_ok = match open_reader(pak_path, key_for_parse) {
        Ok(_) => true,
        Err(_) => false,
    };
    let proven = sha_ok && parse_ok;
    let reason = if proven {
        "Kunci terbukti: SHA-1 index cocok dengan footer dan index berhasil di-parse.".to_string()
    } else if !sha_ok {
        "Kunci AES salah (SHA-1 index tidak cocok dengan footer) — atau index corrupt.".to_string()
    } else {
        "Kunci AES salah (index tidak bisa di-parse dengan kunci ini).".to_string()
    };
    Ok(VerifyOutcome {
        proven,
        reason,
        cipher_matches,
        plain_matches,
        parse_ok,
    })
}

fn verify_key_value(pak_path: &str, key_hex: &str) -> Result<Value, String> {
    let footer = read_footer(pak_path)?;
    let outcome = verify_key_internal(pak_path, key_hex)?;
    Ok(json!({
        "ok": true,
        "proven": outcome.proven,
        "reason": outcome.reason,
        "version": footer.version,
        "encrypted": footer.index_encrypted,
        "cipherMatches": outcome.cipher_matches,
        "plainMatches": outcome.plain_matches,
        "parseOk": outcome.parse_ok,
    }))
}

/// Batas kandidat yang dicoba sekali jalan. 15 kandidat (kasus user)
/// jauh di bawah batas; batas ini mencegah jalan berjam-jam bila SQL
/// berisi ribuan baris belum terbukti.
const MAX_KEY_TRIES: usize = 200;

/// Coba daftar kunci (hex, JSON array) satu per satu sampai ada yang
/// terbukti. Mengembalikan kunci pertama yang terbukti, atau
/// proven=false sesudah semua dicoba.
fn try_keys_internal(pak_path: &str, keys_json: &str) -> Result<Value, String> {
    let keys: Vec<String> = serde_json::from_str(keys_json)
        .map_err(|_| "Daftar kunci tidak valid (harus JSON array berisi string hex).".to_string())?;
    // Deduplikasi (normalisasi lowercase) — kunci yang sama tidak
    // dicoba dua kali.
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut uniq: Vec<String> = Vec::new();
    for k in keys {
        let norm = k.trim().to_lowercase();
        if norm.is_empty() || !seen.insert(norm.clone()) {
            continue;
        }
        uniq.push(norm);
    }
    let truncated = uniq.len() > MAX_KEY_TRIES;
    let tried_list = if truncated {
        uniq[..MAX_KEY_TRIES].to_vec()
    } else {
        uniq
    };
    // Footer dibaca sekali dulu: bila struktur .pak rusak, tidak ada
    // kunci yang bisa membuktikan apa pun — gagal cepat.
    let footer = read_footer(pak_path)?;
    let mut tried = 0usize;
    for key_hex in &tried_list {
        tried += 1;
        match verify_key_internal(pak_path, key_hex) {
            Ok(outcome) => {
                if outcome.proven {
                    return Ok(json!({
                        "ok": true,
                        "proven": true,
                        "keyHex": key_hex,
                        "tried": tried,
                        "truncated": truncated,
                        "version": footer.version,
                        "reason": outcome.reason,
                    }));
                }
            }
            Err(e) => {
                // Error struktural (bukan "kunci salah"): hentikan —
                // kunci lain tidak akan mengubah keadaan file.
                if e.contains("terlalu besar") || e.contains("di luar ukuran") || e.contains("kelipatan 16") {
                    return Err(e);
                }
                // Error lain (mis. format kunci) -> lewati kunci ini.
                continue;
            }
        }
    }
    Ok(json!({
        "ok": true,
        "proven": false,
        "tried": tried,
        "truncated": truncated,
        "version": footer.version,
        "reason": if tried == 0 {
            "Tidak ada kunci yang bisa dicoba.".to_string()
        } else {
            format!("{tried} kunci dicoba, tidak ada yang cocok (SHA-1 tidak cocok / index tidak bisa di-parse).")
        },
    }))
}

// ---------------------------------------------------------------------------
// Repack dari Folder (folder hasil Unpack Semua -> .pak baru)
// ---------------------------------------------------------------------------

struct Manifest {
    pak_version: u32,
    mount_point: String,
    compression: Vec<String>,
    aes_encrypted: bool,
    entries: Vec<ManifestRow>,
}

struct ManifestRow {
    path: String,
    status: String,
}

fn read_manifest(folder: &Path) -> Result<Option<Manifest>, String> {
    let path = folder.join(MANIFEST_NAME);
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("Tidak bisa membaca manifest {MANIFEST_NAME}: {e}"))?;
    let doc: Value = serde_json::from_str(&text)
        .map_err(|e| format!("Manifest {MANIFEST_NAME} rusak (JSON tidak valid): {e}"))?;
    let entries = doc
        .get("entries")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    let path = e.get("path")?.as_str()?.to_string();
                    let status = e
                        .get("status")
                        .and_then(|s| s.as_str())
                        .unwrap_or("ok")
                        .to_string();
                    Some(ManifestRow { path, status })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(Some(Manifest {
        pak_version: doc.get("pakVersion").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
        mount_point: doc
            .get("mountPoint")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        compression: doc
            .get("compression")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        aes_encrypted: doc
            .get("aesEncrypted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        entries,
    }))
}

/// Periksa folder sebelum repack: manifest ada? file "ok" lengkap?
/// dipakai Kotlin untuk konfirmasi bila ada entri yang tidak lengkap.
fn repak_check_folder(folder: &str) -> Result<Value, String> {
    let root = Path::new(folder);
    if !root.is_dir() {
        return Err("Folder tidak ditemukan.".to_string());
    }
    let manifest = read_manifest(root)?;
    let files = walk_files(root)?;
    let mut missing_ok: Vec<String> = Vec::new();
    let mut missing_failed: Vec<String> = Vec::new();
    let mut manifest_info = Value::Null;
    if let Some(m) = &manifest {
        let have: BTreeSet<&str> = files.iter().map(|s| s.as_str()).collect();
        for row in &m.entries {
            if have.contains(row.path.as_str()) {
                continue;
            }
            if row.status == "ok" {
                missing_ok.push(row.path.clone());
            } else {
                missing_failed.push(row.path.clone());
            }
        }
        manifest_info = json!({
            "present": true,
            "pakVersion": m.pak_version,
            "mountPoint": m.mount_point,
            "compression": m.compression,
            "aesEncrypted": m.aes_encrypted,
            "entries": m.entries.len(),
        });
    }
    Ok(json!({
        "ok": true,
        "files": files.len(),
        "manifest": manifest_info,
        "missingOk": missing_ok,
        "missingFailed": missing_failed,
        "complete": missing_ok.is_empty(),
    }))
}

/// Repack dari Folder: kemas SEMUA file di folder (rekursif, path
/// relatif terhadap folder) menjadi .pak baru. Manifest dipakai
/// untuk mengembalikan versi/mount point/kompresi asal; bila tidak
/// ada manifest, dipakai default (V11, mount Game/, Zlib).
/// Hasil .pak diverifikasi dengan membacanya kembali dan membandingkan
/// daftar entrinya dengan daftar file yang dikemas.
/// BATAS YANG DIKETAHUI (repak 0.2.3): hasil TIDAK terenkripsi walau
/// .pak asal terenkripsi; entri gagal dari manifest TIDAK ikut bila
/// allow_incomplete=false, pack DITOLAK sampai user konfirmasi.
fn repak_pack(
    env: &mut JNIEnv,
    folder: &str,
    out_pak: &str,
    version_param: i32,
    mount_param: &str,
    compression_param: &str,
    allow_incomplete: bool,
) -> Result<Value, String> {
    CANCEL.store(false, Ordering::SeqCst);
    let root = Path::new(folder);
    if !root.is_dir() {
        return Err("Folder tidak ditemukan.".to_string());
    }
    let manifest = read_manifest(root)?;
    let files = walk_files(root)?;
    if files.is_empty() {
        return Err("Folder kosong — tidak ada file yang bisa dikemas.".to_string());
    }
    // Jaminan "all files": bila manifest ada, file "ok" WAJIB ada.
    let mut missing_ok: Vec<String> = Vec::new();
    let mut missing_failed: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    if let Some(m) = &manifest {
        let have: BTreeSet<&str> = files.iter().map(|s| s.as_str()).collect();
        for row in &m.entries {
            if have.contains(row.path.as_str()) {
                continue;
            }
            if row.status == "ok" {
                missing_ok.push(row.path.clone());
            } else {
                missing_failed.push(row.path.clone());
            }
        }
        if m.aes_encrypted {
            warnings.push(
                "Pak asal terenkripsi — hasil repack TIDAK terenkripsi (repak 0.2.3 belum bisa menulis enkripsi).".to_string(),
            );
        }
    }
    if !missing_ok.is_empty() {
        return Ok(json!({
            "ok": false,
            "error": format!(
                "Folder tidak lengkap: {} file dari .pak asal tidak ada di folder (mis. {}). Unpack ulang atau kembalikan file itu dulu — repack dibatalkan supaya tidak menghasilkan .pak yang diam-diam tidak lengkap.",
                missing_ok.len(),
                missing_ok.first().cloned().unwrap_or_default()
            ),
            "missingOk": missing_ok,
            "incomplete": false,
        }));
    }
    if !missing_failed.is_empty() && !allow_incomplete {
        return Ok(json!({
            "ok": false,
            "incomplete": true,
            "error": format!(
                "{} entri dari .pak asal tidak ada di folder karena gagal diekstrak sebelumnya (mis. Oodle): {}. Repack tanpa entri itu, atau batal?",
                missing_failed.len(),
                missing_failed.first().cloned().unwrap_or_default()
            ),
            "missingFailed": missing_failed,
            "files": files.len(),
        }));
    }
    if !missing_failed.is_empty() {
        warnings.push(format!(
            "{} entri dari .pak asal tidak ikut di .pak baru (gagal diekstrak sebelumnya, mis. Oodle): {}.",
            missing_failed.len(),
            missing_failed.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        ));
    }

    // Versi / mount / kompresi: parameter eksplisit > manifest > default.
    let version_num: u32 = if version_param != 0 {
        version_param as u32
    } else if let Some(m) = &manifest {
        if m.pak_version != 0 {
            m.pak_version
        } else {
            DEFAULT_VERSION
        }
    } else {
        DEFAULT_VERSION
    };
    let version = version_from_number(version_num)?;
    let mount_point: String = if !mount_param.trim().is_empty() {
        normalize_rel(Path::new(mount_param))
    } else if let Some(m) = &manifest {
        if !m.mount_point.is_empty() {
            m.mount_point.clone()
        } else {
            DEFAULT_MOUNT.to_string()
        }
    } else {
        DEFAULT_MOUNT.to_string()
    };
    // Kompresi: parameter eksplisit > manifest > default Zlib.
    // Option<Compression>: None = simpan mentah (tanpa kompresi).
    // PakBuilder::compression menerima IntoIterator — Option<Compression>
    // memberi 0 atau 1 item, jadi None berarti "tanpa kompresi".
    let compression: Option<Compression> = if compression_param.eq_ignore_ascii_case("auto") {
        let from_manifest = manifest.as_ref().and_then(|m| {
            // "none" di manifest = simpan mentah.
            if m.compression.iter().any(|c| c.eq_ignore_ascii_case("none")) {
                return Some(None);
            }
            m.compression
                .iter()
                .find_map(|c| {
                    if c.eq_ignore_ascii_case("oodle") {
                        return None;
                    }
                    compression_from_name(c).ok().flatten()
                })
                .map(Some)
        });
        from_manifest.unwrap_or(Some(Compression::Zlib))
    } else {
        compression_from_name(compression_param)?
    };

    let out_path = Path::new(out_pak);
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Tidak bisa membuat folder tujuan: {e}"))?;
    }
    // Ukuran file total dihitung dulu — file raksasa ditolak sebelum
    // menulis setengah .pak (batas 512 MB/file; entri repak dibaca
    // utuh ke RAM saat menulis).
    for rel in &files {
        let meta = fs::metadata(root.join(rel))
            .map_err(|e| format!("Tidak bisa membaca {rel}: {e}"))?;
        if meta.len() > MAX_PACK_FILE_BYTES {
            return Err(format!(
                "File {rel} terlalu besar ({} MB > 512 MB) untuk ditulis repak — entri repak dibaca utuh ke RAM saat menulis.",
                meta.len() / (1024 * 1024)
            ));
        }
    }

    {
        let out_file = File::create(out_path)
            .map_err(|e| format!("Tidak bisa membuat file .pak baru: {e}"))?;
        let writer = BufWriter::with_capacity(64 * 1024, out_file);
        // writer() mengambil writer by value; write_index() mengembalikan
        // writernya kembali setelah index selesai ditulis.
        let mut pak_writer = PakBuilder::new()
            .compression(compression)
            .writer(writer, version, mount_point.clone(), None);
        let total = files.len() as i64;
        let mut written: i64 = 0;
        for (i, rel) in files.iter().enumerate() {
            if CANCEL.load(Ordering::SeqCst) {
                drop(pak_writer);
                let _ = fs::remove_file(out_path);
                return Ok(json!({
                    "ok": false, "cancelled": true,
                    "error": "Repack dibatalkan pengguna.",
                    "written": written,
                }));
            }
            call_progress(env, i as i64, total, rel);
            let abs = root.join(rel);
            let data = fs::read(&abs)
                .map_err(|e| format!("Tidak bisa membaca {rel}: {e}"))?;
            pak_writer
                .write_file(rel, true, &data)
                .map_err(|e| friendly_repak_error(&e))?;
            written += 1;
        }
        call_progress(env, total, total, "");
        let mut writer = pak_writer
            .write_index()
            .map_err(|e| friendly_repak_error(&e))?;
        writer
            .flush()
            .map_err(|e| format!("Gagal menulis file .pak: {e}"))?;
    }

    // Verifikasi: buka .pak hasil, bandingkan daftar entri dengan
    // daftar file yang dikemas.
    let (_vf, vreader) = open_reader(out_pak, None)?;
    let mut got: Vec<String> = vreader.files();
    got.sort();
    let mut want = files.clone();
    want.sort();
    if got != want {
        return Err(format!(
            "Verifikasi repack gagal: .pak hasil berisi {} entri, seharusnya {} — file .pak hasil tidak dipakai.",
            got.len(),
            want.len()
        ));
    }
    let out_size = fs::metadata(out_path)
        .map_err(|e| format!("Tidak bisa membaca hasil: {e}"))?
        .len();
    Ok(json!({
        "ok": true,
        "written": files.len(),
        "outSize": out_size,
        "version": version_num,
        "mountPoint": mount_point,
        "compression": compression.map(compression_name).unwrap_or("None"),
        "verified": true,
        "warnings": warnings,
    }))
}

// ---------------------------------------------------------------------------
// JNI exports — nama WAJIB sama persis dengan deklarasi Kotlin di
// RepakEngine.kt (package com.hozinking.pakunpacker.gtade).
// ---------------------------------------------------------------------------

/// Kunci kosong ("") atau "null" = tanpa kunci.
fn opt_key(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("null") {
        None
    } else {
        Some(t)
    }
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakVersion(
    mut env: JNIEnv,
    _this: JObject,
) -> jstring {
    run_jni(&mut env, |_env| Ok(REPAK_VERSION.to_string()))
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakInfo(
    mut env: JNIEnv,
    _this: JObject,
    pak_path: JString,
    key_hex: JString,
) -> jstring {
    let pak = jstring_to_string(&mut env, pak_path);
    let key = jstring_to_string(&mut env, key_hex);
    let k = opt_key(&key).map(|s| s.to_string());
    run_jni(&mut env, |_env| {
        let v = repak_info(&pak, k.as_deref())?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakList(
    mut env: JNIEnv,
    _this: JObject,
    pak_path: JString,
    key_hex: JString,
) -> jstring {
    let pak = jstring_to_string(&mut env, pak_path);
    let key = jstring_to_string(&mut env, key_hex);
    let k = opt_key(&key).map(|s| s.to_string());
    run_jni(&mut env, |_env| {
        let v = repak_list(&pak, k.as_deref())?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakExtractAll(
    mut env: JNIEnv,
    _this: JObject,
    pak_path: JString,
    out_dir: JString,
    key_hex: JString,
) -> jstring {
    let pak = jstring_to_string(&mut env, pak_path);
    let out = jstring_to_string(&mut env, out_dir);
    let key = jstring_to_string(&mut env, key_hex);
    let k = opt_key(&key).map(|s| s.to_string());
    run_jni(&mut env, |env| {
        let v = repak_extract_all(env, &pak, &out, k.as_deref())?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakExtractOne(
    mut env: JNIEnv,
    _this: JObject,
    pak_path: JString,
    entry_path: JString,
    out_file: JString,
    key_hex: JString,
) -> jstring {
    let pak = jstring_to_string(&mut env, pak_path);
    let entry = jstring_to_string(&mut env, entry_path);
    let out = jstring_to_string(&mut env, out_file);
    let key = jstring_to_string(&mut env, key_hex);
    let k = opt_key(&key).map(|s| s.to_string());
    run_jni(&mut env, |_env| {
        let v = repak_extract_one(&pak, &entry, &out, k.as_deref())?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakCheckFolder(
    mut env: JNIEnv,
    _this: JObject,
    folder: JString,
) -> jstring {
    let f = jstring_to_string(&mut env, folder);
    run_jni(&mut env, |_env| {
        let v = repak_check_folder(&f)?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakPack(
    mut env: JNIEnv,
    _this: JObject,
    folder: JString,
    out_pak: JString,
    version: jint,
    mount_point: JString,
    compression: JString,
    allow_incomplete: jboolean,
) -> jstring {
    let f = jstring_to_string(&mut env, folder);
    let o = jstring_to_string(&mut env, out_pak);
    let m = jstring_to_string(&mut env, mount_point);
    let c = jstring_to_string(&mut env, compression);
    run_jni(&mut env, |env| {
        let v = repak_pack(env, &f, &o, version, &m, &c, allow_incomplete != 0)?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakVerifyKey(
    mut env: JNIEnv,
    _this: JObject,
    pak_path: JString,
    key_hex: JString,
) -> jstring {
    let pak = jstring_to_string(&mut env, pak_path);
    let key = jstring_to_string(&mut env, key_hex);
    run_jni(&mut env, |_env| {
        let v = verify_key_value(&pak, &key)?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakTryKeys(
    mut env: JNIEnv,
    _this: JObject,
    pak_path: JString,
    keys_json: JString,
) -> jstring {
    let pak = jstring_to_string(&mut env, pak_path);
    let keys = jstring_to_string(&mut env, keys_json);
    run_jni(&mut env, |_env| {
        let v = try_keys_internal(&pak, &keys)?;
        serde_json::to_string(&v).map_err(|e| e.to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hozinking_pakunpacker_gtade_RepakEngine_repakCancel(
    _env: JNIEnv,
    _this: JObject,
) {
    CANCEL.store(true, Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Tes unit — dijalankan di host dengan `cargo test`.
// .pak sintetis dibuat dengan repak sendiri (pack -> unpack ->
// bandingkan byte). TIDAK ada file .pak asli di mesin ini.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;

    // Tes memakai satu file .pak bersama; serialisasikan agar
    // test paralel tidak berebut.
    static LOCK: Mutex<()> = Mutex::new(());

    fn test_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("repak_jni_test_{name}"));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Buat folder sumber dengan entri bersarang, lalu pack menjadi .pak.
    fn make_pak(
        dir: &std::path::Path,
        version: u32,
        comp: Option<Compression>,
    ) -> std::path::PathBuf {
        let src = dir.join("src");
        fs::create_dir_all(src.join("Game/Content/Sub")).unwrap();
        fs::create_dir_all(src.join("Game/Config")).unwrap();
        fs::write(src.join("Game/Content/a.uasset"), b"UASSET-DATA-0123456789").unwrap();
        fs::write(src.join("Game/Content/Sub/b.uexp"), vec![0u8; 1000]).unwrap();
        fs::write(src.join("Game/Config/c.ini"), "[Section]\nKey=Value\n").unwrap();
        fs::write(src.join("empty.bin"), b"").unwrap();
        fs::write(src.join("Game/Content/nama unicode 你好.txt"), "unicode".as_bytes()).unwrap();
        let out = dir.join("test.pak");
        let out_file = File::create(&out).unwrap();
        let writer = BufWriter::new(out_file);
        let mut pw = PakBuilder::new().compression(comp).writer(
            writer,
            version_from_number(version).unwrap(),
            "Game".into(),
            None,
        );
        let files = walk_files(&src).unwrap();
        assert!(!files.is_empty(), "walk_files kosong");
        for rel in &files {
            let data = fs::read(src.join(rel)).unwrap();
            pw.write_file(rel, true, &data).unwrap();
        }
        let mut writer = pw.write_index().unwrap();
        writer.flush().unwrap();
        out
    }

    #[test]
    fn roundtrip_v11_zlib() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = test_dir("v11z");
        let pak = make_pak(&dir, 11, Some(Compression::Zlib));
        let info = repak_info(pak.to_str().unwrap(), None).unwrap();
        assert_eq!(info["version"], 11);
        assert_eq!(info["numEntries"], 5);
        let list = repak_list(pak.to_str().unwrap(), None).unwrap();
        assert_eq!(list["total"], 5);
        let out = dir.join("extracted");
        // repak_extract_all butuh JNIEnv untuk progres — tidak ada di
        // tes host; uji extract per entri lewat read_file langsung.
        let (mut f, reader) = open_reader(pak.to_str().unwrap(), None).unwrap();
        let mut dest = out.join("Game/Content/a.uasset");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let mut w = BufWriter::new(File::create(&dest).unwrap());
        reader
            .read_file("Game/Content/a.uasset", &mut f, &mut w)
            .unwrap();
        drop(w);
        assert_eq!(fs::read(&dest).unwrap(), b"UASSET-DATA-0123456789");
        dest = out.join("Game/Content/Sub/b.uexp");
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        let mut w = BufWriter::new(File::create(&dest).unwrap());
        reader
            .read_file("Game/Content/Sub/b.uexp", &mut f, &mut w)
            .unwrap();
        drop(w);
        assert_eq!(fs::read(&dest).unwrap().len(), 1000);
        // File kosong harus tetap ada dengan ukuran 0.
        let mut w = BufWriter::new(File::create(out.join("empty.bin")).unwrap());
        reader.read_file("empty.bin", &mut f, &mut w).unwrap();
        drop(w);
        assert_eq!(fs::metadata(out.join("empty.bin")).unwrap().len(), 0);
    }

    #[test]
    fn roundtrip_versions_and_compression() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for (version, comp) in [
            (11, None),
            (9, Some(Compression::Zlib)),
            (8, Some(Compression::Zstd)),
            (11, Some(Compression::Gzip)),
            (11, Some(Compression::LZ4)),
        ] {
            let dir = test_dir(&format!(
                "v{version}_{}",
                comp.map(compression_name).unwrap_or("none")
            ));
            let pak = make_pak(&dir, version, comp);
            let info = repak_info(pak.to_str().unwrap(), None).unwrap();
            assert_eq!(info["version"], version);
            assert_eq!(info["numEntries"], 5);
            let (mut f, reader) = open_reader(pak.to_str().unwrap(), None).unwrap();
            let mut buf: Vec<u8> = Vec::new();
            reader
                .read_file("Game/Config/c.ini", &mut f, &mut buf)
                .unwrap();
            assert_eq!(buf, b"[Section]\nKey=Value\n");
        }
    }

    #[test]
    fn path_safety() {
        assert!(safe_join(Path::new("/tmp/out"), "Game/a.txt").is_ok());
        assert!(safe_join(Path::new("/tmp/out"), "../evil.txt").is_err());
        assert!(safe_join(Path::new("/tmp/out"), "/abs/path.txt").is_err());
        assert!(safe_join(Path::new("/tmp/out"), "Game/../../evil.txt").is_err());
        // Kebijakan KETAT (lebih ketat dari mandat): komponen `..` apa
        // pun ditolak, termasuk yang sebenarnya tetap di dalam folder —
        // entri .pak UE yang sah tidak pernah mengandung `..`.
        assert!(safe_join(Path::new("/tmp/out"), "Game/Sub/../ok.txt").is_err());
    }

    #[test]
    fn oodle_entry_is_rejected_with_clear_error() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = test_dir("oodle");
        let pak = make_pak(&dir, 11, Some(Compression::Zlib));
        // Patch nama kompresi di footer (5 slot x 32 byte di EOF-160)
        // dari "Zlib" menjadi "Oodle" — meniru .pak dengan entri Oodle
        // tanpa library Oodle.
        let mut bytes = fs::read(&pak).unwrap();
        let pos = bytes.len() - 160;
        assert_eq!(&bytes[pos..pos + 4], b"Zlib");
        bytes[pos..pos + 5].copy_from_slice(b"Oodle");
        bytes[pos + 5..pos + 32].fill(0);
        let patched = dir.join("oodle.pak");
        fs::write(&patched, &bytes).unwrap();
        let info = repak_info(patched.to_str().unwrap(), None).unwrap();
        assert!(info["compression"].as_array().unwrap()[0] == "Oodle");
        let (mut f, reader) = open_reader(patched.to_str().unwrap(), None).unwrap();
        let mut buf: Vec<u8> = Vec::new();
        let err = reader
            .read_file("Game/Content/a.uasset", &mut f, &mut buf)
            .unwrap_err();
        let msg = friendly_repak_error(&err);
        assert!(
            msg.contains("Oodle"),
            "pesan error harus menyebut Oodle, dapat: {msg}"
        );
    }

    #[test]
    fn check_folder_and_manifest_roundtrip() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = test_dir("manifest");
        let pak = make_pak(&dir, 11, Some(Compression::Zlib));
        // Simulasi manifest hasil Unpack Semua (tanpa JNIEnv).
        let folder = dir.join("folder");
        fs::create_dir_all(&folder).unwrap();
        let entries = vec![
            ManifestEntry {
                path: "Game/Content/a.uasset".into(),
                size: 22,
                status: "ok",
                reason: String::new(),
            },
            ManifestEntry {
                path: "Game/Content/hilang.uasset".into(),
                size: 0,
                status: "failed",
                reason: "gagal diekstrak".into(),
            },
        ];
        write_manifest(
            &folder,
            "test.pak",
            11,
            "Game",
            &["Zlib".to_string()],
            false,
            &entries,
        )
        .unwrap();
        fs::create_dir_all(folder.join("Game/Content")).unwrap();
        fs::write(folder.join("Game/Content/a.uasset"), b"UASSET-DATA-0123456789").unwrap();
        let check = repak_check_folder(folder.to_str().unwrap()).unwrap();
        assert_eq!(check["complete"], true);
        assert_eq!(check["missingOk"].as_array().unwrap().len(), 0);
        assert_eq!(check["missingFailed"].as_array().unwrap().len(), 1);
        let _ = pak;
    }

    #[test]
    fn footer_parse_matches_pak_we_wrote() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = test_dir("footer");
        let pak = make_pak(&dir, 11, Some(Compression::Zlib));
        let footer = read_footer(pak.to_str().unwrap()).unwrap();
        assert_eq!(footer.version, 11);
        assert!(!footer.index_encrypted);
        assert!(footer.index_size > 0);
        // Kunci untuk pak TIDAK terenkripsi tetap "terbukti" bila
        // SHA-1 index cocok (kunci tidak dipakai) — jalurnya dicek
        // di tes try_keys_encrypted untuk pak terenkripsi.
        let out = verify_key_internal(
            pak.to_str().unwrap(),
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        assert!(out.proven, "SHA-1 index pak polos harus cocok: {}", out.reason);
    }

    #[test]
    fn try_keys_finds_right_key_among_wrong_ones() {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Buat .pak terenkripsi index AES-256-ECB secara manual:
        // pack V11 polos, lalu enkripsi indexnya dan sesuaikan flag
        // enkripsi + hash footer. Dua konvensi hash diuji:
        // (1) hash = SHA-1 PLAINTEXT index, (2) hash = SHA-1
        // CIPHERTEXT index — keduanya diterima aturan C++ v1.4.0.
        use aes::cipher::BlockEncrypt;
        fn encrypt_ecb(key: &Aes256, data: &mut [u8]) {
            for chunk in data.chunks_mut(16) {
                let mut block = aes::Block::clone_from_slice(chunk);
                key.encrypt_block(&mut block);
                chunk.copy_from_slice(&block);
            }
        }
        fn build_encrypted(dir: &std::path::Path, hash_plain: bool) -> std::path::PathBuf {
            // V9 (bukan V11): index V9 satu region (flat index).
            // V10/V11 punya region tambahan (path-hash + full-directory
            // index) yang di .pak UE asli ikut dienkripsi + dipadding
            // engine; fixture ini hanya mem-padding index utama.
            let pak = make_pak(dir, 9, Some(Compression::Zlib));
            let mut bytes = fs::read(&pak).unwrap();
            let footer = read_footer(pak.to_str().unwrap()).unwrap();
            let off = footer.index_offset as usize;
            let size = footer.index_size as usize;
            // Index HARUS kelipatan 16 untuk AES-ECB (UE mem-padding
            // index dengan nol; repak mengabaikan padding di akhir
            // index saat parse — parser berhenti setelah entri
            // terakhir, tidak menuntut cursor habis).
            let padded_size = size.div_ceil(16) * 16;
            let pad = padded_size - size;
            let index_end = off + size;
            let mut padded = bytes[..index_end].to_vec();
            padded.extend(std::iter::repeat_n(0u8, pad));
            padded.extend_from_slice(&bytes[index_end..]);
            bytes = padded;
            let key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
            let key = parse_key_hex(key_hex).unwrap();
            let plain_hash = sha1_hex(&bytes[off..off + padded_size]);
            encrypt_ecb(&key, &mut bytes[off..off + padded_size]);
            let cipher_hash = sha1_hex(&bytes[off..off + padded_size]);
            // Cari magic di tail, lalu patch flag enkripsi + ukuran
            // index (padded) + hash footer.
            let magic: [u8; 4] = [0xE1, 0x12, 0x6F, 0x5A];
            let mut pos = bytes.len() - 4;
            loop {
                if bytes[pos..pos + 4] == magic {
                    break;
                }
                assert!(pos > 0, "magic tidak ditemukan");
                pos -= 1;
            }
            bytes[pos - 1] = 1; // flag index terenkripsi
            bytes[pos + 16..pos + 24].copy_from_slice(&(padded_size as u64).to_le_bytes());
            let hash = if hash_plain { plain_hash } else { cipher_hash };
            let hash_bytes: Vec<u8> = (0..20)
                .map(|i| u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).unwrap())
                .collect();
            bytes[pos + 24..pos + 44].copy_from_slice(&hash_bytes);
            let out = dir.join(if hash_plain { "enc_plain.pak" } else { "enc_cipher.pak" });
            fs::write(&out, &bytes).unwrap();
            out
        }
        let dir = test_dir("enc");
        let wrong1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let wrong2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let right = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        for (label, hash_plain) in [("plain", true), ("cipher", false)] {
            let enc = build_encrypted(&dir, hash_plain);
            let path = enc.to_str().unwrap();
            // Kunci salah -> tidak terbukti.
            let bad = verify_key_internal(path, wrong1).unwrap();
            assert!(!bad.proven, "[{label}] kunci salah harus tidak terbukti");
            // Kunci benar -> terbukti.
            let good = verify_key_internal(path, right).unwrap();
            assert!(good.proven, "[{label}] kunci benar harus terbukti: {}", good.reason);
            // tryKeys: [salah, salah, benar] -> menemukan kunci benar.
            let keys_json = format!(r#"["{wrong1}","{wrong2}","{right}"]"#);
            let tried = try_keys_internal(path, &keys_json).unwrap();
            assert_eq!(tried["proven"], true, "[{label}] tryKeys harus menemukan kunci");
            assert_eq!(tried["keyHex"], right);
            assert_eq!(tried["tried"], 3);
            // tryKeys tanpa kunci benar -> proven=false.
            let keys_json = format!(r#"["{wrong1}","{wrong2}"]"#);
            let none = try_keys_internal(path, &keys_json).unwrap();
            assert_eq!(none["proven"], false, "[{label}] tryKeys tanpa kunci benar");
            assert_eq!(none["tried"], 2);
        }
    }
}
