// ... (pertahankan semua kode JNI yang sudah ada) ...

extern "C" JNIEXPORT jstring JNICALL
Java_com_hozinking_pakunpacker_NativeLib_repackAll(
        JNIEnv* env, jclass /*clazz*/, jstring refPakPath, jstring injectDir, jstring outPakPath) {
    
    std::string refPath = JStringToStd(env, refPakPath);
    std::string injDir = JStringToStd(env, injectDir);
    std::string outPath = JStringToStd(env, outPakPath);

    PakRepackConfig config;
    config.compressionMethod = 1; // Zlib default
    config.compressionLevel = 9;
    config.encryptionFlag = 1;
    config.encryptionKeyId = 52;

    std::string error;
    int st = PakRepackAll(refPath.c_str(), injDir.c_str(), outPath.c_str(), &config, &error);
    
    std::string json;
    if (st == PAK_OK) {
        json = "{\"ok\":true,\"message\":\"Repack berhasil\"}";
    } else {
        json = ErrorJson(st, error);
    }
    return NewJsonString(env, json);
}
