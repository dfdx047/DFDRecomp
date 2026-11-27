#include "dfd/rt/android_platform.hpp"
#include "dfd/rt/env.hpp"

#include <cstdlib>
#include <jni.h>
#include <string>

#if defined(__ANDROID__)
#include <android/log.h>
#define DFD_ALOG(...) __android_log_print(ANDROID_LOG_INFO, "DFDRecomp", __VA_ARGS__)
#else
#define DFD_ALOG(...) ((void)0)
#endif

extern "C" {

JNIEXPORT jstring JNICALL
Java_com_dfdx047_dfdrecomp_NativeBridge_nativeDetectCpuSummary(JNIEnv* env, jclass /*cls*/) {
    const auto topo = dfd::rt::AndroidPlatform::detect_cpu_topology();
    std::string summary = "variant=" + topo.recommended_variant +
                          ";lse=" + (topo.has_lse_atomics ? "1" : "0") +
                          ";big=" + std::to_string(topo.big_cores.size()) +
                          ";little=" + std::to_string(topo.little_cores.size());
    return env->NewStringUTF(summary.c_str());
}

JNIEXPORT void JNICALL
Java_com_dfdx047_dfdrecomp_NativeBridge_nativeSetEnv(JNIEnv* env, jclass /*cls*/, jstring jkey, jstring jval) {
    const char* key = env->GetStringUTFChars(jkey, nullptr);
    const char* val = env->GetStringUTFChars(jval, nullptr);
    if (key && val) {
        setenv(key, val, 1);
        DFD_ALOG("DFD env: %s=%s", key, val);
    }
    if (key) env->ReleaseStringUTFChars(jkey, key);
    if (val) env->ReleaseStringUTFChars(jval, val);
    dfd::rt::RuntimeConfig::reload_from_env();
}

JNIEXPORT jboolean JNICALL
Java_com_dfdx047_dfdrecomp_NativeBridge_nativePinThread(JNIEnv* /*env*/, jclass /*cls*/, jboolean big_cores) {
    return dfd::rt::AndroidPlatform::pin_current_thread(big_cores == JNI_TRUE) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_dfdx047_dfdrecomp_NativeBridge_nativeInitAdpf(JNIEnv* /*env*/, jclass /*cls*/, jlong target_ns) {
    return dfd::rt::AndroidPlatform::init_adpf_session(static_cast<uint64_t>(target_ns)) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_com_dfdx047_dfdrecomp_NativeBridge_nativeReportFrameDuration(JNIEnv* /*env*/, jclass /*cls*/, jlong actual_ns) {
    dfd::rt::AndroidPlatform::report_adpf_frame_duration(static_cast<uint64_t>(actual_ns));
}

} // extern "C"
