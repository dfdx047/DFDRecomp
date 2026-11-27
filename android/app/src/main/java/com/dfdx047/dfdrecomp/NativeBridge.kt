package com.dfdx047.dfdrecomp

import android.util.Log

/**
 * Ponte JNI para o runtime nativo DFDRecomp (seleciona automaticamente libdfd_runtime_v82.so ou libdfd_runtime_v8.so).
 */
object NativeBridge {
    private const val TAG = "DFD-JNI"
    @Volatile
    private var loaded = false
    lateinit var cpuInfo: CpuFeatureDetector.CpuInfo
        private set

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        cpuInfo = CpuFeatureDetector.detect()
        return try {
            System.loadLibrary(cpuInfo.libraryName)
            loaded = true
            Log.i(TAG, "Runtime carregado: ${nativeDetectCpuSummary()}")
            true
        } catch (t: Throwable) {
            Log.e(TAG, "Erro ao carregar lib${cpuInfo.libraryName}.so", t)
            false
        }
    }

    external fun nativeDetectCpuSummary(): String
    external fun nativeSetEnv(key: String, value: String)
    external fun nativePinThread(bigCores: Boolean): Boolean
    external fun nativeInitAdpf(targetFrameNs: Long): Boolean
    external fun nativeReportFrameDuration(actualFrameNs: Long)
}
