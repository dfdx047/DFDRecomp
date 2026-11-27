package com.dfdx047.dfdrecomp

import android.util.Log
import java.io.File

/**
 * Le /proc/cpuinfo em tempo de execucao para escolher entre a build ARMv8.2-A+RCPC (com atomics LSE)
 * e a build ARMv8-A base (ex.: Mi A3 / Snapdragon 665, sem LSE).
 */
object CpuFeatureDetector {
    private const val TAG = "DFD-CPU"

    data class CpuInfo(
        val hasLseAtomics: Boolean,
        val libraryName: String,
        val archLabel: String,
    )

    fun detect(): CpuInfo {
        var hasAtomics = false
        try {
            File("/proc/cpuinfo").useLines { lines ->
                for (line in lines) {
                    if (line.startsWith("Features", ignoreCase = true)) {
                        val tokens = line.substringAfter(':').trim().split(Regex("\\s+"))
                        if ("atomics" in tokens) {
                            hasAtomics = true
                            break
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Falha ao ler /proc/cpuinfo; usando fallback seguro armv8-a", e)
        }

        val lib = if (hasAtomics) "dfd_runtime_v82" else "dfd_runtime_v8"
        val label = if (hasAtomics) "ARMv8.2-A+RCPC (LSE)" else "ARMv8-A (compatibilidade, ex.: SD665)"
        Log.i(TAG, "CPU detectada: $label -> carregando lib$lib.so")
        return CpuInfo(hasAtomics, lib, label)
    }
}
