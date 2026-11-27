package com.dfdx047.dfdrecomp

import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.os.PerformanceHintManager
import android.view.Choreographer
import android.view.Gravity
import android.view.SurfaceView
import android.view.View
import android.widget.FrameLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import java.util.Locale

/**
 * Activity de execucao do jogo com superficie fullscreen, ADPF (PerformanceHintManager),
 * afinidade de nucleos big/little e overlay de FPS em tempo real.
 */
class GameActivity : AppCompatActivity(), Choreographer.FrameCallback {

    private var fpsText: TextView? = null
    private var lastFrameNs: Long = 0L
    private var frameCount = 0
    private var accumNs = 0L
    private var adpfSession: PerformanceHintManager.Session? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val pinBig = intent.getBooleanExtra("pin_big", true)
        val showOverlay = intent.getBooleanExtra("fps_overlay", true)
        val width = intent.getIntExtra("width", 960)
        val height = intent.getIntExtra("height", 540)

        if (NativeBridge.ensureLoaded()) {
            NativeBridge.nativePinThread(pinBig)
            NativeBridge.nativeInitAdpf(16_666_667L) // meta 60 FPS (16,67 ms)
        }

        // ADPF via API Java (Android 12+) como complemento a sessao nativa NDK
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val mgr = getSystemService(PerformanceHintManager::class.java)
            adpfSession = mgr?.createHintSession(intArrayOf(android.os.Process.myTid()), 16_666_667L)
        }

        val root = FrameLayout(this)
        val surface = SurfaceView(this)
        root.addView(surface)

        if (showOverlay) {
            fpsText = TextView(this).apply {
                setTextColor(Color.GREEN)
                setBackgroundColor(0x99000000.toInt())
                setPadding(16, 8, 16, 8)
                textSize = 14f
                text = "DFDRecomp | ${width}x${height} | -- FPS"
            }
            val lp = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP or Gravity.START
            )
            root.addView(fpsText, lp)
        }

        setContentView(root)
        window.decorView.systemUiVisibility = (
            View.SYSTEM_UI_FLAG_FULLSCREEN or
            View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or
            View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
        )
    }

    override fun onResume() {
        super.onResume()
        lastFrameNs = 0L
        Choreographer.getInstance().postFrameCallback(this)
    }

    override fun onPause() {
        super.onPause()
        Choreographer.getInstance().removeFrameCallback(this)
    }

    override fun onDestroy() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            adpfSession?.close()
            adpfSession = null
        }
        super.onDestroy()
    }

    override fun doFrame(frameTimeNanos: Long) {
        if (lastFrameNs != 0L) {
            val dt = frameTimeNanos - lastFrameNs
            accumNs += dt
            frameCount++
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                adpfSession?.reportActualWorkDuration(dt)
            }
            if (accumNs >= 500_000_000L) {
                val fps = frameCount * 1e9 / accumNs
                val ms = (accumNs / frameCount) / 1e6
                fpsText?.text = String.format(Locale.US, "DFDRecomp | %.1f FPS (%.2f ms)", fps, ms)
                accumNs = 0L
                frameCount = 0
            }
        }
        lastFrameNs = frameTimeNanos
        Choreographer.getInstance().postFrameCallback(this)
    }
}
