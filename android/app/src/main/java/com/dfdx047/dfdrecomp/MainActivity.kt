package com.dfdx047.dfdrecomp

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.documentfile.provider.DocumentFile

/**
 * Launcher DFDRecomp: o utilizador importa a pasta do proprio jogo (nenhum arquivo do jogo e distribuido no APK),
 * configura resolucao fixa (ex.: 540p no Mi A3), limite de FPS, Turnip, nucleos big/little e overlay de FPS.
 */
class MainActivity : AppCompatActivity() {

    private val prefs by lazy { getSharedPreferences("dfd_recomp_prefs", MODE_PRIVATE) }
    private lateinit var txtStatus: TextView
    private lateinit var txtGameDir: TextView

    private val pickGameFolder = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { uri: Uri? ->
        if (uri != null) {
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            contentResolver.takePersistableUriPermission(uri, flags)
            prefs.edit().putString("game_tree_uri", uri.toString()).apply()
            updateGameDirStatus(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val loaded = NativeBridge.ensureLoaded()
        val root = ScrollView(this)
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 32, 40, 32)
        }

        val title = TextView(this).apply {
            text = "DFDRecomp — Launcher x86 -> ARM64"
            textSize = 22f
        }
        txtStatus = TextView(this).apply {
            text = if (loaded) {
                "Runtime: ${NativeBridge.cpuInfo.archLabel}\n${NativeBridge.nativeDetectCpuSummary()}"
            } else {
                "Runtime nativo pendente de empacotamento (libdfd_runtime_v8*.so)"
            }
            setPadding(0, 12, 0, 16)
        }
        txtGameDir = TextView(this).apply {
            text = "Pasta do jogo: nao importada"
            setPadding(0, 0, 0, 12)
        }

        val btnImport = Button(this).apply {
            text = "Importar pasta do jogo (PC)"
            setOnClickListener { pickGameFolder.launch(null) }
        }

        // Resolucao fixa (padrao 960x540 = 540p fixo, foco 60 FPS no Mi A3)
        val resOptions = arrayOf("640x360 (360p)", "854x480 (480p)", "960x540 (540p - Mi A3)", "1280x720 (720p)", "1920x1080 (1080p)")
        val spnRes = Spinner(this).apply {
            adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, resOptions)
            setSelection(prefs.getInt("res_idx", 2))
        }

        val swDynRes = Switch(this).apply {
            text = "Resolucao dinamica (opcional; desligada = resolucao fixa)"
            isChecked = prefs.getBoolean("dyn_res", false)
        }
        val swFullscreen = Switch(this).apply {
            text = "Modo tela cheia normalizado (DXVK)"
            isChecked = prefs.getBoolean("fullscreen", true)
        }
        val swTurnip = Switch(this).apply {
            text = "Usar driver Turnip (libadrenotools)"
            isChecked = prefs.getBoolean("use_turnip", true)
        }
        val swBigCores = Switch(this).apply {
            text = "Fixar threads quentes nos nucleos Big (A73)"
            isChecked = prefs.getBoolean("pin_big", true)
        }
        val swFpsOverlay = Switch(this).apply {
            text = "Mostrar overlay de FPS"
            isChecked = prefs.getBoolean("fps_overlay", true)
        }

        val btnPlay = Button(this).apply {
            text = "JOGAR (60 FPS)"
            setOnClickListener {
                val dims = when (spnRes.selectedItemPosition) {
                    0 -> 640 to 360
                    1 -> 854 to 480
                    2 -> 960 to 540
                    3 -> 1280 to 720
                    else -> 1920 to 1080
                }
                prefs.edit()
                    .putInt("res_idx", spnRes.selectedItemPosition)
                    .putBoolean("dyn_res", swDynRes.isChecked)
                    .putBoolean("fullscreen", swFullscreen.isChecked)
                    .putBoolean("use_turnip", swTurnip.isChecked)
                    .putBoolean("pin_big", swBigCores.isChecked)
                    .putBoolean("fps_overlay", swFpsOverlay.isChecked)
                    .apply()

                if (loaded) {
                    NativeBridge.nativeSetEnv("DFD_WIDTH", dims.first.toString())
                    NativeBridge.nativeSetEnv("DFD_HEIGHT", dims.second.toString())
                    NativeBridge.nativeSetEnv("DFD_FPS_LIMIT", "60")
                    NativeBridge.nativeSetEnv("DFD_DYNAMIC_RES", if (swDynRes.isChecked) "1" else "0")
                    NativeBridge.nativeSetEnv("DFD_FULLSCREEN", if (swFullscreen.isChecked) "1" else "0")
                    NativeBridge.nativeSetEnv("DFD_USE_TURNIP", if (swTurnip.isChecked) "1" else "0")
                    NativeBridge.nativeSetEnv("DFD_FPS_OVERLAY", if (swFpsOverlay.isChecked) "1" else "0")
                }

                startActivity(Intent(this@MainActivity, GameActivity::class.java).apply {
                    putExtra("pin_big", swBigCores.isChecked)
                    putExtra("fps_overlay", swFpsOverlay.isChecked)
                    putExtra("width", dims.first)
                    putExtra("height", dims.second)
                })
            }
        }

        col.addView(title)
        col.addView(txtStatus)
        col.addView(txtGameDir)
        col.addView(btnImport)
        col.addView(spnRes)
        col.addView(swDynRes)
        col.addView(swFullscreen)
        col.addView(swTurnip)
        col.addView(swBigCores)
        col.addView(swFpsOverlay)
        col.addView(btnPlay)
        root.addView(col)
        setContentView(root)

        prefs.getString("game_tree_uri", null)?.let { updateGameDirStatus(Uri.parse(it)) }
    }

    private fun updateGameDirStatus(uri: Uri) {
        val doc = DocumentFile.fromTreeUri(this, uri)
        val hasExe = doc?.findFile("METAL GEAR RISING REVENGEANCE.exe") != null
        txtGameDir.text = "Pasta importada: ${doc?.name ?: uri}\nExecutavel MGR detectado: ${if (hasExe) "SIM" else "nao encontrado"}"
    }
}
