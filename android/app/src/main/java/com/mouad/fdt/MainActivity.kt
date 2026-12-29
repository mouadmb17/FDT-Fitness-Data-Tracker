package com.mouad.fdt

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import com.mouad.fdt.ui.FdtRoot
import com.mouad.fdt.ui.FdtTheme
import com.mouad.fdt.vpn.FdtVpnService

class MainActivity : ComponentActivity() {
    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) FdtVpnService.start(this)
    }
    private val notifPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notifPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val initialTab = intent?.getStringExtra("tab")
        setContent {
            FdtTheme {
                FdtRoot(
                    initialTab = initialTab,
                    onStart = { startCapture() },
                    onStop = { FdtVpnService.stop(this) },
                )
            }
        }
    }

    private fun startCapture() {
        val consent = VpnService.prepare(this)
        if (consent != null) vpnPermission.launch(consent) else FdtVpnService.start(this)
    }
}
