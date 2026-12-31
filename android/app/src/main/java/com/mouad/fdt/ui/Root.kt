package com.mouad.fdt.ui

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.automirrored.outlined.List
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.FavoriteBorder
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.mouad.fdt.vpn.FdtVpnService

enum class Tab(val label: String, val icon: ImageVector, val selectedIcon: ImageVector) {
    HOME("Home", Icons.Outlined.Home, Icons.Filled.Home),
    APPS("Apps", Icons.Outlined.FavoriteBorder, Icons.Filled.Favorite),
    ACTIVITY("Activity", Icons.AutoMirrored.Outlined.List, Icons.AutoMirrored.Filled.List),
    ALERTS("Alerts", Icons.Outlined.Warning, Icons.Filled.Warning),
    SETTINGS("Settings", Icons.Outlined.Settings, Icons.Filled.Settings),
}

sealed class Detail {
    data class App(val pkg: String) : Detail()
    data class Connection(val id: Long) : Detail()
    data class Exchange(val id: Long) : Detail()
}

/** Navigation actions handed to the screens. */
class Nav(val open: (Detail) -> Unit, val back: () -> Unit, val tab: (Tab) -> Unit)

@Composable
fun FdtRoot(initialTab: String?, onStart: () -> Unit, onStop: () -> Unit) {
    val vm: MainViewModel = viewModel()
    var tab by rememberSaveable { mutableStateOf(if (initialTab == "alerts") Tab.ALERTS else Tab.HOME) }
    val stack = remember { mutableStateListOf<Detail>() }
    val nav = remember { Nav(open = { stack.add(it) }, back = { if (stack.isNotEmpty()) stack.removeAt(stack.lastIndex) }, tab = { stack.clear(); tab = it }) }
    val running by FdtVpnService.running.collectAsStateWithLifecycle()
    val message by vm.message.collectAsStateWithLifecycle()
    val context = LocalContext.current

    LaunchedEffect(message) {
        message?.let { Toast.makeText(context, it, Toast.LENGTH_LONG).show(); vm.consumeMessage() }
    }
    BackHandler(enabled = stack.isNotEmpty()) { nav.back() }

    Scaffold(
        containerColor = Backdrop,
        bottomBar = {
          Column {
            HorizontalDivider(thickness = 1.dp, color = Line)
            NavigationBar(containerColor = Paper, tonalElevation = 0.dp) {
                Tab.entries.forEach { t ->
                    val selected = tab == t && stack.isEmpty()
                    NavigationBarItem(
                        selected = selected,
                        onClick = { nav.tab(t) },
                        icon = { Icon(if (selected) t.selectedIcon else t.icon, contentDescription = null) },
                        label = { Text(t.label, style = MaterialTheme.typography.labelSmall, maxLines = 1) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = Ink, selectedTextColor = Ink, indicatorColor = Fill,
                            unselectedIconColor = Muted, unselectedTextColor = Muted,
                        ),
                    )
                }
            }
          }
        },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
            when (val d = stack.lastOrNull()) {
                is Detail.App -> AppDetailScreen(vm, d.pkg, nav, running)
                is Detail.Connection -> ConnectionDetailScreen(vm, d.id, nav)
                is Detail.Exchange -> ExchangeDetailScreen(vm, d.id, nav)
                null -> when (tab) {
                    Tab.HOME -> HomeScreen(vm, nav, running, onStart, onStop)
                    Tab.APPS -> AppsScreen(vm, nav)
                    Tab.ACTIVITY -> TrafficScreen(vm, nav)
                    Tab.ALERTS -> FindingsScreen(vm, nav)
                    Tab.SETTINGS -> SettingsScreen(vm, running)
                }
            }
        }
    }
}
