package ir.customer.vpn.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.CloudOff
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import ir.customer.vpn.BuildConfig
import ir.customer.vpn.MainViewModel
import ir.customer.vpn.api.VpnServer
import ir.customer.vpn.tunnel.ConnectionStateStore
import ir.customer.vpn.ui.theme.Accent
import ir.customer.vpn.ui.theme.AccentDeep
import ir.customer.vpn.ui.theme.CustomerVpnTheme
import ir.customer.vpn.ui.theme.Danger
import ir.customer.vpn.ui.theme.Info
import ir.customer.vpn.ui.theme.Muted
import ir.customer.vpn.ui.theme.Night
import ir.customer.vpn.ui.theme.Panel
import ir.customer.vpn.ui.theme.PanelRaised
import ir.customer.vpn.ui.theme.Warning

private enum class AppDestination(val label: String, val icon: ImageVector) {
    CONNECTION("اتصال", Icons.Default.Shield),
    SERVERS("سرورها", Icons.Default.Dns),
    SETTINGS("تنظیمات", Icons.Default.Settings)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CustomerVpnApp(
    model: MainViewModel,
    onConfigReady: (String, String?, String?) -> Unit,
    onDisconnect: () -> Boolean,
    onStatus: ((String, String) -> Unit) -> Unit
) {
    var destinationName by rememberSaveable { mutableStateOf(AppDestination.CONNECTION.name) }
    val destination = AppDestination.valueOf(destinationName)
    val snackbarHostState = remember { SnackbarHostState() }
    var lastShownMessage by remember { mutableStateOf(model.message) }

    LaunchedEffect(Unit) {
        ConnectionStateStore.state.collect { status -> model.onStatus(status) }
    }
    LaunchedEffect(model.message) {
        if (model.message != lastShownMessage) {
            lastShownMessage = model.message
            snackbarHostState.showSnackbar(model.message)
        }
    }
    SideEffect {
        onStatus { state, serviceMessage ->
            model.updateConnectionState(state)
            model.updateMessage(serviceMessage)
        }
    }

    CustomerVpnTheme {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
            Scaffold(
                containerColor = Night,
                topBar = { TopBar(destination) },
                bottomBar = {
                    NavigationBar(containerColor = Panel) {
                        AppDestination.values().forEach { item ->
                            NavigationBarItem(
                                selected = item == destination,
                                onClick = { destinationName = item.name },
                                icon = { Icon(item.icon, contentDescription = item.label) },
                                label = { Text(item.label) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = Accent,
                                    selectedTextColor = Accent,
                                    indicatorColor = AccentDeep,
                                    unselectedIconColor = Muted,
                                    unselectedTextColor = Muted
                                )
                            )
                        }
                    }
                },
                snackbarHost = { SnackbarHost(snackbarHostState) }
            ) { padding ->
                Box(modifier = Modifier.fillMaxSize().padding(padding)) {
                    AnimatedContent(
                        targetState = destination,
                        transitionSpec = { fadeIn() togetherWith fadeOut() },
                        label = "screen"
                    ) { target ->
                        when (target) {
                            AppDestination.CONNECTION -> ConnectionScreen(
                                model = model,
                                onDisconnect = onDisconnect,
                                onOpenServers = { destinationName = AppDestination.SERVERS.name },
                                onConnect = { server -> model.connectToServer(server, onConfigReady) }
                            )
                            AppDestination.SERVERS -> ServersScreen(
                                model = model,
                                onOpenSettings = { destinationName = AppDestination.SETTINGS.name },
                                onConnect = { server -> model.connectToServer(server, onConfigReady) }
                            )
                            AppDestination.SETTINGS -> SettingsScreen(
                                model = model,
                                onConfigReady = onConfigReady,
                                onOpenServers = { destinationName = AppDestination.SERVERS.name }
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TopBar(destination: AppDestination) {
    TopAppBar(
        title = {
            Column {
                Text("MS VPN", fontWeight = FontWeight.Bold, color = Color.White)
                Text(destination.label, color = Muted, fontSize = 12.sp)
            }
        },
        actions = {
            Surface(
                color = AccentDeep.copy(alpha = 0.55f),
                shape = RoundedCornerShape(50)
            ) {
                Text(
                    "نسخه آزمایشی",
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    color = Accent,
                    fontSize = 11.sp
                )
            }
            Spacer(Modifier.width(12.dp))
        },
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = Night,
            titleContentColor = Color.White
        )
    )
}

@Composable
private fun ConnectionScreen(
    model: MainViewModel,
    onDisconnect: () -> Boolean,
    onOpenServers: () -> Unit,
    onConnect: (VpnServer) -> Unit
) {
    val presentation = ConnectionPresentationMapper.map(model.connectionState, model.message)
    val selected = model.selectedServer
    val primaryAction = {
        when {
            presentation.canDisconnect -> {
                val previousState = model.connectionState
                val previousMessage = model.message
                model.updateConnectionState("disconnecting")
                model.updateMessage("درخواست قطع اتصال ارسال شد.")
                if (!onDisconnect()) {
                    model.updateConnectionState(previousState)
                    model.updateMessage(previousMessage)
                }
            }
            selected != null -> onConnect(selected)
            else -> onOpenServers()
        }
    }
    val primaryLabel = when {
        presentation.canDisconnect -> presentation.primaryActionLabel
        selected == null -> "انتخاب سرور"
        else -> presentation.primaryActionLabel
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        item {
            HeroStatusCard(
                presentation = presentation,
                busy = model.busy,
                primaryLabel = primaryLabel,
                primaryEnabled = !model.busy && model.connectionState != "disconnecting",
                onPrimary = primaryAction
            )
        }
        item {
            SelectedServerCard(
                server = selected,
                busy = model.busy,
                onOpenServers = onOpenServers
            )
        }
        item { TrustNoteCard() }
        item { Spacer(Modifier.height(4.dp)) }
    }
}

@Composable
private fun HeroStatusCard(
    presentation: ConnectionPresentation,
    busy: Boolean,
    primaryLabel: String,
    primaryEnabled: Boolean,
    onPrimary: () -> Unit
) {
    val accent = when (presentation.tone) {
        ConnectionTone.CONNECTED -> Accent
        ConnectionTone.WORKING -> Info
        ConnectionTone.FAILED -> Danger
        ConnectionTone.IDLE -> Muted
    }
    val icon = when (presentation.tone) {
        ConnectionTone.CONNECTED -> Icons.Default.CheckCircle
        ConnectionTone.WORKING -> Icons.Default.Bolt
        ConnectionTone.FAILED -> Icons.Default.ErrorOutline
        ConnectionTone.IDLE -> Icons.Default.Shield
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.linearGradient(
                        listOf(accent.copy(alpha = 0.20f), Panel, Panel)
                    )
                )
                .padding(22.dp)
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Box(
                    modifier = Modifier
                        .size(78.dp)
                        .clip(CircleShape)
                        .background(accent.copy(alpha = 0.14f))
                        .border(1.dp, accent.copy(alpha = 0.35f), CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        icon,
                        contentDescription = presentation.stateLabel,
                        tint = accent,
                        modifier = Modifier.size(38.dp)
                    )
                }
                Spacer(Modifier.height(14.dp))
                Text(
                    presentation.title,
                    style = MaterialTheme.typography.headlineMedium,
                    color = Color.White,
                    textAlign = TextAlign.Center
                )
                Spacer(Modifier.height(6.dp))
                Surface(color = accent.copy(alpha = 0.13f), shape = RoundedCornerShape(50)) {
                    Text(
                        presentation.stateLabel,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                        color = accent,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    presentation.subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = Muted,
                    textAlign = TextAlign.Center
                )
                if (presentation.isWorking || busy) {
                    Spacer(Modifier.height(16.dp))
                    LinearProgressIndicator(
                        modifier = Modifier.fillMaxWidth(),
                        color = accent,
                        trackColor = PanelRaised
                    )
                }
                Spacer(Modifier.height(20.dp))
                Button(
                    onClick = onPrimary,
                    enabled = primaryEnabled,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = accent,
                        contentColor = Night,
                        disabledContainerColor = PanelRaised,
                        disabledContentColor = Muted
                    ),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    if (busy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = Night
                        )
                        Spacer(Modifier.width(10.dp))
                    }
                    Text(primaryLabel, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun SelectedServerCard(
    server: VpnServer?,
    busy: Boolean,
    onOpenServers: () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Dns, contentDescription = null, tint = Accent)
                Spacer(Modifier.width(8.dp))
                Text("سرور انتخاب‌شده", style = MaterialTheme.typography.titleMedium, color = Color.White)
            }
            Spacer(Modifier.height(12.dp))
            if (server == null) {
                Text(
                    "هنوز سروری انتخاب نشده است. از بخش سرورها فهرست مجاز را دریافت کن.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = Muted
                )
            } else {
                Text(server.name, style = MaterialTheme.typography.titleLarge, color = Color.White)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetaChip(server.protocol.uppercase())
                    MetaChip(server.region)
                    MetaChip(if (server.isFree) "رایگان" else "پولی", highlighted = true)
                }
            }
            Spacer(Modifier.height(14.dp))
            OutlinedButton(
                onClick = onOpenServers,
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                Text(if (server == null) "انتخاب سرور" else "تغییر سرور")
                Spacer(Modifier.width(8.dp))
                Icon(Icons.AutoMirrored.Filled.ArrowForward, contentDescription = null, modifier = Modifier.size(18.dp))
            }
        }
    }
}

@Composable
private fun MetaChip(text: String, highlighted: Boolean = false) {
    Surface(
        color = if (highlighted) Accent.copy(alpha = 0.14f) else PanelRaised,
        shape = RoundedCornerShape(50)
    ) {
        Text(
            text,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            color = if (highlighted) Accent else Muted,
            fontSize = 11.sp
        )
    }
}

@Composable
private fun TrustNoteCard() {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.Top) {
            Icon(Icons.Default.Security, contentDescription = null, tint = Accent, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(10.dp))
            Text(
                "این نسخه آزمایشی است. وضعیت سرویس از موتور VPN دریافت می‌شود، اما عبور واقعی ترافیک باید روی دستگاه آزمایش شود. توکن دسترسی و پیکربندی سرور فقط در حافظه همین نشست نگهداری می‌شوند.",
                style = MaterialTheme.typography.bodyMedium,
                color = Muted
            )
        }
    }
}

@Composable
private fun ServersScreen(
    model: MainViewModel,
    onOpenSettings: () -> Unit,
    onConnect: (VpnServer) -> Unit
) {
    val connecting = model.connectionState in setOf("connecting", "started", "disconnecting")
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(Modifier.weight(1f)) {
                    Text("سرورهای مجاز", style = MaterialTheme.typography.headlineMedium, color = Color.White)
                    Text(
                        "فهرست از پنل مدیریت دریافت می‌شود و فقط سرورهای منتشرشده نمایش داده می‌شوند.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = Muted
                    )
                }
                IconButton(
                    onClick = { model.refreshServers() },
                    enabled = !model.busy && model.apiBaseUrl.isNotBlank() && model.apiToken.isNotBlank()
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = "دریافت دوباره فهرست سرورها", tint = Accent)
                }
            }
        }
        if (model.busy) {
            item {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth(),
                    color = Accent,
                    trackColor = PanelRaised
                )
            }
        }
        if (model.apiBaseUrl.isBlank() || model.apiToken.isBlank()) {
            item {
                EmptyStateCard(
                    icon = Icons.Default.Lock,
                    title = "اتصال به پنل تنظیم نشده",
                    body = "برای دریافت سرورها، آدرس HTTPS پنل و توکن دسترسی را در تنظیمات وارد کن.",
                    actionLabel = "رفتن به تنظیمات",
                    onAction = onOpenSettings
                )
            }
        } else if (model.apiServers.isEmpty()) {
            item {
                EmptyStateCard(
                    icon = Icons.Default.CloudOff,
                    title = "سروری نمایش داده نمی‌شود",
                    body = "فهرست را دوباره دریافت کن. اگر خالی ماند، ممکن است هیچ سروری در پنل منتشر نشده باشد.",
                    actionLabel = "دریافت فهرست",
                    onAction = { model.refreshServers() },
                    enabled = !model.busy
                )
            }
        } else {
            items(model.apiServers, key = { it.id }) { server ->
                ServerRow(
                    server = server,
                    selected = server.id == model.selectedServerId,
                    enabled = !model.busy && !connecting,
                    onSelect = { model.selectServer(server.id) }
                )
            }
            item {
                Button(
                    onClick = { model.selectedServer?.let(onConnect) },
                    enabled = model.selectedServer != null && !model.busy && !connecting,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Text("اتصال به سرور انتخاب‌شده", fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun ServerRow(
    server: VpnServer,
    selected: Boolean,
    enabled: Boolean,
    onSelect: () -> Unit
) {
    val borderColor = if (selected) Accent.copy(alpha = 0.65f) else Color.Transparent
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, borderColor, RoundedCornerShape(20.dp))
            .selectable(
                selected = selected,
                enabled = enabled,
                role = Role.RadioButton,
                onClick = onSelect
            )
            .semantics {
                contentDescription = "${server.name}، ${server.protocol}، ${server.region}"
                stateDescription = if (selected) "انتخاب‌شده" else "انتخاب‌نشده"
            },
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (selected) PanelRaised else Panel
        )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            RadioButton(
                selected = selected,
                onClick = null,
                enabled = enabled
            )
            Spacer(Modifier.width(6.dp))
            Column(Modifier.weight(1f)) {
                Text(server.name, style = MaterialTheme.typography.titleMedium, color = Color.White)
                Spacer(Modifier.height(5.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    MetaChip(server.protocol.uppercase())
                    MetaChip(server.region)
                    MetaChip(if (server.isFree) "رایگان" else "پولی", highlighted = true)
                }
            }
            if (selected) {
                Icon(Icons.Default.CheckCircle, contentDescription = "انتخاب‌شده", tint = Accent)
            }
        }
    }
}

@Composable
private fun EmptyStateCard(
    icon: ImageVector,
    title: String,
    body: String,
    actionLabel: String,
    onAction: () -> Unit,
    enabled: Boolean = true
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(22.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Icon(icon, contentDescription = null, tint = Accent, modifier = Modifier.size(36.dp))
            Spacer(Modifier.height(12.dp))
            Text(title, style = MaterialTheme.typography.titleMedium, color = Color.White, textAlign = TextAlign.Center)
            Spacer(Modifier.height(6.dp))
            Text(body, style = MaterialTheme.typography.bodyMedium, color = Muted, textAlign = TextAlign.Center)
            Spacer(Modifier.height(16.dp))
            FilledTonalButton(
                onClick = onAction,
                enabled = enabled,
                modifier = Modifier.heightIn(min = 48.dp)
            ) {
                Text(actionLabel)
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    model: MainViewModel,
    onConfigReady: (String, String?, String?) -> Unit,
    onOpenServers: () -> Unit
) {
    var tokenVisible by remember { mutableStateOf(false) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Text("اتصال به پنل", style = MaterialTheme.typography.headlineMedium, color = Color.White)
        Text(
            "آدرس HTTPS پنل و توکن دسترسی کاربر را وارد کن. توکن فقط در حافظه همین نشست می‌ماند و با بسته‌شدن برنامه پاک می‌شود.",
            style = MaterialTheme.typography.bodyMedium,
            color = Muted
        )
        OutlinedTextField(
            value = model.apiBaseUrl,
            onValueChange = { model.updateApiBaseUrl(it) },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("آدرس HTTPS سرور API") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Uri,
                imeAction = ImeAction.Next
            )
        )
        OutlinedTextField(
            value = model.apiToken,
            onValueChange = { model.updateApiToken(it) },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("توکن دسترسی کاربر") },
            singleLine = true,
            visualTransformation = if (tokenVisible) {
                VisualTransformation.None
            } else {
                PasswordVisualTransformation()
            },
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Password,
                imeAction = ImeAction.Done
            ),
            trailingIcon = {
                IconButton(onClick = { tokenVisible = !tokenVisible }) {
                    Icon(
                        if (tokenVisible) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                        contentDescription = if (tokenVisible) "پنهان‌کردن توکن" else "نمایش توکن"
                    )
                }
            }
        )
        Button(
            onClick = {
                model.refreshServers()
                onOpenServers()
            },
            enabled = !model.busy &&
                model.apiBaseUrl.startsWith("https://", ignoreCase = true) &&
                model.apiToken.isNotBlank(),
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 52.dp),
            shape = RoundedCornerShape(16.dp)
        ) {
            Text("ذخیره و دریافت فهرست سرورها", fontWeight = FontWeight.Bold)
        }
        if (model.message.isNotBlank()) {
            Text(model.message, style = MaterialTheme.typography.bodyMedium, color = Muted)
        }
        HorizontalDivider(color = PanelRaised)
        SecuritySettingsCard()
        if (BuildConfig.DEBUG) {
            DebugSubscriptionCard(model, onConfigReady)
        }
    }
}

@Composable
private fun SecuritySettingsCard() {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Lock, contentDescription = null, tint = Accent, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text("نگهداری امن", style = MaterialTheme.typography.titleMedium, color = Color.White)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                "توکن دسترسی و پیکربندی سرور در SavedStateHandle یا فایل ذخیره نمی‌شوند. با بازسازی فرایند برنامه، این مقادیر پاک می‌شوند و باید دوباره وارد شوند.",
                style = MaterialTheme.typography.bodyMedium,
                color = Muted
            )
        }
    }
}

@Composable
private fun DebugSubscriptionCard(
    model: MainViewModel,
    onConfigReady: (String, String?, String?) -> Unit
) {
    var subscriptionUrl by remember { mutableStateOf("") }
    val clipboard = LocalClipboardManager.current
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Panel)
    ) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Default.Info, contentDescription = null, tint = Warning, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text("ابزار آزمایشی تبدیل اشتراک", style = MaterialTheme.typography.titleMedium, color = Color.White)
            }
            Spacer(Modifier.height(8.dp))
            Text(
                "فقط در نسخه Debug. لینک محرمانه را در مخزن، پنل یا گزارش‌ها وارد نکن. این ابزار JSON خام sing-box یا لینک‌های VLESS پشتیبانی‌شده را تبدیل می‌کند.",
                style = MaterialTheme.typography.bodyMedium,
                color = Muted
            )
            Spacer(Modifier.height(12.dp))
            OutlinedTextField(
                value = subscriptionUrl,
                onValueChange = { subscriptionUrl = it },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("لینک HTTPS اشتراک آزمایشی") },
                visualTransformation = PasswordVisualTransformation(),
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done)
            )
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = { model.convertSubscription(subscriptionUrl.trim()) },
                enabled = !model.busy && subscriptionUrl.startsWith("https://", ignoreCase = true),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                if (model.busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = Night
                    )
                    Spacer(Modifier.width(8.dp))
                }
                Text(if (model.busy) "در حال دریافت و تبدیل..." else "دریافت و تبدیل روی دستگاه")
            }
            if (model.conversionMessage.isNotBlank()) {
                Spacer(Modifier.height(8.dp))
                Text(model.conversionMessage, style = MaterialTheme.typography.bodyMedium, color = Muted)
            }
            if (model.convertedConfig.isNotBlank()) {
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = model.convertedConfig,
                    onValueChange = {},
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("پیکربندی sing-box") },
                    readOnly = true,
                    minLines = 4,
                    maxLines = 8
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(model.convertedConfig))
                            model.updateMessage("پیکربندی در کلیپ‌بورد کپی شد.")
                        },
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("کپی JSON")
                    }
                    Button(
                        onClick = { onConfigReady(model.convertedConfig, null, null) },
                        enabled = model.connectionState !in setOf("connecting", "started", "disconnecting"),
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("آزمایش اتصال")
                    }
                }
                Spacer(Modifier.height(6.dp))
                TextButton(onClick = { model.clearConvertedConfig() }) {
                    Text("پاک‌کردن پیکربندی از حافظه")
                }
            }
        }
    }
}
