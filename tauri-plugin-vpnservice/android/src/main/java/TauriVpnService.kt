package com.plugin.vpnservice

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.system.OsConstants.AF_INET6
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import app.tauri.plugin.JSObject
import org.json.JSONArray
import java.util.UUID

internal data class NativeVpnStatus(
    val running: Boolean = false,
    val interfaceId: String? = null,
    val ipv4Addrs: List<String> = emptyList(),
    val routes: List<String> = emptyList(),
    val dns: String? = null,
    val appPolicy: VpnAppPolicy? = null,
    val errorMsg: String? = null,
    val attached: Boolean = false,
) {
    fun confirmAttachment(id: String): NativeVpnStatus? =
        if (running && interfaceId == id) copy(attached = true) else null

    fun awaitingAttachment(id: String): Boolean = running && interfaceId == id && !attached

    fun toJson() = JSObject().apply {
        put("running", running)
        put("attached", attached)
        interfaceId?.let { put("interfaceId", it) }
        ipv4Addrs.firstOrNull()?.let { put("ipv4Addr", it) }
        put("ipv4Addrs", JSONArray(ipv4Addrs))
        put("routes", JSONArray(routes))
        dns?.let { put("dns", it) }
        appPolicy?.let { put("appPolicy", it.toJson()) }
        errorMsg?.let { put("errorMsg", it) }
    }
}

class TauriVpnService : VpnService() {
    private data class StartReservation(
        val interfaceId: String,
        val owner: TauriVpnService? = null,
        val stopping: Boolean = false,
    )

    companion object {
        @Volatile internal var triggerCallback: ((String, JSObject) -> Boolean)? = null
        @Volatile internal var status = NativeVpnStatus()
            private set
        // The plugin and Android service lifecycle update this only on the main thread.
        private var reservation: StartReservation? = null

        const val INTERFACE_ID = "INTERFACE_ID"
        const val IPV4_ADDR = "IPV4_ADDR"
        const val IPV4_ADDRS = "IPV4_ADDRS"
        const val ROUTES = "ROUTES"
        const val DNS = "DNS"
        const val ALLOWED_APPLICATIONS = "ALLOWED_APPLICATIONS"
        const val DISALLOWED_APPLICATIONS = "DISALLOWED_APPLICATIONS"
        const val EXCLUDE_OWN_APPLICATION = "EXCLUDE_OWN_APPLICATION"
        const val MTU = "MTU"

        private const val TAG = "EasyTierVpn"
        private const val NOTIFICATION_CHANNEL_ID = "easytier_vpn_channel"
        private const val NOTIFICATION_ID = 1356
        private const val PACKAGE_CHANGE_GRACE_MS = 5_000L
        // The GUI allows five seconds for the start event, then attaches the shared FD in Rust.
        // The native deadline starts only after establish(), including for a cold tile launch.
        private const val ATTACHMENT_CONFIRM_TIMEOUT_MS = 15_000L

        internal fun reserveStart(id: String): Boolean {
            if (reservation != null) return false
            reservation = StartReservation(id)
            status = NativeVpnStatus(interfaceId = id)
            return true
        }

        internal fun cancelStart(id: String, error: String) {
            val current = reservation ?: return
            if (current.interfaceId == id && current.owner == null) {
                reservation = null
                status = NativeVpnStatus(errorMsg = error)
            }
        }

        internal fun requestStop(id: String?): Boolean {
            val current = reservation ?: return true
            if (id != null && current.interfaceId != id) return false
            reservation = current.copy(stopping = true)
            current.owner?.beginStop()
            return true
        }

        internal fun confirmAttachment(id: String): Boolean {
            val current = reservation ?: return false
            val owner = current.owner ?: return false
            if (owner.stopping || current.stopping) return false
            status = status.confirmAttachment(id) ?: return false
            owner.mainHandler.removeCallbacksAndMessages(owner)
            EasyTierVpnTileService.requestStateUpdate(owner)
            return true
        }

        private fun publish(event: String, payload: JSObject): Boolean {
            val callback = triggerCallback ?: return false
            return try {
                callback(event, payload)
            } catch (error: RuntimeException) {
                Log.w(TAG, "Could not deliver VPN event", error)
                false
            }
        }
    }

    private val connectivity by lazy { getSystemService(CONNECTIVITY_SERVICE) as ConnectivityManager }
    private var underlayChangesRegistered = false
    private val underlayChanges = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = notifyUnderlayChanged()

        override fun onLost(network: Network) = notifyUnderlayChanged()
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private var registeredTun: UUID? = null
    private var ownedInterfaceId: String? = null
    private var appPolicyRequest: VpnAppPolicyRequest? = null
    private var packageReceiverRegistered = false
    private var stopping = false
    private var stopError: String? = null
    private var keepaliveDisabled = false
    private val mainHandler = Handler(Looper.getMainLooper())
    private var packageChangePending = false
    private val stopIfPolicyStale = Runnable {
        packageChangePending = false
        if (stopping || reservation?.owner !== this) return@Runnable
        val request = appPolicyRequest ?: return@Runnable
        val applied = status.appPolicy ?: return@Runnable
        try {
            if (applied.uids != request.resolve(this).uids) beginStop("vpn_app_policy_changed")
        } catch (error: VpnAppPolicyException) {
            beginStop(error.code)
        }
    }

    private val packageReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val name = intent.data?.schemeSpecificPart ?: return
            if (intent.action == Intent.ACTION_PACKAGE_REMOVED &&
                intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
            ) return
            onAppPackageChanged(name)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // The existing interface has a single owner until onDestroy completes.
        if (ownedInterfaceId != null) return START_NOT_STICKY

        val args = intent?.extras
        val id = args?.getString(INTERFACE_ID)
        val pending = reservation
        // Android may invoke the service without a request after process death.
        if (args == null || id == null || pending == null || pending.interfaceId != id || pending.owner != null) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        ownedInterfaceId = id
        reservation = pending.copy(owner = this)

        try {
            // A startForegroundService request must be acknowledged even if it was cancelled
            // while Android was creating this instance.
            startVpnForegroundService()
            if (pending.stopping) {
                beginStop()
                return START_NOT_STICKY
            }
            val addresses = getIpv4Addrs(args).toList()
            check(addresses.isNotEmpty()) { "VPN requires an interface address" }
            val routes = args.getStringArray(ROUTES)?.toList().orEmpty()
            val dns = args.getString(DNS)
            val request = VpnAppPolicyRequest(
                args.getStringArray(ALLOWED_APPLICATIONS)?.toList(),
                args.getStringArray(DISALLOWED_APPLICATIONS)?.toList(),
                args.getBoolean(EXCLUDE_OWN_APPLICATION),
            )
            appPolicyRequest = request
            listenForPackageChanges()
            val (descriptor, policy) = createVpnInterface(addresses, routes, dns, args.getInt(MTU, 1500), request)
            vpnInterface = descriptor
            val generation = UUID.fromString(id)
            if (!AndroidTunLifecycle.register(generation.mostSignificantBits, generation.leastSignificantBits, descriptor.fd)) {
                throw VpnAppPolicyException("vpn_tun_not_attached")
            }
            registeredTun = generation
            setMainForegroundServiceEnabled(false)
            keepaliveDisabled = true
            status = NativeVpnStatus(true, id, addresses, routes, dns, policy)
            val delivered = publish("vpn_service_start", JSObject().apply {
                put("fd", descriptor.fd)
                put("interfaceId", id)
                put("appPolicy", policy.toJson())
            })
            if (!delivered) {
                beginStop("vpn_tun_not_attached")
                return START_NOT_STICKY
            }
            mainHandler.postAtTime({
                if (!stopping && reservation?.owner === this && status.awaitingAttachment(id)) {
                    beginStop("vpn_tun_not_attached")
                }
            }, this, android.os.SystemClock.uptimeMillis() + ATTACHMENT_CONFIRM_TIMEOUT_MS)
            EasyTierVpnTileService.requestStateUpdate(this)
        } catch (error: VpnAppPolicyException) {
            beginStop(error.code)
        } catch (error: LinkageError) {
            Log.e(TAG, "Could not register native VPN interface", error)
            beginStop("vpn_tun_not_attached")
        } catch (error: RuntimeException) {
            Log.e(TAG, "Could not establish VPN interface", error)
            beginStop("vpn_establish_failed")
        }
        return START_NOT_STICKY
    }

    private fun notifyUnderlayChanged() {
        mainHandler.post {
            if (underlayChangesRegistered) {
                publish("network_path_changed", JSObject())
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        try {
            val underlays = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            connectivity.registerNetworkCallback(underlays, underlayChanges)
            underlayChangesRegistered = true
        } catch (error: RuntimeException) {
            Log.w(TAG, "Could not observe underlying network changes", error)
        }
    }

    override fun onDestroy() {
        if (underlayChangesRegistered) {
            runCatching { connectivity.unregisterNetworkCallback(underlayChanges) }
                .onFailure { Log.w(TAG, "Could not unregister the underlying network callback", it) }
            underlayChangesRegistered = false
        }
        val id = ownedInterfaceId
        mainHandler.removeCallbacksAndMessages(this)
        mainHandler.removeCallbacks(stopIfPolicyStale)
        if (packageReceiverRegistered) {
            unregisterReceiver(packageReceiver)
            packageReceiverRegistered = false
        }
        closeInterface()
        if (keepaliveDisabled) {
            runCatching { setMainForegroundServiceEnabled(true) }
                .onFailure { Log.w(TAG, "Could not restore EasyTier foreground service", it) }
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()

        if (id != null && reservation?.owner === this) {
            reservation = null
            status = NativeVpnStatus(errorMsg = stopError)
            stopError?.let { error ->
                publish("vpn_service_error", JSObject().apply {
                    put("interfaceId", id)
                    put("errorMsg", error)
                })
            }
            publish("vpn_service_stop", JSObject().apply { put("interfaceId", id) })
            EasyTierVpnTileService.requestStateUpdate(this)
        }
    }

    override fun onRevoke() {
        // The platform may deliver this callback away from the main thread.
        mainHandler.post {
            if (reservation?.owner === this) beginStop("vpn_permission_revoked")
        }
    }

    private fun beginStop(error: String? = null) {
        if (stopping) return
        stopping = true
        stopError = error
        if (status.attached && reservation?.owner === this) {
            status = status.copy(attached = false)
            EasyTierVpnTileService.requestStateUpdate(this)
        }
        // Android binds the VPN service until the interface is removed.
        closeInterface()
        stopSelf()
    }

    private fun closeInterface() {
        registeredTun?.let { generation ->
            registeredTun = null
            AndroidTunLifecycle.revoke(generation.mostSignificantBits, generation.leastSignificantBits)
        }
        vpnInterface?.let { descriptor ->
            vpnInterface = null
            runCatching { descriptor.close() }
                .onFailure { Log.w(TAG, "Could not close VPN descriptor", it) }
        }
    }

    private fun listenForPackageChanges() {
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        ContextCompat.registerReceiver(this, packageReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        packageReceiverRegistered = true
    }

    private fun onAppPackageChanged(name: String) {
        if (stopping) return
        val id = ownedInterfaceId ?: return
        val request = appPolicyRequest ?: return
        val applied = status.appPolicy ?: return
        if (!request.references(name)) return
        val updated = try {
            request.resolve(this)
        } catch (error: VpnAppPolicyException) {
            // Keep the stored allow-list intact but remove the stale interface even
            // if no WebView exists to reconcile it.
            beginStop(error.code)
            return
        }
        if (updated == applied) return
        val delivered = publish("vpn_app_packages_changed", JSObject().apply { put("interfaceId", id) })
        if (applied.uids != updated.uids) {
            if (delivered) {
                // The WebView may suspend after accepting the event. Recheck the same
                // interface after allowing the GUI to detach and replace it normally.
                if (!packageChangePending) {
                    packageChangePending = true
                    mainHandler.postDelayed(stopIfPolicyStale, PACKAGE_CHANGE_GRACE_MS)
                }
            } else {
                beginStop("vpn_app_policy_changed")
            }
        }
    }

    private fun startVpnForegroundService() {
        createNotificationChannel()

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(
                this,
                0,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val notification = NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_menu_manage)
            .setContentTitle("EasyTier VPN is running")
            .setContentText("VPN connection is active")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .apply { contentIntent?.let(::setContentIntent) }
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

    }

    private fun setMainForegroundServiceEnabled(enabled: Boolean) {
        val intent = Intent().setClassName(packageName, "com.kkrainbow.easytier.MainForegroundService")
        if (!enabled) {
            stopService(intent)
            return
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "EasyTier VPN",
                NotificationManager.IMPORTANCE_LOW,
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun getIpv4Addrs(args: Bundle?): Array<String> {
        val ipv4Addrs = args
            ?.getStringArray(IPV4_ADDRS)
            ?.filter { it.isNotBlank() }
            ?.toTypedArray()
            ?: emptyArray()
        if (ipv4Addrs.isNotEmpty()) {
            return ipv4Addrs
        }

        return listOfNotNull(args?.getString(IPV4_ADDR)?.takeIf { it.isNotBlank() }).toTypedArray()
    }

    private fun createVpnInterface(
        ipv4Addrs: List<String>,
        routes: List<String>,
        dns: String?,
        mtu: Int,
        request: VpnAppPolicyRequest,
    ): Pair<ParcelFileDescriptor, VpnAppPolicy> {
        val builder = Builder()
            .setSession("TauriVpnService")
            .setBlocking(false)
        for (ipv4Addr in ipv4Addrs) {
            val ipParts = ipv4Addr.split("/")
            if (ipParts.size != 2) throw IllegalArgumentException("Invalid IP addr string")
            builder.addAddress(ipParts[0], ipParts[1].toInt())
        }
        builder.allowFamily(AF_INET6)

        builder.setMtu(mtu)
        dns?.let { builder.addDnsServer(it) }

        for (route in routes) {
            val ipParts = route.split("/")
            if (ipParts.size != 2) throw IllegalArgumentException("Invalid route cidr string")
            builder.addRoute(ipParts[0], ipParts[1].toInt())
        }
        val policy = request.resolve(this) { packageName ->
            try {
                if (request.allowedApplications != null) {
                    builder.addAllowedApplication(packageName)
                } else {
                    builder.addDisallowedApplication(packageName)
                }
                true
            } catch (_: PackageManager.NameNotFoundException) {
                // The package can disappear after the package manager lookup.
                false
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        val descriptor = builder.establish()
            ?: throw VpnAppPolicyException("vpn_permission_revoked")
        return descriptor to policy
    }
}
