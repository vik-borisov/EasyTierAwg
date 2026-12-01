package com.plugin.vpnservice

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Process
import android.util.Log
import android.webkit.WebView
import androidx.activity.result.ActivityResult
import app.tauri.annotation.Command
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import org.json.JSONArray
import java.util.UUID

@InvokeArg
class PingArgs {
    var value: String? = null
}

@InvokeArg
class ManagementSnapshotArgs {
    var snapshot: String = ""
}

@InvokeArg
class StartVpnArgs {
    var ipv4Addr: String? = null
    var ipv4Addrs: Array<String> = emptyArray()
    var routes: Array<String> = emptyArray()
    var dns: String? = null
    var excludeOwnApplication: Boolean = false
    var disallowedApplications: Array<String>? = null
    var allowedApplications: Array<String>? = null
    var mtu: Int? = null
    var interfaceId: String? = null

    internal fun appPolicyRequest() = VpnAppPolicyRequest(
        allowedApplications?.toList(),
        disallowedApplications?.toList(),
        excludeOwnApplication,
    )
}

@InvokeArg
class StopVpnArgs {
    var interfaceId: String? = null
}

@TauriPlugin
class VpnServicePlugin(private val activity: Activity) : Plugin(activity) {
    @Command
    @androidx.annotation.RequiresApi(23)
    fun readManagementSnapshot(invoke: Invoke) {
        try {
            val result = JSObject()
            result.put("snapshot", ManagementStorage.read(activity) ?: org.json.JSONObject.NULL)
            invoke.resolve(result)
        } catch (_: Exception) {
            invoke.reject("Unable to read management storage; existing data was not replaced")
        }
    }

    @Command
    @androidx.annotation.RequiresApi(23)
    fun writeManagementSnapshot(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(ManagementSnapshotArgs::class.java)
            ManagementStorage.write(activity, args.snapshot)
            invoke.resolve()
        } catch (_: Exception) {
            invoke.reject("Unable to save management storage")
        }
    }

    companion object {
        @Volatile
        private var tileActionCallback: (String) -> Boolean = { false }

        fun dispatchTileAction(action: String): Boolean = tileActionCallback(action)
    }

    private val implementation = Example()
    private val vpnEventHandler: (String, JSObject) -> Boolean = { event, data ->
        val listening = hasListener(event)
        if (listening) trigger(event, data)
        listening
    }
    private val tileActionHandler: (String) -> Boolean = { action ->
        vpnEventHandler("vpn_tile_action", JSObject().apply { put("action", action) })
    }

    override fun load(webView: WebView) {
        TauriVpnService.triggerCallback = vpnEventHandler
        tileActionCallback = tileActionHandler
    }

    override fun onDestroy() {
        if (tileActionCallback === tileActionHandler) {
            tileActionCallback = { false }
        }
        if (TauriVpnService.triggerCallback === vpnEventHandler) {
            TauriVpnService.triggerCallback = null
        }
        super.onDestroy()
    }

    @Command
    fun ping(invoke: Invoke) {
        val args = invoke.parseArgs(PingArgs::class.java)

        val ret = JSObject()
        ret.put("value", implementation.pong(args.value ?: "default value :("))
        invoke.resolve(ret)
    }

    @Command
    fun prepareVpn(invoke: Invoke) {
        activity.runOnUiThread {
            println("prepare vpn in plugin")
            val it = VpnService.prepare(activity)
            if (it != null) {
                startActivityForResult(invoke, it, "onPrepareVpnResult")
                return@runOnUiThread
            }
            val ret = JSObject()
            ret.put("granted", true)
            invoke.resolve(ret)
        }
    }

    @ActivityCallback
    fun onPrepareVpnResult(invoke: Invoke, result: ActivityResult) {
        val ret = JSObject()
        ret.put("granted", result.resultCode == Activity.RESULT_OK)
        invoke.resolve(ret)
    }

    @Command
    @Suppress("DEPRECATION") // The int flags overload also works before Android 13.
    fun listVpnApps(invoke: Invoke) {
        val packageManager = activity.packageManager
        val applications = packageManager.getInstalledApplications(0)
            .filter { it.uid != Process.myUid() }
            .sortedBy { it.packageName }
        val apps = JSONArray()
        for (app in applications) {
            apps.put(JSObject().apply {
                put("packageName", app.packageName)
                put("label", app.loadLabel(packageManager).toString())
                put("uid", app.uid)
            })
        }
        invoke.resolve(JSObject().apply { put("apps", apps) })
    }

    @Command
    fun resolveVpnAppPolicy(invoke: Invoke) {
        val args = invoke.parseArgs(StartVpnArgs::class.java)
        try {
            invoke.resolve(args.appPolicyRequest().resolve(activity).toJson())
        } catch (error: VpnAppPolicyException) {
            invoke.reject(error.code)
        }
    }

    @Command
    fun startVpn(invoke: Invoke) {
        val args = invoke.parseArgs(StartVpnArgs::class.java)
        activity.runOnUiThread {
            try {
                args.appPolicyRequest().resolve(activity)
            } catch (error: VpnAppPolicyException) {
                invoke.resolve(errorResponse(error.code))
                return@runOnUiThread
            }
            if (VpnService.prepare(activity) != null) {
                invoke.resolve(errorResponse("need_prepare"))
                return@runOnUiThread
            }
            val id = args.interfaceId ?: UUID.randomUUID().toString()
            if (!TauriVpnService.reserveStart(id)) {
                invoke.resolve(errorResponse("vpn_service_busy"))
                return@runOnUiThread
            }
            val intent = Intent(activity, TauriVpnService::class.java).apply {
                putExtra(TauriVpnService.INTERFACE_ID, id)
                putExtra(TauriVpnService.IPV4_ADDR, args.ipv4Addr)
                putExtra(TauriVpnService.IPV4_ADDRS, args.ipv4Addrs)
                putExtra(TauriVpnService.ROUTES, args.routes)
                putExtra(TauriVpnService.DNS, args.dns)
                putExtra(TauriVpnService.ALLOWED_APPLICATIONS, args.allowedApplications)
                putExtra(TauriVpnService.DISALLOWED_APPLICATIONS, args.disallowedApplications)
                putExtra(TauriVpnService.EXCLUDE_OWN_APPLICATION, args.excludeOwnApplication)
                putExtra(TauriVpnService.MTU, args.mtu ?: 1500)
            }
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    activity.startForegroundService(intent)
                } else {
                    activity.startService(intent)
                }
                invoke.resolve(JSObject())
            } catch (error: RuntimeException) {
                Log.e("EasyTierVpn", "Could not start VPN service", error)
                TauriVpnService.cancelStart(id, "vpn_service_start_failed")
                invoke.resolve(errorResponse("vpn_service_start_failed"))
            }
        }
    }

    @Command
    fun stopVpn(invoke: Invoke) {
        val args = invoke.parseArgs(StopVpnArgs::class.java)
        activity.runOnUiThread {
            val matched = TauriVpnService.requestStop(args.interfaceId)
            invoke.resolve(if (matched) JSObject() else errorResponse("vpn_stale_interface"))
        }
    }

    @Command
    fun confirmVpnAttachment(invoke: Invoke) {
        val id = invoke.parseArgs(StopVpnArgs::class.java).interfaceId
        activity.runOnUiThread {
            val confirmed = id != null && TauriVpnService.confirmAttachment(id)
            invoke.resolve(if (confirmed) JSObject() else errorResponse("vpn_stale_interface"))
        }
    }

    @Command
    fun getVpnStatus(invoke: Invoke) {
        invoke.resolve(TauriVpnService.status.toJson())
    }

    @Command
    fun consumeVpnTileAction(invoke: Invoke) {
        val ret = JSObject()
        ret.put("action", EasyTierVpnTileService.consumePendingAction(activity))
        invoke.resolve(ret)
    }

    private fun errorResponse(code: String) = JSObject().apply { put("errorMsg", code) }
}
