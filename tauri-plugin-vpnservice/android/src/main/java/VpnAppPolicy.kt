package com.plugin.vpnservice

import android.content.Context
import android.content.pm.PackageManager
import android.os.Process
import app.tauri.plugin.JSObject
import org.json.JSONArray

internal class VpnAppPolicyException(val code: String) : IllegalArgumentException(code)

internal data class VpnAppPolicyRequest(
    val allowedApplications: List<String>? = null,
    val disallowedApplications: List<String>? = null,
    val excludeOwnApplication: Boolean = false,
) {
    fun references(packageName: String): Boolean =
        allowedApplications?.contains(packageName) == true ||
            disallowedApplications?.contains(packageName) == true

    fun resolve(
        ownPackage: String,
        ownUid: Int,
        lookupUid: (String) -> Int?,
        addApplication: (String) -> Boolean = { true },
    ): VpnAppPolicy {
        val allow = allowedApplications != null
        if (allow && (disallowedApplications != null || excludeOwnApplication)) {
            throw VpnAppPolicyException("vpn_app_lists_conflict")
        }

        val requested = if (allow) allowedApplications.orEmpty() else disallowedApplications.orEmpty()
        val names = requested.toMutableSet()
        if (!allow) names.add(ownPackage)

        val packages = mutableListOf<String>()
        val uids = sortedSetOf<Int>()
        val unavailable = mutableListOf<String>()
        for (name in names.sorted()) {
            val uid = if (name == ownPackage) ownUid else lookupUid(name)
            if (uid == null || (allow && uid == ownUid) || !addApplication(name)) {
                if (!allow && name == ownPackage) {
                    throw VpnAppPolicyException("vpn_own_app_exclusion_failed")
                }
                unavailable.add(name)
                continue
            }
            packages.add(name)
            uids.add(uid)
        }
        if (allow && packages.isEmpty()) {
            throw VpnAppPolicyException("vpn_no_allowed_apps")
        }

        return VpnAppPolicy(
            kind = if (allow) "allow" else "deny",
            packages = packages,
            uids = uids.toList(),
            unavailablePackages = unavailable,
        )
    }
}

internal data class VpnAppPolicy(
    val kind: String,
    val packages: List<String>,
    val uids: List<Int>,
    val unavailablePackages: List<String>,
) {
    fun toJson() = JSObject().apply {
        put("kind", kind)
        put("packages", JSONArray(packages))
        put("uids", JSONArray(uids))
        put("unavailablePackages", JSONArray(unavailablePackages))
    }
}

@Suppress("DEPRECATION") // The int flags overload also works before Android 13.
internal fun VpnAppPolicyRequest.resolve(
    context: Context,
    addApplication: (String) -> Boolean = { true },
): VpnAppPolicy = resolve(context.packageName, Process.myUid(), { name ->
    try {
        context.packageManager.getApplicationInfo(name, 0).uid
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }
}, addApplication)
