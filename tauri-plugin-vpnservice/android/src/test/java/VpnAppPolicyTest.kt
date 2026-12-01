package com.plugin.vpnservice

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class VpnAppPolicyTest {
    private val ownPackage = "com.kkrainbow.easytier.awgpreview"
    private val ownUid = 10_001
    private val installed = mapOf(
        "app.a" to 10_002,
        "app.b" to 10_003,
        "app.shared" to 10_002,
        "app.sameAsVpn" to ownUid,
    )

    @Test
    fun attachmentConfirmationOnlyAppliesToTheEstablishedInterfaceWithTheSameId() {
        val starting = NativeVpnStatus(interfaceId = "new")
        val established = starting.copy(running = true)
        assertEquals(null, starting.confirmAttachment("new"))
        assertEquals(null, established.confirmAttachment("old"))
        assertEquals(established.copy(attached = true), established.confirmAttachment("new"))
    }

    @Test
    fun attachmentDeadlineOnlyExpiresTheUnconfirmedInterfaceThatStartedIt() {
        val first = NativeVpnStatus(running = true, interfaceId = "first")
        val replacement = first.copy(interfaceId = "replacement")
        assertEquals(true, first.awaitingAttachment("first"))
        assertEquals(false, first.confirmAttachment("first")!!.awaitingAttachment("first"))
        assertEquals(false, first.copy(running = false).awaitingAttachment("first"))
        assertEquals(false, replacement.awaitingAttachment("first"))
    }

    @Test
    fun standardPolicyRetainsTheActualVpnPackage() {
        val policy = VpnAppPolicyRequest(excludeOwnApplication = true)
            .resolve(ownPackage, ownUid, installed::get)

        assertEquals(VpnAppPolicy("deny", listOf(ownPackage), listOf(ownUid), emptyList()), policy)
    }

    @Test
    fun omittingTheOwnPackageFlagRetainsTheTransportExclusion() {
        val defaultRequest = VpnAppPolicyRequest()
        val explicitFalse = VpnAppPolicyRequest(disallowedApplications = listOf("app.a"), excludeOwnApplication = false)
        assertEquals(listOf(ownPackage), defaultRequest.resolve(ownPackage, ownUid, installed::get).packages)
        assertEquals(listOf("app.a", ownPackage), explicitFalse.resolve(ownPackage, ownUid, installed::get).packages)
    }

    @Test
    fun denyPolicySkipsMissingPackagesAndAlwaysKeepsTheVpnExclusion() {
        val policy = VpnAppPolicyRequest(
            disallowedApplications = listOf("app.b", "app.removed", ownPackage, "app.b"),
            excludeOwnApplication = true,
        ).resolve(ownPackage, ownUid, installed::get)

        assertEquals(
            VpnAppPolicy("deny", listOf("app.b", ownPackage), listOf(ownUid, 10_003), listOf("app.removed")),
            policy,
        )
    }

    @Test
    fun failureToExcludeTheVpnPackageAbortsEvenAfterOtherPackagesWereAdded() {
        val added = mutableListOf<String>()
        val request = VpnAppPolicyRequest(
            disallowedApplications = listOf("app.b"),
            excludeOwnApplication = true,
        )
        val error = assertThrows(VpnAppPolicyException::class.java) {
            request.resolve(ownPackage, ownUid, installed::get) { name ->
                name != ownPackage && added.add(name)
            }
        }
        assertEquals(listOf("app.b"), added)
        assertEquals("vpn_own_app_exclusion_failed", error.code)
    }

    @Test
    fun allowPolicySkipsTheVpnUidAndUsesOneEffectiveRuleForSharedUids() {
        val added = mutableListOf<String>()
        val policy = VpnAppPolicyRequest(
            allowedApplications = listOf("app.shared", "app.sameAsVpn", "app.a", ownPackage, "app.a"),
        ).resolve(ownPackage, ownUid, installed::get) { packageName ->
            added.add(packageName)
        }

        assertEquals(listOf("app.a", "app.shared"), added)
        assertEquals(
            VpnAppPolicy("allow", added, listOf(10_002), listOf("app.sameAsVpn", ownPackage)),
            policy,
        )
    }

    @Test
    fun anExplicitEmptyAllowListNeverBecomesAnUnfilteredVpn() {
        val error = assertThrows(VpnAppPolicyException::class.java) {
            VpnAppPolicyRequest(allowedApplications = emptyList())
                .resolve(ownPackage, ownUid, installed::get)
        }
        assertEquals("vpn_no_allowed_apps", error.code)
    }

    @Test
    fun aPackageRemovedBetweenTheLookupAndBuilderCallCannotLeaveAnEmptyAllowList() {
        val request = VpnAppPolicyRequest(allowedApplications = listOf("app.a"))

        val error = assertThrows(VpnAppPolicyException::class.java) {
            request.resolve(ownPackage, ownUid, installed::get) { false }
        }
        assertEquals("vpn_no_allowed_apps", error.code)
    }

    @Test
    fun anAllowListCannotBeMixedWithADenyListOrTheOwnPackageException() {
        val allow = VpnAppPolicyRequest(allowedApplications = listOf("app.a"))
        val mixed = listOf(
            allow.copy(disallowedApplications = emptyList()),
            allow.copy(excludeOwnApplication = true),
        )

        for (request in mixed) {
            val error = assertThrows(VpnAppPolicyException::class.java) {
                request.resolve(ownPackage, ownUid, installed::get)
            }
            assertEquals("vpn_app_lists_conflict", error.code)
        }
    }
}
