package com.sesame.app.data

import android.app.Application
import androidx.core.content.edit
import com.sesame.app.data.profile.ProfileResolver
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * Every bundled profile must resolve cleanly on Qualcomm. On MediaTek the
 * physical pair is required, so a profile is expected to name exactly the
 * halves its resolved pair leaves null; a device-neutral profile names both.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BundledProfileSocValidityTest {
    private val context: Application = RuntimeEnvironment.getApplication()

    private data class Entry(val release: String, val file: String)

    private fun builtinEntries(): List<Entry> {
        val index = HoconSupport.parseValue(
            AssetConfigLoader(context).load("kernel_profiles/index.conf"),
        ).asValueMap() ?: error("index.conf is not an object")
        return index["profiles"].asValueList().orEmpty()
            .mapNotNull { it.asValueMap() }
            .mapNotNull { entry ->
                val release = entry["release"] as? String ?: return@mapNotNull null
                val file = entry["file"] as? String ?: return@mapNotNull null
                Entry(release, file)
            }
            .filterNot { it.release.endsWith("-template") }
    }

    private fun controllerFor(
        file: String,
        device: String?,
        soc: String,
        tag: String,
    ): AndroidProfileConfigController = AndroidProfileConfigController(
        context = context,
        externalProfiles = FakeExternalProfileStore(),
        preferences = context.getSharedPreferences("soc-validity-$tag", 0)
            .also { it.edit().clear().commit() },
        deviceCodename = device,
        socName = soc,
    )

    @Test
    fun `every bundled profile is valid on its device and SoC family`() = runBlocking {
        val entries = builtinEntries()
        assertTrue("index.conf lists no builtin profiles", entries.isNotEmpty())
        for (entry in entries) {
            val document = HoconSupport.parseValue(
                AssetConfigLoader(context).load("kernel_profiles/${entry.file}"),
            ).asValueMap() ?: error("${entry.release}: unreadable profile")
            val devices = document["devices"].asValueMap()
            val deviceKeys: List<String?> = if (devices.isNullOrEmpty()) {
                listOf(null)
            } else {
                devices.keys.toList()
            }
            for (device in deviceKeys) {
                for (soc in listOf("MediaTek MT6989", "Qualcomm SM8650")) {
                    val controller = controllerFor(
                        entry.file,
                        device,
                        soc,
                        "${entry.file}-${device ?: "neutral"}-${soc.take(4)}",
                    )
                    val config = controller.load(entry.release)
                    assertTrue(
                        "${entry.release} device=${device ?: "neutral"} soc=$soc: profile did not resolve",
                        config.hasProfile,
                    )
                    val expected = if (
                        soc.startsWith("MediaTek") &&
                        ProfileResolver.requiresW1(config.pipelineOrder)
                    ) {
                        buildSet {
                            if (config.physLoad == null) add("devices.<id>.phys.load")
                            if (config.physOffset == null) add("devices.<id>.phys.offset")
                        }
                    } else {
                        emptySet()
                    }
                    assertEquals(
                        "${entry.release} device=${device ?: "neutral"} soc=$soc invalid fields",
                        expected,
                        config.invalidPaths.toSet(),
                    )
                }
            }
        }
    }
}
