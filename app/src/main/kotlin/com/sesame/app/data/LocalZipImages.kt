package com.sesame.app.data

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

internal data class ExtractedZipImages(
    val boot: File,
    val vendorBoot: File?,
    val dtbo: File?,
    val xblConfig: File?,
    val uefi: File?,
)

/**
 * Fastboot ROM ZIPs carry boot/vendor_boot/dtbo images directly instead of a
 * payload.bin. Extract the images the extractor can consume so the generation
 * flow works for both OTA payloads and fastboot packages.
 */
internal object LocalZipImages {
    private const val MaxEntryBytes = 512L * 1024 * 1024
    private val bootNames = listOf("boot.img", "boot")
    private val vendorBootNames = listOf("vendor_boot.img", "vendor_boot")
    private val dtboNames = listOf("dtbo.img", "dtbo")
    private val xblNames = listOf("xbl_config.img", "xbl_config")
    private val uefiNames = listOf("uefi.img", "uefi")

    fun isZip(file: File): Boolean {
        if (!file.isFile || file.length() < 4) return false
        return runCatching {
            file.inputStream().use { input ->
                val head = ByteArray(4)
                input.read(head) == 4 &&
                    head[0] == 0x50.toByte() && head[1] == 0x4B.toByte() &&
                    head[2] == 0x03.toByte() && head[3] == 0x04.toByte()
            }
        }.getOrDefault(false)
    }

    fun hasRootPayload(zip: ZipFile): Boolean = zip.getEntry("payload.bin") != null

    fun extractBootImages(zip: ZipFile, outDir: File): ExtractedZipImages? {
        val entries = zip.entries().asSequence().filterNot { it.isDirectory }.toList()
        fun find(names: List<String>): ZipEntry? = entries.firstOrNull { entry ->
            entry.name.substringAfterLast('/').lowercase() in names
        }
        val boot = find(bootNames) ?: return null
        if (!outDir.exists() && !outDir.mkdirs()) return null
        fun copy(entry: ZipEntry, name: String): File? {
            if (entry.size > MaxEntryBytes) return null
            val out = File(outDir, name)
            return runCatching {
                zip.getInputStream(entry).use { input ->
                    out.outputStream().use { output -> input.copyTo(output) }
                }
                out
            }.getOrNull()
        }
        val bootFile = copy(boot, "boot.img") ?: return null
        return ExtractedZipImages(
            boot = bootFile,
            vendorBoot = find(vendorBootNames)?.let { copy(it, "vendor_boot.img") },
            dtbo = find(dtboNames)?.let { copy(it, "dtbo.img") },
            xblConfig = find(xblNames)?.let { copy(it, "xbl_config.img") },
            uefi = find(uefiNames)?.let { copy(it, "uefi.img") },
        )
    }
}
