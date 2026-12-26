package com.sesame.app.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.IpSecAlgorithm
import android.net.IpSecManager
import android.net.IpSecTransform
import android.os.Build
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.SecureRandom

internal data class DirtyfragKmiEntry(
    val androidLevel: Int,
    val major: Int,
    val minor: Int,
) {
    val label: String get() = "android$androidLevel-$major.$minor"
    val branch: String get() = "$major.$minor"
}

/**
 * Standalone DirtyFrag LKM exploit runner (from mitschud/DirtyFrag) integrated
 * as an automatic fallback when no exact GhostLock profile matches the kernel.
 */
internal object DirtyfragStandalone {
    /* 6.1 is intentionally absent: its module panics on devices without the
     * ROM modules, so DirtyFrag must not offer it. */
    val supportedKmis: List<DirtyfragKmiEntry> = listOf(
        DirtyfragKmiEntry(12, 5, 10),
        DirtyfragKmiEntry(13, 5, 10),
        DirtyfragKmiEntry(13, 5, 15),
        DirtyfragKmiEntry(14, 5, 15),
        DirtyfragKmiEntry(15, 6, 6),
        DirtyfragKmiEntry(16, 6, 12),
        DirtyfragKmiEntry(17, 6, 18),
    )

    private val knownManagers = listOf(
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.ultra",
        "io.github.a13e300.ksuwebui",
        "me.bmax.apatch",
    )

    fun matchKmi(kernelRelease: String): DirtyfragKmiEntry? {
        if (kernelRelease.isBlank()) return null
        val verMatch = Regex("^(\\d+)\\.(\\d+)").find(kernelRelease) ?: return null
        val major = verMatch.groupValues[1].toIntOrNull() ?: return null
        val minor = verMatch.groupValues[2].toIntOrNull() ?: return null
        val candidates = supportedKmis.filter { it.major == major && it.minor == minor }
        if (candidates.isEmpty()) return null

        val kmiLevel = Regex("android(\\d+)").find(kernelRelease)
            ?.groupValues?.getOrNull(1)?.toIntOrNull()
        if (kmiLevel != null) {
            candidates.firstOrNull { it.androidLevel == kmiLevel }?.let { return it }
            return candidates.minBy { kotlin.math.abs(it.androidLevel - kmiLevel) }
        }
        return candidates.first()
    }

    fun run(
        ctx: Context,
        selectedManagerPackage: String?,
        onLog: (String) -> Unit,
    ): Int {
        if (File("/dev/df").exists()) {
            if (suPresent()) {
                onLog("already rooted this boot, nothing to do")
                return 0
            }
            onLog("/dev/df exists but no su appeared: the hook already fired this boot.")
            onLog("Reboot, then run once.")
            return 2
        }

        val logTag = DeviceIdentity.systemProperty("persist.log.tag")
        if (logTag.isNotEmpty() && logTag[0].uppercaseChar() == 'S') {
            onLog("ERROR: Developer Options -> 'Log buffer size' is set to Off.")
            return 2
        }

        val kernelRelease = System.getProperty("os.version").orEmpty()
        val kmi = matchKmi(kernelRelease)
        if (kmi == null) {
            onLog(
                "ERROR: DirtyFrag does not support kernel $kernelRelease " +
                    "(supported: ${supportedKmis.joinToString { it.label }})",
            )
            return 2
        }

        val nativeDir = ctx.applicationInfo.nativeLibraryDir
        val bin = File(nativeDir, "libdfroot.so")
        if (!bin.exists()) {
            onLog("ERROR: libdfroot.so missing in $nativeDir")
            return 2
        }

        val manager = chooseManager(ctx, selectedManagerPackage, onLog)
        if (manager == null) {
            onLog("ERROR: no late-load capable KernelSU manager found. Install KernelSU / KernelSU-Next.")
            return 2
        }
        onLog("manager: ${manager.packageName}")

        val deCtx = ctx.createDeviceProtectedStorageContext()
        deCtx.filesDir.mkdirs()
        stagePayload(deCtx, manager.path, "ksud")
        stageBin(deCtx, File(nativeDir, "libbootstrap.so"), "bootstrap")
        deCtx.getSharedPreferences("dfroot", Context.MODE_PRIVATE)
            .edit()
            .putString("su_manager", manager.packageName)
            .putBoolean("soft_reboot", false)
            .putBoolean("disable_modules", false)
            .commit()

        val ipsec = ctx.getSystemService(Context.IPSEC_SERVICE) as? IpSecManager
            ?: throw IllegalStateException("IpSecManager unavailable")

        val encapSock = ipsec.openUdpEncapsulationSocket()
        val loopback = InetAddress.getByName("127.0.0.1")
        val spiObj = ipsec.allocateSecurityParameterIndex(loopback)
        val aesKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val senderSock = DatagramSocket()
        val senderPort = senderSock.localPort
        senderSock.close()

        val transform = IpSecTransform.Builder(ctx)
            .setEncryption(IpSecAlgorithm(IpSecAlgorithm.CRYPT_AES_CBC, aesKey))
            .setIpv4Encapsulation(encapSock, senderPort)
            .buildTransportModeTransform(loopback, spiObj)

        return try {
            val cmd = buildList {
                add(bin.absolutePath)
                add("--encap-port"); add(encapSock.port.toString())
                add("--sender-port"); add(senderPort.toString())
                add("--spi"); add(Integer.toUnsignedString(spiObj.spi))
                add("--aes-key"); add(aesKey.joinToString("") { "%02x".format(it) })
            }
            onLog("exec: libdfroot.so (KMI=${kmi.label})")
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                var line: String? = reader.readLine()
                while (line != null) {
                    onLog(line)
                    line = reader.readLine()
                }
            }
            proc.waitFor()
        } finally {
            runCatching { transform.close() }
            runCatching { spiObj.close() }
            runCatching { encapSock.close() }
        }
    }

    private fun suPresent(): Boolean {
        val paths = arrayOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su")
        return paths.any { File(it).exists() }
    }

    private data class ManagerChoice(val packageName: String, val label: String, val path: String)

    /**
     * Picks a manager whose ksud can actually late-load, preferring the user's
     * selection. On Samsung a stock KernelSU module can reboot a KDP/RKP/DEFEX
     * kernel, so a Samsung-patched payload (diabl0w's `samsung-v*` build) wins
     * over the selection; when only a stock manager is installed the run still
     * proceeds with a warning instead of hiding the only available route.
     */
    private fun chooseManager(ctx: Context, preferred: String?, onLog: (String) -> Unit): ManagerChoice? {
        val scanned = runCatching { ManagerScanner.scan(ctx).candidates }
            .getOrDefault(emptyList())
            .filter { !it.path.isNullOrBlank() }
        val suitable = scanned.filter { it.suitable }
        val pool = suitable.ifEmpty { scanned }
        val samsung = Build.MANUFACTURER.equals("samsung", ignoreCase = true) ||
            Build.BRAND.equals("samsung", ignoreCase = true)
        val samsungPatched = if (samsung) {
            pool.filter { payloadLooksSamsung(it.path.orEmpty()) }
        } else {
            emptyList()
        }
        val chosen = when {
            samsung && samsungPatched.isNotEmpty() ->
                samsungPatched.firstOrNull { it.packageName == preferred } ?: samsungPatched.first()
            else -> pool.firstOrNull { it.packageName == preferred } ?: pool.firstOrNull()
        }
        if (chosen != null) {
            if (samsung && samsungPatched.isEmpty()) {
                onLog(
                    "warning: Samsung device with a stock KernelSU manager; stock KSU modules " +
                        "can reboot Samsung 6.12 (KDP/RKP/DEFEX). Use a Samsung-patched KernelSU " +
                        "build (diabl0w's KernelSU).",
                )
            }
            return ManagerChoice(chosen.packageName, chosen.label, chosen.path.orEmpty())
        }
        val legacy = findManagerWithKsud(ctx, preferred) ?: return null
        val path = File(legacy.nativeLibraryDir, "libksud.so").absolutePath
        return ManagerChoice(legacy.packageName, legacy.packageName, path)
    }

    private fun payloadLooksSamsung(spec: String): Boolean {
        if (spec.isBlank()) return false
        val needle = "samsung-v".toByteArray(Charsets.US_ASCII)
        return runCatching {
            KsudPayload.open(spec)?.use { stream ->
                val chunk = ByteArray(64 * 1024 + needle.size)
                var keep = 0
                while (true) {
                    val read = stream.read(chunk, keep, 64 * 1024)
                    if (read <= 0) break
                    val length = keep + read
                    for (i in 0..length - needle.size) {
                        var hit = true
                        for (j in needle.indices) {
                            val b = chunk[i + j].toInt() and 0xff
                            val lower = if (b in 'A'.code..'Z'.code) b + 32 else b
                            if (lower != needle[j].toInt()) {
                                hit = false
                                break
                            }
                        }
                        if (hit) return@use true
                    }
                    keep = minOf(needle.size - 1, length)
                    System.arraycopy(chunk, length - keep, chunk, 0, keep)
                }
                false
            } ?: false
        }.getOrDefault(false)
    }

    private fun findManagerWithKsud(ctx: Context, preferred: String?): ApplicationInfo? {
        val pm = ctx.packageManager
        val candidates = buildList {
            if (!preferred.isNullOrBlank()) add(preferred)
            addAll(knownManagers)
        }.distinct()
        for (pkg in candidates) {
            val app = runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull() ?: continue
            if (hasKsud(app)) return app
        }
        val installed = runCatching { pm.getInstalledApplications(0) }.getOrDefault(emptyList())
        return installed.firstOrNull { hasKsud(it) }
    }

    private fun hasKsud(app: ApplicationInfo): Boolean {
        val dir = app.nativeLibraryDir ?: return false
        return File(dir, "libksud.so").exists()
    }

    private fun stagePayload(ctx: Context, spec: String, name: String) {
        if (spec.isBlank()) throw IOException("$name payload path is empty")
        val parent = ctx.filesDir.parentFile ?: ctx.filesDir
        if (!parent.exists()) parent.mkdirs()
        val dest = File(parent, name)
        if (!KsudPayload.copyTo(spec, dest)) throw IOException("cannot read $spec")
        dest.setReadable(true, false)
        if (!dest.setExecutable(true, false)) {
            throw IOException("setExecutable failed: ${dest.absolutePath}")
        }
    }

    private fun stageBin(ctx: Context, src: File, name: String) {
        if (!src.exists()) throw IOException("${src.absolutePath} not found")
        val parent = ctx.filesDir.parentFile ?: ctx.filesDir
        if (!parent.exists()) parent.mkdirs()
        val dest = File(parent, name)
        Files.copy(src.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING)
        dest.setReadable(true, false)
        if (!dest.setExecutable(true, false)) {
            throw IOException("setExecutable failed: ${dest.absolutePath}")
        }
    }
}
