package com.sesame.app.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class LocalZipImagesTest {
    private fun zipOf(vararg entries: Pair<String, ByteArray>): File {
        val file = Files.createTempFile("local-zip-images", ".zip").toFile()
        ZipOutputStream(file.outputStream()).use { zip ->
            for ((name, bytes) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return file
    }

    @Test
    fun `extracts fastboot images from a zip`() {
        val zipFile = zipOf(
            "boot.img" to byteArrayOf(1, 2, 3),
            "images/vendor_boot.img" to byteArrayOf(4, 5),
            "dtbo.img" to byteArrayOf(6),
        )
        val outDir = Files.createTempDirectory("local-zip-out").toFile()
        try {
            assertTrue(LocalZipImages.isZip(zipFile))
            ZipFile(zipFile).use { zip ->
                assertFalse(LocalZipImages.hasRootPayload(zip))
                val images = LocalZipImages.extractBootImages(zip, outDir)
                assertNotNull(images)
                assertArrayEquals(byteArrayOf(1, 2, 3), images!!.boot.readBytes())
                assertArrayEquals(byteArrayOf(4, 5), images.vendorBoot!!.readBytes())
                assertArrayEquals(byteArrayOf(6), images.dtbo!!.readBytes())
                assertNull(images.xblConfig)
                assertNull(images.uefi)
            }
        } finally {
            zipFile.delete()
            outDir.deleteRecursively()
        }
    }

    @Test
    fun `a zip with a root payload is left to the payload extractor`() {
        val zipFile = zipOf("payload.bin" to byteArrayOf(1, 2, 3))
        try {
            ZipFile(zipFile).use { zip ->
                assertTrue(LocalZipImages.hasRootPayload(zip))
                assertNull(LocalZipImages.extractBootImages(zip, Files.createTempDirectory("local-zip-out").toFile()))
            }
        } finally {
            zipFile.delete()
        }
    }

    @Test
    fun `a zip without boot images is not a fastboot package`() {
        val zipFile = zipOf("readme.txt" to byteArrayOf(1))
        try {
            ZipFile(zipFile).use { zip ->
                assertNull(LocalZipImages.extractBootImages(zip, Files.createTempDirectory("local-zip-out").toFile()))
            }
        } finally {
            zipFile.delete()
        }
    }

    @Test
    fun `raw payload bytes are not a zip`() {
        val file = Files.createTempFile("raw-payload", ".bin").toFile()
        try {
            file.writeBytes(byteArrayOf(0x43, 0x72, 0x41, 0x55))
            assertFalse(LocalZipImages.isZip(file))
        } finally {
            file.delete()
        }
    }
}
