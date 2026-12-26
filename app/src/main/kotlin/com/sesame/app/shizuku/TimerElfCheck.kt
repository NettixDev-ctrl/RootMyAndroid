package com.sesame.app.shizuku

import java.io.File
import java.io.RandomAccessFile

/**
 * The timer tool is a static aarch64 executable run by the shell. Android's
 * Bionic linker refuses to start an executable whose PT_TLS segment is
 * underaligned (needs >= 64 on arm64), exiting 134 before main(). The build
 * carries an aligned TLS pad; this pre-check turns a stale or foreign binary
 * into a clear message instead of an opaque exit code.
 */
internal object TimerElfCheck {
    const val MinTlsAlignment = 64L

    fun tlsAlignmentError(file: File): String? = runCatching {
        if (!file.isFile) return "timer binary is missing: ${file.absolutePath}"
        RandomAccessFile(file, "r").use { elf ->
            val ident = ByteArray(16)
            elf.readFully(ident)
            if (ident[0] != 0x7f.toByte() || ident[1] != 'E'.code.toByte() ||
                ident[2] != 'L'.code.toByte() || ident[3] != 'F'.code.toByte()
            ) {
                return "timer binary is not an ELF file: ${file.name}"
            }
            if (ident[4].toInt() != 2) {
                return "timer binary is not a 64-bit ELF: ${file.name}"
            }
            elf.seek(0x20)
            val phoff = readLong(elf)
            elf.seek(0x36)
            val phentsize = readShort(elf).toInt()
            val phnum = readShort(elf).toInt()
            if (phentsize < 56 || phnum <= 0) {
                return "timer binary has no program headers: ${file.name}"
            }
            for (i in 0 until phnum) {
                elf.seek(phoff + i.toLong() * phentsize)
                val type = readInt(elf)
                if (type != 7) continue // PT_TLS
                elf.skipBytes(44) // p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz
                val align = readLong(elf)
                if (align < MinTlsAlignment) {
                    return "timer binary PT_TLS alignment is $align (needs at least " +
                        "$MinTlsAlignment for ARM64 Bionic); rebuild libtimer.so"
                }
                return null
            }
            null
        }
    }.getOrElse { error ->
        "cannot inspect timer binary: ${error.message ?: error::class.simpleName}"
    }

    private fun readInt(elf: RandomAccessFile): Int {
        val bytes = ByteArray(4)
        elf.readFully(bytes)
        return (bytes[0].toInt() and 0xff) or
            ((bytes[1].toInt() and 0xff) shl 8) or
            ((bytes[2].toInt() and 0xff) shl 16) or
            ((bytes[3].toInt() and 0xff) shl 24)
    }

    private fun readShort(elf: RandomAccessFile): Short {
        val bytes = ByteArray(2)
        elf.readFully(bytes)
        return ((bytes[0].toInt() and 0xff) or ((bytes[1].toInt() and 0xff) shl 8)).toShort()
    }

    private fun readLong(elf: RandomAccessFile): Long {
        val bytes = ByteArray(8)
        elf.readFully(bytes)
        var value = 0L
        for (i in 7 downTo 0) value = (value shl 8) or (bytes[i].toLong() and 0xff)
        return value
    }
}
