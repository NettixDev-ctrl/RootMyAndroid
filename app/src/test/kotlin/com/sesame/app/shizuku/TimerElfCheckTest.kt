package com.sesame.app.shizuku

import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

class TimerElfCheckTest {
    private fun elf(phdrs: List<Pair<Int, Long>>): File {
        val headerSize = 64
        val phentsize = 56
        val buf = ByteBuffer.allocate(headerSize + phdrs.size * phentsize).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0, 0x7f.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 2)
        buf.putLong(0x20, headerSize.toLong())
        buf.putShort(0x36, phentsize.toShort())
        buf.putShort(0x38, phdrs.size.toShort())
        phdrs.forEachIndexed { index, (type, align) ->
            val offset = headerSize + index * phentsize
            buf.putInt(offset, type)
            buf.putLong(offset + 48, align)
        }
        val file = File.createTempFile("timer-elf", ".so")
        file.writeBytes(buf.array())
        file.deleteOnExit()
        return file
    }

    @Test
    fun underalignedTlsIsRejected() {
        val error = TimerElfCheck.tlsAlignmentError(elf(listOf(7 to 8L)))
        assertNotNull(error)
        assertTrue(error!!.contains("alignment is 8"))
    }

    @Test
    fun alignedTlsIsAccepted() {
        assertNull(TimerElfCheck.tlsAlignmentError(elf(listOf(7 to 64L))))
    }

    @Test
    fun noTlsIsAccepted() {
        assertNull(TimerElfCheck.tlsAlignmentError(elf(listOf(1 to 0x1000L))))
    }
}
