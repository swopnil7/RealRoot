package com.swopnil7.realroot

import org.junit.Test
import org.junit.Assert.*

class ExampleUnitTest {
    @Test
    fun addition_isCorrect() {
        assertEquals(4, 2 + 2)
    }

    @Test
    fun testShizukuProviderClassExists() {
        val cls = Class.forName("rikka.shizuku.ShizukuProvider")
        assertNotNull(cls)
    }
}