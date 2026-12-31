package com.swopnil7.realroot

import com.swopnil7.realroot.shizuku.ShellExecutionManager
import com.swopnil7.realroot.ui.BinaryDeploymentStatus
import com.swopnil7.realroot.ui.MainUiState
import com.swopnil7.realroot.ui.ShizukuPermissionStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Test

class ShellExecutionManagerTest {

    @Test
    fun testShellExecutionManagerConstants() {
        assertEquals("/data/local/tmp/.rr/realroot", com.swopnil7.realroot.shizuku.BinaryDeployer.DEST_FPS_PATH)
        assertEquals("realroot", com.swopnil7.realroot.shizuku.BinaryDeployer.ASSET_FPS_NAME)
    }

    @Test
    fun testMainUiStateDefaults() {
        val state = MainUiState()
        assertEquals(ShizukuPermissionStatus.NOT_AVAILABLE, state.shizukuPermissionState)
        assertFalse(state.isUserServiceBound)
        assertEquals(BinaryDeploymentStatus.NotDeployed, state.binaryDeploymentState)
        assertFalse(state.isExecuting)
        assertNotNull(state.logs)
    }
}
