package com.swopnil7.realroot.shizuku

import android.content.ComponentName
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import android.util.Log
import rikka.shizuku.Shizuku

/**
 * Helper object to manage Shizuku service status, permissions, binder listeners, and shell processes.
 */
object ShizukuManager {
    private const val TAG = "ShizukuManager"
    const val REQUEST_CODE_SHIZUKU_PERMISSION = 1001

    interface UserServiceConnectionListener {
        fun onUserServiceConnected()
        fun onUserServiceDisconnected()
    }

    private val userServiceListeners = mutableListOf<UserServiceConnectionListener>()

    fun addUserServiceConnectionListener(listener: UserServiceConnectionListener) {
        synchronized(userServiceListeners) {
            if (!userServiceListeners.contains(listener)) {
                userServiceListeners.add(listener)
            }
        }
        if (isUserServiceBound()) {
            listener.onUserServiceConnected()
        }
    }

    fun removeUserServiceConnectionListener(listener: UserServiceConnectionListener) {
        synchronized(userServiceListeners) {
            userServiceListeners.remove(listener)
        }
    }

    private val userServiceArgs = Shizuku.UserServiceArgs(
        ComponentName("com.swopnil7.realroot", UserService::class.java.name)
    )
        .daemon(false)
        .processNameSuffix("service")
        .debuggable(true)
        .version(2)

    var userService: com.swopnil7.realroot.IUserService? = null
        private set

    fun isUserServiceBound(): Boolean {
        val service = userService ?: return false
        val alive = runCatching { service.asBinder().isBinderAlive }.getOrDefault(false)
        if (!alive) userService = null
        return alive
    }

    fun clearStaleUserService() {
        userService = null
    }

    private val serviceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            userService = com.swopnil7.realroot.IUserService.Stub.asInterface(service)
            Log.i(TAG, "Shizuku UserService connected")
            val listenersCopy = synchronized(userServiceListeners) { userServiceListeners.toList() }
            listenersCopy.forEach { it.onUserServiceConnected() }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            userService = null
            Log.w(TAG, "Shizuku UserService disconnected")
            val listenersCopy = synchronized(userServiceListeners) { userServiceListeners.toList() }
            listenersCopy.forEach { it.onUserServiceDisconnected() }
        }
    }

    fun bindUserService() {
        if (!isShizukuAvailable() || !hasPermission()) return
        if (isUserServiceBound()) return
        try {
            Shizuku.bindUserService(userServiceArgs, serviceConnection)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to bind Shizuku UserService", e)
        }
    }

    fun unbindUserService() {
        try {
            Shizuku.unbindUserService(userServiceArgs, serviceConnection, true)
            userService = null
            val listenersCopy = synchronized(userServiceListeners) { userServiceListeners.toList() }
            listenersCopy.forEach { it.onUserServiceDisconnected() }
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to unbind Shizuku UserService", e)
        }
    }

    /**
     * Checks if the Shizuku service/binder is running and alive.
     */
    fun isShizukuAvailable(): Boolean {
        return try {
            Shizuku.pingBinder()
        } catch (e: Throwable) {
            Log.e(TAG, "Shizuku pingBinder check failed", e)
            false
        }
    }

    /**
     * Checks if Shizuku permission is granted to this application.
     */
    fun hasPermission(): Boolean {
        if (!isShizukuAvailable()) return false
        return try {
            if (Shizuku.isPreV11()) {
                false
            } else {
                Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
            }
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to check Shizuku permission", e)
            false
        }
    }

    /**
     * Requests Shizuku permission if binder is alive and permission is not already granted.
     */
    fun requestPermission(requestCode: Int = REQUEST_CODE_SHIZUKU_PERMISSION) {
        if (!isShizukuAvailable()) {
            Log.w(TAG, "Shizuku service is not available; cannot request permission.")
            return
        }
        try {
            if (Shizuku.shouldShowRequestPermissionRationale()) {
                Log.i(TAG, "Displaying permission rationale for Shizuku request.")
            }
            Shizuku.requestPermission(requestCode)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to request Shizuku permission", e)
        }
    }

    // Removed newProcess method as per User Service refactoring

    /**
     * Registers a listener for Shizuku permission request results.
     */
    fun addPermissionResultListener(listener: Shizuku.OnRequestPermissionResultListener) {
        try {
            Shizuku.addRequestPermissionResultListener(listener)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to add permission result listener", e)
        }
    }

    /**
     * Unregisters a listener for Shizuku permission request results.
     */
    fun removePermissionResultListener(listener: Shizuku.OnRequestPermissionResultListener) {
        try {
            Shizuku.removeRequestPermissionResultListener(listener)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to remove permission result listener", e)
        }
    }

    /**
     * Registers a listener for Shizuku binder received events.
     */
    fun addBinderReceivedListener(listener: Shizuku.OnBinderReceivedListener) {
        try {
            Shizuku.addBinderReceivedListener(listener)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to add binder received listener", e)
        }
    }

    /**
     * Unregisters a listener for Shizuku binder received events.
     */
    fun removeBinderReceivedListener(listener: Shizuku.OnBinderReceivedListener) {
        try {
            Shizuku.removeBinderReceivedListener(listener)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to remove binder received listener", e)
        }
    }

    /**
     * Registers a listener for Shizuku binder dead events.
     */
    fun addBinderDeadListener(listener: Shizuku.OnBinderDeadListener) {
        try {
            Shizuku.addBinderDeadListener(listener)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to add binder dead listener", e)
        }
    }

    /**
     * Unregisters a listener for Shizuku binder dead events.
     */
    fun removeBinderDeadListener(listener: Shizuku.OnBinderDeadListener) {
        try {
            Shizuku.removeBinderDeadListener(listener)
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to remove binder dead listener", e)
        }
    }
}
