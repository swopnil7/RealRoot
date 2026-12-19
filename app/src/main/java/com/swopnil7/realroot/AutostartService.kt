package com.swopnil7.realroot

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.swopnil7.realroot.shizuku.ManagerKind
import com.swopnil7.realroot.ui.RootController
import com.swopnil7.realroot.ui.RootStep
import com.swopnil7.realroot.shizuku.ShizukuManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Watchdog for auto-root on boot. Started by [AutoRootBootReceiver];
 * polls for the Shizuku backend
 * and, once one answers, launches MainActivity with the auto-root
 * extra (foreground services are exempt from background-activity
 * launch blocks). Stops itself when root is confirmed or after the
 * overall timeout. This keeps retrying even if the initial activity
 * launch from the receiver was blocked.
 */
class AutostartService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startInForeground("Waiting for Shizuku…")
        scope.launch { watchLoop() }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun watchLoop() {
        BootLog.append(this, "watchdog service polling for backend")
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        var backendLabel: String? = null

        while (System.currentTimeMillis() < deadline) {
            val shizuku = runCatching {
                ShizukuManager.isShizukuAvailable() && ShizukuManager.hasPermission()
            }.getOrDefault(false)
            backendLabel = if (shizuku) "Shizuku" else null
            if (backendLabel != null) break
            delay(5000)
        }

        if (backendLabel == null) {
            BootLog.append(this, "watchdog timed out waiting for backend")
            BootPrefs.setRunning(this, false)
            stopSelf()
            return
        }

        BootLog.append(this, "watchdog: backend ready ($backendLabel), running auto-root in service")
        updateNotification("Backend ready ($backendLabel): running auto-root…")

        val prefs = getSharedPreferences("realroot_manager", Context.MODE_PRIVATE)
        val kind = runCatching {
            ManagerKind.valueOf(prefs.getString("kind", ManagerKind.STOCK.name) ?: ManagerKind.STOCK.name)
        }.getOrDefault(ManagerKind.STOCK)

        val result = RootController.runOneTap(
            context = this,
            kind = kind,
            log = { line ->
                BootLog.append(this, line)
                updateNotification(line.take(90))
            },
            onStep = { step ->
                updateNotification(
                    when (step) {
                        RootStep.PREFLIGHT -> "Auto-root: checking kernel…"
                        RootStep.MANAGER -> "Auto-root: checking manager…"
                        RootStep.RUNNING -> "Auto-root: running exploit…"
                        RootStep.VERIFYING -> "Auto-root: verifying su…"
                        RootStep.SUCCESS -> "Root ready"
                        RootStep.UNSUPPORTED -> "Auto-root: unsupported kernel"
                        RootStep.FAILED -> "Auto-root: failed (see app log)"
                        RootStep.IDLE -> "Auto-root…"
                    }
                )
            },
            onFailedStep = {},
            onDeviceInfo = { _, _ -> },
            onManagerKinds = {},
            onDeployed = {}
        )

        BootLog.append(this, "watchdog: auto-root finished with $result")
        BootPrefs.setRunning(this, false)
        if (result == RootStep.SUCCESS) {
            val manager = getSystemService(NotificationManager::class.java)
            manager?.notify(
                DONE_NOTIFICATION_ID,
                buildNotification("Root ready: open KernelSU to manage apps", ongoing = false)
            )
        }
        stopSelf()
        return
    }

    private fun startInForeground(text: String) {
        createChannel()
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager?.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(text: String, ongoing: Boolean = true): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle("RealRoot auto-root")
            .setContentText(text)
            .setOngoing(ongoing)
            .setContentIntent(openIntent)
            .build()
    }

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) == null) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID, "Auto-root on boot", NotificationManager.IMPORTANCE_LOW
                ).apply { description = "Waits for a privileged backend after boot, then runs auto-root" }
            )
        }
    }

    companion object {
        private const val CHANNEL_ID = "realroot_autostart"
        private const val NOTIFICATION_ID = 98261
        private const val DONE_NOTIFICATION_ID = 98262
        private const val TIMEOUT_MS = 15 * 60 * 1000L
        private const val ROOT_WAIT_MS = 3 * 60 * 1000L

        fun start(context: Context) {
            val intent = Intent(context, AutostartService::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }
}
