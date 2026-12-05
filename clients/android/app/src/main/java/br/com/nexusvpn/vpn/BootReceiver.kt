package br.com.nexusvpn.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/** Reconecta após reiniciar o aparelho ou atualizar o app, se a VPN estava ligada. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        Core.init(ctx)
        if (Core.wantConnected() && VpnService.prepare(ctx) == null) {
            NexusVpnService.start(ctx, NexusVpnService.ACTION_CONNECT)
        }
    }
}
