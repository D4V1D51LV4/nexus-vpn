package br.com.nexusvpn

import android.app.Application
import br.com.nexusvpn.vpn.Core

class NexusApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Core.init(this)
    }
}
