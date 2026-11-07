#!/bin/sh
# Rückweg: rustguard aus, AdGuard Home wieder an (dnsmasq fragt weiter 127.0.0.1#3053).
/etc/init.d/rustguard stop
/etc/init.d/rustguard disable
uci set adguardhome.config.enabled=1 && uci commit adguardhome
/etc/init.d/adguardhome enable
/etc/init.d/adguardhome start
echo "AdGuard Home läuft wieder, rustguard ist aus."
