#!/bin/sh
# Lädt die Sperrlisten aus /etc/rustguard/lists.conf neu (Aufruf per cron, Zeit steht in der crontab).
# Eine Liste wird nur ersetzt, wenn der Download klappt, sie nicht leer ist, mindestens MIN_KEEP Prozent
# der Zeilen der bisherigen Fassung hat und sich geändert hat. rustguard lädt geänderte Dateien selbst nach.
BASE=/etc/rustguard
DIR=$BASE/lists
MIN_KEEP=${MIN_KEEP:-50}
TIMEOUT=${TIMEOUT:-180}
mkdir -p "$DIR"
grep -v -E '^\s*(#|$)' "$BASE/lists.conf" | while read -r name url; do
	[ -n "$name" ] && [ -n "$url" ] || continue
	tmp=/tmp/rustguard-$name.neu
	if ! curl -fsSL --max-time "$TIMEOUT" -o "$tmp" "$url"; then
		logger -t rustguard-update "$name: Download fehlgeschlagen, alte Liste bleibt"
		rm -f "$tmp"; continue
	fi
	new=$(grep -c . "$tmp")
	old=0; [ -f "$DIR/$name.txt" ] && old=$(grep -c . "$DIR/$name.txt")
	if [ "$new" -lt 10 ] || [ $((new * 100)) -lt $((old * MIN_KEEP)) ]; then
		logger -t rustguard-update "$name: verworfen ($new statt $old Zeilen)"
		rm -f "$tmp"; continue
	fi
	if [ -f "$DIR/$name.txt" ] && cmp -s "$tmp" "$DIR/$name.txt"; then
		rm -f "$tmp"; continue
	fi
	cp "$tmp" "$DIR/.$name.txt.neu" && chmod 644 "$DIR/.$name.txt.neu" && mv "$DIR/.$name.txt.neu" "$DIR/$name.txt"
	rm -f "$tmp"
	logger -t rustguard-update "$name: aktualisiert ($old -> $new Zeilen)"
done
