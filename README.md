# HPE Instant On für Home Assistant

Liest Access Points, Switches und Clients von HPE Networking Instant On aus,
**mit Zwei-Faktor-Anmeldung**. Die Integration verändert am Netzwerk nichts.

> **Inoffiziell:** HPE bietet keine öffentliche Schnittstelle. Die Integration
> nutzt dieselbe wie das Web-Portal. HPE kann sie jederzeit ändern oder sperren,
> und die Nutzung kann den Nutzungsbedingungen widersprechen.

## Was angezeigt wird

- **Standort:** Clients (gesamt, WLAN, LAN), Durchsatz, Zustand, Warnungen
- **Access Points und Switches:** Online-Status, Clients, Kanalauslastung, PoE
- **Seitenleiste „Netzwerk“:** Netzwerkkarte, Ports, aktivste Geräte
  (nur für Administratoren, Oberfläche auf Englisch)
- **Meldung**, wenn ein unbekanntes Gerät zum ersten Mal im Netz ist
- **Auf Wunsch:** Anwesenheit je Gerät, Internetüberwachung, Speedtest

## Installation

1. Im Instant-On-Portal ein **eigenes Konto nur mit Leserechten** einladen und
   dort die Zwei-Faktor-Anmeldung mit einer Authenticator-App einschalten.
2. In HACS `https://github.com/volldasgute/ha-instant-on` als
   benutzerdefiniertes Repository vom Typ „Integration“ hinzufügen,
   herunterladen und Home Assistant neu starten.
3. **Einstellungen → Geräte & Dienste → Integration hinzufügen**, „HPE Instant
   On“ wählen, anmelden und den Code eingeben.

## Sicherheit

- Passwort und Code werden einmal zur Anmeldung benutzt und nicht gespeichert.
- Gespeichert wird ein Sitzungsschlüssel, der nach jeder Verwendung wechselt. Er
  liegt wie bei allen Integrationen unverschlüsselt in der Konfiguration von
  Home Assistant. Backups deshalb geschützt aufbewahren.
- Anmeldedaten gehen nur per HTTPS an Server von HPE.
- Beim Löschen der Integration wird die Sitzung bei HPE beendet.
- Internetüberwachung, Speedtest und Netzwerksuche sind ausgeschaltet. Die
  Namenssuche lädt eine Hersteller-Datenbank von wireshark.org, sendet aber
  nichts über die eigenen Geräte.

**Nach dem Einspielen eines alten Backups** ist die Sitzung ungültig. Home
Assistant fragt dann einmal neu nach Passwort und Code.

## Fehler melden

Unter **Geräte & Dienste → HPE Instant On → ⋮ → Diagnose herunterladen**. Namen,
Adressen und Zugangsdaten sind darin entfernt.

## Herkunft

Auf Grundlage von
[grahamfairbank/ha-instant-on](https://github.com/grahamfairbank/ha-instant-on)
0.8.5 (MIT-Lizenz). Neu sind unter anderem Anmeldung und Sitzungsverwaltung.
