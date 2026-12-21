# UniFi Proxy Server für Windows, macOS und Linux

Die Tauri-App verwaltet eine eigene lokale Instanz des Rust-Proxys. Der Dienst
läuft im Benutzerkonto. Du kannst das Fenster schließen und die App später
wieder öffnen, während der Dienst weiterarbeitet. Er braucht keine
Administratorrechte. Für einen rund um die Uhr erreichbaren Server ohne
Benutzeranmeldung bleibt der [Container](../README.md) die passende Betriebsart.

## Windows 11 in einer ARM64-VM testen

Das [Testpaket](../testing/windows/START.txt) enthält einen lokalen
Testcontroller und einen interaktiven Test für zwei Tokens. Das ZIP in
Windows vollständig entpacken und mit `START.txt` beginnen. Zum Testen
genügen die lokalen Adressen der VM. Das Paket ist unsigniert.

Zum Erstellen des ZIPs auf macOS zuerst [LLVM-MinGW](https://github.com/mstorsjo/llvm-mingw/releases)
für macOS entpacken und dessen `bin`-Ordner an den Anfang von `PATH` stellen.
Im Projektverzeichnis ausführen

```sh
rustup target add aarch64-pc-windows-gnullvm
bash testing/windows/build-arm64.sh
```

ZIP und SHA-256-Prüfsumme liegen in `desktop/target/release/bundle/windows/`.
Zum Überprüfen dort `shasum -a 256 -c UniFi-Proxy-Server-Windows-arm64-Test.zip.sha256`
ausführen. Der Windows-Installer aus dem regulären Build enthält keine Testwerkzeuge.

## Einrichten

**WiFi Vouchers** stellt die Codes für deine Gäste aus. Der optionale
**UniFi Proxy Server** regelt, was ein Mitarbeiter mit seiner App tun darf.
Du kannst zum Beispiel dem Empfang das Ausstellen erlauben und das Widerrufen
der Leitung vorbehalten. Geräte benötigen jeweils nur ihr eigenes Token.

Beim ersten Start führt dich die **Anleitung** durch die Einrichtung.
Du kannst sie überspringen und unter **Einstellungen** wieder öffnen.
Die Sprache folgt anfangs dem System. Über die Flagge wechselst du zwischen
denselben 28 Sprachvarianten wie auf getvouchers.app. Der Assistent ermittelt
den aktuellen Schritt aus der gespeicherten Konfiguration und den aktiven
Tokens. Die Webansicht merkt sich nur Sprache und Sichtbarkeit der Anleitung.


1. Lege die App an ihrem dauerhaften Ort ab. Öffne **Einstellungen** und gib
   den HTTPS-Host deines UniFi Controllers, den API-Schlüssel und den lokalen
   Port ein. Der Standardport ist 8080. Ist er belegt, schlägt dir der
   Assistent einen anderen freien Port vor. Du entscheidest vor dem Speichern.
   [So erstellst du den lokalen UniFi-Schlüssel](https://getvouchers.app/de/tutorials/unifi-api-key).
2. Verwende bei einem selbstsignierten Zertifikat den über einen unabhängigen
   Kanal geprüften SHA-256-Fingerabdruck. Ohne Pin gilt die reguläre
   Zertifikatsprüfung. Ein Pin vertraut exakt diesem Zertifikat, auch wenn
   Hostname, Aussteller oder Gültigkeitszeitraum abweichen. Nach einer
   Zertifikatserneuerung muss der neue Fingerabdruck erneut geprüft werden.
3. Erstelle unter **Tokens** einen Zugang je Gerät. Verwende eigene Namen und
   explizite Standort-IDs. Ein einzelner Stern erlaubt alle Standorte. Die
   Voreinstellung erlaubt Lesezugriff für 30 Tage. Erstellen und Widerrufen
   von Vouchern lassen sich getrennt freigeben.
4. Übernimm das einmal angezeigte Token in die Client-App. Der Proxy akzeptiert
   es als `X-API-KEY` oder Bearer-Token. Kopieren legt den Wert in die
   Systemzwischenablage. Bei Verlust den Zugang widerrufen und einen neuen
   Namen vergeben.
5. Klicke in der **Übersicht** auf **Dienst starten**, die Anleitung prüft
   anschließend die Verbindung. Wiederhole die Prüfung bei Bedarf über
   **Verbindung testen**. Der Test fragt den lokalen Endpunkt `/readyz` ab. Dessen Ergebnis
   wird bis zu zehn Sekunden zwischengespeichert. Prüfe bei einem Fehler Host,
   Erreichbarkeit, Zertifikat und Berechtigungen des API-Schlüssels.
6. Öffne **WiFi Vouchers** auf dem gleichen Computer, benenne dein Profil,
   wähle **Über Proxy** und gib die angezeigte Adresse sowie das eigene Token
   ein. Verbinde die App. Falls du am Empfang neue Gutscheine ausstellen willst,
   erteile dem Token auch das Recht zum Erstellen. Prüfe den ersten Aufruf
   im **Verlauf**. Ein grüner Verbindungstest allein bestätigt nur die
   Verbindung vom Server zu UniFi.
7. Aktiviere bei Bedarf **Bei der Benutzeranmeldung starten**. Das registriert
   einen LaunchAgent unter macOS oder einen Eintrag unter
   `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` unter Windows oder
   einen XDG-Autostart-Eintrag unter Linux.
   **Dienst stoppen** beendet den aktuellen Lauf. Deaktiviere den Autostart
   separat vor einem Umzug oder der Deinstallation.

Im Standardmodus **Nur lokal** erreichst du den Dienst auf demselben
Computer über `http://127.0.0.1:8080` mit dem gewählten Port. Um Handys im
privaten Netz zu verbinden, stoppe den Dienst und öffne **Sicherheit**.
Für **LAN · HTTPS** gibst du die private IPv4-Adresse und absolute lokale
Pfade zur PEM-Zertifikatskette und zum privaten Schlüssel ein. Das Zertifikat
muss zur verwendeten Adresse passen. Der Schlüssel darf auf Unix nur für den
Besitzer zugänglich sein. **Enterprise** verlangt zusätzlich eine Client-CA
und ein gültiges Zertifikat auf jedem Client. Prüfe vorab, ob der Client
mTLS unterstützt. Das Token bleibt in allen Betriebsarten nötig.
Die Desktop-App hat ein unabhängiges Profil mit einem Controller. Sie liest
und ändert weder die vorhandene `config.toml` noch die Umgebungsvariablen
des CLI-Servers. Bei Parallelbetrieb unterschiedliche Ports wählen.

## Kalender und automatischer Versand

1. Starte unter **Kalenderimport** zunächst **Beispiel**. Die Vorschau zeigt
   einen passenden Termin, einen Online-Termin, eine Absage und einen anderen
   Ort. Die Beispieldaten können keinen Versand aktivieren.
2. Exportiere einen Kalender im iCalendar-Format. Die App importiert einen
   Stand als `.ics` bis 1 MiB mit höchstens 250 Terminen und 500 Ergebniszeilen.
   Trage einen Teil des Veranstaltungsorts, die genaue E-Mail-Domain der Gäste,
   den Standort, das Gästelimit pro Termin, den Vorlauf und die Gültigkeit ein.
   **Nur Zusagen** ist voreingestellt. Ein überschrittenes Gästelimit sperrt
   den gesamten Termin.
3. Prüfe **Vorschau**. Online- und Hybridmerkmale wie Meetinglinks, Konferenzfelder
   oder Anbieter im Namen werden vorsorglich ausgeschlossen. Das ist eine Heuristik.
   Termine brauchen eine UID und eine eindeutige Startzeit in UTC oder mit
   IANA-Zeitzone. Serien, ganztägige und abgesagte Termine werden ausgelassen.
   Bei Serien vorher einzelne Termine mit eigenen UIDs exportieren.
4. Verwende ein eigenes, auf den Standort beschränktes Token mit dem Recht
   **Gutschein erstellen**. Gib WLAN-Namen, Absender, SMTP-Server und Zugangsdaten
   ein. Der Versand setzt TLS auf Port 465 mit gültigem Zertifikat voraus.
   Bestätige erst nach Prüfung das Ersetzen des bisherigen Versandplans. Die
   App sendet pro Gast eine eigene Nachricht auf Englisch. Bei der Auswahl
   des Tests dürfen keine echten Empfänger verwendet werden.
5. Der laufende Dienst prüft etwa alle 15 Sekunden, welche Nachrichten fällig
   sind. Bei überschrittenem Vorlauf beginnt der Versand sofort, solange der
   Termin noch nicht begonnen hat. Ohne Dienst gibt es keinen Versand.
   Terminänderungen im Ursprungskalender werden erst beim erneuten Import
   übernommen. Stoppe vor einer Absage die ausstehenden E-Mails in der App.
   Eine schon begonnene Zustellung kann nicht zurückgerufen werden.

Die Warteschlange liegt lokal in SQLite. Sie enthält Empfänger und Fälligkeit
bis zur Verarbeitung. Token und SMTP-Passwort nutzt der Dienst über den
Systemschlüsselspeicher. Er speichert keine Kalenderdatei und keinen Code im
Versandplan. Ein Prüfwert aus UID und E-Mail verhindert bei einem erneuten
Import die doppelte Verarbeitung. Bei Fehlern oder Abstürzen erfolgt kein
automatischer zweiter Versuch. Prüfe vor einer manuellen Wiederholung die
Voucher-Liste, da bereits ein gültiger Code existieren kann.

In der mobilen App unter **Kalendergäste** wählst du einen vorhandenen Code
und eine Person. iOS und Android fragen den Kalenderzugriff erst beim Öffnen
ab. Ein Gast pro E-Mail-Entwurf, für SMS und Messenger wählst du den Chat im
Zielprogramm. Der Mobilclient führt keinen automatischen Hintergrundversand aus.

## Einen vorhandenen Proxy finden

**Proxy suchen** sucht vier Sekunden per mDNS nach ausdrücklich angekündigten
HTTPS-Diensten vom Typ `_uvp._tcp.local.`. Maximal 16 lokale Adressen
werden angeboten. Bestätige die richtige Adresse mit deiner Administration,
bevor du sie in WiFi Vouchers mit deinem persönlichen Token verwendest.
Die Suche prüft die Identität des Anbieters nicht und übermittelt keine
Zugangsdaten. Bei getrennten WLANs oder blockiertem Multicast frag nach
der HTTPS-Adresse und trage sie direkt im Client ein.

Die Desktop-Instanz ist an die lokale Loopback-Adresse gebunden und
kündigt sich deshalb nicht im LAN an. Wer bereits einen eigenen von anderen
Geräten erreichbaren HTTPS-Proxy betreibt, kann **auf dessen Rechner** eine
DNS-SD-Ankündigung einrichten. Beispiel für einen vorhandenen Dienst auf
Port 443 mit passendem Zertifikat für den lokalen Rechnernamen

```sh
# macOS
dns-sd -R "WiFi Vouchers" _uvp._tcp local. 443 scheme=https
# Linux mit Avahi
avahi-publish-service "WiFi Vouchers" _uvp._tcp 443 scheme=https
```

Der lokale Rechnername muss ein einzelnes DNS-Label vor `.local` sein.
Diese Beispiele veröffentlichen die Ankündigung nur während der Laufzeit
des Befehls. Sie richten weder HTTPS noch einen Server ein.

## Diagnose und Monitoring

Die Offline-Tests prüfen die eingebauten Routen mit synthetischen Testdaten
auf erwartete HTTP-Antworten. Bei laufendem Dienst kommen lokale Prüfungen
hinzu. Das ist kein Test gegen einen echten Gastzugang.
**App-Starts** zählt die lokalen GUI-Starts in den letzten 24 Stunden.
Hintergrundprozesse und Sprachwechsel zählen nicht. Ein Mensch kann die App
mehrfach öffnen. Die Desktop-App sendet keine Nutzungsdaten an Fathom.

Lass das Prometheus-Feld leer, um den Messwertserver ausgeschaltet zu lassen.
Bei gestopptem Dienst kannst du zum Beispiel Port 9090 einstellen. Starte
danach den Dienst. Ein lokaler Prometheus-Agent kann die Werte abrufen.

```yaml
scrape_configs:
  - job_name: unifi-voucher-proxy
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

Der Pfad lautet `/metrics`. Die Messwerte können Tokennamen enthalten.
Wähle unverfängliche Namen und beschränke den Zugriff auf das Monitoring.

## Speicherung und Verlauf

Der UniFi-Schlüssel liegt im macOS-Schlüsselbund, in der Windows-
Anmeldeinformationsverwaltung oder unter Linux im Secret Service der
Desktop-Sitzung. Unter Linux wird ein entsperrter Schlüsselbund benötigt. Windows speichert ihn für das aktuelle
Benutzerkonto auf diesem Gerät. Der Eintrag ist an Host und Pin gebunden.
Vor einem Controllerwechsel alle aktiven Tokens widerrufen. Änderungen der
Verbindung sind bei gestopptem Dienst möglich.

Der Dienst und die Oberfläche teilen eine lokale SQLite-Datenbank. Sie enthält
die Argon2id-Hashes, Einstellungen und Ereignisse. Eine Dateisperre verhindert
zwei gleichzeitig laufende Instanzen. Für die Verwaltung gibt es keinen
HTTP-Admin-Endpunkt. Nur das lokale Hauptfenster darf die vorgesehenen nativen
Funktionen für Verwaltung, Diagnose, Suche und Updates aufrufen.

| System | Datenverzeichnis |
| --- | --- |
| Linux | `$XDG_DATA_HOME/dev.sushidev.unifi-proxy-server/` (gewöhnlich unter `~/.local/share/`) |
| macOS | `~/Library/Application Support/dev.sushidev.unifi-proxy-server/` |
| Windows | `%LOCALAPPDATA%\dev.sushidev.unifi-proxy-server\` |

- Unter **Verlauf** findest du Dienstereignisse, Konfigurationsänderungen,
  Erstellung und Widerruf von Tokens sowie API-Aktionen und Ablehnungen.
  Über den Token-Namen kannst du auch nach einem Widerruf filtern. Die
  Oberfläche zeigt 50 Einträge pro Seite.
- **API-Ereignisse** zählt Audit-Einträge der letzten 24 Stunden. Ein
  GraphQL-Dokument mit einer Quotenüberschreitung kann mehrere Ereignisse
  auslösen. Healthchecks und öffentliche Statusabfragen werden nicht einzeln
  erfasst. Direkte Aktionen auf dem Controller liegen außerhalb des Proxys.
- Das Audit enthält Metadaten wie Namen, Standort, Zeitpunkt und Ergebnis.
  Es speichert keine API-Schlüssel, Token-Werte, Voucher-Codes oder
  Anfragekörper als Felder. Verwende auch in Namen und URL-Pfaden keine
  vertraulichen Angaben. Schütze Datenverzeichnis und Backups.
- Der Dienst prüft Änderungen alle 500 ms. Bereits autorisierte Anfragen
  können noch abschließen. Beim Widerruf des letzten aktiven Tokens stoppt
  der Dienst. Das Tageslimit bleibt in `daily.sqlite3` erhalten. Über
  **Grenzen** wählst du Limits pro Gerät und optional die Erneuerung bei
  Ablauf. Hole das neue Token einmalig in der App ab und übertrage es selbst
  an das Gerät. Das alte Token bleibt abgelaufen. Für einen SMTP-Versandplan
  ist nach einem Tokenwechsel eine neue Freigabe mit dem neuen Token nötig.
- Wie beim [SQLite-Audit](../README.md) bleiben Ereignisse erhalten, bis
  der Betreiber sie archiviert oder entfernt. Mit **Sicherheit → Verlauf**
  kann der Dienst Einträge nach 1 bis 3650 Tagen löschen. Ohne Angabe bleibt
  der Verlauf erhalten. Den freien Speicher überwachen.
  Die Historie ist lokal und veränderbar. Bei einem Schreibfehler im Audit
  können API-Ereignisse fehlen.

## Updates über GetVouchers Cloud

Wähle **Einstellungen → Nach Updates suchen**. Die manuelle Suche übermittelt
Paketname, Betriebssystem, Architektur und installierte Version über HTTPS an
`cloud.getvouchers.app`. Die Cloud kann dabei die IP-Adresse sehen. Es werden
keine UniFi-Zugangsdaten mitgeschickt. Stoppe vor der Installation den Dienst,
bestätige die angezeigte Version und starte die Anwendung anschließend neu.

Für die Installation muss der Build den öffentlichen Tauri-Schlüssel in
`UVP_UPDATE_PUBLIC_KEY` enthalten. Ohne ihn bleibt die Installation gesperrt.
Linux unterstützt direkte Installation aus einem AppImage. Aktualisiere
DEB-Pakete über die Paketverwaltung. Windows benötigt einen NSIS-Installer,
macOS ein passendes `.app.tar.gz`. Das portable Windows-Testarchiv und
die macOS-ZIP-Datei sind keine Updatepakete.

### Release vorbereiten

Die [Release-Anleitung](desktop-release.md) beschreibt die geschützten
Umgebungen für Windows, Apple, Tauri und Fairu. Der Release-Workflow erzeugt
den Cloud-Katalog und die öffentlichen Download-Links für getvouchers.app.

## Aus dem Quellcode bauen

Benötigt werden Rust stable, Node.js mit npm und die
[Tauri-Buildvoraussetzungen](https://v2.tauri.app/start/prerequisites/) für
Windows, macOS oder Linux. Für den UI-Test wird Chrome verwendet.

```sh
cd desktop
npm ci --ignore-scripts
cargo test --locked
npm test
cargo run --locked
```

| Plattform | Paket erstellen | Ausgabe unter `desktop/target/release/bundle/` |
| --- | --- | --- |
| macOS | `npm run build -- --bundles app -- --locked` | `macos/UniFi Proxy Server.app` |
| Linux | `npm run build -- --bundles deb,appimage -- --locked` | `deb/*.deb`, `appimage/*.AppImage` |
| Windows | `npm run build -- --bundles nsis -- --locked` | `nsis/*.exe` |

Der [Desktop-Workflow](../.github/workflows/desktop.yml) baut auf allen drei
Systemen. Lokale Builds und reguläre CI-Pakete verwenden `--no-sign`.
Nur ein veröffentlichtes stabiles Desktop-Release startet die Signierung
und die Übertragung zu Fairu.
