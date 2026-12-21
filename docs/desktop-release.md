# UniFi Proxy Server veröffentlichen

Die [Test-Builds](../.github/workflows/desktop.yml) auf Pull Requests, auf
`main` und bei manuellem Start nutzen `npm run build` mit `--no-sign`.
Sie bekommen keine Signierschlüssel und keine Fairu-Zugangsdaten. Die App
und der Server für die Kommandozeile haben getrennte Versionsnummern.
Die GitHub-Releases `v*` für den Server starten keine Desktop-Freigabe.

## Einmalige Einrichtung

Die vier [GitHub-Umgebungen](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
lassen ausschließlich Tags mit dem Muster `desktop-v*` zu. Nur das GitHub-Konto
`leganz` darf die Freigabe erteilen, auch bei selbst gestarteten Releases.
Administratoren dürfen die Freigabe nicht überspringen. Vor der Signierung und
dem Fairu-Upload gleicht der Workflow den [Freigabeverlauf des aktuellen Laufs](https://docs.github.com/en/rest/actions/workflow-runs#get-the-review-history-for-a-workflow-run)
für die jeweilige Umgebung mit der festgelegten Konto-ID ab.
Nur `leganz` darf die Release-Tags erstellen. Für bestehende Tags sperren die
Regeln das Verschieben und Löschen. Änderungen an Workflows, Abhängigkeiten und Release-Skripten auf
`main` vor dem Merge prüfen. Nur kurzlebige GitHub-Runner verwenden.
Keine privaten Werte als Repository- oder Organisationsgeheimnisse anlegen.

| Umgebung | Variablen | Secrets |
| --- | --- | --- |
| Repository | `UVP_UPDATE_PUBLIC_KEY` als einzeiliger Inhalt der öffentlichen Tauri-Datei `.pub` | keine |
| `proxy-windows` | `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_SIGNING_ENDPOINT`, `AZURE_SIGNING_ACCOUNT`, `AZURE_CERTIFICATE_PROFILE`, `WINDOWS_SIGNER_SUBJECT` | keine |
| `proxy-apple` | `APPLE_TEAM`, `ASC_ISSUER`, `ASC_KEY_ID` | `PROXY_MAC_P12`, `PROXY_MAC_P12_PASSWORD`, `PROXY_ASC_KEY_BASE64` |
| `proxy-updater` | keine | `PROXY_TAURI_PRIVATE_KEY`, `PROXY_TAURI_PRIVATE_KEY_PASSWORD` |
| `proxy-fairu` | `FAIRU_TENANT_ID_REF`, `FAIRU_TENANT_SECRET_REF` | `PROXY_FAIRU_OP_TOKEN` |

- **Windows** verwendet [Azure Artifact Signing](https://github.com/Azure/artifact-signing-action)
  über GitHub OIDC. Die föderierte Identität nur für dieses Repository und
  die Umgebung `proxy-windows` zulassen. Das Recht zum Signieren auf das
  Zertifikatsprofil beschränken. Als Subject den vollständigen erwarteten
  Herausgeber aus `SignerCertificate.Subject` hinterlegen. App und
  NSIS-Installer erhalten getrennte Authenticode-Signaturen mit Zeitstempel.
- **macOS** benötigt ein passwortgeschütztes Developer-ID-Application-Zertifikat
  mit Schlüssel als Base64-kodierte P12-Datei und für die
  [Notarisierung](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)
  einen App-Store-Connect-Teamschlüssel als Base64-kodierte P8-Datei.
  Das Skript nutzt einen temporären Schlüsselbund und prüft das angeheftete
  Ticket vor dem Verpacken.
- **Updates** benötigen ein eigenes, passwortgeschütztes
  [Tauri-Schlüsselpaar](https://v2.tauri.app/plugin/updater/). Den privaten
  Dateiinhalt und das Passwort getrennt hinterlegen. Eine verschlüsselte
  Sicherung außerhalb der CI aufbewahren. Der öffentliche Schlüssel wird
  in die Anwendung eingebaut. Ein Austausch erfordert einen Migrationsplan
  für bereits installierte Apps. Die sechs Pakete erhalten jeweils eine an
  die Version gebundene Tauri-Signatur. Unter Linux ist dies eine separate
  Dateisignatur, keine APT-Repository-Signatur.
- **Fairu** nutzt wie WiFi Vouchers zwei `op://`-Verweise auf die
  Mandanten-ID und das zugehörige API-Geheimnis. Nur Referenzen als
  Variablen eintragen. Das Token für [1Password](https://github.com/1Password/load-secrets-action)
  auf den benötigten Tresor mit Leserechten begrenzen. Keine privaten
  Schlüssel, Kennwörter oder Upload-URLs in Dateien im Repository, in
  Release-Notizen oder als Kommandozeilenbeispiele speichern.

## Ablauf

1. Version in `desktop/Cargo.toml` und `desktop/Cargo.lock` aktualisieren.
   Test-Builds und Installation prüfen. Lokal laufen `npm --prefix desktop run test:release`
   sowie `actionlint .github/workflows/desktop*.yml .github/workflows/windows-sign.yml`
   ohne Produktionszugriff.
2. Einen geprüften Commit aus `main` mit dem passenden Tag versehen und ein
   **stabiles GitHub-Release veröffentlichen**, zum Beispiel
   `desktop-v0.2.2` für Version `0.2.2`. Den Release als `leganz` über die
   GitHub-Oberfläche erstellen. Ein Tag allein, ein Entwurf,
   ein Vorabrelease oder ein von `GITHUB_TOKEN` erzeugter Release reicht
   dafür nicht. Die [Release-Pipeline](../.github/workflows/desktop-release.yml)
   ergänzt später Dateien und Notizen. Dafür muss ein nachträgliches Anfügen
   von Assets möglich sein.
3. Vor jeder Freigabe Commit, Tag und Workflow prüfen. Die Kompilierung
   läuft ohne private Schlüssel. Die freigegebenen Schritte signieren die
   Pakete und verifizieren die fertigen Dateien vor der Übertragung.
4. Fairu erhält je zwei Dateien in `UniFi Proxy Server/v<VERSION>/Windows`,
   `macOS` und `Linux`. Windows erhält EXE für x64 und ARM64, macOS
   App-Archive für Intel und Apple Silicon. Linux erhält AppImage und DEB
   für x64. Der Upload vergleicht Größe und SHA-256 mit dem öffentlichen
   Download. Gleiche Dateien werden wiederverwendet, abweichende Dateien
   nie überschrieben. Nach einem Abbruch nur fehlgeschlagene Jobs mit
   denselben Artefakten erneut starten. Bei abweichenden Bytes oder
   abgelaufenen Artefakten eine neue Version freigeben.
5. Das GitHub-Release erhält die Fairu-Links, sechs `.sig`-Dateien,
   `SHA256SUMS`, den öffentlichen Minisign-Schlüssel `proxy-update.pub`
   und zuletzt `proxy-downloads.json`. Erst diese Datei macht
   die Version für die Website sichtbar. Der nächste Produktionsbuild von
   getvouchers.app synchronisiert die öffentlichen Metadaten über
   `node apps/site/scripts/sync-downloads.mjs` im Projekt `unify-voucher`.
   Die Website benötigt keinen Fairu-Zugang. Sie behält die zuletzt
   geprüfte Version bei einem Ausfall der GitHub-Abfrage.
6. Das CI-Artefakt `cloud-updates-<VERSION>` enthält die fünf installierbaren
   Updates samt `catalog.json`. Die DEB-Datei bleibt der Paketverwaltung
   vorbehalten. Die Einträge mit dem gemeinsamen Katalog der GetVouchers
   Cloud zusammenführen, laufende Downloads erhalten und das Verzeichnis
   schreibgeschützt als `GETVOUCHERS_UPDATE_DIR` bereitstellen. Siehe
   `docs/updates.md` in `unifi-api`. Die Freigabe löst kein Cloud-Deployment aus.
