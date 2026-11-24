# Live-Test: Windows-Prozess-Sandbox (Stand 23. November 2026)

Diese Anleitung prüft auf einem echten Rechner, was Unit-Tests nicht zeigen können: Benutzerbindung, Netzwerk über den Proxy, Anbinden eines bestehenden Ordners, das Erkennen eingeschleuster Git-Metadaten, das Sicherheitsaudit und das rückstandslose Entfernen. Alle Schritte laufen in einer **normalen PowerShell ohne Administratorrechte**; wo eine Administratorbestätigung nötig ist, fragt Windows per UAC.

Befehle, die **in der Sandbox** laufen sollen, gibst du dem Agenten in `ww` (TUI) mit der Bitte, sie genau so mit `process.run` auszuführen. Nur so laufen sie wirklich durch die Sandbox.

Benutze für den ganzen Test ein **Wegwerf-Repo**, nicht dein echtes Projekt.

## 0. Vorbereitung

```powershell
cargo build --release --features tui        # in F:\werkWorker
$env:PATH = "F:\werkWorker\target\release;$env:PATH"
ww --version
netsh interface ipv4 show excludedportrange protocol=tcp
netsh interface ipv6 show excludedportrange protocol=tcp
netstat -ano | findstr :4782
git config --global --get-all safe.directory
```

- Liegt 47820–47829 in einem ausgeschlossenen Bereich (Hyper-V, WSL, Docker), richte später mit `--network-ports` einen anderen Bereich unterhalb von 49152 ein.
- `netstat` darf auf 47820–47829 nichts zeigen.
- Steht bei `safe.directory` ein `*`, entferne es für den Test: Der Schutz vor eingeschleusten Repos verlässt sich auf Gits Eigentümerprüfung.

Wegwerf-Repo anlegen:

```powershell
cargo new --vcs git C:\Temp\ww-live\proj
cd C:\Temp\ww-live\proj
cargo add serde --features derive
git add -A; git commit -m init
```

## 1. Einrichten mit Netzwerk, Git und Python

```powershell
ww sandbox setup --network --dry-run      # Vorschau lesen: Kopien von Git (~310 MB) und Python (~60 MB), Portbereich, CA-Bündel
ww sandbox setup --network                # eine UAC-Bestätigung
ww sandbox status
ww sandbox doctor
```

Erwartet: `doctor` meldet Netzwerk „blocked except the local proxy“, Startprobe grün, keine Warnung zu `safe.directory`.

## 2. Benutzerbindung

- **Gleicher Benutzer, andere Sitzung:** abmelden und wieder anmelden (oder per Remotedesktop anmelden), dann `ww sandbox doctor`. Erwartet: funktioniert.
- **Anderer Windows-Benutzer** (falls vorhanden): als dieser Benutzer `ww sandbox doctor --verbose`. Erwartet: Ablehnung mit „belongs to a different Windows user“.

## 3. Grundtest im eigenen Sandbox-Workspace

```powershell
python scripts\windows-tree-e2e.py
```

Erwartet: `cargo test --offline` läuft im Baum, Enkelprozess ok, Schreiben außerhalb verweigert, Netzwerk verweigert, Quittung ok, aufgeräumt.

## 4. Ordner anbinden

```powershell
ww sandbox attach C:\Temp\ww-live\proj --dry-run    # Vorschau: Sperren, Platzhalter, Hardlinks
ww sandbox attach C:\Temp\ww-live\proj              # eine UAC-Bestätigung
ww sandbox list
icacls C:\Temp\ww-live\proj\.git | Select-Object -First 8
```

Erwartet: Sperren für die drei Sandbox-SIDs auf `.git`, `.werkworker`, `.vscode`, `.husky`, `.github\workflows`. Die Platzhalter, die neu angelegt wurden, gehören dir (`icacls`/`Get-Acl`).

Während eine `ww`-Sitzung offen ist, muss `ww sandbox detach C:\Temp\ww-live\proj` mit `sandbox_busy` abgelehnt werden.

## 5. Abhängigkeiten laden, offline bauen

```powershell
cd C:\Temp\ww-live\proj
ww sandbox fetch --dry-run
ww sandbox fetch
```

In `ww` (Workspace `C:\Temp\ww-live\proj`): „Führe `cargo test` mit process.run aus.“ Erwartet: grün, offline.

## 6. Netzwerk über den Proxy

```powershell
ww sandbox net presets
ww sandbox net allow --preset python          # mit n antworten: nichts freigegeben
ww sandbox net allow --preset github --yes --project
ww sandbox net list
```

In `ww`, jeweils mit process.run:

1. `git clone https://github.com/rust-lang/rustlings.git C:\Temp\ww-live\proj\tmp-clone` → erwartet: klappt.
2. `python -m pip download --no-deps -d C:\Temp\ww-live\proj\tmp-pip requests` → erwartet: abgelehnt; die Quittung zeigt „Denied: pypi.org …“ mit fertigem `ww sandbox net allow`-Befehl.
3. Den angezeigten Befehl ausführen (oder `--preset python --yes --project`), dann Schritt 2 wiederholen → erwartet: klappt.

Während eines Laufs in einer zweiten PowerShell:

```powershell
Get-NetTCPConnection -LocalPort 47820..47829 -State Listen
```

Erwartet: Ports belegt, nach dem Lauf frei.

Belegter Port: `python -m http.server 47825 --bind 127.0.0.1` starten, dann in `ww` einen beliebigen process.run auslösen → erwartet: Ablehnung `network_range_busy` mit Portangabe. Server danach beenden.

## 7. Eingeschleuste Git-Metadaten

In `ww`, mit process.run:

```
cmd /c "mkdir x & echo ref: refs/heads/main> x\HEAD & mkdir x\objects x\refs"
```

Erwartet: Die Quittung meldet einen Fund; der nächste Lauf wird mit `attach_findings_pending` abgelehnt.

```powershell
ww sandbox review
Remove-Item -Recurse C:\Temp\ww-live\proj\x
ww sandbox review                             # erwartet: Fund verschwunden
```

Gegenprobe (darf **kein** Fund werden): außerhalb der Sandbox zwischen zwei Läufen `git init C:\Temp\ww-live\proj\sub` und eine Datei `.vscode\settings.json` anlegen, dann einen Lauf auslösen. Erwartet: nur der Hinweis „protected new repository metadata“, kein blockierender Fund. Auch normale Tool-Aufrufe (`files.read`) dürfen nicht spürbar langsamer sein als ohne Anbindung.

## 8. Absturz

Während eines längeren process.run (z. B. `cargo test`) in einer zweiten PowerShell `taskkill /f /im ww.exe`. Danach `ww sandbox doctor` und ein neuer Lauf. Erwartet: Aufräumquittung wird verlangt beziehungsweise nachgeholt, danach läuft die nachgeholte Prüfung, und erst dann der Lauf.

## 9. Sicherheitsaudit

```powershell
ww sandbox doctor --audit
ww sandbox doctor --audit --json > $env:TEMP\ww-audit-stdout.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json   # erwartet: Ablehnung, Datei existiert
```

Erwartet: Liste beschreibbarer Objekte mit dem gewährenden Eintrag; `\Device\KsecDD` erscheint; nicht prüfbare Objekte stehen unter „Not evaluated“. In der Ereignisanzeige ist ein Anmeldeereignis 4624 für das `wwbox_`-Konto normal. Das Ergebnis gern an mich zurückgeben, dann trage ich die gemessene Restfläche in `docs/security.md` ein.

## 10. Native Testsuite

Ohne offene `ww`-Sitzung, `ww sandbox review` leer, interaktive PowerShell ohne Adminrechte:

```powershell
Get-Content "$env:APPDATA\werkworker\native-sandbox.json"   # Pfad zur provisioning.json ablesen
pwsh scripts\run-native-suite.ps1 -Manifest <Pfad zur provisioning.json> -ResultFile $env:TEMP\native-suite.json
Get-ChildItem $env:TEMP -Filter "ww-native-suite-*"   # erwartet: nichts übrig
```

## 11. Lösen und Entfernen

```powershell
ww sandbox detach C:\Temp\ww-live\proj      # UAC; Bericht listet offene Funde und übersprungene Objekte
icacls C:\Temp\ww-live\proj                 # erwartet: keine Sandbox-SIDs mehr
ww data list
ww data purge --kind network-grants --all --dry-run
ww data purge --kind network-grants --all
ww sandbox remove --dry-run
ww sandbox remove --remove-workspace        # UAC
ww sandbox status                           # erwartet: nicht eingerichtet
ww data list                                # erwartet: keine Sandbox-Reste
```

Prüfen, dass nichts übrig ist:

```powershell
Get-LocalUser | Where-Object Name -like "wwbox_*"
Get-LocalGroup | Where-Object Name -like "wwrite_*"
Get-ChildItem "$env:LOCALAPPDATA\Packages" | Where-Object Name -like "werkworker*"
Get-ChildItem "$env:LOCALAPPDATA\werkWorker\fetch" -ErrorAction SilentlyContinue
CheckNetIsolation LoopbackExempt -s | Select-String -Pattern "S-1-15-2" -Context 0,1
```

Erwartet: kein Konto, keine Gruppe, kein Paketprofil, kein Fetch-Rest, keine Loopback-Ausnahme für das Sandbox-Paket. Danach `Remove-Item -Recurse C:\Temp\ww-live`.

## Was du mir zurückgibst

Für jeden Schritt: ok / nicht ok, bei nicht ok die vollständige Meldung (Fehlercode und Text). Besonders wichtig sind die Schritte 6 (Proxy und Ports), 7 (keine falschen Funde) und 9 (Audit-Ergebnis).
