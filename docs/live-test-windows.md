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

Die Vorschau und der Bericht nennen außerdem „Parent folders“: die Ordner zwischen Laufwerkswurzel und angehängtem Ordner (hier `C:\Temp`, `C:\Temp\ww-live`), auf denen die Sandbox einen Nur-Attribute-Eintrag bekommt (`icacls C:\Temp` zeigt je Sandbox-Prinzipal einen Eintrag mit `(RA,X,S)`-artigen Rechten ohne Vererbung; Laufwerkswurzel unverändert). `ww sandbox detach` entfernt sie wieder, solange kein anderer angehängter Ordner sie noch braucht.

Solange ein Sandbox-Lauf aktiv ist (z. B. ein langes `ww run` oder ein laufender `process.run`, auch ein von ihm gestarteter Hintergrundprozess), muss `ww sandbox detach C:\Temp\ww-live\proj` mit `sandbox_busy` abgelehnt werden: Die Sperre gilt ab dem ersten sandboxed Tool-Aufruf, bis dieser (und seine Hintergrundprozesse) beendet und der Workspace freigegeben ist. Eine offene, aber untätige Sitzung, die noch nichts in der Sandbox ausgeführt hat, blockiert nicht.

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

1. `git clone https://github.com/rust-lang/rustlings.git C:\Temp\ww-live\proj\tmp-clone` → erwartet: klappt (ebenso mit relativem Ziel `tmp-clone`, und `git init -q tmp-g1`; außerdem `git -C . status` im angehängten Repo ohne „dubious ownership“, kein `git credential-manager`-Versuch). Setzt Schema 14/15 und ein erneutes `ww sandbox attach` des Ordners voraus.
2. `python -m pip download --no-deps -d C:\Temp\ww-live\proj\tmp-pip requests` → erwartet: abgelehnt; die Quittung zeigt „Denied: pypi.org …“ mit fertigem `ww sandbox net allow`-Befehl.
3. Den angezeigten Befehl ausführen (oder `--preset python --yes --project`), dann Schritt 2 wiederholen → erwartet: klappt.
4. Konsole der Nutzlast (Schema 14/15, eigene verdeckte Konsole): `cmd /d /c git --version` → erwartet: Exit 0 und „git version …“ in der Ausgabe (früher Absturz 0xC0000008); `python -c "import subprocess; subprocess.run(['git','--version'])"` → erwartet: Exit 0, die Git-Ausgabe steht in der erfassten Ausgabe. Es erscheint kein Konsolenfenster auf deinem Desktop. Ein Prozess mehr im Job ist normal (`conhost.exe`); das Prozesslimit muss mindestens 3 sein.

Während eines Laufs in einer zweiten PowerShell:

```powershell
Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -ge 47820 -and $_.LocalPort -le 47829 }
```

(Läuft in Windows PowerShell 5.1 und PowerShell 7; `-LocalPort 47820..47829` akzeptiert 5.1 nicht.) Erwartet: Während eines Laufs mit Netzwerk hält `ww.exe` alle zehn Ports 47820–47829 auf `127.0.0.1` und `::1` (der Proxy beziehungsweise ein Sperrhalter, damit kein anderes lokales Programm einen Port belegen kann, den die Sandbox erreichen darf); nach dem Lauf sind sie frei.

Belegter Port: `python -m http.server 47825 --bind 127.0.0.1` starten, dann in `ww` einen beliebigen process.run auslösen → erwartet: Ablehnung `network_range_busy` mit Portangabe. Server danach beenden.

## 7. Eingeschleuste Git-Metadaten

In `ww`, mit process.run:

```
cmd /c "mkdir x & echo ref: refs/heads/main> x\HEAD & mkdir x\objects x\refs"
```

Erwartet: Die Quittung meldet, dass die Sandbox ein Verzeichnis in Form eines Bare-Repositorys angelegt hat („owned by the sandbox account“). Das ist ein **reiner Bericht** (report-only, `ww sandbox doctor` listet es): Es blockiert keinen weiteren Lauf, es wird kein `attach_findings_pending` erwartet. Das Verzeichnis gehört dem Sandbox-Konto, Git verweigert es als fremdes Repository.

Der Fall, der wirklich blockiert, ist eine von der Sandbox angelegte Gitfile (eine Datei `.git`, die auf einen anderen Ort zeigt):

```
cmd /c "mkdir sub & echo gitdir: C:\Temp\ww-live\elsewhere> sub\.git"
```

Erwartet: Die Quittung meldet einen Fund („gitfile (a file named .git)“); der nächste Lauf wird mit `attach_findings_pending` abgelehnt.

```powershell
ww sandbox review                             # erwartet: listet die Gitfile
Remove-Item -Recurse C:\Temp\ww-live\proj\sub, C:\Temp\ww-live\proj\x
ww sandbox review                             # erwartet: Fund verschwunden; der nächste Lauf klappt
```

Gegenprobe (darf **kein** Fund werden): außerhalb der Sandbox zwischen zwei Läufen `git init C:\Temp\ww-live\proj\sub2` und eine Datei `.vscode\settings.json` anlegen, dann einen Lauf auslösen. Erwartet: nur der Hinweis „protected new repository metadata“, kein blockierender Fund. Auch normale Tool-Aufrufe (`files.read`) dürfen nicht spürbar langsamer sein als ohne Anbindung.

## 8. Absturz

Während eines längeren process.run (z. B. `cargo test`) in einer zweiten PowerShell `taskkill /f /im ww.exe`. Danach `ww sandbox doctor` und ein neuer Lauf. Erwartet: Es wird **nichts nachgeholt**. `incomplete-run.json` (Aufräumquittung) und `scan-pending.json` bleiben im Provisionierungsordner, `ww sandbox doctor` meldet `cleanup_required` (Exit 3), und jeder weitere Lauf wird mit `cleanup_required` abgelehnt, bis `ww sandbox remove` und danach `ww sandbox setup` die Sandbox neu angelegt haben (siehe `docs/windows-process-tree-provisioning.md`). Danach prüfen, dass ein Lauf wieder klappt. `ww sandbox remove` löst die angehängten Ordner selbst (Bericht: `attachments_detached`); nach dem Neuanlegen musst du den Ordner für die folgenden Schritte daher erneut anbinden (`ww sandbox attach`), oder du führst Schritt 8 erst nach Schritt 9 aus.

## 9. Sicherheitsaudit

```powershell
ww sandbox doctor --audit
ww sandbox doctor --audit --json > $env:TEMP\ww-audit-stdout.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json   # erwartet: Ablehnung, Datei existiert
```

Erwartet: Liste beschreibbarer Objekte mit dem gewährenden Eintrag; `\Device\KsecDD` erscheint; nicht prüfbare Objekte stehen unter „Not evaluated“. In der Ereignisanzeige ist ein Anmeldeereignis 4624 für das `wwbox_`-Konto normal. Das Ergebnis gern an mich zurückgeben, dann trage ich die gemessene Restfläche in `docs/security.md` ein.

## 10. Native Testsuite

**Als letzten Schritt vor Schritt 11 ausführen** (sonst danach `ww sandbox remove` und `ww sandbox setup`): Der Fall `HOST_DEATH_AND_RESTART_DENIAL` beendet den Host absichtlich mitten im Lauf und hinterlässt `runtime-1\incomplete-run.json` mit `{"cleanup":"unconfirmed"}`. Danach ist die Sandbox gesperrt (`cleanup_required`); nur `ww sandbox remove` plus `ww sandbox setup` räumt das. Das ist kein Fehler.

Ohne offene `ww`-Sitzung, `ww sandbox review` leer, interaktive PowerShell ohne Adminrechte (Windows PowerShell 5.1 oder `pwsh`):

```powershell
Get-Content "$env:APPDATA\werkworker\native-sandbox.json"   # Pfad zur provisioning.json ablesen
.\scripts\run-native-suite.ps1 -Manifest <Pfad zur provisioning.json> -ResultFile $env:TEMP\native-suite.json
Get-ChildItem $env:TEMP -Filter "ww-native-suite-*"   # erwartet: nichts übrig
```

Das Skript druckt am Ende einen Hinweis, dass die Sandbox jetzt `remove` + `setup` braucht. Wer `scripts\validate-windows-process-tree.py suite` direkt aufruft (ohne das Skript), räumt nichts auf: Im mit `--evidence` angegebenen Ordner bleibt `suite-build` mit etwa 4–5 GB liegen (das Skript entfernt seinen `ww-native-suite-*`-Ordner in `%TEMP%`). Diesen Ordner dann selbst löschen.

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
