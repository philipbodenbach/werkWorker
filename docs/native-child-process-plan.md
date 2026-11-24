# Implementierungsplan für native Kindprozesse

Die installierte WerkWorker-CLI soll eine lokal genehmigte Toolchain über `process.run` ausführen. Cargo muss Compiler, Linker und Testprogramme im selben geschützten Prozessbaum starten können. Die Grenzen eines Auftrags greifen vor der ersten Anweisung des jeweiligen Programms und gelten bis zum Ende aller Nachkommen.

## Leitlinie

Alle drei Plattformen folgen demselben Muster, das auch OpenAI Codex und Anthropics Sandbox Runtime verwenden: eine Betriebssystem-Sandbox pro Auftrag, die sich zwingend auf alle Kinder vererbt, kein direktes Netzwerk und ein Eigentümer, der den ganzen Baum beim Ende oder Abbruch beendet. Container oder VMs bleiben eine mögliche spätere Zusatzstufe, nicht der Standardpfad. Die gemeinsame Schnittstelle ist bereits vorhanden: `Sandbox::run_managed` wählt das Plattform-Backend, der Backend-Deskriptor ist Teil des Approval-Hashes, und Werk Protocol bzw. die Provider-Anbindung sind davon unabhängig. Für Kindprozesse sind deshalb weder Änderungen am Werk Protocol noch an werk1112 nötig.

Ein Host kann `ww rpc` als Betriebssystem-Kind starten und über stdin/stdout steuern, das Rust-SDK kann dieselbe Engine einbetten. Dieser Plan betrifft die Programme, die die Engine für `process.run` startet. [Hostbeispiel](../examples/jsonl_client.py) · [Lokales Steuerprotokoll](protocol.md) · [Runtime-Dispatch](../src/runtime.rs)

## Stand

| Plattform | Umsetzung | Nächster Schritt |
| --- | --- | --- |
| Windows | Baumprofil umgesetzt: dediziertes Konto, write-restricted Token mit Writer-Gruppe und Everyone, AppContainer ohne Capabilities, privater Desktop, Host-eigener Job, kontobezogene WFP-Filter. Einrichtung und Entfernung über `ww-windows-provision --request` / `--deprovision`. Das LPAC-Einzelprozessprofil bleibt Standard. | End-to-End-Lauf mit `scripts/windows-tree-e2e.py` auf jedem Zielhost. [Einrichtung und Grenzen](windows-process-tree-provisioning.md) |
| Linux | Bubblewrap startet das Programm in eigenen Namespaces; das Programm kann Kinder starten. Nur `/usr` ist eingebunden. `RLIMIT_NPROC` zählt Tasks der Host-UID. | Toolchain einbinden, cgroup v2 pro Auftrag (Abschnitt 2). |
| macOS | Einzelprozessprofil: Ein Supervisor startet ein Programm, Seatbelt verbietet `fork`/`posix_spawn`. | Eigenes Baumprofil (Abschnitt 3). |

### Ursache des früheren Windows-Startfehlers

Das Baumprofil war zuvor hart mit `sandbox_unqualified` abgeschaltet, weil jede Rust-Toolchain im Payload mit `0xC0000142` endete. Ursache war die Liste der einschränkenden SIDs: Sie enthielt nur die private Writer-Gruppe. `bcrypt.dll` öffnet beim Laden `\Device\KsecDD` mit Schreibzugriff, und dieses Gerät gewährt Schreibrechte nur Everyone und den Application-Package-Gruppen. Mit Everyone als zusätzlicher einschränkender SID startet Cargo. Weil die AppContainer-Prüfung Everyone-ACEs ignoriert, bleiben gewöhnliche, für Everyone beschreibbare Hostobjekte trotzdem geschlossen. Der Unit-Test `native_bcrypt_import_requires_everyone_restricting_sid` belegt Ursache und Korrektur ohne Provisionierung. Die zwischenzeitlich verfolgten Wege über PSEC/MXC und HCS-Container sind damit hinfällig und wurden entfernt.

## 1. Gemeinsamer Produktnachweis

`scripts/windows-tree-e2e.py` ist die Vorlage. Das Offline-Testprojekt, die lokale Tool-Freigabe über `--script` und die Auswertung des Toolresultats aus dem Session-Store sind plattformunabhängig. OS-spezifisch bleiben Provisionierung und Beobachtung der Prozesse.

- Die CLI führt `cargo test --offline` in einem frisch erzeugten Crate aus. Die Tests starten einen Enkelprozess, schreiben im Workspace und müssen beim Schreiben außerhalb sowie beim Netzwerkzugriff scheitern. Geprüft werden `executed=true`, Exitcode 0 und die Marker der Tests.
- Nach dem Lauf wird alles Erzeugte entfernt.
- Linux und macOS bekommen eine Variante desselben Skripts, sobald ihre Baumprofile stehen.

## 2. Linux auf Basis von Bubblewrap vervollständigen

1. Prüfen, ob Cargo, rustc, Linker und Sysroot im schreibgeschützten `/usr` sichtbar sind. Liegt die Toolchain außerhalb (rustup unter `~/.rustup`), genau deren Verzeichnis schreibgeschützt einhängen. Für Cargo-Cache, temporäre Dateien und Build-Ausgaben private bzw. freigegebene Schreiborte vorsehen. [Bubblewrap-Aufbau und Umgebung](../src/runtime.rs)
2. Für das strikte Baumprofil eine delegierte cgroup v2 pro Auftrag anlegen, `pids.max` vor dem ersten Payload setzen und die cgroup-Verwaltung außerhalb der Sandbox halten. Die Zähleinheit sind Tasks einschließlich Threads. Auf Hosts ohne Delegation liefert dieses Profil vor dem Payload einen klaren Fehler. [cgroup v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)
3. Die PID-Namespace-Bereinigung mit Abbruch, Timeout und abruptem Hostverlust prüfen; im strikten Pfad die cgroup als Ganzes beenden und `cgroup.events` auf `populated 0` prüfen, bevor der Workspace erneut vergeben wird. [Isolationstests](../tests/isolation.rs) · [Lebenszyklustests](../tests/native_lifecycle.rs)
4. Netzwerk nur über einen Host-Proxy mit Domain-Allowlist (Unix-Socket in die Sandbox eingebunden), dazu ein seccomp-Filter gegen weitere Unix-Sockets und verschachtelte Namespaces.

## 3. macOS um ein eigenständiges Baumprofil erweitern

1. Die Einzelprozess-Suite samt Fork-Verbot beibehalten. Ein getrenntes Seatbelt-Profil mit `(allow process-fork)`; Seatbelt vererbt sich auf alle Kinder. Im Kandidaten die Vererbung der Datei-, Netzwerk-, FD- und Mach-IPC-Grenzen bei `fork`, `posix_spawn` und `exec` mit Linker, SDK und dem im Workspace gebauten Testprogramm prüfen. [Grenzen und Host-Opt-ins](cross-platform-sandbox.md)
2. Lebenszyklus: eigene Prozessgruppe, Supervisor mit `killpg` und Nachverfolgung abgekoppelter Nachkommen; Prozessbudget über `RLIMIT_NPROC`. Ein Äquivalent zum Job Object gibt es nicht; diese Grenze wird dokumentiert. [Supervisor](../src/runtime/macos.rs) · [Native Gegenproben](../tests/macos_process.rs)
3. Netzwerk nur zum lokalen Proxy-Port, analog zu Linux.

## Abnahme

| Pflichtfall | Erwartete Beobachtung |
| --- | --- |
| Prozessbaum | Root, Kind und Enkel führen erlaubte Arbeit aus; Cargo baut und testet offline. |
| Rechte | Schreiben im Workspace gelingt, außerhalb scheitert. Hostdateien und Profile des Hostbenutzers bleiben unverändert. |
| Netzwerk | Direkte TCP/UDP-Verbindungen über IPv4 und IPv6 scheitern; DNS-Anfragen der Sandbox erreichen keinen Server. |
| Prozessbudget | Am festgelegten Limit wird der zusätzliche Start bei der Erzeugung abgewiesen. |
| Lebenszyklus | Reguläres Ende, Startfehler, Timeout, Abbruch und Hostverlust hinterlassen keine Prozesse; der Workspace ist danach wieder vergebbar. |
| Aufräumen | Die Entfernung einer Provisionierung hinterlässt keine Konten, Gruppen, Profile, Filter oder Verzeichnisse. |
