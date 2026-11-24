# Plan: Experience, Wertigkeit und Observability

Ziel ist eine Experience, die bei Sicherheit **und** Bedienung „sehr gut bis exzellent“ ist. Leitsatz: **Der sichere Weg ist der bequemste Weg.** Ein sicheres System, das man nur mit Admin-Handarbeit, JSON-Requests und rohen Fehlercodes betreiben kann, wird umgangen oder falsch konfiguriert.

Dieser Plan baut auf dem Windows-Baumprofil auf ([Einrichtung und Grenzen](windows-process-tree-provisioning.md), [Plan für native Kindprozesse](native-child-process-plan.md)). Linux und macOS folgen derselben Experience, sobald ihre Baumprofile stehen.

## Leitlinien

- **Sicherheit bleibt unverändert streng.** Keine Erleichterung darf eine Grenze aufweichen. Jede Komfortfunktion arbeitet über die bestehenden geprüften Pfade (Provisionierung, Approval-Hash, Deprovisionierung).
- **Klartext statt Codes.** Der Nutzer sieht nie nur `sandbox_unavailable` oder `0xC0000142`, sondern Ursache und nächsten Schritt. Maschinenlesbare Codes bleiben für Skripte erhalten.
- **Observability nach werk1112-Konvention.** Begrenzt und inhaltsfrei, fehlende Werte fehlen (keine erfundenen Nullen), nur wenige begrenzte Labels, `n/a` in Anzeigen. Die Repos bleiben getrennt: werkWorker exportiert selbst, Prometheus fragt beide ab, Grafana zeigt beide.
- **Opt-in und lokal.** Export nur nach ausdrücklicher Aktivierung, nur auf Loopback, mit eigenem API-Key. `docs/security.md` wird entsprechend angepasst.

## Erkenntnisse aus der Bestandsaufnahme

| Bereich | Stand | Folge für den Plan |
| --- | --- | --- |
| Session-Store | Eine SQLite-Tabelle `sessions(id, revision, data)`; `data` ist das komplette `SessionData`-JSON mit Läufen, Tool-Ergebnissen (`Outcome`, `error_code`, `Effect`), Freigaben, `Metrics`, Subagents. WAL-Modus, App-seitiges Owner-Lock. | Metriken lassen sich aus dauerhaft gespeicherten Fakten ableiten, auch für kurze `ww run`-Aufrufe. Ein Exporter braucht einen rein lesenden Zugang ohne Owner-Lock. |
| Fehlerdarstellung | `main` gibt `code: message` aus; `ww run` zeigt fehlgeschlagene Tools gar nicht; die TUI zeigt `Failed <code>`; `ww sandbox doctor` gibt rohes JSON aus. | Ein zentraler Fehlerkatalog, der von CLI, TUI und Doctor genutzt wird. |
| Sandbox-Konfiguration | Nur über `--native-sandbox-config` und `--process-limits`, nicht gespeichert. Provisionierung ist ein separater Admin-Schritt mit Hand-Request. | Geführtes Einrichten und Entfernen mit gespeicherter, vertrauenswürdiger Host-Konfiguration. |
| Provider-Routing | Die Wahl lokal oder Drittanbieter steht in `provider.discovery["routing"]`, aber nicht pro Lauf. Die werk1112-`request_id` wird validiert, aber nur in Fehlertexten verwendet. | Route und `request_id` pro Modellanfrage festhalten. Das macht den Frontier-Anteil sichtbar und Agent- und Inferenzsicht korrelierbar. |
| werk1112 | `/metrics` (Prometheus 0.0.4, API-Key, Loopback), `/werk/v1/observability` mit Envelope und `schema_version`, `werk top`, Grafana-Dashboard `werk-observability` mit `DS_PROMETHEUS`, `validate.py` und `smoke.py`. | Diese Konventionen werden 1:1 übernommen. |
| Tests | Unter Windows schlagen rund 30 Integrationstests fehl, einer hängt; dieselben Fehler bestehen in HEAD. | Ein grüner Testlauf ist Voraussetzung für „sehr gut“ und kommt zuerst. |

## Arbeitspakete

### AP0 – Fundament: rote Windows-Tests

Die vorbestehenden Fehlschläge in `work_cycle`, `completion`, `isolation`, `output_recovery`, `process_input`, `subagents`, `harness`, `session_management`, `browser_view` sowie der Hänger in `read_loop_recovery` werden behoben. Ursachen sind Unix-Annahmen (`/bin/sh`) und Tests, die das LPAC-Backend mit gewöhnlichen Temp-Verzeichnissen statt vorbereiteter Workspaces nutzen.

- Tests, die eine echte Sandbox brauchen, legen ihren Workspace über den vorgesehenen Weg an oder werden plattformgerecht übersprungen, mit sichtbarer Begründung.
- Kein Test darf hängen: Jeder Prozess-Test erhält eine Zeitgrenze.

**Abnahme:** `cargo test --locked` ist unter Windows vollständig grün und endet in begrenzter Zeit. Linux- und macOS-CI bleiben grün.

### AP1 – Fehlerkatalog und Klartext (alle Plattformen)

Ein zentraler Katalog ordnet jedem `WorkerError`- und `ToolResult`-Code einen Eintrag zu:

- Titel, Ursache in einem Satz, nächster Schritt, Verweis auf die Doku,
- Kategorie für die Metriken: `sandbox_denied_write`, `sandbox_denied_network`, `limit_process`, `limit_memory`, `limit_time`, `setup_required`, `cleanup_required`, `approval`, `provider`, `internal`.

Windows-Statuscodes von Payloads werden übersetzt. Beispiel: `0xC0000142` wird zu „Ein Programm konnte unter der Sandbox nicht initialisieren“; Zugriffsverweigerung im Sandbox-Kontext wird zu „Die Sandbox hat Schreiben außerhalb von Workspace und Temp blockiert“.

Genutzt wird der Katalog an diesen Stellen:
- `main` (Meldung plus Hinweis und passender Exitcode),
- `ww run` (fehlgeschlagene Tool-Ergebnisse werden dargestellt),
- TUI (`tool_result_label`, Transcript),
- Setup (`error_message` als Vorbild),
- Doctor.

`--json` und die Codes bleiben unverändert.

**Abnahme:** Ein Test extrahiert alle im Quellcode erzeugten Codes und scheitert bei einem Code ohne Katalogeintrag. Snapshot-Tests decken die Darstellung in CLI und TUI ab. Kein Nutzerpfad zeigt mehr einen nackten Code.

### AP2 – Transparenz der Grenzen

- **`ww sandbox doctor`** gibt standardmäßig eine lesbare Zusammenfassung aus: aktives Profil, Dateien (Workspace und Temp schreibbar, Rest gesperrt), Netzwerk, Prozesse und Limits, Zustand der Provisionierung, offene Aufräumquittungen. Jeder Mangel kommt mit dem nächsten Schritt aus AP1. `--json` liefert das heutige Format.
- **TUI:** Ein Tab „Sandbox“ zeigt dieselben Angaben. Die Freigabe-Abfrage für Prozess-Tools nennt die wirksame Grenze („läuft im Sandbox-Konto, kein Netzwerk, max. 64 Prozesse, 8 GB, 10 min“).
- **Quittung pro Lauf:** Nach jedem `process.run` erscheint eine kurze Zeile mit Profil, Dauer, Exit-Klasse, blockierten Zugriffen nach Kategorie und bestätigtem Aufräumen.

**Abnahme:** Doctor und TUI zeigen die Grenzen ohne Fachjargon. Jede Quittung stimmt mit den Metriken aus AP4 überein.

### AP3 – Geführtes Einrichten und Entfernen (Windows)

- **`ww sandbox setup`**:
  - erkennt Rust-Sysroot, MSVC (über vswhere) und Windows SDK,
  - wählt die schmalen Teilbäume aus,
  - zeigt vorher, was angelegt wird (Konto, Gruppe, Filter, Verzeichnisse, Größe),
  - holt eine einzige ausdrückliche UAC-Zustimmung (startet `ww-windows-provision` mit `runas`),
  - prüft danach selbst mit Doctor und einem kleinen Cargo-Lauf.
- **Gespeicherte Host-Konfiguration:** Profil und Limits liegen in einer vertrauenswürdigen globalen Datei (`%APPDATA%\werkworker\native-sandbox.json`, ACL nur Host und Admins, nie im Workspace). Dann ist kein `--native-sandbox-config` mehr nötig. Das Flag bleibt als Override.
- **Linker ohne Projektänderung:** Der Host setzt `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER` auf den provisionierten Linker. Die Umgebungs-Allowlist wird genau dafür erweitert. Kein `.cargo/config.toml` mehr nötig.
- **`ww sandbox remove`**: zeigt, was entfernt wird, fragt nach dem Workspace und ruft `--deprovision` mit UAC auf. Der Bericht wird lesbar ausgegeben.
- **`ww sandbox status`**: Kurzfassung der Provisionierung (Konto, Filter, Größe, letzte Nutzung).
- **Anmeldesitzung:** Die Provisionierung ist heute an die Windows-Sitzungs-ID gebunden. Prüfen, ob sie Abmelden und Neustart übersteht. Falls nicht: die Bindung so umbauen, dass sie den Benutzer statt der Sitzungsnummer prüft, ohne die Grenze zu schwächen, oder Doctor erklärt klar die Neu-Provisionierung.
- **Integration ins interaktive Setup:** `cli_setup.rs` bietet nach Profil und Zugriff einen optionalen Schritt „Prozess-Sandbox“ an, der Doctor ausführt und bei Bedarf `ww sandbox setup` startet.

**Abnahme:**
- Eine frische Maschine kommt mit einem Befehl und einer UAC-Zustimmung zu einem funktionierenden Cargo-Lauf, ohne JSON von Hand.
- `ww sandbox remove` hinterlässt nachweislich keine Objekte.
- Die Provisionierung übersteht Ab- und Anmelden, oder Doctor sagt genau, was zu tun ist.

### AP4 – Observability (Option A: eigener Export, getrennte Repos)

**a) Fehlende Fakten erfassen** (inhaltsfrei):
- pro Modellanfrage: Route (Name, Transport, `local` bei Loopback, sonst `remote`) und die werk1112-`request_id`, gespeichert in `ModelCompleted.metadata` bzw. `AttemptFailed`;
- pro `process.run`: Backend, Exit-Klasse (`zero`, `nonzero`, `timeout`, `cancelled`, `start_failed`), Dauer, Kategorie aus AP1, Spitzenzahl der Prozesse im Job (wo messbar), Aufräumen bestätigt ja oder nein.

Die Felder werden per Whitelist erzeugt; Pfade, Argumente und Ausgaben werden nie übernommen.

**b) Telemetrie-Modul** nach dem Vorbild von `werk1112/src/observability.rs`: begrenzte Summen, aktive Läufe (Obergrenze), ein Ring der letzten Läufe. Gespeist wird es an der zentralen Stelle `SessionData::emit`.

**c) Exporter `ww observe serve`**: ein lang laufender, rein lesender Prozess.
- Er öffnet die Session-Stores ohne Owner-Lock und ohne Schreibzugriff (SQLite WAL erlaubt parallele Leser) und leitet die Summen aus den gespeicherten Läufen ab. So werden auch kurze `ww run`-Aufrufe erfasst, und Neustarts verlieren nichts.
- Laufende TUI- und RPC-Sitzungen liefern zusätzlich Live-Gauges wie aktive Läufe und offene Freigaben.
- Endpunkte:
  - `/metrics` (Prometheus 0.0.4, `text/plain; version=0.0.4; charset=utf-8`, `Cache-Control: no-store`),
  - `/werkworker/v1/observability` (Envelope `{protocol, request_id, data{schema_version: 1, …}}`).
- Nur auf Loopback, mit eigenem API-Key (`ww observe key generate`, Bearer oder `X-API-Key`), standardmäßig aus.

**d) Metriken** (Präfix `werkworker_`, Einheiten im Namen, `_total` für Zähler, nur begrenzte Labels; IDs nur im JSON, nie als Label):

| Metrik | Typ | Labels |
| --- | --- | --- |
| `werkworker_runs_total` | Zähler | `status` |
| `werkworker_runs_active` | Gauge | – |
| `werkworker_model_requests_total` | Zähler | `route` (`local`/`remote`) |
| `werkworker_input_tokens_total`, `werkworker_output_tokens_total` | Zähler | `route` |
| `werkworker_tool_invocations_total` | Zähler | `tool`, `outcome` |
| `werkworker_approvals_total` | Zähler | `decision` |
| `werkworker_approval_wait_seconds_total` | Zähler | – |
| `werkworker_process_runs_total` | Zähler | `backend`, `result` |
| `werkworker_process_duration_seconds_total` | Zähler | `backend` |
| `werkworker_sandbox_denials_total` | Zähler | `backend`, `kind` |
| `werkworker_sandbox_errors_total` | Zähler | `backend`, `category` |
| `werkworker_process_last_success_timestamp_seconds` | Gauge | `backend` (letzter Lauf mit Exit-Klasse `zero` und bestätigtem Aufräumen; fehlt ohne solchen Lauf) |
| `werkworker_process_last_run_timestamp_seconds` | Gauge | `backend` |
| `werkworker_cleanup_pending` | Gauge | – |
| `werkworker_subagents_active`, `werkworker_subagents_total` | Gauge/Zähler | – |
| `werkworker_store_sessions`, `werkworker_store_read_errors_total`, `werkworker_uptime_seconds` | Gauge/Zähler/Gauge | – |

Der Anteil der Frontier-Nutzung ergibt sich als `rate(werkworker_model_requests_total{route="remote"})` im Verhältnis zur Gesamtrate.

**e) Grafana und Prometheus** unter `utils/observability/`:
- Dashboard „werkWorker · Agent & Sandbox“, `uid: werkworker-observability`, `DS_PROMETHEUS`, `job="werkworker"`, `spanNulls: false`, stabile Panel-IDs, Farben passend zu werk1112.
- Panels: Läufe und Status, Modellanfragen lokal gegenüber remote, Tokens, Tool-Ergebnisse, Freigaben und Wartezeit, Sandbox-Läufe nach Ergebnis, Blockierungen nach Art, Fehlerkategorien, Verfügbarkeit, offene Aufräumquittungen, Subagents.
- `prometheus.yml` mit Job `werkworker`, Bearer-`credentials_file`.
- `validate.py` und `smoke.py` analog zu werk1112: isolierter Exporter, 401 ohne Key, Schema-Prüfung, kein Modell nötig.
- `cargo test-observability`-Alias.

**f) Korrelation:** Das JSON pro Lauf enthält die werk1112-`request_id`s. Damit lässt sich ein Agent-Lauf neben die passenden Inferenzanfragen in `werk top` und in den werk1112-Logs legen, ohne IDs als Prometheus-Labels.

**Abnahme:**
- Prometheus fragt werk1112 und werkWorker gemeinsam ab, beide Dashboards laufen nebeneinander.
- Alle Metriken sind ohne Inhalte; ein Test prüft die Label-Whitelist und dass keine Pfade oder Texte in der Ausgabe landen.
- Ein kurzer `ww run` erscheint nachträglich in den Zählern.
- `validate.py` und `smoke.py` sind grün.

**Telemetriedatenmodell (AP4a/b, umgesetzt):**

Gespeicherte Felder (alle per Whitelist erzeugt, nie Pfade, Argumente, Ausgaben, Prompts oder URLs; fehlende Werte fehlen, sie werden nie als 0 erfunden):
- `EventKind::ModelCompleted.metadata`: `route` (`local` nur bei literaler Loopback-Origin, sonst `remote`), `transport` (`werk_protocol` oder `openai_compatible`), `route_name` (Name des gewählten Kandidaten, nur bei Routing) und `werk_request_id` (validierter `x-werk-request-id`, nur bei Werk-Transport). Fehlt ein Wert, fehlt das Feld.
- Fehlgeschlagene Versuche: dieselben Felder in `Run.attempts[].route`; `werk_request_id` nur, wenn der Protokollfehler eine ID trägt. `EventKind::AttemptFailed` selbst bleibt unverändert (`attempt_id`, `code`).
- `ToolResult.data.sandbox_receipt` bei `process.run` (Ergebnis, auch bei Fehlern), bei `process.start` in den Ergebnissen von `process.status` und `process.wait`, sobald der Job beendet ist: `{"schema":1,"backend":…,"duration_ms":…,"exit_class":"zero|nonzero|timeout|cancelled|start_failed","limit":"process|memory|cpu|output" (nur wenn beobachtet),"total_processes":… (nur wenn messbar),"cleanup_confirmed":true|false}`.
  - `backend` ist die ID aus der Sandbox-Beschreibung (`windows-account-job-tree`, `windows-lpac-job`, `bubblewrap`, `seatbelt-single-process`).
  - `limit` kommt aus den Job-Benachrichtigungen (Windows-Account-Job-Tree: Prozess-, Speicher- und CPU-Zeit-Limit) oder `output` bei abgeschnittener Ausgabe; die anderen Backends melden sonst keines.
  - `total_processes` liefern die beiden Windows-Backends (Job-Buchhaltung); bubblewrap und Seatbelt lassen es weg.
- Die Fehlerkategorie wird nicht gespeichert; sie folgt aus `error_code` über `werk_worker::error_guide::category(code)`.

Telemetriemodul `src/observability.rs`: `Telemetry::record` faltet jedes Ereignis in begrenzte Summen (Läufe nach Status, Modellanfragen und Tokens nach Route, Werkzeuge nach Name und Ergebnis, Freigaben und Wartezeit, Prozessläufe nach Backend und Exit-Klasse, Sandbox-Fehler nach Backend und Kategorie, Limit-Treffer, Subagents, `cleanup_pending`), aktive Läufe (Obergrenze 128) und einen Ring der letzten 64 Läufe. Gespeist wird es in `SessionData::emit`; `aggregate(&[SessionData])` leitet dieselben Summen aus gespeicherten Sitzungen ab (für den Exporter in Phase C). Werkzeugnamen außerhalb der eingebauten Liste erscheinen als `other`.

### AP5 – Messbare Sicherheit

- **Audit der Everyone-Fläche:** `ww sandbox doctor --audit` listet Hostobjekte (Dateisystem-Wurzeln, Registry-Hives, Geräte), die das Sandbox-Konto mit seinem tatsächlichen Token beschreiben kann. Das macht den bewussten Kompromiss überprüfbar.
- **Volle native Suite regelmäßig:** `tests/windows_process_tree.rs` mit Timeout, Abbruch, Host-Absturz, Prozessbudget und DNS, auf einem Self-hosted-Runner. Ergebnis als Badge oder Bericht.
- **Win32k:** Entscheidung dokumentieren. Win32k bleibt offen, solange Toolchains User32 brauchen; der private Desktop und die Job-UI-Grenzen begrenzen die Wirkung.

**Abnahme:** Das Audit läuft auf diesem Host und dokumentiert die Restfläche. Die native Suite läuft automatisiert und ist grün.

**Stand (Umsetzung):** `ww sandbox doctor --audit [--json] [--out DATEI]` ist umgesetzt (rein lesend, ohne Administratorrechte, ohne Prozess; Anmeldung des Sandbox-Kontos, Nutzer-Token mit der Funktion des Runners, daraus ein AppContainer-Token per `NtCreateLowBoxToken`; das Urteil trifft `AccessCheck`, die DACL erklärt nur, welcher Eintrag gewährt; nicht bewertbare Objekte werden mit Pfad aufgelistet; Grenzen 4000 Objekte, 1000 Einträge je Wurzel, 60 s). `scripts/run-native-suite.ps1` führt die native Suite nicht erhöht gegen eine bestehende Provisionierung aus und schreibt ein Ergebnis-JSON ohne Inhalte; Win32k-Entscheidung und Selbsthosted-Betrieb stehen in `docs/security.md` und `docs/windows-process-tree-provisioning.md`. Offen bis zur Abnahme: Lauf des Audits und der Suite auf dem Provisionierungs-Host durch den Nutzer.

### AP6 – Datenlebenszyklus: alles Gespeicherte ist auffindbar und löschbar

Kein werkWorker-Bestandteil darf Daten ansammeln, die sich nicht mit einem Befehl finden und entfernen lassen. Vorbild sind `ww tmp` / `ww cache purge` und das Gegenstück in werk1112: Liste, `--dry-run`, Löschen per ID oder `--all`, `--json`, Altersfilter, nie Symlinks folgen, aktive Daten schützen.

| Gespeicherte Daten | Heute | Ziel |
| --- | --- | --- |
| Temporäre Dateien | `ww tmp purge` | unverändert |
| Build-Verzeichnisse, Backups, geteilte Caches | `ww cache purge` | unverändert |
| Session-Stores (SQLite inkl. `-wal`/`-shm`, Owner-Lock, Anhänge) | einzeln über `ww sessions` | Aufbewahrungsregel und `ww sessions prune --older-than-days N`, Löschen inklusive Anhänge |
| Konfiguration (global, Verbindungen pro Workspace, Projektpräferenzen, gespeicherte Workspace-Rechte) | nicht abgedeckt | `ww data list --kind config` / `purge`, nur mit ausdrücklicher Auswahl |
| LPAC-AppContainer-Profile | `ww sandbox remove-workspace-profiles` | in die Übersicht aufgenommen |
| Windows-Baum-Provisionierung | `ww-windows-provision --deprovision` | `ww sandbox remove` (AP3) |
| Privates Temp und Cargo-Home des Sandbox-Kontos | wächst unbegrenzt | `ww sandbox prune` leert sie ohne Deprovisionierung und ohne Admin-Rechte |
| Gespeicherte Sandbox-Konfiguration (AP3) | neu | wird von `ww sandbox remove` mit entfernt |
| Observability: Exporter-Key (AP4) | neu | `ww observe key remove`; Telemetrie selbst bleibt rein im Speicher |
| Browser-Runtime, Bubblewrap pro Benutzer | Installationsskripte | in die Übersicht aufgenommen, mit Entfernen |

**Inventar vom 22. November 2026 – Lücken ohne Löschweg (Stand 22. November 2026: Lücken 1–5 und 7 geschlossen, 6 bis auf zwei Teile, siehe jeweils "Geschlossen"):**

1. Session-Store mit `-wal`, `-shm`, `.owner.lock` und `artifacts/`: nur einzelne Sessions sind löschbar. Artefakte laufen nach 7 Tagen nur beim Lesen ab und werden nie physisch entfernt. **Geschlossen:** `ww data purge --kind store|artifacts` (Store immer samt `-wal`/`-shm`/Owner-Lock, bei laufendem Host verweigert), `ww data purge --kind artifacts --expired` und `ww sessions prune --older-than-days N` entfernen auch die Artefakte, auf die keine verbleibende Session verweist.
2. Konfiguration: `config.json`, `connections/<hash>.json` (für Nutzer nicht zuordenbar), `workspace-access/v2-*.json` (verwaiste Einträge gelöschter Workspaces) und liegengebliebene `*.tmp` bei fehlgeschlagenem Speichern. **Geschlossen:** `ww data list` führt `config`, `connections` (mit Workspace, soweit eine gespeicherte Session ihn bestimmt), `access` (verwaiste markiert) und `stray`; `ww data purge --kind config|connections|access|stray`, `config` und `access` nur mit `--include-config`, `--orphaned` für verwaiste Einträge.
3. Browser-Runtime und Bubblewrap pro Benutzer unter `~/.local/share/werk-worker/tools`. **Geschlossen:** Kind `tools` in `ww data list`, `ww data purge --kind tools`.
4. Installierte Binaries und der vom Windows-Installer gesetzte PATH-Eintrag: keine Deinstallation. **Geschlossen:** `ww uninstall [--dry-run] [--remove-path] [--keep-data]` (Windows: verzögertes Löschen der laufenden `ww.exe` über ein Hilfsskript in `%TEMP%`, Weigerung bei bestehender Provisionierung, in Git-Repositories und unter `target/`).
5. macOS: `werk_process_*`-Temp-Ordner nach Abstürzen; das Präfix fehlt in `ww tmp`. **Geschlossen:** `ww tmp` erkennt das Präfix.
6. Windows: keine Liste und kein `--dry-run` für AppContainer-Profile und Provisionierungen. ACL und Low-Label aus `create-workspace` werden nicht zurückgenommen. Die Absturzquittung `incomplete-run.json` lässt sich nicht einsehen. **Geschlossen:** `ww sandbox list` (LPAC-Profile und Provisionierung, rein lesend), `ww data list` führt `lpac-profiles` und `windows-tree`, `ww sandbox remove-workspace-profiles` nimmt ACL und Low-Label zurück, wenn sie exakt die von `create-workspace` gesetzten sind. `ww-windows-provision --list` und `--deprovision --dry-run` sowie die Anzeige der Absturzquittung in `ww sandbox status` und `ww sandbox doctor` kamen mit AP3.
7. Backups: Leser vorhanden, Schreiber nicht gefunden; klären, ob die Datenart noch erzeugt wird. **Geklärt und geschlossen:** In `src/` und `scripts/` schreibt nichts nach `werk-worker/backups` oder `binary-backups`; die Datenart entsteht nur noch durch Altbestände. Sie bleibt als Kind `backups` in `ww data list` sichtbar (Entfernen: `ww cache purge --all --kind backup`).

**Geplante Befehle:**

- `ww data list [--json]` als vollständige, rein lesende Übersicht mit Ort, Größe und Zustand.
- `ww data purge --kind store|artifacts|config|connections|access|tools [--dry-run] [--all]`. Ein aktiver Host (Owner-Lock) schützt den Store, und `-wal`/`-shm` werden immer zusammen mit der Datenbank entfernt.
- `ww sessions prune --older-than-days N` und `ww data purge --kind artifacts --expired` für abgelaufene Artefakte.
- `ww tmp` erkennt zusätzlich `werk_process_`.
- `ww uninstall [--dry-run] [--remove-path]` mit verzögertem Selbstlöschen unter Windows.
- `ww sandbox list` (LPAC-Profile und Provisionierungen), `ww sandbox remove-workspace-profiles` nimmt auch ACL und Label zurück, `ww-windows-provision --list` und `--deprovision --dry-run`, `ww sandbox status` zeigt Absturzquittungen.

`ww data list` zeigt alle Arten mit Ort und Größe, `ww data purge` löscht gezielt. Eine vollständige Entfernung („Deinstallation“) ist `ww sandbox remove` plus `ww data purge --all --include-config`. Repos und deren `target`-Experimente liegen außerhalb dieser Verwaltung und werden nie angefasst.

**Abnahme:** Jede neue Funktion dieses Plans führt ihre Datenorte im Inventar. Ein Test legt alle Datenarten an und prüft, dass nach `purge --all` nichts übrig ist. Ein Lauf der Testsuite hinterlässt selbst keine Daten.

## Reihenfolge und Arbeitsteilung

Opus plant, schreibt die Aufträge und nimmt ab. Sonnet implementiert und schreibt die Tests. Haiku führt Builds und Tests aus und fasst zusammen. Fehler gehen an den zuständigen Sonnet-Agenten zurück.

| Phase | Parallel laufende Pakete | Abhängigkeit |
| --- | --- | --- |
| A | AP0 (Tests) ∥ AP1 (Fehlerkatalog) ∥ AP6-Inventar (nur Erhebung) | – |
| B | AP2 (Transparenz) ∥ AP4a+b (Fakten, Telemetrie-Modul) | AP1 |
| C | AP3 (Setup und Entfernen) ∥ AP4c–f (Exporter, Dashboard) ∥ AP6-Befehle | AP2, AP4a+b |
| D | AP5, Abnahme gesamt, Doku | alle |

Pro Phase: Sonnet-Agents mit klar getrennten Dateibereichen, danach ein Haiku-Lauf (Build, Clippy, rustfmt, Tests, E2E), danach Review durch Opus, Rückläufer an Sonnet. Admin-Schritte (UAC) führt der Nutzer aus. Aufgeräumt wird nachweislich am Ende jeder Phase.

## Maßstab „sehr gut bis exzellent“

| Kriterium | Ziel |
| --- | --- |
| Einrichtung | Ein Befehl, eine UAC-Zustimmung, ohne JSON; Selbstprüfung am Ende |
| Entfernen | Ein Befehl, nachweislich ohne Rückstände; alle gespeicherten Daten auffindbar und löschbar |
| Fehler | Kein nackter Code im Nutzerpfad; jede Blockierung mit Ursache und nächstem Schritt |
| Transparenz | Grenzen vor der Freigabe sichtbar, Quittung nach jedem Lauf |
| Observability | Agent, Sandbox und Frontier-Anteil in Grafana; Korrelation mit werk1112; ohne Inhalte |
| Verlässlichkeit | Volle Testsuite unter Windows grün, native Suite automatisiert |
| Sicherheit | Grenzen unverändert; Restfläche durch Audit belegt |

## Entscheidungen (22. November 2026)

1. **Exporter-Datenquelle:** rein lesend aus dem Session-Store abgeleitet; laufende Sitzungen liefern zusätzlich Live-Gauges.
2. **API-Key des Exporters:** eigener Key, getrennt von werk1112.
3. **Gespeicherte Sandbox-Konfiguration:** global unter `%APPDATA%\werkworker`, ACL nur Host und Administratoren.
4. **Sprache der Meldungen:** Englisch wie die übrige CLI und TUI; Übersetzung später.
5. **Netzwerk-Proxy mit Allowlist und Arbeit im echten Checkout:** nächste Ausbaustufe mit eigenem Plan.
6. **Datenlebenszyklus:** Alle gespeicherten Daten müssen auffindbar und löschbar sein (AP6).
