# Plan: Netzwerk mit Allowlist und Arbeiten im echten Checkout

Zwei Erweiterungen für die Prozess-Sandbox, beide sicherheitskritisch und beide strikt opt-in:

1. **Netzwerk mit Allowlist:** Prozess-Tools (z. B. `cargo fetch`, `git clone` über HTTPS, `pip install`) erreichen ausschließlich freigegebene Hosts über einen Proxy auf dem Host. Standard bleibt „kein Netzwerk“.
2. **Echter Checkout:** Prozess-Tools arbeiten direkt im bestehenden Projektordner statt in einem eigenen Workspace, mit harten Sperren für sensible Pfade und einer vollständigen, nachweisbaren Rücknahme.

Grundlage sind der [Plan für Experience und Observability](experience-observability-plan.md) und die [Provisionierung des Baumprofils](windows-process-tree-provisioning.md). Die Leitlinien gelten unverändert: Die Grenze wird nicht weicher, der sichere Weg ist der bequemste, alles Gespeicherte ist auffindbar und löschbar, Telemetrie bleibt inhaltsfrei.

## Bestandsaufnahme

| Bereich | Stand |
| --- | --- |
| Netzwerk im Baumprofil | Sieben WFP-Blockfilter für das Sandbox-Konto (Verbindungsaufbau, Annahme und Ressourcenzuweisung für IPv4/IPv6, dazu RPC wegen vermitteltem DNS), Sublayer-Gewicht `u16::MAX`, Filtergewicht 15. Der Payload ist ein AppContainer ohne Capabilities und erreicht daher auch Loopback nicht. |
| Netzwerk im Host | `http.fetch` ist ein Broker im Host: nur GET/HEAD, keine Weiterleitungen, DNS-Pinning, nur öffentliche IPs (Schutz vor SSRF), begrenzte Antwortgröße. Der Browser nutzt ein paralleles Broker-Muster mit Freigaben pro Origin. Einen CONNECT-Proxy gibt es nicht. |
| Freigaben | `CapabilityGrant` mit `resource` (heute exakter Origin), Ablaufzeit und `remembered_grants`. Das passt für Freigaben pro Host. |
| Umgebung im Payload | Der Runner lässt nur freigegebene Variablen durch; `HTTP_PROXY` und ähnliche werden heute abgelehnt. |
| Workspace | Das LPAC-Profil (`create-workspace`) und die Provisionierung legen immer einen **neuen** Ordner mit geschützter DACL und Low-Label an. `load()` bindet das Manifest an genau diesen Ordner. Das Wiederherstellen eines behaltenen Workspace beim Deprovisionieren entfernt bereits gezielt die drei Sandbox-SIDs und nimmt das Label zurück. |
| Datei-Tools | `files.read/write/edit` laufen im Host mit den Rechten des Benutzers und funktionieren schon heute in jedem Ordner. Die Sandbox-Rechte betreffen nur Prozess-Tools. |
| Linux / macOS | Bubblewrap bindet den Workspace direkt ein (`--bind-fd`), ohne Netzwerk-Namespace. Seatbelt arbeitet mit Pfadregeln. Beides lässt sich ohne Änderungen auf der Platte erweitern. |

## Zentrales Risiko: TLS unter dem eingeschränkten Token

Laut der Dokumentation von Anthropics `sandbox-runtime` gibt Windows einem eingeschränkten Token keine TLS-Anmeldeinformationen. Clients mit dem Betriebssystem-TLS-Stack (Schannel) scheitern dann am HTTPS-Handshake: `curl.exe` aus System32, PowerShell, .NET, winget und Git mit Schannel. Das Standard-`cargo` nutzt unter Windows libcurl mit Schannel und ist vermutlich betroffen. Clients mit eigenem TLS-Stack funktionieren: Python/pip, Node, Go, Java, Git for Windows mit OpenSSL-Backend.

Unser Payload hat zusätzlich einen AppContainer; ob das die Lage ändert, ist offen. Deshalb beginnt der Netzwerkteil mit einem zeitlich begrenzten Machbarkeitstest (N0), bevor ausgebaut wird.

## Teil A – Netzwerk mit Allowlist

### N0 – Machbarkeitstest (zuerst, zeitlich begrenzt)

Auf einer Test-Provisionierung mit Port-Bereich (siehe N2) und einem minimalen CONNECT-Proxy wird im Sandbox-Konto geprüft:

| Client | Prüfung |
| --- | --- |
| `cargo fetch` (Standard-Build, Schannel) | mit `CARGO_HTTP_PROXY`, `CARGO_HTTP_CHECK_REVOKE=false` |
| `cargo` mit rustls/OpenSSL-Backend (falls verfügbar) | gleicher Ablauf |
| `git clone https://…` (Git for Windows, OpenSSL-Backend) | mit `GIT_SSL_CAINFO` |
| `python -m pip download` | mit `HTTPS_PROXY` |
| Gegenprobe | Verbindung zu externer IP, zu nicht freigegebenem Loopback-Port und DNS-Auflösung im Payload müssen scheitern |

Das Ergebnis entscheidet die Architektur für Windows:

- **TLS funktioniert:** Proxy-Weg wie in N1–N3.
- **Nur Schannel scheitert:** Proxy-Weg für Clients mit eigenem TLS. Für Cargo bevorzugt ein Cargo mit eigenem TLS-Backend in der provisionierten Toolchain, sonst ein vom Host vermitteltes, gehärtetes Vorab-Laden (siehe Entscheidung 3).
- **Alles scheitert wegen des AppContainers:** Entscheidung durch dich (Entscheidung 1).

**Abnahme:** Ergebnistabelle mit Rohausgaben. Die Test-Provisionierung wird danach nachweislich vollständig entfernt.

### N1 – Proxy-Modul im Host (alle Plattformen)

- CONNECT-only, kein Aufbrechen von TLS. Ziel `host:port` muss auf der Allowlist stehen; standardmäßig nur Port 443.
- Der Proxy löst den Namen einmal auf dem Host auf, prüft mit der vorhandenen `public_ip`-Logik und verbindet sich mit genau dieser Adresse. IP-Literale werden abgelehnt, außer sie sind ausdrücklich freigegeben.
- Optional als zweite Sicherung: Abgleich von SNI im ClientHello mit dem CONNECT-Ziel.
- Zugangstoken pro Lauf (`Proxy-Authorization`), konstante Vergleichszeit. Der Proxy hört nur auf Loopback (Windows, macOS) bzw. einem Unix-Socket (Linux).
- Grenzen für Verbindungen, Bytes und Leerlauf. Er läuft nur, solange ein Lauf ihn braucht.
- Neuer Fehlercode im Katalog (z. B. `proxy_host_denied`, Kategorie `sandbox_denied_network`).
- Inhaltsfreie Zähler für die Observability: Verbindungen erlaubt/abgelehnt, Bytes. Keine Hostnamen in Metriken (Entscheidung 5).

**Abnahme:** Unit-Tests für Parser, Allowlist, öffentliche IPs, Token, Limits und Inhaltsfreiheit; ein lokaler End-to-End-Test ohne Sandbox.

### N2 – Windows-Integration

- **Provisionierung:** neue Option für einen festen Port-Bereich (z. B. 60080–60089). Sie installiert zusätzliche WFP-PERMIT-Filter für das Konto, nur für `127.0.0.1`/`::1` im Bereich, mit höherem Gewicht als die Blockfilter, auf der Verbindungs- und Annahme-Ebene. Dazu eine Loopback-Ausnahme für die Paket-SID des AppContainers. Beides wird im Manifest festgehalten, beim Start unabhängig geprüft und von `--deprovision` wieder entfernt.
- Bestehende Provisionierungen bleiben ohne Netzwerk. Für Netzwerk ist eine ausdrückliche Neu-Provisionierung nötig (eine UAC-Bestätigung).
- **Umgebung:** Der Runner lässt genau die Proxy-Variablen durch (`HTTPS_PROXY`, `HTTP_PROXY`, `CARGO_HTTP_PROXY`, `CARGO_HTTP_CHECK_REVOKE`, `GIT_SSL_CAINFO`, `PIP_*` nach Bedarf). Ihre Werte setzt nur der Host.
- **Startprobe:** Vor dem ersten netzwerkfähigen Lauf prüft der Host den Zaun (externe Adresse und fremder Loopback-Port blockiert, Proxy-Port erreichbar). Scheitert sie, startet der Lauf ohne Netzwerk und mit Klartext-Fehler.
- `ww sandbox setup` bekommt die Option „Netzwerk über Allowlist erlauben“, Doctor und die Freigabezeile zeigen „Netzwerk: nur freigegebene Hosts über den Proxy“.

**Abnahme:** E2E mit freigegebenem Host (Erfolg) und nicht freigegebenem Host (Klartext-Ablehnung), Gegenproben aus N0, saubere Entfernung inklusive Loopback-Ausnahme.

### N3 – Freigaben und Bedienung

- **Voreinstellungen** als vorgeschlagene, nicht automatisch aktive Gruppen: Rust (`index.crates.io`, `static.crates.io`, `crates.io`), Python (`pypi.org`, `files.pythonhosted.org`), GitHub (`github.com`, `codeload.github.com`, `objects.githubusercontent.com`).
- Freigaben pro Host als `CapabilityGrant` (Werkzeug `net.proxy`, Ressource `host:port`), wahlweise für die Sitzung oder dauerhaft für das Projekt. Wildcards nur nach Entscheidung 4.
- **Ablauf bei unbekanntem Host:** sofort ablehnen statt blockieren. Am Ende des Laufs zeigt die Quittung „abgelehnt: N Hosts“. Ein Klick gibt sie frei und wiederholt den Lauf.
- Gespeicherte Netzfreigaben erscheinen in `ww data list` und lassen sich löschen.

### N4 – Linux und macOS (später, gleiche Bausteine)

- **Linux:** Unix-Socket des Proxys in den Namespace eingebunden, kleiner Relay im Namespace auf `127.0.0.1:<port>`, Netzwerk-Namespace bleibt getrennt.
- **macOS:** Seatbelt-Regel für genau einen Localhost-Port.

## Teil B – Arbeiten im echten Checkout

### C1 – Anbinden und Lösen (Windows, Baumprofil)

- `ww sandbox attach <ordner>`, `ww sandbox detach <ordner>`, `ww sandbox list`. Mehrere Ordner können an einer Provisionierung hängen.
- **Anbinden fügt hinzu, ersetzt nichts:** Vererbbare Erlaubnis-Einträge (Ändern) für Konto, Paket und Schreibgruppe werden zur bestehenden DACL hinzugefügt. Alle vorhandenen Einträge des Benutzers bleiben. Zusätzlich setzt das Anbinden ein vererbbares Low-Label (Entscheidung 9, Korrektur vom 23. November 2026).
- **Harte Sperren** als explizite Verweigerungen auf Pfade aus einer konfigurierbaren Liste (Vorschlag in Entscheidung 6). Neue Dateien, die erst später entstehen (z. B. `.env.local`), kann ein Eintrag am Ordner nicht vorab abdecken; das wird dokumentiert, und Datei-Tools blockieren solche Pfade zusätzlich im Host.
- **Vorabprüfung:** Ordneranzahl und Dateien, Datenträger (nur lokales NTFS, keine Freigaben, keine Cloud-Platzhalter, keine Junction als Wurzel), Ausschlussliste, geschätzte Dauer. Ausdrückliche Bestätigung.
- **Fortschritt und Fortsetzbarkeit:** Die Rechte werden per Durchlauf mit Fortschrittsanzeige gesetzt, Reparse-Punkte werden nie verfolgt, Obergrenze nach Entscheidung 8.
- **Journal vor der ersten Änderung** im geschützten Provisionierungsordner: Wurzel-Identität (Volume, Datei-ID), ursprünglicher Sicherheitsdeskriptor der Wurzel (binär und SDDL), hinzugefügte Einträge, Status. Nach einem Absturz setzen `doctor` und `detach` fort oder rollen zurück.
- **Lösen:** Die Wurzel bekommt exakt ihren gespeicherten Deskriptor zurück. Bei Kindern werden nur die drei Sandbox-SIDs entfernt (vorhandene Logik aus dem Deprovisionieren). Dateien, die die Sandbox angelegt hat, werden dem Benutzer zugeordnet. Was sich nicht exakt zurücksetzen lässt, steht im Bericht.
- **Angebundene Ordner sind Daten:** Sie erscheinen in `ww data list` als eigene Art. „Entfernen“ bedeutet dort immer Lösen, nie Löschen des Ordners. `--deprovision` löst alle angebundenen Ordner vor dem Entfernen des Kontos.

**Nachtrag Review 23. November (unabhängige Sicherheitsprüfung):**

- **Harte Links:** Dateien mit mehr als einem Namen (`NumberOfLinks > 1`, z. B. pnpm-`node_modules` mit globalem Store) teilen ihren Sicherheitsdeskriptor mit Dateien außerhalb des Ordners. Sie werden in Vorabprüfung und Durchlauf nie verändert (weder Erlaubnis noch Label noch Sperre), gezählt (`hardlinks_skipped`) und begrenzt aufgelistet („nicht beschreibbar für die Sandbox (Hard Link)“). Auch Lösen fasst sie nicht an.
- **Tiefe:** Die Schreibsperren `.git`, `.werkworker`, `.vscode`, `.husky` gelten in jeder Tiefe (verschachtelte Repos `projA\.git`), `.github\workflows` unter jedem `.github`. Eigene Pfade aus `--deny-file` bleiben relativ zur Wurzel.
- **Vorfahren:** Jedes Verzeichnis zwischen Wurzel und geschütztem Pfad bekommt eine nicht vererbbare Verweigerung für DELETE, WRITE_DAC und WRITE_OWNER (sonst könnte `.github` umbenannt und `.github\workflows\x.yml` neu angelegt werden). Andere Dateien darin bleiben erlaubt. Preis: Die Sandbox kann diese Ordner nicht löschen oder umbenennen (auch Paketordner in `node_modules` mit eigenem `.github\workflows`). Start-Prüfung kontrolliert sie (`ancestors_denied`, bei alten Journalen nicht verlangt).
- **Platzhalter (Entscheidung der Leitung):** Fehlende geschützte Pfade an der Wurzel (`.werkworker`, `.git`, `.vscode`, `.husky`, `.github\workflows`) legt das Anbinden als leere, gesperrte Ordner an; die Sandbox könnte sonst z. B. `.git\config` mit `core.fsmonitor` (läuft beim nächsten `git status`) oder `.werkworker\werk-config.json` (lenkt den Modell-Endpunkt um) selbst anlegen. Mit dem installierten git geprüft: Ein leeres `.git` ist kein Repository, git überspringt es bei der Suche; `git init` funktioniert darin. Das Journal merkt sich, was angelegt wurde (`created_placeholders`); Lösen entfernt nur noch leere Ordner und meldet den Rest. Die Vorschau nennt sie „Platzhalter, wird beim Lösen entfernt, wenn leer“.
- **`.werkworker` ist reine Host-Konfiguration** (`secrets.json` mit dem API-Schlüssel): in jeder Tiefe Lesen und Schreiben verweigert. In der Sandbox-Nutzlast liest nichts daraus; ww liest im Host-Prozess.
- **Label-Journal:** `label_added` wird vor dem Schreiben des Wurzel-Labels gesichert; kein Label in geschützten Pfaden, auf Geheimnisdateien und unter geschützten DACLs; eigene Low-Label-Unterordner des Benutzers (`prelabelled`) werden beim Lösen übersprungen.

**Nachtrag Review R3 (Repository-Metadaten):**

- **Umbenennen vorhandener Ordner (G1):** Die Nutzlast könnte einen Ordner des Benutzers nach `sub\.git` (oder `.husky`, `.vscode`) umbenennen und füllen; der Besitzer bleibt der Benutzer, Gits Besitzerprüfung greift nicht. Darum bekommt jeder beim Anbinden vorhandene Ordner (auch die Wurzel, außer unterhalb von `node_modules`) eine explizite, nicht vererbbare Verweigerung von DELETE für die drei Sandbox-SIDs. Von der Sandbox neu angelegte Ordner sind nicht betroffen. Das Journal merkt sich nur das Flag `dirs_delete_denied` (kein Eintrag pro Ordner); das Lösen entfernt die Einträge mit allen anderen Sandbox-Einträgen, die Hard-Link-Regel bleibt unberührt (nur Ordner). Preis: Werkzeuge, die einen schon vorhandenen Ordner löschen oder umbenennen (`cargo clean` mit altem `target`), scheitern; der Prozess-Hinweis „Folder kept“ sagt, dass man ihn selbst löscht oder erst nach dem Anbinden anlegen lässt. Bekannte Lücke: Ordner unterhalb von `node_modules` bleiben ausgenommen.
- **Neue Repositories nach dem Anbinden (G2):** Vor jedem Start in einem angebundenen Ordner (C2, nach dem Aufrufsperre-Lock, also vor jeder Nutzlast) prüft ein begrenzter Durchlauf als Benutzer (ohne Rechte; höchstens 200 000 Einträge und 2 s, sonst wird der Start verweigert: `attach_scan_limit`) `.git`, `.husky`, `.vscode`, `.werkworker`, `.github\workflows` in jeder Tiefe außerhalb von `node_modules`; Reparse-Punkte werden nie verfolgt. Gehört das Objekt dem Benutzer, werden dieselben Sperren (und Vorfahrensperren) gesetzt und im Lauf-Beleg gemeldet („protected new repository metadata: …“). Gehört es dem Sandbox-Konto, bleibt es unverändert (für `.git` wirkungslos, weil Git for Windows fremde Besitzer verweigert; beim Lösen nicht übergeben) und erscheint in `ww sandbox doctor`. Gehört es jemand anderem oder ist unlesbar, wird der Start verweigert (`attach_metadata_unsafe`). Das Lösen führt dieselbe Prüfung vorab nur meldend aus und listet ungeschützte Metadaten des Benutzers zur Durchsicht.
- **Nachprüfung nach dem Lauf (C1) und Prüfung (`ww sandbox review`):** Die Sandbox kann auch ohne Umbenennen von Ordnern Benutzer-eigene Repository-Metadaten erzeugen (Gitfile durch Umbenennen einer Datei, Hard Link, Junction `.git`, Bare-Repository in einem vorhandenen Ordner). Prävention wäre ein DELETE-Verbot auf Dateien und bräche normale Werkzeuge; daher Erkennung und Sperre: Nach jedem Lauf (Job geleert, Lock noch gehalten) wird der Ordner erneut durchsucht, auch unter `node_modules`. Alles, was weder geschützt noch in der Ausgangsliste der Vorabprüfung ist, stammt von der Sandbox und wird in der Host-Datei `findings-<id>.json` festgehalten und im Lauf-Beleg gemeldet; weitere Starts werden verweigert (`attach_findings_pending`), bis jeder Fund geprüft ist (`ww sandbox review`, `--accept <pfad>` setzt für eigene Objekte die Sperre). Sandbox-eigene `.git`-Ordner sind wirkungslos und kein Fund. Eine laufende Sitzung prüft bei jeder Zulassung neu und meldet Neuschutz als „möglicherweise von der Sandbox geschrieben“. Das Lösen übergibt Bare-Repository-förmige Ordner und Junction-Ziele nicht. Die Obergrenze der Vorabprüfung zählt nur Einträge (1 000 000) und nennt den größten Unterordner. Der Host liest `.werkworker\*.json` nur, wenn Ordner und Datei dem Benutzer gehören (in angebundenen Ordnern zusätzlich mit der Sandbox-Sperre). Empfohlen: `git config --global safe.bareRepository explicit` und VS Code Workspace Trust.
- **Nachtrag zur Nachprüfung (Runde 2):** Die Wurzel des angebundenen Ordners wird wie jeder Ordner auf die Bare-Repository-Form geprüft (HEAD, objects, refs; ein Link an Stelle eines Mitglieds zählt mit und ist selbst ein Fund). Blockierend sind nur Benutzer-eigene Schutznamen-Objekte, die während des Laufs entstanden, Gitfiles, Links und Mehrfach-Link-Dateien mit Schutznamen und Bare-Formen; Objekte der Sandbox sind nur Meldung (Beleg, Doctor). Fehlende Objekte werden aus den Funden entfernt. Die Nachprüfung kann nicht übersprungen werden: vor dem Start liegt eine Marke `scan-pending-<id>.json` mit der Ausgangsliste; sie wird erst gelöscht, wenn die Nachprüfung lief und die Funde gespeichert sind, und ein späterer Start holt sie nach. Zulassungen in einer Sitzung prüfen erst nach der Aufräumprüfung. Die Funde stehen in `ww data list` (Art `review-findings`, Entfernen nur über `ww sandbox review`). Die Host-Prüfung von `.werkworker` akzeptiert Besitzer Benutzer, Administratoren und SYSTEM, überspringt Datenträger ohne ACLs und erkennt angebundene Ordner am Manifest. Nicht abgedeckt: weitere Dateien, die Werkzeuge selbst ausführen (`*.code-workspace`, `.envrc`, `.npmrc`, Build-Skripte); alle Änderungen der Sandbox vor dem Ausführen prüfen. Jeder Start kostet einen Durchlauf proportional zur Ordnergröße.
- **Nachtrag Runde 3 (Repository-Form):** Eine gemeinsame Regel für Wurzel, Vor- und Nachprüfung und Lösen: HEAD zählt, wenn es ein Link, eine Datei mit mehreren Namen oder unlesbar ist, oder eine Datei mit `ref:` + `refs/…` oder einer 40/64-stelligen Hex-ID; ein HEAD-Ordner zählt nicht. Form = HEAD und (`objects` und `refs` in beliebiger Art, oder ein `commondir`). Das Ziel einer `commondir`-Datei (lexikalisch aufgelöst, nie über Links) ist selbst Repository-Metadatum: geschützt, nachgeprüft und beim Lösen nicht übergeben; ein absoluter, nach außen führender oder nicht auflösbarer Verweis verweigert den Start. Das Lösen führt die Nachprüfung einer offenen Marke vor dem Entziehen der Rechte aus. Ordner unterhalb eines angebundenen Ordners gelten als angebunden; eine unlesbare Konfiguration verlangt die Sperre (fail closed). `ww sandbox review` zeigt volle Pfade, unsichtbare Zeichen werden zu `?`.
- **Nachtrag Runde 4:** HEAD wird auf den Rohbytes wie von Gits `validate_headref` beurteilt: `ref:`, beliebig viele Leerzeichen/Tabs/CR/LF, dann `refs/`; oder mindestens 40 Bytes, deren erste 40 Hex-Ziffern sind (Rest egal, also auch Leerzeichen, Müll, NUL, zweite Zeile, 64-stellige ID); jeder Fall mit Git for Windows 2.56 geprüft. `commondir` wird wie von Git gelesen (Ende am NUL, nur CR/LF am Ende entfernt, danach Windows-Normalisierung; Namen mit Leerzeichen/Punkt am Ende in der Mitte werden verweigert). Das Ziel eines `commondir` wird nur verfolgt, wenn das Git-Verzeichnis nicht der Sandbox gehört (Git verweigert sandbox-eigene); ein Fund auf dem Ziel merkt sich das Git-Verzeichnis und verfällt, wenn es fehlt oder keine Repository-Form mehr hat. Jede Verweigerung der Vorabprüfung wird als Fund gespeichert (`ww sandbox review` listet sie, die Prüfung läuft danach weiter, damit alle auf einmal erscheinen); `--accept` wiederholt den Schutz und behält den Fund mit `review_unresolved`, wenn noch etwas im Weg ist (Link: Link löschen; fremder Besitzer: löschen oder `takeown /f "<pfad>" /r /d y`, ggf. erhöht). Objekte von Administratoren und SYSTEM gelten beim Schützen wie eigene (erhöhter `git clone`). Mehrdeutige gedruckte Pfade verweigert `--accept` (`review_ambiguous`). Weitere unsichtbare Zeichen (U+00AD, U+115F, U+180E, U+2060–2064, U+3164, U+FFF9–FFFB, Tag-Zeichen) werden zu `?`.
- **Nachtrag Runde 5:** Liegt beim erneuten Schutz etwas der Sandbox im Weg, rät `--accept` nur zum Löschen (nie `takeown`: das würde z. B. eine untergeschobene `core.fsmonitor`-Konfiguration segnen); `takeown` nur bei Administratoren/fremden Besitzern. Ein Objekt, das weder Schutzname noch (noch) Repository-förmig ist und auch nicht Ziel eines noch gültigen, nicht sandbox-eigenen `commondir` ist, wird ohne Sperre freigegeben; Formfunde verfallen, sobald der Ordner keine Form mehr hat. Restrisiken (dokumentiert): „wirkungslos“ beruht auf Gits Besitzerprüfung – mit `safe.directory = *` (oder dem Ordner in `safe.directory`) sind sandbox-eigene Repositories NICHT wirkungslos; `ww sandbox doctor` warnt bei `*` (Git-Aufruf nur lesend, max. 3 s, ohne Git keine Warnung). Ein Benutzer-Git-Verzeichnis mit einem `commondir` auf einen noch nicht vorhandenen Ordner, den die Sandbox später anlegt, ist nicht abgedeckt.
- **Nachtrag Task R4:** Jeder Start der Provisionierung (Hauptarbeitsbereich oder irgendein angebundener Ordner) prüft vor und nach dem Lauf ALLE angebundenen Ordner, weil alle Starts dieselben Sandbox-SIDs nutzen; eine Marke `scan-pending.json` hält die Ausgangslisten aller Ordner, Funde in irgendeinem Ordner blockieren jeden Start, ein nicht verifizierbarer Ordner verweigert jeden Start (fehlende Ordner werden übersprungen), `detach` entfernt nur seinen Teil der Marke. Kosten: zwei Durchläufe pro angebundenem Ordner und Start. Lässt sich die Zugriffsliste eines Objekts nicht öffnen, wird der Besitzer nur mit READ_CONTROL gelesen; sandbox-eigen oder unlesbar = nur Löschen, `takeown` nur bei Administratoren/SYSTEM/anderen Konten, bei eigenen Objekten „Recht zurückgeben“. Doctor ruft Git aus `%SystemRoot%` mit `GIT_CEILING_DIRECTORIES` auf, liest die Ausgabe auf eigenem Thread (max. 3 s), prüft System- und globale Konfiguration und meldet `*`, Einträge für einen angebundenen Ordner (oder ein Repository darin) und `/*`-Präfixe darüber. Freigabe eines Fundes ohne Repository-Bezug sagt, dass nichts geändert wurde und der nächste Start erneut prüft.
- **Nachtrag Task R4, Korrekturrunde 1:** Fehlt ein angebundener Ordner (abgezogen, umbenannt), bleibt sein Teil der Marke (Ausgangsliste oder leer) erhalten, bis er wieder da ist; dann wird er zuerst verglichen (alles Neue und Ungeschützte ist ein Fund), und ein während des Laufs zurückgekehrter Ordner wird von der Nachprüfung erfasst. Anbinden und Lösen halten die Aufrufsperre (`sandbox_busy` während eines Laufs); Anbinden verweigert außerdem bei Absturzbeleg (`cleanup_required`) oder offener Marke (`attach_run_unchecked`). `.werkworker` im Besitz des Sandbox-Kontos: „von der Sandbox geschrieben, löschen, nie übernehmen“; andere fremde Besitzer werden mit Kontonamen genannt, zuerst „löschen, wenn nicht selbst angelegt“. Doctor nutzt `--includes --type=path` (`~/`, `%(prefix)/`) und zählt `/*`-Einträge auch innerhalb eines angebundenen Ordners. `attach_baseline_large` nennt die Ordner zusammen und die größten Anteile. Der Hauptarbeitsbereich wird nicht geprüft: dort nichts eigenes (git, Editor) ohne Durchsicht ausführen.
- **Nachtrag Task R4, Korrekturrunde 2:** Nach jedem sauberen Lauf bleibt der zuletzt gesehene Zustand jedes Ordners in der (geschlossenen) Marke; ein zurückgekehrter Ordner wird damit verglichen, nur echte Änderungen werden Funde. Die Marke ist nur offen, wenn etwas geprüft wurde, und die Nachprüfung läuft auch ohne geprüfte Ordner (schließt die Marke). Unterbrochenes Anbinden eines schon geführten Ordners ist trotz offener Marke möglich; für verschobene/abweichende Ordner nennt die Meldung `ww sandbox detach`. Eigener Fehler `invocation_lock_unusable` für eine nicht öffenbare Sperrdatei; `sandbox_busy` nennt die offene werkWorker-Sitzung. Doctor liest bei einem Git-Fehler durch `--type=path` (z. B. `~nosuchuser/x`) ohne Erweiterung nach. Verwaiste ältere Marken ohne Journal blockieren nichts und werden entfernt.
- **Nachtrag Task R4, Korrekturrunde 3:** Das Fortsetzen eines unterbrochenen Anbindens prüft zuerst die Identität (Datenträger-Seriennummer, Datei-ID; sonst `attach_identity_mismatch`) und führt den offenen Vergleich des Ordners vor jeder Schutzsperre aus, sonst würde die Sperre Untergeschobenes segnen. Was ein Fund wird, gehört nie zum zuletzt gesehenen Zustand. Ein Datenträger „nicht bereit“ (abgezogen) zählt als fehlend. Passen die zuletzt gesehenen Zustände nicht in 768 KiB, behält die Nachprüfung die Ausgangslisten der Vorabprüfung.
- **Nachtrag Task R4, Korrekturrunde 4:** Vergleiche beim Fortsetzen und beim Lösen eines unterbrochenen Anbindens überspringen nur die geschützten Pfade, deren Schutz nachweislich besteht (eigenes Objekt der erwarteten Art, kein Link, explizite Sandbox-Sperre); was sonst an einem solchen Pfad liegt, wird beurteilt. Präzisierung der Obergrenze: passt auch die Rückfallfassung nicht, wird die Marke nicht neu geschrieben und bleibt offen (der nächste Start vergleicht alles erneut).
- **Nachtrag Abschlussrunde:** Die Vorabprüfung der angebundenen Ordner läuft genau einmal pro Nutzlast im Supervisor, direkt vor `begin_invocation` (nach Programm-, Arbeitsordner- und Portbereichsprüfung); nur dort wird die Marke geöffnet, und scheitert der Start davor (z. B. Starter nicht erzeugbar), wird sie wieder geschlossen. Zulassungen (jeder Werkzeugaufruf) laufen ohne Durchlauf: Laden, Sperre, Aufräumprüfung, Vergleich einer durch Absturz offenen Marke, Warten auf offene Funde. Was der Benutzer zwischen Läufen anlegt, schützt die nächste Vorabprüfung (Beleg), es wird kein Fund. `ww sandbox review --accept` hält die Aufrufsperre. Der Audit lädt die Provisionierung ohne Arbeitsbereich (fehlender Hauptarbeitsbereich stört nicht).

### C2 – Zulassung beim Start

- `load()` und die Profilwahl akzeptieren neben dem primären Workspace jeden angebundenen Ordner.
- Weil das Manifest für den Benutzer beschreibbar ist, wird jeder Ordner beim Start unabhängig geprüft: Wurzel-Identität laut Journal, die erwarteten Einträge der Sandbox-SIDs, Sperren vorhanden, kein Reparse-Punkt. Ein gefälschter Eintrag ohne echte Rechte gibt der Sandbox ohnehin keinen Zugriff.
- Freigaben bleiben an die Workspace-Identität gebunden und gelten nicht übergreifend.

### C3 – Bedienung

- `ww sandbox setup` bietet „Bestehenden Projektordner verwenden“ neben „Neuen Ordner anlegen“.
- Doctor und Status zeigen pro Ordner: angebunden, teilweise, abweichend (Drift), Journal offen.
- Die Freigabezeile sagt deutlich: „Kann Dateien in diesem Ordner ändern und löschen; gesperrt: .git, .env* …“.
- Beim Anbinden ein Hinweis, wenn das Git-Repo uncommittete Änderungen hat.

### C4 – LPAC und weitere Plattformen (später)

- LPAC: pro angebundenem Ordner ein eigenes AppContainer-Profilpaar und Rechte; nur bei Bedarf.
- Linux: zusätzliche Binds, Sperren als schreibgeschützte bzw. leere Overlays.
- macOS: Pfadregeln mit Verweigerungen. Beides ohne Änderungen auf der Platte; Lösen ist nur ein Konfigurationseintrag.

## Risiken und Gegenmaßnahmen

| Risiko | Gegenmaßnahme |
| --- | --- |
| Der Agent ändert oder löscht echte Quelldateien | Ausdrücklicher Hinweis in der Freigabezeile; Hinweis auf uncommittete Änderungen; Git bleibt für den Host erreichbar |
| Einschleusen über Hooks und Tool-Konfiguration, die später mit Benutzerrechten läuft (`.git/hooks`, `.vscode/tasks.json`, `.husky`, CI-Workflows) | Schreibsperren standardmäßig, konfigurierbar |
| Geheimnisse im Repo | Lese- und Schreibsperre für vorhandene `.env*`, `*.pem`, `*.key`; zusätzlich Host-Sperre für Datei-Tools |
| Ausbruch über Junctions | Reparse-Punkte nie verfolgen; das Ziel einer Junction braucht eigene Rechte |
| Datenabfluss über erlaubte Hosts (Tunnel zu fremden Repositories, Subdomains als Kanal) | Nur exakte Hosts, schmale Voreinstellungen, Zähler und Quittung |
| Lücken im WFP-Zaun (vermittelte Dienste, Token-Wechsel im Thread) | Startprobe, RPC-Filter bleibt, DNS nur im Host |
| Lange Rechte-Vererbung bei großen Repos | Vorabprüfung, Obergrenze, fortsetzbarer Durchlauf mit Fortschritt |
| Unvollständige Rücknahme | Journal, exakte Wiederherstellung der Wurzel, Bericht über Nicht-Wiederherstellbares |

## Reihenfolge und Arbeitsteilung

| Phase | Pakete | Voraussetzung |
| --- | --- | --- |
| 1 | N0 (Machbarkeitstest) ∥ C1 + C2 (Anbinden, Zulassung) | Entscheidungen 1–9 |
| 2 | N1 + N2 (Proxy, Windows-Integration) ∥ C3 (Bedienung Checkout) | Ergebnis N0 |
| 3 | N3 (Freigaben, Voreinstellungen) | Phase 2 |
| 4 | N4 und C4 (Linux, macOS, LPAC) | nach Bedarf |

Opus plant und nimmt ab, Sonnet implementiert und testet, Haiku führt Prüfläufe aus. Jeder Admin-Schritt (UAC) liegt beim Nutzer. Jede Phase endet mit einem Nachweis, dass Test-Provisionierungen, Freigaben und Journale vollständig entfernt sind.

## Entscheidungen

**Nachtrag 23. November 2026 – Abhängigkeiten: Laden außerhalb, Bauen offline in der Sandbox.** Nach dem Ergebnis von N0a (Schannel scheitert unter dem eingeschränkten Token, ein gepatchtes Cargo mit rustls wäre möglich, aber wartungsintensiv) gilt die Trennung von Laden und Ausführen nach dem Vorbild hermetischer Builds: Ein Schritt mit Netz lädt genau die Abhängigkeiten aus der Lockdatei, ohne Projektcode auszuführen; Bauen und Testen laufen offline in der Sandbox. In der Sandbox setzt der Host `CARGO_NET_OFFLINE=true`, damit Cargo sofort und eindeutig scheitert, und `ww` übersetzt das in den Hinweis, `cargo fetch` einmal außerhalb auszuführen. Später kann `ww` den Ladeschritt als eigene, gehärtete Aktion anbieten (eigene Sicherheitsprüfung, isoliertes Cargo-Home, `--locked`, Projekt-Konfiguration neutralisiert). Ein gepatchtes Cargo wird nicht ausgeliefert. Der Proxy mit Allowlist (N1–N3) bleibt für Werkzeuge mit eigener TLS-Bibliothek (Git mit OpenSSL-Backend, pip). Entscheidung 3 ist damit entschieden; ein Build mit rustls bleibt nur als dokumentierte Bauanleitung im Nachtrag N0a.

**Am 22. November 2026 wurden alle Empfehlungen übernommen.** Die Sitzungsbindung der Provisionierung bleibt bis zu einer ausdrücklichen Freigabe unverändert.

N0 wird in zwei Stufen geprüft: N0a klärt ohne Admin-Rechte, ob TLS-Clients unter einem eingeschränkten Token mit AppContainer funktionieren (direkter Netzzugang, Test-Profil wird wieder entfernt); N0b prüft den vollständigen Weg über Proxy und WFP-Ausnahme als Teil von N2.

1. **AppContainer bei Netzwerkläufen:** Bleibt der AppContainer ohne Capabilities in jedem Fall erhalten? Empfehlung: ja; Entscheidung erst nach N0, falls nötig.
2. **Neu-Provisionierung mit festem Port-Bereich:** einmalige UAC-Bestätigung für Netzwerkfähigkeit. Empfehlung: ja.
3. **Cargo unter Windows, falls Schannel scheitert:** a) Cargo mit eigenem TLS-Backend in der Toolchain, b) vom Host vermitteltes Vorab-Laden mit gehärteter Konfiguration (Achtung: Projekt-Konfiguration darf auf dem Host nichts ausführen), c) Cargo-Netzwerk unter Windows nicht unterstützen. Empfehlung: a, sonst c; b nur mit eigener Sicherheitsprüfung.
4. **Wildcards:** Empfehlung: nur exakte Hosts.
5. **Hostnamen in Metriken:** Empfehlung: nur Zähler und Freigabe-ID, Hostnamen nur lokal in Quittung und Sitzung.
6. **Standard-Sperrliste im Checkout:** Empfehlung:
   - Schreibsperre auf ganz `.git` (Lesen erlaubt), `.werkworker`, `.vscode`, `.husky`, `.github/workflows`,
   - Lese- und Schreibsperre auf vorhandene `.env*`, `*.pem`, `*.key`,
   - erweiterbar pro Projekt.
7. **Ordner im Benutzerprofil anbinden:** Empfehlung: erlaubt (die meisten Repos liegen dort), aber nie `%USERPROFILE%` selbst, `AppData`, `.ssh`, `.aws`, `.gnupg` oder Browser-Profile.
8. **Obergrenze für die Rechte-Vererbung:** Empfehlung: Vorabzählung, Bestätigung ab 100.000 Objekten, harte Grenze 1.000.000, fortsetzbar.
9. **Low-Label im Baumprofil beim Anbinden:** Empfehlung: weglassen (die Sandbox-SIDs sind die eigentliche Grenze), im LPAC-Profil beibehalten.
   **Korrektur 23. November 2026:** Das Low-Label wird beim Anbinden doch gesetzt (vererbbar, `S:(ML;OICI;NW;;;LW)`, auf Wurzel und vorhandene Kinder), weil die AppContainer-Nutzlast mit Low-Integrität läuft und die Pflicht-Integritätsregel (kein Schreiben nach oben) sonst jeden Schreibzugriff auf vorhandene Medium-Dateien blockiert. Objekte mit eigenem Label oder geschützter SACL bleiben unberührt und werden gemeldet; das Journal speichert den ursprünglichen Label-Zustand der Wurzel, Lösen stellt ihn wieder her.

## Ergebnis N0a

Durchgeführt am 22. November 2026 ohne Admin-Rechte mit `cargo run --example spike_tls_restricted_token` (Rohdaten: `docs/evidence/network-spike-2026-11-22.json`). Token: `CreateRestrictedToken` mit DISABLE_MAX_PRIVILEGE, LUA_TOKEN und WRITE_RESTRICTED; einschränkende SIDs sind eine synthetische Schreibgruppe, Everyone und die Logon-SID; Standard-DACL des Tokens mit Everyone, SYSTEM, Schreibgruppe und Paket-SID. Dritter Arm: dazu ein temporäres AppContainer-Profil mit `internetClient`, direkte Verbindung ohne Proxy. Das Profil wurde danach gelöscht (Packages-Ordner und Mappings-Eintrag geprüft).

| Client | Benutzer-Token | Eingeschränkt | Eingeschränkt + AppContainer |
| --- | --- | --- | --- |
| cargo fetch (Schannel), auch mit `CARGO_HTTP_CHECK_REVOKE=false` | ok | **Fehler** | **Fehler** |
| curl.exe System32 (Schannel), auch `--ssl-no-revoke` | ok | **Fehler** | **Fehler** |
| git ls-remote, `http.sslBackend=schannel` | ok | **Fehler** | **Fehler** |
| git ls-remote, `http.sslBackend=openssl` + `GIT_SSL_CAINFO` | ok | ok | ok |
| Python urllib (eigenes OpenSSL, `pypi.org`) | ok | ok | ok |

Alle Schannel-Fehler sind identisch: `schannel: AcquireCredentialsHandle failed: SEC_E_NO_CREDENTIALS (0x8009030e)` (curl-Exit 35, cargo `[35] SSL connect error`). Das Netzwerk selbst funktioniert im AppContainer mit `internetClient`; die Clients mit eigenem TLS-Stack haben dort den Handshake abgeschlossen. Der AppContainer ändert an Schannel also nichts (Ursache ist das eingeschränkte Token), und er verschlimmert nichts.

Folgerungen:

- Es trifft der Fall „Nur Schannel scheitert“: Proxy-Weg für Clients mit eigenem TLS (Git/OpenSSL, Python) ist machbar; der AppContainer bleibt erhalten (Entscheidung 1 spricht dafür).
- **Entscheidung 3:** Standard-Cargo (libcurl/Schannel) wird unter dem Token nicht funktionieren, auch nicht mit `CARGO_HTTP_CHECK_REVOKE=false`. Empfehlung bleibt a (Cargo mit eigenem TLS-Backend in der Toolchain), sonst c. Ein Cargo mit eigenem TLS-Backend war hier nicht verfügbar und ist nicht getestet.
- Praktische Funde für die Integration: Anonyme Pipes (Git-Hilfsprogramme) brauchen im Token eine Standard-DACL mit Grant an eine einschränkende SID; Git im AppContainer braucht `GIT_CEILING_DIRECTORIES`, weil es übergeordnete Ordner ohne Leserecht abfragt; Werkzeuge im Benutzerprofil (Rustup, Python) sind für beide eingeschränkten Arme unlesbar und müssen in einen freigegebenen Pfad.
- Nicht geprüft: Proxy, WFP-Ausnahme und Gegenproben (das ist N0b).

### Nachtrag N0a: Cargo mit eigenem TLS-Backend (Entscheidung 3, Option a)

Rohdaten: `docs/evidence/network-spike-2026-11-22-cargo-option-a.json` (Aufruf mit `SPIKE_ONLY=custom SPIKE_CUSTOM_CARGO=<cargo.exe>`).

- Das Standard-Cargo der Toolchain (1.98.1) hat genau ein TLS-Backend (`libcurl … ssl:Schannel`). Einen Laufzeit-Schalter (`CURL_SSL_BACKEND`, Multi-SSL) gibt es nicht.
- **Rezept, das funktioniert:** Quellen von `cargo 0.99.0` (entspricht Cargo 1.98) und `curl-sys 0.4.91` aus crates.io in ein temporäres Verzeichnis kopieren. In `curl-sys/Cargo.toml` bei `rustls-ffi` `default-features = false` und `features = ["no_log_capture", "ring"]` setzen (der Standard `aws-lc-rs` braucht CMake und NASM, die hier fehlen). In `cargo/Cargo.toml` bei `[dependencies.curl-sys]` `features = ["rustls"]` ergänzen und `[patch.crates-io] curl-sys = { path = "../curl-sys" }` anhängen. Dann `cargo build --release --bin cargo` mit eigenem `CARGO_HOME` und `CARGO_TARGET_DIR` (Dauer rund 4,5 Minuten, kein Perl/NASM/CMake nötig). Ergebnis: `libcurl … ssl:rustls-ffi/0.15.0/rustls/0.23.25`, Größe 36,3 MB (Standard-Cargo 31,4 MB). `vendored-openssl` und `static-ssl` helfen unter Windows nicht (betreffen nur Unix bzw. libgit2); `windows-static-ssl` bräuchte vcpkg-OpenSSL.
- **Ergebnis:** Mit `CARGO_HTTP_CAINFO` auf ein CA-Bundle (hier das von Git for Windows) funktioniert `cargo fetch` in allen drei Armen (Benutzer, eingeschränkt, eingeschränkt + AppContainer mit `internetClient`). Ohne CA-Bundle scheitert es in allen Armen mit `[35] SSL connect error (no server certificate verifier was configured …)`. Das Bundle muss also vom Host bereitgestellt werden (lesbar im Payload, Variable ist neben den Proxy-Variablen freizugeben).
- **Folgerung:** Option a ist machbar. Pflegeaufwand: Pro Toolchain-Version muss das passende `cargo`-Crate (Minor = Cargo-Minor + 1) und `curl-sys` neu gepatcht und gebaut werden, dazu ein vertrauenswürdiges CA-Bundle mitliefern; die Binärdatei liegt außerhalb von rustup und muss bei Updates mitgezogen und signiert/geprüft werden. Git-Abhängigkeiten über libgit2 (WinHTTP) wurden nicht getestet.

**Umsetzungsstand 23. November 2026 – Offline-Bauen.** Umgesetzt: Der Host setzt `CARGO_NET_OFFLINE=true` im Prozess-Baum-Profil (der Runner akzeptiert den Schlüssel nur mit genau diesem Wert und verlangt ihn) sowie unter Linux/bubblewrap; macOS und LPAC bleiben unverändert (kein Cargo im Sandbox-Pfad, geprüfte Richtlinie nicht angefasst). Scheitert `process.run` mit Cargos Offline-Meldungen, setzt `ww` `data.hint = "dependencies_missing_offline"` und zeigt „Dependencies not downloaded“ mit dem Schritt `cargo fetch`. Die Sandbox nutzt ein privates `CARGO_HOME` (`{temp}\cargo`); `cargo fetch` im Benutzerkonto füllt dieses nicht. **Umgesetzt (23. November, danach):** `ww sandbox fetch [--workspace DIR] [--dry-run] [--yes]` – „außen laden, drinnen offline bauen“. Der Hinweis lautet jetzt „Run `ww sandbox fetch` in this project folder, then run the command again.“ Ablauf: Ziel über die bestehende Launch-Prüfung (Workspace oder geprüfter Anhang), Cache muss exakt `{private_temp}\cargo` sein (keine Reparse-Punkte, keine Links im Cache, keine `config*`/`credentials*` – Entfernen nur nach Bestätigung); `Cargo.lock` Pflicht, Quellen nur crates.io, Pfad oder `git+https` auf einer Allowlist (Standard `github.com`), `[patch]` auf andere Hosts wird abgelehnt; kopiert werden nur `Cargo.lock` und die `Cargo.toml` von Mitgliedern und Pfad-Abhängigkeiten (plus leere Ziel-Stubs) in ein frisches `%TEMP%\ww-fetch-<uuid>` ohne `.cargo`/`Cargo.toml` in Vorfahren; echtes `cargo.exe` als Host-Benutzer mit bereinigter Umgebung, `--locked`, `CARGO_NET_GIT_FETCH_WITH_CLI=false`, Zeitlimit; danach Aufräumen und inhaltsfreie Quittung (`fetch-receipt.json`, nur Zähler). `ww data list` zeigt `sandbox-cargo-cache`, `ww data purge --kind sandbox-cargo-cache --all` leert ihn (verweigert bei laufendem Sandbox-Lauf). **Arbeitsordner:** `ww` legt `%LOCALAPPDATA%\werkWorker\fetch` selbst an (geschützte DACL nur für Host-Benutzer und SYSTEM, bei der Erstellung gesetzt, bei jedem Lauf geprüft und bei Abweichung neu erstellt); TEMP wird nicht mehr genutzt, weil dort fremde Konten Schreibrechte haben können. `ww-fetch-*` älter als 24 Stunden wird beim nächsten Lauf entfernt; `ww data` führt die Reste als `fetch-work`. **Härtung nach unabhängiger Prüfung (23. November):** Alle Git-Abhängigkeiten werden vorerst abgelehnt (nur crates.io und Pfad; Allowlist entfällt); jede kopierte `Cargo.toml` wird vollständig auf `git`/`registry`/`registry-index` geprüft und muss zur `Cargo.lock` passen. Cargo schreibt nie in den vom Sandbox-Konto beschreibbaren Cache, sondern in ein Host-only-Staging (geschützte DACL: Host-Benutzer und SYSTEM), das nach dem Lauf gescannt (keine Links, keine `config*`/`credentials*`, nur `registry/{cache,index,src}`) und dateiweise ohne Link-Verfolgung in den Cache kopiert wird. Lock und Manifeste werden nach dem Sperren einmal gelesen und genau diese Bytes kopiert; zusätzlich Absturzquittung (`require_confirmed_cleanup`), Ablehnung bei `rust-toolchain*` in Vorfahren, echtes Toolchain-`cargo.exe` statt rustup-Proxy, Link-Prüfung aller Vorfahren des Caches (auch bei `ww data purge --kind sandbox-cargo-cache`), Quittung mit create-new an geprüftem Host-Ort, Bereinigung von Bidi-/Format-Zeichen in der Ausgabe. Offen: Git-Abhängigkeiten per Freigabe/Konfiguration, Anbindung an den Netz-Proxy (N2), Prüfung auf einem echten provisionierten System (Vererbung der ACL auf vom Host angelegte Cache-Dateien).

## Ergebnis N1

Umgesetzt als Host-Modul `src/net_proxy.rs` (mit `allowlist`, `sni`, `server`); noch nicht in Sandbox-Starts eingebunden (das ist N2).

- CONNECT-only auf Loopback (IPv4 und IPv6) oder Unix-Socket, fester Port oder freier Port im Bereich; Token pro Lauf per `Proxy-Authorization` mit konstanter Vergleichszeit (407), alles außer CONNECT ergibt 405; Grenzen für Header, Verbindungen, Bytes und Leerlauf.
- Allowlist aus `net.proxy`-Freigaben (`host:port`, Standard 443), nur exakte Hosts, normalisiert; Nicht-ASCII, Userinfo und nicht ausdrücklich freigegebene IP-Literale werden abgelehnt. Presets (Rust, Python, GitHub) liegen als Daten vor und sind nie automatisch aktiv.
- Einmalige Auflösung auf dem Host, alle Adressen müssen `public_ip` erfüllen, Verbindung nur zu diesen Adressen. Optionaler SNI-Abgleich mit einem kleinen begrenzten ClientHello-Parser.
- Inhaltsfreie Zähler (erlaubt, abgelehnt nach Grund, Bytes) und lokale Quittung mit höchstens 32 abgelehnten und 32 genutzten Hosts für „abgelehnt: N Hosts · freigeben und wiederholen“.
- Fehlercodes `proxy_host_denied`, `proxy_private_address`, `proxy_auth_failed`, `proxy_limit` (Kategorie `sandbox_denied_network`).
- Tests nur gegen 127.0.0.1 (Auth, 405, Allowlist, Adressprüfung mit austauschbarem Resolver, angeheftete Verbindung, SNI, Grenzen, Inhaltsfreiheit, Quittung).

## Ergebnis N2

Umgesetzt am 23. November 2026 (nur Host-Code und Tests; keine Provisionierung, keine WFP-, Firewall- oder Loopback-Änderung auf dieser Maschine). Details: [Provisionierung, Abschnitt „Network for approved hosts“](windows-process-tree-provisioning.md#network-for-approved-hosts-optional).

- **Provisionierung:** Anfragefeld `network_proxy_ports {start, end}` (höchstens 16 Ports in 1024–65535) plus `network_ca_bundle`; `ww sandbox setup --network [--network-ports] [--ca-bundle]` und im Assistenten „Allow network for approved hosts (git, pip) through a local proxy“ (Taste `n` auf „Continue“). Sechs PERMIT-Filter für das Sandbox-Konto im selben Sublayer und derselben Transaktion: `ALE_AUTH_CONNECT` und `ALE_AUTH_RECV_ACCEPT` (v4/v6) mit Fernadresse `127.0.0.1`/`::1` und Fernport im Bereich, dazu `ALE_RESOURCE_ASSIGNMENT` (v4/v6) nur mit dem Konto (dort gibt es keine Fernadresse; ohne diesen Permit würde der Block den impliziten Bind beim Verbinden verweigern). Gewicht: ausdrücklich `FWP_UINT64` im oberen Teil des Gewichtsbereichs 15, über den Blockfiltern (`FWP_UINT8` 15). RPC bleibt gesperrt. Dazu die Loopback-Ausnahme für die Paket-SID (`NetworkIsolation{Get,Set}AppContainerConfig`): die Liste wird zuerst gelesen, nur diese SID wird hinzugefügt oder entfernt, danach wird erneut gelesen und verglichen.
- **Manifest:** Schema 7 nur mit der Option (`network_proxy`: Ports, sechs Schlüssel, Ausnahme, Netzwerk-Baum, CA-Hash); ohne Option bleibt Schema 6 unverändert, 5 und 6 laden weiter. Der Baum `toolchains
et\` (CA-Bündel und Kopie des Runners als Probe) ist der letzte Toolchain-Root und wird wie ein solcher gesperrt und geprüft.
- **Start und Entfernen:** Beim Start wird jeder Permit-Filter unabhängig geprüft (Schlüssel, Layer, Sublayer, Flags, Gewicht, Aktion, Name, Konto-Deskriptor, Fernadresse, Portbereich) ebenso Ausnahme, CA- und Probe-Hash; ein Fehler schaltet nur das Netzwerk dieses Starts ab (`network_unavailable`), der Sitzungs-ID-Test bleibt unverändert. `--deprovision` verifiziert die Permit-Filter wie die Blocker, löscht sie in derselben Transaktion und entfernt danach nur diese SID aus der Ausnahmeliste; Dry-Run und Bericht zeigen beides.
- **Lauf:** Mit Option und mindestens einem freigegebenen Host startet der Host den N1-Proxy auf dem ersten freien Port des Bereichs (Loopback, Token pro Lauf, übrige Bereichsports reserviert) für genau die Laufzeit des Laufs. Umgebung (nur vom Host, im Runner als vollständige Menge mit strengen Werten geprüft): `HTTPS_PROXY`/`HTTP_PROXY`/`PIP_PROXY` (Loopback-URL mit Token), `NO_PROXY` leer, `GIT_SSL_CAINFO`/`PIP_CERT`/`SSL_CERT_FILE`, `GIT_CEILING_DIRECTORIES` (Elternordner des Workspace), Git-OpenSSL-Backend, keine Eingabeaufforderungen. **CA-Bündel:** im schreibgeschützten Netzwerk-Baum und nicht im privaten Temp (der Payload könnte dort seinen Vertrauensspeicher austauschen); die Quelle wird beim Einrichten als reines PEM-Zertifikatsbündel geprüft, Hash und Anzahl stehen in der Vorschau.
- **Startprobe:** Vor dem ersten netzwerkfähigen Lauf (je Host-Prozess und Provisionierung) läuft die Kopie des Runners als Payload mit `--net-probe`: drei externe Adressen und ein Köder-Port außerhalb des Bereichs müssen scheitern, der Proxy-Port muss antworten; zusätzlich zählt der Host die Verbindungen auf seinem Köder. Bei Fehlschlag läuft der Lauf ohne Netzwerk mit Klartext (`network_probe_failed`).
- **Quittung:** `sandbox_receipt.network {allowed_connections, denied_connections}` (nur Zähler; Schema 1 bleibt). Die Zeile lautet `network: N allowed · M denied hosts`. Die abgelehnten Hostnamen stammen vom Payload und gelten als nicht vertrauenswürdig: Sie bleiben lokal im Speicher (`runtime::network_notes`, bereinigt, begrenzt), das Werkzeugergebnis trägt nur eine undurchsichtige ID, nie die Namen. Freigeben: `ww sandbox net allow <host[:port]> [--project|--session]` (ohne Flag acht Stunden), `list`, `revoke`; die Freigaben liegen als `workspace-access/net-v2-*.json`, erscheinen in `ww data list` als eigene Art `network-grants` und werden mit `ww data purge --kind network-grants` entfernt (N3). Voreinstellungen: `ww sandbox net presets` und `allow --preset rust|python|github` (Liste und Bestätigung vor dem Freigeben, `--yes` überspringt; die Gruppe `rust` ist für Werkzeuge mit eigener TLS und schaltet Cargo-Downloads in der Sandbox nicht frei). Die Quittung listet höchstens 16 abgelehnte Hosts (bereinigt) mit je einem `ww sandbox net allow <host>`-Befehl.
- **Doctor und Freigabezeile:** „Network: only approved hosts through the local proxy (N hosts approved)“; die Zahl gehört zur Sandbox-Beschreibung, eine Änderung der Freigaben fragt neu.
- **Standard-DACL des Payload-Tokens (Befund aus N0a):** Das Produkt-Token hat bereits eine geeignete Standard-DACL (Konto, Paket-SID, Schreibgruppe, Host lesend); die Schreibgruppe ist eine einschränkende SID, anonyme Pipes für Git sollten damit funktionieren (laut Code; der Live-Test mit `git clone` bestätigt es). Keine Änderung vorgenommen.
- **Fehlercodes:** `network_probe_failed`, `network_unavailable`, `net_grant_invalid`, `sandbox_network_ca_missing` (Katalog, Quellscan grün).
- **Tests (alle mit Fakes, ohne Netz, ohne Systemänderung):** Installieren, Prüfen, Entfernen von Filtern und Ausnahme gegen Fake-Speicher (inklusive jeder Art von Abweichung, fremdem Filter, anderen Ausnahmeeinträgen); Rundlauf der WFP-Strukturen ohne Engine; Manifest-Kompatibilität; Umgebungsbau und -prüfung (Host und Runner); Probe-Logik mit Köder; Proxy-Lebensdauer an den Lauf gebunden; Quittung ohne Hostnamen; Freigaben-CLI; Assistent.

Offen für den Live-Test (Neu-Provisionierung mit `--network`): `git clone` und `pip download` eines kleinen Pakets über den Proxy, ein abgelehnter Host (Zeile, Hinweis, Freigabe, Wiederholung), die Gegenproben aus N0 (die Startprobe muss grün sein; falls nicht, zeigt sie, welcher Teil nicht wirkt: Permit auf der Zuweisungsebene, Ausnahme ohne `internetClient`, Gewicht), Git und Python innerhalb der Sandbox auffindbar, anschließend `--deprovision` mit Prüfung, dass Filter, Ausnahmeliste und Ordner verschwunden sind.

### Nachtrag N2 – zweite Prüfung

- **Filter enger:** Die RECV_ACCEPT-Permits entfallen (Antworten einer ausgehenden TCP-Verbindung gehören zum ALE-Fluss; das Annehmen des Proxys ist Sache des Hosts). Alle Permits gelten nur für TCP; der Permit auf der Zuweisungsebene nur für TCP und lokalen Port 0 (impliziter Bind beim Verbinden). Neu für Provisionierungen mit der Option: zwei BLOCK-Filter auf `ALE_AUTH_LISTEN_V4/V6` (der Block der Sandbox kann sonst nirgends am Lauschen hindern). Sie stehen mit den Permits im Manifest (`permit_filter_keys`, sechs Schlüssel), werden beim Start geprüft und beim Entfernen gelöscht; ältere Manifeste prüfen weiter mit dem aufgezeichneten Satz.
- **Port-Bereich:** Standard 47820–47829 (unterhalb von 49152, wo Windows Quellports vergibt; abseits der üblichen Entwicklerports). Setup lehnt Bereiche ab 49152 ab und warnt, wenn dort etwas lauscht; die Startprobe schlägt fehl, wenn ein fremder Dienst auf einem Bereichsport antwortet. Der laufende Proxy hält alle Bereichsports auf 127.0.0.1 und ::1 mit `SO_EXCLUSIVEADDRUSE`.
- **Probe erweitert:** externes UDP, private/LAN-Adressen, die eigene Nicht-Loopback-Adresse des Hosts, ein `::1`-Köder, kein Lauschen möglich, kein weiterer Bereichsport antwortet als Proxy. Der Test „Host verbindet aus dem Bereich mit dem lauschenden Sandbox-Socket“ entfällt, weil die Sandbox gar nicht lauschen kann.
- **Hostnamen:** Der Hinweis zum Freigeben erscheint nur, wenn die Bereinigung verlustfrei war; die Zeile heißt „denied hosts (requested by the sandbox, not verified)“.
- **Freigaben:** Die Datei wird bei jedem Werkzeugaufruf neu gelesen (ein `revoke` in einem anderen Terminal wirkt sofort) und atomar geschrieben (temporäre Datei, dann Umbenennen).
- **Git und Python:** `ww sandbox setup --network` kopiert beide automatisch (Vorschau mit Größe; `--with-/--no-git`, `--with-/--no-python`). Git 410 MB im Original, etwa 310 MB schmal kopiert (die Weiterverwendung des installierten Baums scheitert an `etc\hosts` ohne Maschinen-Eigentümer); Python etwa 60 MB ohne `site-packages` außer pip.
- **Bekannte Grenze:** Die Ausnahmeliste wird als Ganzes geschrieben; eine gleichzeitige Änderung durch ein anderes Werkzeug zwischen Lesen und Schreiben kann verloren gehen (dokumentiert).

### Nachtrag Review 23. November

Unabhängige Prüfung der Windows-Sandbox, Netz-Befunde:

- **Bereichsports in jedem Lauf gehalten:** Die persistenten WFP-Permits gelten für das Sandbox-Konto immer, der Proxy hielt die Bereichsports aber nur in Läufen mit freigegebenen Hosts. Läufe ohne Freigaben, nach `network_probe_failed` oder nach `proxy_bind_failed` konnten so jeden fremden lokalen Dienst auf einem Bereichsport erreichen. Jetzt hält bei jeder Provisionierung mit Proxy-Option jeder Lauf alle Bereichsports auf 127.0.0.1 und ::1 mit `SO_EXCLUSIVEADDRUSE` (der Proxy selbst oder ein Halter, der nur annimmt und verwirft), und zwar vor dem Start des Payloads bis nach dem Ende des ganzen Jobs. Läufe, die parallel denselben Bereich brauchen, teilen sich einen Halter. Ist der Ende-Status unbestätigt (`cleanup_failed`), bleiben die Ports bis zum Ende des Host-Prozesses gehalten. Ist ein Port belegt (auch durch einen Dienst auf 0.0.0.0 oder `[::]`), wird der Lauf mit `network_range_busy` abgelehnt (Port im Text; nächster Schritt: `netstat -ano | findstr :<port>`, `ww sandbox doctor`), nie still ohne Netz gestartet. Der Doctor-Probelauf hält den Bereich ebenfalls.
- **Geänderter Permit lehnt den Start ab:** Existiert ein aufgezeichneter Permit-Filter, weicht aber von der Soll-Definition ab, wird der Start mit `network_permit_changed` abgelehnt (nächster Schritt: `ww sandbox remove`, dann `ww sandbox setup --network`), weil der geänderte Filter aktiv bleibt. Fehlt ein Permit nur, bleibt es beim Herabstufen auf „kein Netz“ (`network_unavailable`); die Ports werden trotzdem gehalten.
- **Tests:** Die Bereichstests laufen in einem Port-Band unterhalb des dynamischen Bereichs (30000 und höher) und serialisiert; damit kann kein `bind(:0)` anderer Tests mehr in einen Testbereich fallen (zuvor einmaliger Ausreißer im vollständigen `cargo test`).
- **Dokumentation:** veraltete Kommentare zu RECV_ACCEPT und „noch nicht eingebunden“ korrigiert.
- **Nachbesserung (Review, Runde 1):** Halter und Proxy gehören dem Aufsichts-Thread des Jobs (nicht der async-Zukunft); der Halter besteht aus einfachen lauschenden Sockets (kein Accept, keine Laufzeit); bei unbestätigtem Ende (`cleanup_failed`, auch Probe und vernetzter Lauf) oder Thread-Absturz bleiben Ports und Proxy bis zum Ende des Host-Prozesses gehalten. Ein gescheiterter Proxy-Start hinterlässt keine Platzhalter mehr. Die Wildcard-Prüfung bindet nur (kein `listen`, keine Firewall-Rückfrage). `network_permit_changed` gilt für jeden vorhandenen, abweichenden oder nicht lesbaren Permit (alle Schlüssel werden geprüft; Vorrang vor CA-/Probe-Befunden). Gleichzeitige Läufe mit gleichem oder überlappendem Bereich (auch in anderen `ww`-Prozessen, auch ein vernetzter Lauf neben einem anderen) weisen sich gegenseitig mit `network_range_busy` ab.
