# Changelog

## Unveröffentlicht – gleichzeitiges Ändern, Entpacken mit ACLs, Links nach außen

Das Format ist unverändert. Python-API: `Plan`, `CreateResult` und `AppendResult` haben das neue Feld
`outside_links`. **Aktualisieren empfohlen**, wenn mehrere Programme oder Fenster denselben Container ändern
können (etwa ein Backup-Skript, das sich selbst überholt).

### Behoben – Datenverlust

* **Gleichzeitiges Ändern:** Änderten zwei Vorgänge denselben Container (`append`, `passwd`, `keys …`,
  `repair`, `upgrade`, `pack --force`), meldeten oft beide Erfolg – danach fehlte eine Änderung, oder der
  Container war beschädigt. Im Versuch mit zwei Prozessen verlor `append` in 79 von 79 Läufen einen
  Anhang, 20-mal war der Container danach beschädigt. Jetzt bricht der zweite mit „wird gerade von
  einem anderen tres0r-Vorgang geändert“ ab. Ändert ein Programm ohne diese Sperre den Container,
  während der Schlüssel abgeleitet wird, fällt das vor dem Speichern auf. Während eines laufenden
  Anhängens raten `verify` & Co. nicht mehr zu `repair`.
* **`pack` ohne `--force`** ersetzte eine Datei, die erst während des Packens unter dem Zielnamen
  entstand. Jetzt wird vor dem Umbenennen noch einmal nachgesehen.

### Behoben – Entpacken und Packen

* **`unpack --acls`** scheiterte als gewöhnlicher Benutzer am ganzen Container, wenn die ACL eines Ordners dem
  Besitzer das Schreiben verbietet, und ließ einen Staging-Ordner liegen.
* **Symlinks nach außen** (jede Python-venv enthält einen) wurden ohne Hinweis gepackt, und `unpack` lehnte
  dann den ganzen Container mit einer englischen Meldung ab. Jetzt warnen `pack` und `append` (CLI, TUI, GUI,
  `--json`: `outside_links`), und die Ablehnung nennt Link und Ausweg (`salvage`, `unpack --only`). Dass
  `unpack` solche Container ablehnt, bleibt.
* **`salvage`** setzte alle Ordnerzeiten auf „jetzt“.
* **Symlinks unter Windows:** Ziele mit „/“ und Links auf Ordner, die erst nach dem Link entpackt werden, führten
  nirgends hin; unter Windows gepackte Ziele enthielten „\\“ und galten woanders als Dateiname.
* **`diff`** meldete nach dem Entpacken geänderte Links, wenn das Ziel nur anders geschrieben war (`./x`, `ordner/`).
* **Vorhandene Ziele** meldet `unpack` jetzt vor dem Entpacken, nicht erst danach.
* **`unpack --only`** mit vielen Hardlinks brauchte quadratisch lange (8000 Links: 2,5 s).

### Behoben – Robustheit und Oberflächen

* **`mount`** konnte nach einem vorübergehenden Lesefehler (Netzlaufwerk) an der falschen Stelle weiterlesen.
* **Neue Phrase oder Anteile** (TUI, GUI) blieben unsichtbar, wenn sich danach die Schlüsselliste nicht neu laden
  ließ – sie waren aber schon im Container.
* **Täuschende Namen:** Zeichen, die die Leserichtung umkehren (U+202E u. a.), erscheinen ausgeschrieben. Die GUI
  schreibt jetzt auch Steuerzeichen aus und deutet Pfade in Tooltips nicht mehr als HTML.
* **Kodierung:** Liegt eine Passwort-, Muster-, Schlüssel- oder Wortlistendatei nicht in UTF-8 vor, nennt die Meldung
  die Datei; ebenso bei „!muster“ in `.tres0rignore`.
* **`tres0r tui`/`gui`** mit unbekanntem `~benutzer` endete im Traceback, mit fehlendem Ordner zeigten sie einen leeren
  Baum. Pfade in Ordnern ohne Suchrecht beendeten die TUI beim Anhängen.
* **GUI, Drag & Drop:** Das Programm, aus dem gezogen wurde, wartet nicht mehr, bis der Pack-Dialog geschlossen ist.
* **Präparierte Dateien** mit riesigen Zahlen im Inhaltsverzeichnis oder tief verschachtelten Journalen und
  `--kdf-time nan` führten zu Tracebacks bzw. unverständlichen Meldungen.

## 1.3.4 – Teilesätze: Stromausfall beim Ersetzen, `--force`

Format und Python-API sind unverändert. Betrifft nur aufgeteilte Container (`--split`) und behebt
die zwei in 1.3.3 genannten Grenzen.

* **Stromausfall beim Ersetzen eines Teilesatzes** (`pack --force`, `passwd`, `keys …`): Alte und neue
  Teile lagen danach gemischt im Ordner und mussten von Hand umbenannt werden. Jetzt hält ein
  Journal fest, was wohin gehört. Lesen meldet „Ersetzen wurde unterbrochen“, `tres0r repair`
  bringt den Austausch ohne Passwort zu Ende, und das nächste `pack --force` tut es von selbst.
  Fehlt vom neuen Container etwas, kommt der alte zurück. Liegen inzwischen andere Dateien an
  der Stelle, bleibt alles, wie es ist.
* **`--force --split`** löschte bei Namen auf `.tres0r` weiterhin fremde nummerierte Dateien
  (`x.tres0r.2024`) und überschrieb sie, wenn der neue Satz so viele Teile brauchte. Jetzt gilt für
  alle Namen: Gelöscht wird nur, was nach Kennung und Größe nachweislich zum alten Satz gehört.
  Steht eine andere Datei im Weg, gibt es einen Fehler, möglichst schon vor dem Packen. **Das
  kann auch einen Rest eines beschädigten alten Satzes treffen** – dann die genannte Datei löschen.

## 1.3.3 – Datenverlust bei `--force`, Teilesätze, Ausschlussmuster, Entpacken

Format und Python-API sind unverändert. **Aktualisieren empfohlen:** Bis 1.3.2 konnte `--force`
die Quelle durch einen leeren Container ersetzen und fremde Dateien neben der Ausgabe löschen.
**Vor dem nächsten Backup beachten:** In Ausschlussmustern mit „/“ gilt `*` jetzt nur noch für eine
Ordnerebene; Backups können dadurch Dateien enthalten, die bisher fehlten.

Anlass war ein Review mit 25 Funden; alle ließen sich nachstellen. Einige Ursachen reichten
weiter als beschrieben, das ist hier mit behoben.

### Behoben – Datenverlust

* **Quelle = Ausgabe:** `pack notiz -o notiz --force` (auch über einen Symlink oder Hardlink)
  ließ die Quelle still aus und ersetzte sie durch einen leeren Container, mit `--verify` samt
  Erfolgsmeldung. Jetzt ein Fehler, bevor etwas geschrieben wird.
* **`--force` löschte fremde Dateien:** Wer `bericht` neu schrieb, verlor `bericht.001` daneben –
  auch bei `decrypt` und `protect`. `decrypt daten.001 -o daten --force` löschte sogar
  den Teilesatz, aus dem es las. Gelöscht werden nur noch Teile, die nach Kennung und Größe
  nachweislich zum alten Satz gehören; `decrypt` fasst nur die genannte Datei an.
  Ausnahme: Bei Namen auf `.tres0r` entfernt `--force --split` weiterhin auch übrige nummerierte
  Dateien (`x.tres0r.007`), sofern sie keine eigenständigen Container sind.
* **Teilesatz ersetzen:** Ließ sich ein Teil nicht austauschen (unter Windows etwa, weil ihn ein
  anderes Programm offen hat), blieb ein Gemisch aus altem und neuem Container – beide unlesbar.
  Jetzt bleibt der alte Satz erhalten, bis der neue vollständig ist, und kommt sonst zurück.
* **Eigenständige Container neben einem Satz** (`satz.003` direkt hinter `satz.002`) galten als
  dessen Teil: Der Satz war unlesbar, `--force` löschte den Container.
* **Unvollständige Datenströme:** `encrypt_stream`/`decrypt_stream` prüften nicht, ob das Ziel alles
  annahm. Bei ungepufferten Zielen (Pipes, `python -u`) fehlten Daten ohne Fehler.

### Behoben – Packen und Anhängen

* **Fehlende Dateien im Container:** `bericht.2024` neben der Ausgabe `bericht` hielt `pack` für
  einen Teil und ließ es still aus, `diff` verschwieg es. Ebenso fehlten Symlinks, die auf die
  Ausgabedatei zeigen.
* **Ausschlussmuster:** `/*.txt` und `Projekt/*.log` schlossen auch Dateien in Unterordnern aus, die
  dann im Backup fehlten. `*` gilt jetzt für genau eine Ebene. **Wer das bisherige Verhalten
  will, schreibt `Projekt/**/*.log`** – `**` (beliebig viele Ordner) ist neu.
* **`--xattrs`/`--acls`:** Ein Lesefehler ließ Attribute still weg; jetzt bricht das Packen ab.
* **`append --strict-names`** übersah Kollisionen mit Namen, die schon im Container stehen.
* **`append b.tres0r b.tres0r`** legte ein leeres Segment an; jetzt ein Fehler.
* **Abbrechen** wirkte beim Durchsuchen der Quellen (`create`, `diff`) nicht, und beim Entpacken
  einzelner Einträge nicht während der letzten Datei.

### Behoben – Entpacken und Retten

* **Halb verschobene Ergebnisse:** Scheiterte der letzte Schritt (das Verschieben in den Zielordner),
  blieb ein Teil dort liegen. Jetzt wird alles zurückgenommen, bei `unpack` und `salvage`.
* **Segmente:** Ordner behielten Attribute und ACLs aus dem ältesten Segment. `unpack --only` konnte
  neben einem Hardlink dessen Ziel in veralteter Fassung ablegen. Der Platzbedarf war bei
  `--only` zu hoch, bei komprimierten Segmenten zu niedrig geschätzt.
* **`salvage`** zählte Symlinks als gerettet, die das Zielsystem nicht anlegen konnte. Sie stehen jetzt
  mit Grund unter den nicht geretteten (Exit 3).
* **`mount`** meldete die Größe von Symlinks in Zeichen statt in Bytes.

### Behoben – Teilesätze und Oberflächen

* **Sätze mit Jahreszahl** (`Steuer.2024.001`) ließen sich über `Steuer.2024` nicht öffnen; ein Ordner oder
  eine Textdatei `satz.2024` daneben machte den Satz `satz` unlesbar.
* **Viele Teile:** Alle waren gleichzeitig offen – ab etwa 1000 (macOS: 250) scheiterte das Lesen.
  Jetzt sind es höchstens 16.
* **Teilgröße:** Die Python-API nahm 0, negative und winzige Werte an. Ein Ordner als Ziel und eine
  falsche Teilgröße fallen jetzt vor der Passwortabfrage auf, nicht nach dem Packen.
* **`encrypt --split … -o -`** ignorierte `--split`; jetzt ein Fehler.
* **`--json`** gab bei Bedienfehlern (unbekannte Option, fehlendes Argument) nur Text auf stderr aus.
* **GUI und TUI** verschwiegen nach dem Packen und Anhängen ausgelassene FIFOs, Sockets und Geräte;
  „Vergleichen“ stürzte bei einem Container namens `.tres0r` ab.

## 1.3.2 – Datenverlust bei `repair` und Anteilen, Symlinks, Teilesätze, TUI-Abstürze

Format und Python-API sind unverändert. **Aktualisieren empfohlen:** Bis 1.3.1 konnte `repair`
ein neues Backup zerstören, wenn am selben Ort einmal ein Anhängen unterbrochen wurde. Wer
noch 1.3.1 nutzt und „Anhängen wurde unterbrochen“ bei einem **frisch gepackten** Container
sieht: nicht `repair` ausführen, sondern erst aktualisieren.

### Behoben – Datenverlust und Sicherheit

* **Neues Backup durch `repair` zerstört:** Blieb nach einem Stromausfall beim Anhängen das
  Journal liegen und entstand danach ein **neuer** Container gleichen Namens (etwa durch
  `pack --force` im nächsten Backup-Lauf), galt dieser als „unterbrochen“. Das empfohlene
  `repair` kürzte ihn auf die Größe des alten und schrieb dessen Kopf hinein – das neue
  Backup war verloren. Journale gelten jetzt nur noch für genau ihren Container, Schreiben
  über einen Container entfernt sie, und `repair` prüft den alten Stand, bevor es kürzt.
* **Verlorene Anteile:** Lagen im Ordner von `--shares-dir` schon Anteile, wurde der Container
  angelegt (mit `--force` der alte überschrieben) und erst das Speichern scheiterte. Mit
  `--no-password` war er damit für immer verschlossen. Geprüft wird jetzt vorher; scheitert
  das Speichern trotzdem, stehen die Anteile auf dem Bildschirm.
* **`passwd`, `keys …`, `protect` über einen Symlink** änderten nur eine Kopie an der Stelle des
  Links. Die echte Datei ließ sich weiter mit dem alten Passwort öffnen bzw. blieb
  ungeschützt, gemeldet wurde Erfolg. Jetzt wird die Datei hinter dem Link geändert.
* **Container, die sich nicht entpacken ließen:** Ein Symlink auf eine Symlink-Schleife oder
  „durch“ eine Datei (`datei/x`) ließ `unpack` für das ganze Backup abbrechen.
* **Steuerzeichen in Dateinamen** gingen in CLI und TUI ungefiltert ans Terminal: Ein fremder
  Container konnte den Bildschirm löschen, den Fenstertitel ändern oder Zeilen wie „Signatur
  gültig“ vortäuschen. Sie erscheinen jetzt ausgeschrieben (`\x1b`).
* **Teilesätze:** Ein übrig gebliebener Teil eines alten Satzes (`….006`) gehörte beim Lesen
  zum neuen – Packen meldete Erfolg, der Container war unlesbar. Ein eigenständiger Container
  daneben (`backup.tres0r.2024`) machte den Satz unlesbar und fehlte still, wenn man den
  Ordner packte. `--force` scheiterte an einem alten Satz mit Lücke.
* **Voller Datenträger beim Anhängen:** Der Container blieb je nach Zeitpunkt halb beschrieben
  liegen, statt sofort auf den alten Stand zurückzugehen.
* **Zu viele Einträge** (Inhaltsverzeichnis über 1 GiB, mehrere Millionen Dateien): Das Packen
  bricht mit einer Meldung ab, statt einen Container anzulegen, den kein Leser annimmt.

### Behoben

* **TUI-Abstürze:** Cursor auf einem Symlink ohne Ziel oder einer inzwischen gelöschten Datei,
  Pfade wie `~unbekannt/…`, Einträge mit Zeitstempel nach dem Jahr 9999 (unter Windows: vor
  1970), Packen von `/`. In der GUI ließ sich ein Container mit solchen Zeitstempeln nicht
  öffnen, und der Zielpfad wurde getrimmt geprüft, aber ungetrimmt verwendet.
* **Rechte:** `passwd` und `keys …` setzten einen gemeinsam genutzten Container auf 0600; Rechte
  und (soweit erlaubt) Besitzer bleiben jetzt erhalten. Neue Container haben weiter 0600.
* **`diff`** meldete den Container selbst als „neu“, wenn er im gepackten Ordner liegt.
* **`list` und `diff`** zeigten den alten Inhalt eines Ordners weiter an, den ein späteres
  Segment durch eine Datei ersetzt; `unpack` und `mount` nicht.
* **`unpack --only`** lieferte den alten Inhalt eines so ersetzten Ordners weiterhin. Zusammen mit
  `--signer` brach es bei einem Hardlink ab, statt dessen Ziel dazuzuholen wie ohne `--signer`.
* **Ordnerzeiten:** Ordner aus mehreren Segmenten bekamen beim Entpacken die aktuelle Zeit.
* **BOM:** In einer `.tres0rignore` aus einem Windows-Editor griff das erste Muster still
  nicht; Listen mit Empfängern, Prüfschlüsseln oder Anteilen wurden abgelehnt.
* **`--json`** ersetzte Bytes in Namen ohne gültiges UTF-8 durch `?`; jetzt `\udcXX`.
* **HIBP:** Eine mittendrin abgebrochene Antwort gilt als „nicht erreichbar“ statt als
  unerwarteter Fehler.

## 1.3.1 – Funde aus einer Durchsicht: stdin, Links beim Entpacken, Segmente

Format und Python-API sind unverändert. FORMAT.md ergänzt (ohne Formatänderung): Grenze
für die Länge der Segmenttabelle, Entwerten liegengebliebener Tabellen, was Signaturen
bei Segmenten nicht belegen.

### Behoben

* **CLI – stiller Datenverlust:** `tres0r encrypt - --password-file -` (Passwort in der
  ersten Zeile, danach die Daten) verschlüsselte einen **unvollständigen** Datenstrom und
  meldete Erfolg: Das Passwort wurde gepuffert von stdin gelesen, die folgenden bis zu
  8 KiB fehlten im Container. `decrypt -` meldete in diesem Fall irreführend „Keine
  tres0r-Datei“. Liefert stdin die Daten bzw. den Container, lehnen `encrypt`, `decrypt`
  und `unpack` jetzt `--password-file -` und `--key-passphrase-file -` ab (`unpack` tat
  das bisher nur für `--password-file -`).
* **Entpacken, wenn das Ziel keine Links kann** (FAT/exFAT ohne Hardlinks, Windows ohne
  Symlink-Recht bzw. Entwicklermodus – simuliert, nicht auf echter Hardware geprüft):
  tarfiles Rückfall las das Link-Ziel erneut und brach mit der falschen Meldung „'…'
  würde eine bereits entpackte Datei überschreiben (Groß-/Kleinschreibung …)“ ab bzw.
  aus einem Datenstrom mit „Archiv im Container ist defekt: seeking backwards is not
  allowed“. Mit `--only` fehlten solche Symlinks stillschweigend. Jetzt legt der
  Namensschutz Links selbst an; geht das nicht, entsteht eine Kopie der Datei, und ein
  Hinweis sagt, wie viele (Symlinks ohne Datei als Ziel werden aufgezählt).
* **GUI/TUI:** zeigen diese Hinweise nach dem Entpacken in der Zusammenfassung (bisher
  nur die CLI).
* **`--only` mit Hardlink aus einer Pipe bzw. bei v1-Containern** (ohne
  Inhaltsverzeichnis): statt „Archiv im Container ist defekt: seeking backwards …“ sagt
  die Meldung, dass das Ziel des Hardlinks mit ausgewählt werden muss. (Mit
  Inhaltsverzeichnis holt tres0r das Ziel wie bisher selbst dazu.)
* **Präparierte Container:** Ein Hardlink ohne Ziel endete in einem rohen `KeyError`
  (Traceback in der CLI), Einträge unter einer Datei bzw. einer Symlink-Schleife in einem
  `OSError` mit dem Pfad des Staging-Ordners. Jetzt eine klare Formatfehler-Meldung
  (Exit 3); ein Hardlink auf einen Ordner wird abgelehnt statt als leerer Ordner angelegt.
* **Angehängte Segmente mit sehr tiefen Ordnerbäumen:** Kam ein Baum mit ~1000 Ebenen in
  zwei Segmenten vor, endete das Entpacken in einem `RecursionError` – das Zusammenführen
  der Segmente arbeitet jetzt iterativ (wie schon das Durchsuchen beim Packen). Bis
  Python 3.12 ist auch `shutil.rmtree` rekursiv und scheitert dort an solchen Bäumen,
  sogar mit `ignore_errors` (gemessen unter 3.11 und 3.12); das Aufräumen der
  Staging-Ordner nutzt vor 3.13 deshalb einen eigenen, iterativen Ersatz.
* **`repair` nach einem Absturz im letzten Schritt des Anhängens:** Lag der Absturz
  zwischen neuer Segmenttabelle und dem Entwerten der alten, meldete `repair` „Container
  ist in Ordnung“ – die alte Tabelle blieb gültig, ein Abschneiden auf den älteren Stand
  fiel also wieder nicht auf. `repair` und jedes weitere Anhängen entwerten solche
  liegengebliebenen Tabellen jetzt.
* **Segmenttabelle:** Die Länge am Dateiende ist nicht authentifiziert; ein präparierter
  Container konnte tres0r bis zu 4 GiB in den Speicher lesen lassen, bevor die Prüfung
  scheiterte. Jetzt wird sie vorher gegen die größte gültige Tabelle (139 285 Byte)
  geprüft.

### Dokumentation

* README und FORMAT.md sagen deutlich, was Signaturen bei angehängten Segmenten nicht
  leisten: Wer den Datenschlüssel kennt, kann Segmente weglassen oder umsortieren, ohne
  dass eine Signatur bricht (FORMAT.md nannte bisher nur die Vollständigkeit).

## 1.3.0 – Erfolg eindeutig, Hilfe und Beenden in allen Oberflächen

Format und Python-API sind unverändert. Kommandozeile: neuer Befehl `help`, Bedienfehler
enden mit Exit 1 statt 2 (siehe „Behoben“).

### Wünsche aus dem Test unter macOS (Tahoe 26.7): Erfolg eindeutig, Hilfe und Beenden „für doofe“

* **TUI – Erfolg:** Über der Zusammenfassung steht eine grüne Kopfzeile mit ✓
  („Erfolgreich gepackt“, „Prüfung erfolgreich“, „Passwort geändert“ …), der Rahmen
  wird grün; Fehler erscheinen rot mit ✗, ein Abbruch gelb. `Esc` bricht eine laufende
  Aufgabe ab und schließt das Fenster danach.
* **TUI – Hilfe und Beenden:** `?`, `h` oder `F1` öffnen die Hilfe zur jeweiligen
  Ansicht (Erklärung und alle Tasten, aus den Tastenbelegungen erzeugt), `q` beendet in
  jeder Ansicht. Beides steht vorn in der Fußzeile, die jetzt auch bei 80 Spalten ganz
  passt. In Eingabefeldern bleiben `q`, `h` und `?` Zeichen – die Fußzeile zeigt dann
  `F1`, und beim Packen liegt der Fokus gleich im Passwortfeld. `Strg+C` erklärt auf
  Deutsch, wie man beendet. In der Schlüsselverwaltung stehen `w`, `e` und `s` nicht mehr
  in der Fußzeile (sie passte nicht in 80 Spalten), sondern ausgeschrieben unter der Tabelle.
* **GUI:** Nach Packen, Entpacken, Prüfen, Anhängen und Schlüsseländerungen bleibt der
  Fortschrittsdialog mit „✓ Erfolgreich …“ und Zusammenfassung offen, bis man ihn schließt
  (auch mit Esc) – vorher stand der Erfolg nur zehn Sekunden in der Statuszeile. Neue
  Menüleiste: „Datei“ mit allen Aktionen und Beenden (Strg+Q, unter macOS ⌘Q), „Hilfe“
  mit einer Kurzanleitung samt den Tastenkürzeln der Plattform (F1 bzw. ⌘?) und „Über tres0r“.
* **CLI:** `pack` meldet „Erfolgreich gepackt: …“, `unpack` schließt mit „Erfolgreich
  entpackt: …“ (auf stderr – stdout bleibt die Liste der Namen). Kein ✓: Windows-Konsolen
  schreiben umgeleitet in cp1252. `tres0r help [BEFEHL]` zeigt die Hilfe, nur `tres0r`
  die Übersicht statt einer englischen Fehlermeldung. Hilfe und die häufigsten
  Fehlermeldungen sind deutsch („Aufruf:“, „Es fehlt: PFAD“, mit Hinweis auf `-h`).

### Behoben

* **GUI unter macOS:** Warnung „Populating font family aliases took 133 ms. Replace uses
  of missing font family "Monospace" …“ – die Festbreitenschrift hieß fest „monospace“,
  die es dort nicht gibt. Jetzt die der Plattform (Menlo, Consolas, DejaVu Sans Mono …).
* **GUI:** Der Hinweis „Packen mit Strg+P“ stimmte unter macOS nicht (dort ⌘P) – Kürzel
  stehen jetzt in der Schreibweise der Plattform.
* **TUI – Fortschrittsbalken unsichtbar:** Zu sehen war nur „100%“ (Bildschirmfoto). Die
  ID `bar` traf auch Textuals inneren Balken, und dessen Rand schob ihn aus der
  einzeiligen Leiste – auf allen Systemen.
* **TUI – Darstellung (Bildschirmfotos unter macOS):** Der Knopf mit dem Fokus hatte
  einen weißen Kasten (Textual invertiert die Beschriftung) – jetzt fett und
  unterstrichen. Die Scrollleisten hatten eine schwarze Spur, die neben dem grauen
  Dateibaum wie ein Darstellungsfehler wirkte – jetzt nur der Balken. Rückfragen und
  andere Fenster reichten bis zum Bildschirmrand, die Trennlinie der Details endete nach
  wenigen Zeilen, Tastenhinweise endeten umbrochen auf „·“ oder waren abgeschnitten.
* **TUI:** Die neue Wiederherstellungsphrase brach bei 80 Spalten mitten im Wort um
  („vertiefe⏎n-strom“) – jetzt wie in der GUI mit Leerzeichen zwischen den Wörtern; so
  abgetippt entsperrt sie genauso.
* **CLI:** Bedienfehler (unbekannte Option, fehlende Angabe) endeten mit Exit 2, und der
  heißt bei tres0r „falsches Passwort“ – ein Skript konnte das verwechseln. Jetzt Exit 1.

## 1.2.0 – Länge der Vorschläge wählbar

Format, Python-API und Kommandozeile sind unverändert.

### Grafische und Textoberfläche (Wunsch aus dem Handtest von 1.1.0)

* **Länge der Vorschläge wählbar** – wie `-w`/`-n` der CLI: je ein Zahlenfeld neben
  (GUI) bzw. über (TUI) „Passphrase vorschlagen“ (8–40 Wörter, Standard 8) und
  „Passwort vorschlagen“ (8–128 Zeichen, Standard 20); die Grenzen stammen aus `pwgen`.
  Unter 80 Bit – bei Passwörtern unter 14 Zeichen – steht derselbe Hinweis wie in der
  CLI („für einen Container eher knapp“). Das TUI-Feld nimmt nur Ziffern; ungültige
  Werte lehnt sie mit derselben Meldung ab wie die CLI.
* **Lange Vorschläge vollständig und eindeutig:** 40 Wörter (rund 370 Zeichen) passen in
  keine Zeile. Umbrochen wird nur zwischen Wörtern, und der Bindestrich beginnt dann die
  nächste Zeile – keine Zeile endet auf „-“ (liest sich wie eine Silbentrennung).
  Passwörter kommen in gleich langen Stücken. In der GUI liefert Markieren und Kopieren
  den Vorschlag ohne die Zeilenumbrüche; die TUI bricht nach einer Größenänderung des
  Terminals neu um.

### Behoben

* **TUI bei 80 Spalten:** Eine Standard-Passphrase mit mehr als 74 Zeichen – gut jede
  dritte – brach Rich an beliebiger Stelle um, auch mitten im Wort und ohne
  Kennzeichnung (nachgestellt: „…-giftschla⏎nge-bitumen“). Jetzt gilt die Umbruchregel
  von oben; der Platz für die Bildlaufleiste ist fest reserviert, damit die Breite
  nicht nachträglich schrumpft.
* **GUI:** Über dem Hinweis zum Vorschlag stand eine Lücke – Qt reservierte für das
  umbrechende Label die Höhe seiner schmalen Wunschbreite (6 statt 2 Zeilen).

## 1.1.0 – Datenleck-Prüfung und Passwort-Vorschläge in GUI und TUI

Format, Python-API und Kommandozeile sind unverändert.

### Grafische Oberfläche (Befunde aus dem Test unter Debian 13)

* **Passwörter werden gegen bekannte Datenlecks geprüft (HIBP)** – bisher tat das nur
  die CLI. Nach „Packen“ bzw. „OK“ gleicht die GUI ein selbst gewähltes Passwort mit
  Pwned Passwords ab (k-Anonymität: nur die ersten 5 Zeichen des SHA-1-Hashes
  verlassen den Rechner); abschaltbar per Häkchen, wie `--offline` in der CLI. Bei
  einem Treffer, einem zu kurzen oder einförmigen Passwort oder nicht erreichbarem
  Dienst fragt sie „Trotzdem verwenden?“ – „Nein“ führt zurück in den Dialog, die
  Eingaben bleiben. Vorschläge des Generators werden nicht abgefragt (zufällig). Die
  Abfrage lässt sich sofort abbrechen, auch wenn das Netz hängt (bis zu 20 s).
* **„Passwort vorschlagen“** neben „Passphrase vorschlagen“: 20 Zeichen aus Buchstaben
  und Ziffern ohne Verwechselbares (0/O, 1/l/I), gut 110 Bit. Ohne Sonderzeichen, weil
  `^` und `` ` `` auf deutschen Tastaturen Tottasten sind und der Vorschlag
  abgeschrieben wird.

### Textoberfläche

* **Dasselbe in der TUI:** Selbst gewählte Passwörter (Packen, weiteres und geändertes
  Passwort) werden beim Bestätigen gegen bekannte Datenlecks geprüft – abschaltbar per
  Schalter, mit derselben Rückfrage; bei „Nein“ bleibt das Fenster mit allen Eingaben
  offen. Ein eigenes Fenster zeigt die laufende Abfrage, schließt sich selbst und lässt
  sich mit Esc sofort abbrechen; auch Beenden wartet nicht auf eine hängende Anfrage.
  Beim Packen gibt es zusätzlich „Passwort vorschlagen“.

### CI

* Die Windows- und macOS-Jobs sind jetzt verpflichtend – ein Fehler dort färbt
  die CI rot (vorher `continue-on-error`, zur Erprobung). Sie heißen jetzt
  „Windows · Python 3.12“ und „macOS · Python 3.12“.
* TUI-Tests warten jetzt, bis ein neu geöffnetes Fenster fertig aufgebaut ist. Auf dem
  langsameren Windows-Runner fand ein Test sonst gelegentlich den Text der Rückfrage
  noch nicht (kein Fehler im Programm). Mit künstlich verzögertem Fensteraufbau
  scheiterten vorher 7 von 23 TUI-Tests, jetzt keiner.

## 1.0.1 – auf PyPI als `tres0r-crypt`

Keine Änderung am Programmverhalten.

* **PyPI-Paketname `tres0r-crypt`:** PyPI lehnt `tres0r` als zu ähnlich zum bestehenden
  Projekt `tresor` ab (beim Namensvergleich gelten `0` und `o` als gleich). Import
  (`import tres0r`) und Befehl (`tres0r`) bleiben; installiert wird mit
  `pip install 'tres0r-crypt[…]'`. Installationshinweise in Programm, README und
  `release.yml` angepasst. 1.0.0 ist nur als GitHub-Release erschienen.

## 1.0.0 – erste stabile Version

### Behoben (Befunde der ersten GitHub-CI)

* **Passphrasen mit Bindestrich-Wörtern:** Die englische EFF-Liste enthält
  `drop-down`, `felt-tip`, `t-shirt` und `yo-yo`. Mit `-` als Trenner zerfiel eine
  Phrase dann in zu viele Teile – bei englischen Wiederherstellungsphrasen zeigte
  die CLI 21 nummerierte „Wörter“ und fragte zur Kontrolle das falsche Wort ab.
  Wörter, die das Trennzeichen enthalten, werden jetzt nicht mehr gewählt; die
  Entropie rechnet mit der tatsächlich genutzten Liste (7772 statt 7776 Wörter,
  0,001 Bit je Wort weniger). Mit anderem Trenner bleiben sie erlaubt.
* **bash-Vervollständigung unter macOS** (`/bin/bash` 3.2) war komplett unbrauchbar:
  `declare -gA` und `@(…)`-Muster gibt es dort nicht bzw. erst nach `shopt -s
  extglob`. Das Skript kommt jetzt ohne beides aus und verstellt keine Optionen der
  Shell mehr. Nebenbei: Dateinamen mit Leerzeichen werden nicht mehr in zwei
  Vorschläge zerlegt.
* **Windows:** Speicheradressen in Standardwerten stehen dort in Großbuchstaben
  (`0x…B08360`) – die Normalisierung für API-Schnappschuss und `API.md` kannte nur
  Kleinbuchstaben. `.gitattributes` erzwingt LF beim Auschecken (sonst änderte
  `core.autocrlf` die Prüfsumme von `pwgen.py`). Die übrigen Windows-Funde lagen in
  den Tests: Pfadtrenner im Vergleichs-Helfer, Textdateien mit Locale-Kodierung bzw.
  CRLF, `was?.txt` ist unter Windows nicht anlegbar, keine Unix-Rechte, der
  WSL-Platzhalter `bash.exe` und Textual-Zeitprobleme: `pilot.click` klickt auf die
  Position eines Widgets – vor dessen Layout ist das (0, 0), der Klick ging dann still
  ins Leere. Alle TUI-Tests klicken jetzt erst nach dem Layout und prüfen den Treffer;
  feste Pausen sind durch Warten auf den Bildschirmwechsel ersetzt.
* **TUI endete nicht, wenn sie bei offenem PIN-Fenster beendet wurde** (FIDO2): Der
  Arbeitsthread wartete ohne Zeitlimit auf die PIN, und Python wartet beim Beenden auf
  solche Threads – der Prozess hing für immer. Aufgefallen in der CI: Nach einem
  gescheiterten TUI-Test hing ein Windows-Job sechs Stunden, bis GitHub ihn abbrach.
  Das Warten endet jetzt, sobald Textual den Worker abbricht. Ebenso lief eine Aufgabe
  nach dem Beenden unsichtbar bis zu ihrem Ende weiter (und hielt so lange das
  Prozessende auf); sie wird jetzt abgebrochen wie mit „Abbrechen“. Die CI-Jobs haben
  zusätzlich ein Zeitlimit von 20 Minuten.

### Behoben (Code-Durchsicht)

* **`tres0r pack ..`** (oder `ordner/..`) legte alles unter dem Namen `..` ab – der
  Container ließ sich danach **nicht mehr entpacken** (`UnsafeArchive`). Quellen
  `.`, `..` und `…/..` bekommen jetzt den Namen des tatsächlichen Ordners.
* **Container mit Ziffern-Endung** wie `Steuer.2024` galten als Teil 2024 eines
  aufgeteilten Satzes: `pack` schrieb die Datei und meldete dann „Teil 1 fehlt“, kein
  Befehl konnte sie öffnen. Ein späterer Teil beginnt nie mit der Container-Kennung –
  daran werden eigenständige Container jetzt erkannt.
* **TUI/GUI „Auswahl entpacken“** übergab Namen als fnmatch-Muster: Bei
  `Urlaub [2019].jpg` wurde stillschweigend `Urlaub 2.jpg` entpackt, `*` im Namen
  nahm fremde Einträge mit. `*`, `?` und `[` werden jetzt wörtlich genommen.
* **Passwortdateien mit Byte-Order-Mark** (Windows-Editor, PowerShell `Out-File
  -Encoding utf8`): Das BOM wurde Teil des Passworts – den Container öffnete danach
  nur genau diese Datei, nie das eingetippte Passwort. Es wird jetzt entfernt; beim
  Entsperren wird die alte Form mitprobiert, damit so angelegte Container und
  Schlüsseldateien lesbar bleiben.
* **`pack --verify`** mit `--keyfile` bzw. `--fido2` meldete „Fehler“ (Exit-Code 2),
  obwohl der Container korrekt war – die Prüfung bekam den zweiten Faktor nicht. Mit
  `--no-password --shares` wurde sie übersprungen; jetzt prüft sie mit den Anteilen.
* **`append`** brach ab („too many values to unpack“), sobald im angehängten Ordner
  eine FIFO/Socket/Gerätedatei lag. Die Typangabe `AppendResult.skipped` lautet jetzt
  wie der gelieferte Wert `list[str]` (API-Schnappschuss bewusst aktualisiert).
* `genpass -c 0` endete mit einem Traceback; jetzt eine normale Meldung.
* TUI: Der Titel der Schlüsselansicht zeigte bei Namen mit `[` einen Backslash
  (Titel sind in Textual reiner Text, kein Markup).
* Manpage: Die Beschreibung versprach `-q` und `-v` für alle Befehle – die gibt es
  nicht. Ein Test prüft jetzt jede dort genannte Option gegen den Parser.
* Paketbau: setuptools warnte, den Wortlisten-Ordner (ohne `__init__.py`) künftig zu
  ignorieren – dann fehlten die Wortlisten im installierten Paket. Er ist jetzt
  ausdrücklich als Paket genannt; Wheel und Quellpaket enthalten sie wie bisher.

### Neu

* **`check_credentials(container, credentials)`** (öffentliche API, additiv): prüft
  Zugangsdaten, ohne Inhalt zu lesen – nur Header und MAC, für alle Container.

### Grafische Oberfläche (durchgesehen, Bildschirmfotos ohne Bildschirm)

* **Behoben:** Der Passphrase-Vorschlag war trotz Gegenmaßnahme **rechts
  abgeschnitten** (gemessen: 48 px, das Ende der Phrase fehlte) und der Hinweis
  darüber zu niedrig. Das Feld selbst war breit genug, ragte aber über den Dialogrand;
  der Test maß nur die Feldbreite. Jetzt wächst der Dialog auf seine Wunschgröße, und
  der Test prüft, dass das Feld ganz im Dialog liegt.
* **Behoben:** „Schlüssel …“ scheiterte bei Rohdaten-Containern (`tres0r encrypt`,
  geschützte Identitätsdateien) – entsperrt wurde über das Inhaltsverzeichnis. Jetzt
  über `check_credentials` (TUI ebenso); bei v1-Containern entfällt dabei auch das
  komplette Durchlesen.
* **Behoben:** „+ Passwort“ legte pauschal Stufe „normal“ an – auch in Containern mit
  Stufe „stark“; der schwächste Slot bestimmt aber den Schutz. Jetzt gilt die Stufe
  des vorhandenen Passworts (TUI ebenso).
* **Behoben:** Die Wiederherstellungsphrase brach nach einem `-` um (Projektregel);
  sie steht jetzt mit Leerzeichen zwischen den Wörtern da – so abgetippt gilt sie
  ebenso.
* Fehler wie fehlende Schreibrechte erscheinen als „Keine Berechtigung: /pfad“ statt
  „Unerwarteter Fehler: PermissionError(13, …)“ (TUI ebenso).
* Packdialog: leere Zieldatei, Ordner als Ziel oder fehlender Zielordner werden
  gemeldet, bevor die Schlüsselableitung startet. Nach eigenem Passwort verschwindet
  ein vorheriger Vorschlag (er stand sonst als „bitte notieren“ weiter da).
* Anhängen geht auch mit einzelnen Dateien (der Hinweis „Dateien in das Fenster
  ziehen“ packte in Wahrheit einen neuen Container); „Vergleichen“ schlägt wie die
  TUI den gleichnamigen Ordner vor.
* Rohdaten-Container: Details nennen den Inhalt, „Öffnen“/„Anhängen“/„Vergleichen“
  sind gesperrt, Doppelklick und Ziehen führen nicht mehr in eine Fehlermeldung.
* Geheimnisse speichern bestätigt, wohin; der Fortschrittsbalken zeigt bei Phasen ohne
  bekannte Größe wieder „beschäftigt“; Inhaltsfenster mit vollständigen Datums- und
  Größenspalten, Tooltip für lange Namen, Segment-Spalte nur bei Segmenten;
  Schlüssel- und Vergleichstabelle ohne doppelte Nummerierung und ohne interne
  Typbezeichner.

## 1.0.0rc7 – bereit für GitHub

Keine Änderung am Programmverhalten.

* **CI** (`.github/workflows/ci.yml`): Linux mit Python 3.10–3.14 und allen Extras,
  jeweils mit 1 und 4 simulierten Kernen; statische Prüfung; Minimalinstallation;
  Paket-Build mit `twine check --strict` und Tests aus dem Quellpaket; Windows und
  macOS zur Erprobung (färben die CI nicht rot). Geprüft mit actionlint/shellcheck.
* **Fuzzing** wöchentlich und auf Knopfdruck (`fuzz.yml`), Funde als Artefakt.
* **Veröffentlichen** per Versions-Tag (`release.yml`): Paket, GitHub-Release, PyPI
  über Trusted Publishing. Dependabot für die Actions.
* `CONTRIBUTING.md`, `SECURITY.md`, `CLAUDE.md` (Projektwissen fürs Weiterarbeiten),
  erweiterte `.gitignore`, Paket-Metadaten (Autor, Links, Klassifikatoren).
* README-Einleitung ehrlich aktualisiert (Status, getestete Plattformen, kein Audit).
* Test, der `tres0r/pwgen.py` als unverändertes Original festschreibt.
* Python 3.11 erstmals getestet (alle Extras): grün.

## 1.0.0rc6 – Grafische Oberfläche

* **`tres0r gui [ORDNER]`** (Extra `tres0r[gui]`, PySide6 ≥ 6.8): Hauptfenster mit
  Dateibaum und Details, Werkzeugleiste mit Tastenkürzeln, Drag & Drop, Packdialog
  (Stufe, zstd, FIDO2, Stärkeanzeige, Passphrase-Vorschlag), Entsperren mit
  Passwort/Keyfile/FIDO2 samt PIN-Abfrage aus dem Arbeitsthread, Inhaltsfenster mit
  Suche und Mehrfachauswahl, Schlüsselverwaltung, Anhängen, Vergleichen, Fortschritt
  mit Abbruch. Arbeit in Threads, Rückmeldung über Qt-Signale.
* 10 automatische Tests ohne Bildschirm (Qt „offscreen“): Packen, Vorschlag,
  Öffnen/Suchen/Entpacken, falsches Passwort, Abbruch, Schlüssel, Anhängen/Vergleich,
  FIDO2 mit PIN, Namen mit HTML (`<b>…`) bleiben reiner Text, Drag & Drop.
* Beim Anschauen gefunden und behoben: der Passphrase-Vorschlag brach nach einem
  Bindestrich um (mehrdeutig) und war danach rechts abgeschnitten – jetzt einzeilig
  und so breit wie die Phrase (per Test gemessen); „Speichern“ der Geheimnisse legt
  den Ordner an und meldet Fehler; Qt-Texte auf Deutsch; Typspalte ausgeblendet.

## 1.0.0rc5 – schnelleres Entpacken, gründlich getestet

* **Hintergrund-Dekodierer** für komprimierte Container: Entschlüsseln und zstd
  laufen in einem eigenen Thread, tar und Hashen im Hauptthread. Grundlage ist eine
  Messung: zstd gibt den GIL frei (beide Backends). Höchstens 8 MiB vorab, Fehler
  kommen an ihrer Stelle im Datenstrom an, Threads werden bei jedem Ende angehalten.
  Nur mit mehreren Kernen (auf einem Kern gemessen ~8 % Aufwand) und an `--threads`
  gekoppelt, damit `bench --throughput` den Effekt zeigt.
* **Fuzzer-Fund behoben:** Einträge mit `..` im Namen (z. B. `@/..`, nur aus
  präparierten Containern) ließen das Entpacken mit einem rohen `FileExistsError`
  abbrechen – kein Ausbruch aus dem Ziel, aber ein ungeordneter Absturz. Jetzt lehnt
  der Namensschutz sie vorab ab (`UnsafeArchive`); `salvage` überspringt und meldet sie.
* **Testphase:** Suite unter 3.10–3.14 und minimal, jeweils mit 1 und 4 simulierten
  Kernen (`TRES0R_TEST_CPUS=4`); Prüfung auf hängende Threads nach jedem Test;
  Abdeckung gemessen (89 %) und 36 gezielte Tests für die Lücken ergänzt
  (fehlerhafte Segmenttabellen, Anhängen in vorhandene Ordner, Index/Archiv-Abgleich,
  Ablehnungen); Fuzzing mit Mehrkern-Pfaden, Property-Tests mit 5000 Beispielen.

## 1.0.0rc4 – TUI komplett, FIDO2 mit PIN

* **FIDO2-Tokens mit PIN**: Der Software-Token der Tests spricht jetzt auch das
  PIN-Protokoll (PIN-Token, Nachweis beim Registrieren, Fehlversuchszähler). Belegt:
  PIN nur beim Registrieren, Entsperren nur mit Berührung; verständliche Meldungen
  für falsche, fehlende und gesperrte PIN. In der TUI fragt ein Fenster aus dem
  Arbeitsthread heraus nach der PIN; Abbrechen bricht sauber ab.
* **TUI**: Schlüsselverwaltung (`k`: +Passwort mit Keyfile/FIDO2, +Phrase,
  +Empfänger, +Anteile, Passwort ändern, Slot entfernen), Anhängen (`a`),
  Vergleichen (`d`, vorgeschlagen wird der gleichnamige Ordner), Suche im
  Inhaltsbaum (`/`, Textteil oder Muster), FIDO2 beim Packen.
* Beim Testen gefunden und behoben: nach „Passwort ändern“ scheiterten weitere
  Aktionen (Zugangsdaten nicht umgestellt); das versteckte Suchfeld fing Tasten ab;
  Anteile wurden in 80 Spalten abgeschnitten – jetzt in Vierergruppen umbrechend.

## 1.0.0rc3 – Textoberfläche

* **`tres0r tui [ORDNER]`** (Extra `tres0r[tui]`, Textual ≥ 8): Dateibaum mit
  Container-Details, Packen mit Stärkeanzeige und Passphrase-Vorschlag, Öffnen mit
  Passwort/Keyfile/FIDO2, Inhaltsbaum mit Entpacken einzelner Einträge oder aller,
  Prüfen; Fortschritt mit Durchsatz/Restzeit und Abbruch über den Kern.
* Automatisiert getestet (Textual-Pilot, ohne Bildschirm): Packen, Vorschlag,
  Öffnen/Entpacken, falsches Passwort, Abbruch, Kürzel nur auf der Hauptansicht,
  Dateinamen mit Markup (`[red]…`) werden wörtlich gezeigt.
* Beim Bau gefunden und behoben: `str()` eines `passgen.Secret` ist absichtlich
  geschwärzt – der Vorschlag nutzt `.value`; die vorgeschlagene Phrase steht in
  eigener, umbrechender Zeile (war am Rand abgeschnitten); Formular passt in 80×24.

## 1.0.0rc2 – Lizenz

* tres0r steht unter der **MIT-Lizenz** (`LICENSE`, SPDX `MIT` in den Paketmetadaten
  nach PEP 639). Die Wortlisten behalten ihre Lizenzen.
* API-Schnappschuss hält `__version__` nur als Namen fest, nicht als Wert – eine
  neue Versionsnummer ist keine API-Änderung.

## 1.0.0rc1 – Kern eingefroren

Keine Formatänderung, kein geändertes Verhalten.

* **FORMAT.md ist Spezifikation 1.0** mit Regeln zur Weiterentwicklung (Abschnitt 13):
  neue Fähigkeiten nur über neue Slot-Typen, Flag-Bits und Kennungen, die ältere
  Leser sicher überspringen bzw. ablehnen.
* **Stabile Python-API** festgelegt: `tres0r.__all__` plus `keys`, `shamir`,
  `progress`, `errors`, `passgen`, `hwtoken`, `mount`; alle anderen Module intern.
  `API.md` wird aus dem Code erzeugt, `tests/api_surface.json` friert 149
  Signaturen ein; jeder Parameter jeder öffentlichen Funktion ist dokumentiert
  (per Test erzwungen, gemeinsame Parameter einmal in API.md).
* Alle Fehlerklassen in `tres0r.errors` (`SignatureError`, `KeyFormatError` zogen
  um; die alten Namen in `sign`/`keys` bleiben gültig).
* **Manpage und Shell-Vervollständigung** aus dem Parser: `tres0r manpage`,
  `tres0r completion bash|zsh`, Dateien in `man/` und `completions/` (reines ASCII,
  groff ohne Warnung; bash und zsh funktional getestet).
* Quellpaket vollständig (`MANIFEST.in`): Doku, Vektoren und Tests laufen aus dem
  entpackten sdist.

## 0.11.1 – Kalibrierung nach echten Messwerten

* **`-l auto` trifft die Zielzeit:** Messungen auf zwei Rechnern zeigten 1,34 s bzw.
  1,20 s statt 2 s. Ursache: Die Dauer ist A + B·t mit festem Anteil A (Speicher
  bereitstellen); nur mit t = 1 zu rechnen zählt A bei jeder Iteration mit. Jetzt
  werden t = 1 und t = 2 gemessen (nach einem Aufwärmlauf) und daraus A und B
  getrennt; bei unplausibler zweiter Messung wird vorsichtig gerechnet. Tests mit
  den gemessenen Modellen: Ziel auf ±½ Iteration.
* README: Kalibrieren auf dem langsamsten Rechner, der öffnen soll; `bench` und tmpfs;
  gemessene Durchsatzwerte. Thread-Voreinstellung bestätigt (auf beiden Rechnern
  schneller, nirgends langsamer).

## 0.11.0 – FIDO2-Token

Neuer Keyslot-Typ 7 (FORMAT.md 4.1); bestehende Container unverändert (Vektoren).

* **Passwort + FIDO2-Token** (`--fido2`, `keys add-password --new-fido2`, `tres0r fido2`):
  hmac-secret über python-fido2 (Extra `tres0r[fido2]`), RP-ID `tres0r.local`,
  Berührung statt PIN (PIN nur, wenn der Token sie verlangt). Mehrere Tokens werden
  durchprobiert, fremde ohne Berührung übersprungen; `passwd` behält den Faktor ohne
  zweite Berührung.
* Tests gegen einen Software-Token (CTAP 2.1, hmac-secret, ECDH/Protokoll 1 und 2)
  über die echte Bibliothek; **nicht mit echter Hardware geprüft**.
* Beim Testen gefunden: Ein präparierter, zu kurzer Slot mit variabler Länge hätte
  einen IndexError statt FormatError ausgelöst – behoben, Mindestlänge wird zuerst
  geprüft; Property-Tests und Header-Fuzzer kennen Typ 7.
* Referenz-Leser liest Typ 7, neuer reproduzierbarer Testvektor.

## 0.10.0 – Anhängen

Formaterweiterung: Header-Flag Bit 2 und Segmenttabelle (FORMAT.md 9b). Container
ohne angehängte Segmente sind unverändert (Testvektoren); 0.9.0 lehnt Container mit
Segmenten sauber ab.

* **`tres0r append`**: Dateien als neues Segment an Ort und Stelle anhängen – eigene
  Nonce, eigener Index, eigenes Padding, optional eigene Signatur und Kompression.
  Neuere Fassungen gleicher Namen gelten in list/unpack/mount/diff.
* **`tres0r repair`** und Journal: Abbruch/Fehler kürzt sofort zurück; nach einem
  Absturz wird abgeschlossen oder zurückgesetzt, ohne Journal auf die letzte
  gültige Tabelle gekürzt. Vorherige Tabellen werden entwertet (gegen Abschneiden).
* `verify` prüft jedes Segment (mit `--signer` muss jedes signiert sein), `salvage`
  rettet segmentweise – bei zerstörter Tabelle findet es das Ende von Segment 0
  über dessen Abschluss-Chunk und damit auch dessen Inhaltsverzeichnis.
* Schlüsseländerungen funktionieren weiter (Tabellen-Offsets relativ zum Header-Ende).
* Referenz-Leser liest Segmente, neuer Testvektor (signiert, Segment 1 komprimiert).
* Fuzzing: eigener Segmentmodus mit gültig verschlüsselten, aber verbogenen Tabellen.

## 0.9.0 – Aufteilen und Einhängen

Keine Formatänderung.

* **`--split GRÖSSE`** (pack, encrypt, upgrade): Container in Teile `NAME.001 …`;
  alle Befehle lesen Teilesätze transparent (auch wahlfrei über Teilgrenzen),
  Schlüsseländerungen behalten die Aufteilung, Wechsel zwischen aufgeteilt und
  einzeln räumt alte Teile auf. `cat NAME.* | tres0r unpack -` funktioniert.
* **`tres0r mount` / `umount`**: schreibgeschützt per FUSE (Extra `tres0r[mount]`),
  auch aufgeteilte, komprimierte, signierte und v1-Container; präparierte Namen
  werden ausgeblendet; beschädigte Chunks ergeben EIO, der Rest bleibt lesbar.
  `--verify`/`--signer` prüft vorab vollständig. API: `tres0r.mount.ContainerFS`.
* Fuzzing fand in der neuen Mount-Logik einen nicht übersetzten tarfile-Fehler
  (leeres tar in v1) – behoben, Regressionstest.
* `tres0r … | head` endet still statt mit „Broken pipe“.

## 0.8.0 – Zweiter Faktor und Schwellwert

Neue Keyslot-Typen 5 und 6 (Typ 7 für FIDO2 reserviert); bestehende Container sind
unverändert (per Testvektoren belegt), 0.7.0 kann die neuen Slots nicht öffnen.

* **Passwort + Keyfile** (`--keyfile`, `tres0r keyfile`): beides nötig; falsches Keyfile
  fällt vor Argon2 auf. `passwd` behält den zweiten Faktor, `keys add-password --new-keyfile`.
* **Schwellwert-Slots** (`--shares K/N`, `keys add-shares`, `--share`/`--shares-file`):
  Shamirs Secret Sharing über GF(2⁸), 2 ≤ k ≤ n ≤ 32, Anteile mit Prüfsumme;
  `--shares-dir` legt sie als Dateien ab. Öffnen ohne Passwortabfrage.
* `encrypt_stream` gibt jetzt ein `EncryptResult` zurück (Bytes, Anteile);
  `CreateResult.shares`, neue API `add_threshold`.
* FORMAT.md 4.1/4.3/5.3, zwei neue reproduzierbare Testvektoren; der Referenz-Leser
  rechnet GF(2⁸) bewusst anders (Schieben statt Logarithmentabellen).

## 0.7.0 – Leistung und Metadaten

Keine Formatänderung (Zeit 0 und xattrs sind tar-Ebene, in FORMAT.md präzisiert).

* **`-l auto`** (+ `--kdf-time`): Argon2 auf eine Zielzeit kalibrieren – Speicher
  zuerst (höchstens 1 GiB und ¼ des freien RAMs), dann Iterationen. `bench` zeigt
  den Vorschlag.
* **`--threads`**: SHA-256 in einem Hintergrund-Thread (pack, verify, upgrade),
  zstd-Worker (pack, encrypt, upgrade), paralleles Hashen in `diff`. Grundlage ist
  eine Messung: hashlib gibt den GIL frei, ChaCha20-Poly1305 kaum.
* **`bench --throughput`**: pack/verify mit und ohne Threads auf dem eigenen Rechner.
* **`--no-times`**: keine Änderungszeiten (0 = unbekannt, beim Entpacken jetzt).
  `diff --quick` hasht dann, `--times` ignoriert fehlende Zeiten.
* **`--xattrs` / `--acls`**: user.*-Attribute und POSIX-ACLs sichern und
  wiederherstellen (Linux); `security.*`/`trusted.*` werden nie gesetzt.
* Lesepfad: weniger Kopien im `DecryptingReader`, `peek()` statt Zusammenkleben
  (Effekt gemessen: klein, ca. 2–3 %). Beim Packen kopiert tarfile nun in 1-MiB-Stücken.

## 0.6.0 – Vergleichen, Pipes, Fortschritt

Keine Formatänderung.

* **`tres0r diff CONTAINER PFAD...`:** vergleicht einen Container mit Ordnern –
  gleiche Pfade und Ausschlussmuster wie beim Packen. Meldet neu, entfernt,
  geändert, Typ- und Linkänderungen, mit `--times` auch reine Zeitunterschiede;
  gleich große Dateien per SHA-256, `--quick` nur Größe + Zeit. Funktioniert auch
  mit v1-Containern (Hashes beim Durchlesen). Neuer Exit-Code 4 = Unterschiede.
* **`tres0r unpack -`:** Entpacken aus einer Pipe mit Namensschutz, data-Filter und
  Signaturprüfung (API: `extract_stream`).
* **Fortschritt und Abbruch:** `progress=` nimmt zusätzlich einen `Monitor` mit
  `ProgressEvent`s (Phase, Datei, Durchsatz, Restzeit; gedrosselt) und einem
  threadsicheren `CancelToken` – für TUI/GUI. Neu mit Fortschritt: Durchsuchen,
  Schlüsselableitung, `encrypt`/`decrypt`, `salvage` und das Umschreiben bei
  Schlüsseländerungen. Alte `(erledigt, gesamt)`-Callbacks funktionieren weiter.
* Die CLI zeigt Durchsatz, Restzeit und die aktuelle Datei.

## 0.5.0 – Schlüssel: Signaturen und geschützte Identitäten

Format v2 bekommt Flag-Bit 1 (signiert). Unsignierte Container sind byte-identisch
zu 0.4.0 (per Testvektoren belegt); 0.4.0 lehnt signierte Container als
"unbekanntes Flag" ab.

* **Signierte Container (Ed25519):** `keygen --sign`, `pack/encrypt --sign`,
  `verify/unpack/decrypt --signer` bzw. `--signers-file`. Der Anhang liegt in der
  Verschlüsselung und deckt den gesamten Klartext ab; Keyslots bleiben unsigniert,
  damit Schlüsselverwaltung die Signatur nicht bricht. Beim Entpacken landet nichts
  im Ziel, bevor die Signatur stimmt; `unpack --only` liest mit `--signer` den
  ganzen Container.
* **Geschützte Identitätsdateien:** `keygen` fragt standardmäßig eine Passphrase ab
  (Stufe „stark“), `--unprotected` für ungeschützte Dateien, `tres0r protect` für
  bestehende. Eine geschützte Datei ist ein tres0r-Rohdaten-Container.
  `--key-passphrase-file` für Skripte. Identitätsdateien können X25519- und
  Signaturschlüssel enthalten.
* `decrypt_stream` gibt jetzt ein `DecryptResult` zurück (Bytes, signiert, Unterzeichner).
* FORMAT.md Abschnitt 9a, zwei signierte Testvektoren, Referenz-Leser prüft
  Signaturen, Fuzz-Harness signiert Eingaben selbst gültig.

Behoben (Fuzzing, Runde 2):

* Präparierte PAX-Zeitstempel (`1e30`, `inf`, `nan`) ließen `unpack`, `salvage`,
  `list` und `upgrade` mit `OverflowError`/`ValueError` abstürzen. Nicht
  darstellbare Zeitstempel werden jetzt durch 0 ersetzt.
* `upgrade` reichte fremde PAX-Erweiterungen unverändert weiter; ein Schlüsselwort
  aus ungültigem UTF-8 ließ es abstürzen. Übernommen werden jetzt nur noch die
  Standardfelder, Kodierungsfehler gelten als Formatfehler.

Kleinere Verbesserungen: Tippfehler in `--signer` fallen vor der Schlüsselableitung
auf; `keygen`/`protect` fragen nach der „Schutz-Passphrase“; die Statusmeldung vor
der Passwortabfrage heißt jetzt „Entsperre …“.

## 0.4.0 – Robustheit

Keine Formatänderung.

* **`FORMAT.md`:** vollständige, codeunabhängige Spezifikation (v2 und v1) mit
  **Testvektoren** (`tests/vectors/`) und einem **unabhängigen Referenz-Leser**
  (`tests/reference_decoder.py`), der nur nach dem Dokument geschrieben ist.
* **Property-Tests (Hypothesis)** für alle Parser und Roundtrips, **Fuzzing (atheris)**
  mit drei Harnesses; beides auch in der CI.
* **`tres0r salvage`:** intakte Dateien aus beschädigten Containern retten
  (über das Inhaltsverzeichnis oder der Reihe nach, SHA-256-geprüft).
* **`tres0r upgrade`:** Format v1 → v2 als Stream, Original erst nach vollständiger Prüfung ersetzt.
* Alle Zufallswerte kommen aus einem Modul (`tres0r/rng.py`).

Durch Fuzzing und Property-Tests gefundene und behobene Fehler:

* `pack` brach bei Linux-Dateinamen ohne gültiges UTF-8 ab (`UnicodeEncodeError`).
  Solche Namen werden jetzt unverändert gesichert, beim Packen gemeldet und unter
  Windows mit `--rename` als Latin-1 gedeutet.
* Präparierte Inhaltsverzeichnisse führten zu `TypeError` (falsche Feldtypen) bzw.
  `RecursionError` (tief verschachteltes JSON) statt eines Formatfehlers.
* Beschädigte zstd-Daten kamen als `ZstdError`/`EOFError` statt als Formatfehler an;
  mit dem Paket `zstandard` wurde ein abgeschnittener letzter Frame sogar
  stillschweigend akzeptiert. Neuer, für beide Backends gleicher Frame-Leser; er
  begrenzt zudem die Ausgabe pro Schritt (Dekompressionsbomben).
* Präparierte Container mit zulässigen, aber für den Rechner zu hohen
  Argon2-Parametern (bis 4 GiB) konnten den OOM-Killer auslösen. Jetzt wird vorher
  der verfügbare Arbeitsspeicher geprüft (Linux, Windows, macOS).
* Die kanonische Form der Wiederherstellungsphrase ist jetzt exakt spezifiziert
  (Ergebnis für alle bisherigen Phrasen unverändert).

## 0.3.0 – Formatversion 2

Neue Container werden im Format v2 geschrieben. Container von 0.1/0.2 (v1) werden
weiter gelesen, entpackt und können ihr Passwort ändern.

* **Mehrere Keyslots (bis 16):** Passwörter (Argon2id, max. 4), Wiederherstellungsphrase
  (20 Wörter aus den pwgen-Listen, HKDF), öffentliche X25519-Schlüssel.
  Neue Befehle: `keygen`, `pubkey`, `keys list|add-password|add-recovery|add-recipient|remove`.
  `pack`/`encrypt`: `-r`, `-R`, `--recovery`, `--no-password`. Entsperren mit `-i`.
* **Header-MAC mit Key-Commitment** (HMAC-SHA256, Schlüssel aus dem DEK).
* **Inhaltsverzeichnis** am Ende (Größe, mtime, SHA-256, Einstiegspunkt): `list` ist
  sofort fertig, `unpack --only` springt direkt zu den Einträgen (Hardlink-Ziele werden
  mitgenommen), `verify` gleicht jede Datei per SHA-256 ab.
* **zstd-Kompression** (`-z`), Frames spätestens alle 1 MiB für wahlfreien Zugriff.
  Standardbibliothek ab Python 3.14, sonst Extra `tres0r[zstd]`.
* **Datenströme:** `encrypt`/`decrypt` für Pipes und Einzeldateien; `decrypt` gibt bei
  Datei-Containern den tar-Stream aus.
* `passwd` ersetzt genau den Passwort-Slot, mit dem entsperrt wurde. Die Optionen
  heißen jetzt `--password-file` (aktuelles) und `--new-password-file` (neues).
* Schlüsseltexte werden nur in kanonischer Schreibweise akzeptiert.
* Fix: Der Namensschutz zählte Ordner doppelt (Python ruft den tar-Filter für Ordner
  zweimal auf).

## 0.2.0

Keine Formatänderung – Container von 0.1.0 lassen sich weiter öffnen und umgekehrt.

* **Portabilitäts-Check:** `pack` warnt vor Namen, die unter Windows ungültig sind
  oder unter Windows/macOS kollidieren (Groß-/Kleinschreibung, NFC/NFD);
  `--strict-names` bricht ab. `unpack` erkennt Kollisionen am Dateisystem und bricht
  ab oder benennt mit `--rename` um.
* **`tres0r verify`:** prüft den ganzen Container ohne zu schreiben; `pack --verify`
  prüft direkt nach dem Schreiben.
* **Padmé-Padding** gegen Rückschlüsse aus der Containergröße (Standard, `--no-pad`).
* **Ausschlüsse:** `-x/--exclude`, `--exclude-from`, `--exclude-junk`, `.tres0rignore`.
* **Speicherplatzprüfung** vor `pack`, `unpack`, `passwd` (`--no-space-check`).
* **`--json`** für alle Befehle; eindeutige Exit-Codes (2 = falsches Passwort,
  3 = Container beschädigt/unsicher).
* **Generierte Geheimnisse** werden nach dem Notieren ausgeblendet und müssen zur
  Kontrolle abgetippt werden.
* Übersicht vor dem Packen (Dateien, Größe, Ausschlüsse, geschätzte Containergröße).
* API: `scan()`/`Plan`, `estimate_size()`, `verify()`, `ExtractResult`,
  `check_free_space()`, `ExcludeRules`.

## 0.1.0

* Erste Version: Argon2id-Stufen, ChaCha20-Poly1305-STREAM, tar-Container,
  Keyslot mit Passwortwechsel ohne Neuverschlüsselung, pwgen-Integration, CLI.
