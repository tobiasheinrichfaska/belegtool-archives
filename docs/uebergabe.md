# Übergabe: belegtool-archives (Stand 2026-12-02, Version 0.2.0)

Zweck: Ein neuer Chat soll ohne Rückfragen weiterarbeiten können. Reihenfolge: Stand → Entscheidungen → offene Punkte → Methode → Historie.
Projektregeln stehen in [`CLAUDE.md`](../CLAUDE.md), der Vertrag für Hosts in [`README.md`](../README.md), Änderungen in [`CHANGELOG.md`](../CHANGELOG.md).

## 1. Stand in einem Absatz

Die Bibliothek (Python ≥ 3.10, AGPL) zerlegt ZIP/TAR/EML/MSG in einen verschachtelten Baum, mit festen Obergrenzen gegen Archivbomben und
feindliche Mails. Der Host **DigitalerUnterlagenOrdner** liefert den Konverter (`convert_member`) und zeigt die Namen im Dokumentbaum. `main`
steht auf Version **0.2.0**, 898 Tests grün, `mypy` sauber, CI grün (ubuntu 3.10–3.13, windows 3.13, no-extras). Der Release-Commit ist `b72042d` (CI dort
vollständig grün). **Der Tag `v0.2.0` ist noch NICHT auf GitHub:** die Cloud-Sitzung durfte ihn lokal anlegen, der Push wurde
mit HTTP 403 abgelehnt (Sitzungsrichtlinie: nur Branches). Vom Rechner des Eigentümers aus:
`git fetch origin && git tag -a v0.2.0 b72042d -m "belegtool-archives 0.2.0" && git push origin v0.2.0`.
**Der Host pinnt noch `@v0.1.0`** und sieht von allem nichts, bis der Pin geändert wird (Abschnitt 3, Punkt 1).

## 2. Entscheidungen (nicht ohne Grund kippen)

| Thema | Entscheidung | Grund |
|---|---|---|
| Aktive Linie | `main` (diese Linie). PR #2 (`fix/mail-and-resource-hardening`, 56 Commits) ist **geschlossen**, Branch bleibt als Steinbruch erhalten. PR #1 (ZIP-Kompressionsrate) ist inhaltlich übernommen, offen lassen oder schließen. | Gegenprobe: 18 Angriffe, `main` hält 17, PR #2 nur 9. Host-Suite lief gegen beide ohne Unterschied. |
| API | `extract_*_to_structure(data, convert_member=None, *, …)`; `convert_member` positionell **und** per Schlüsselwort, alles danach privat und nur per Schlüsselwort. | Host ruft per Schlüsselwort; ein positionell übergebener Converter wurde früher still ignoriert. |
| Namen | Ein Blattname ist immer ein einzelner, bereinigter Name (≤ 150 Zeichen, keine Trennzeichen/Steuer-/Bidi-Zeichen, reservierte Windows-Namen mit `_`). **Mail-Bodynamen unverändert wie 0.1.0** (`:` und `/` → `-`), Anhangsnamen `:`/`/`/`\` → `_`, Duplikate ` (2)` (ohne Beachtung der Schreibweise). | Der Host zeigt die Namen nur als Knotenbeschriftung; Host-Tests prüfen sie nicht. Sicherheit vor Kosmetik, Body-Namen aber stabil halten. |
| Codepage | ANSI-`.msg`-Strings Windows-1252 statt ISO-8859-15 (bewusste Abweichung von extract-msg). | Outlook schreibt cp1252; ISO-8859-15 macht Anführungszeichen/€ zu Steuerzeichen. |
| Budget | Ein gemeinsames Budget für den ganzen Import (Bytes, Mitglieder, Arbeit ×4, Parse-Kosten, Zeilen); Container werden belastet und nur nach erfolgreichem Öffnen erstattet; Konverter-Ausgabe zählt. Tabelle + Invarianten: Docstring von `budget.py`. | Siblings/Rekursion dürfen das Budget nicht wiederverwenden (Audit 5/6). |
| Mail-Parser | Header werden dort geprüft, wo der Standardparser sie liest (`_GuardedHeaderRegistry`), mit kalibriertem Kostenmodell statt Größen-/Semikolon-Heuristiken; Parser wird in 64-KiB-Stücken gefüttert (Zeilen × offene Multipart-Ebenen begrenzt). | Regex-Heuristiken ließen sich umgehen (Digest-Angriff 24 s); Messung statt Raten. |
| Einlass | Obergrenze für die Eingabegröße 2× Dekodier-Limit, vor jedem Parsen; FIFO/Verzeichnisse abgelehnt. | Ganzer Container wurde vorher ungeprüft gelesen. |
| Version/Tag | 0.2.0 (auf Anweisung gesetzt); der Tag muss vom Eigentümer gepusht werden (siehe Abschnitt 1). Host-Pin ist ein getrennter Schritt im Host-Repo. | Sitzung darf keine Tags pushen. |

## 3. Offene Punkte, geordnet

1. **Host-Pin anheben (Host-Repo, nicht hier):** in `DigitalerUnterlagenOrdner/requirements.txt` `belegtool-archives @ git+https://github.com/tobiasheinrichfaska/belegtool-archives.git@v0.1.0` → `@v0.2.0`; danach `pip install -r requirements.txt`, die Host-Suite laufen lassen (Erwartung: dieselben 24 Linux-Fehler wie mit 0.1.0, siehe `tools/audit/host_suite.md`), `THIRD_PARTY_NOTICES.md` (Versionszeile 0.1.0) und das Host-`CLAUDE.md` nachziehen (Zeile ~1342 nennt den entfernten `_ensure_folder`; die Bibliothek heißt jetzt `names.ensure_folder`). Auf Windows zusätzlich die echten Office-/COM-Tests laufen lassen — die konnte ich nicht sehen.
2. **Host-Test für Namen:** Der Host prüft keine Namen aus der Bibliothek. Einen kleinen Charakterisierungstest im Host ergänzen (Mail-Body `…09-15-00…`, Duplikat ` (2)`, `__MACOSX` übersprungen), damit künftige Änderungen auffallen.
3. **PR #1 schließen** (Inhalt ist übernommen) und optional den Branch `fix/mail-and-resource-hardening` löschen, wenn nichts mehr daraus gebraucht wird.
4. **Mail-Verarbeitung in einen Prozess mit Zeit-/Speichergrenze legen (Host):** Die Bibliothek kann CPU/RAM nicht absolut begrenzen, weil der Standard-`email`-Parser überlineare Pfade hat (vier Audit-Durchläufe fanden immer wieder neue). Beste Härtung jetzt: OS-Limit im Host (Unterprozess, `ulimit`/Job-Objekt, Timeout).
5. **Offener Befund mit bekannter Ursache (Angriff 22 der Werkzeugkiste, `--strict` meldet ihn):** 10 verschachtelte `message/rfc822`-Ebenen um
   3 MB Leerzeilen liefern nach ~13 s ein normales Ergebnis (>10-s-Schwelle bei ≤ 3 MB Eingabe). Ursache: jede Ebene parst die inneren Zeilen
   neu (Zeilenbudget 16 Mio. kumulativ erlaubt 5 Ebenen × 3 Mio. + Serialisierung). Möglicher Fix: pro Neu-Parse die Zeilen mit dem
   Tiefenfaktor gewichten oder das kumulative Zeilenbudget auf ~8 Mio. senken (Legit-Fälle: 10-stufige Weiterleitung einer 1,4-MB-Mail
   und 300 .eml à 20 000 Zeilen müssen weiter durchgehen). Test zuerst, dann `tools/audit/attacks.py --only 22`.
6. **Bekannte, akzeptierte Reste** (alle im README dokumentiert): Konverter belegt Speicher vor der Prüfung; Mail knapp unter 12 Mio. Zeilen ≈ 1 GB RSS; Reihenfolge-Effekt des gemeinsamen Parse-Budgets (früh gebastelte Mail verbraucht es); DSN-Täuschzeile `--junk` alle 10 000 Leerzeilen umgeht die Zählung im Bericht (Kostenbudget fängt es nach ~7 s); Kostenmodell für Content-Type bei winzigen Werten bis 1,22-fach der Messung; `depth × lines`-Guard erlaubt ~6 s pro Mail.
7. **Nie getestet:** echte Outlook-`.msg`-Dateien, echte mbox-Dumps, Python 3.14. Wenn der Nutzer echte (anonymisierte) Muster liefert: als Fixtures in `tests/` aufnehmen — **keine Echtdaten ins öffentliche Repo**.
8. **Aufräumen (kein Risiko für Verhalten):** Testdateien heißen nach Audit-Runden (`test_archives_r7 … r19`, rund 60 Namen mit `z1_/e1_/b1_`-Präfix); nach Feature umbenennen und Dubletten zusammenlegen. `tests/` ist nicht im mypy-Umfang der CI (12 Fehler in 3 Testdateien). `archives.py` hat ~1800 Zeilen: nächster Schnitt wäre `eml.py` (Mail), dann `zip.py`/`tar.py`; Vorsicht vor Importzyklen (`_extract_nested` ruft alle Extraktoren) — Re-Exports in `archives.py` behalten, 144 Teststellen nutzen private Namen.
9. **CI:** Aktionen sind an Hauptversionen (`@v6`) gebunden, nicht an SHAs; `py.typed` fehlt (Wheel nicht als typisiert markiert).

## 4. Arbeitsweise, die sich bewährt hat (Wünsche des Nutzers)

- Chat auf Deutsch, kurz; **schlanker Hauptchat**: Auditoren und Fixer sind kleine Agenten (Haiku für Lesen/Messen, Sonnet für Fixes), der Hauptchat koordiniert nur.
- **Schleife: Audit → Widerlegung → Behebung → Audit.** Befund zählt nur, wenn ein Agent ihn mit konkreter Eingabe **ausgeführt** hat (Zeiten, RSS). Jeder Fix beginnt mit einem fehlschlagenden Test; der Agent soll das prüfen (z. B. neue Tests gegen den alten Stand laufen lassen).
- Nach je **drei** Runden fragen, ob die nächsten drei starten sollen. Direkt auf `main` committen und pushen (ausdrücklich so gewünscht); CI danach prüfen (`gh api repos/tobiasheinrichfaska/belegtool-archives/commits/<sha>/check-runs`).
- Nie ein Bomben-/Budget-Assertion abschwächen; geänderte Bestandstests im Commit nennen. Version/Tag setzt der Nutzer.
- Werkzeug: `tools/audit/` (Angriffe, Korpus-Differenz, Zufallstest, Kalibrierung, Host-Runbook); ohne dieses Verzeichnis wären alle Audit-Skripte verloren gewesen (sie lagen in einem flüchtigen Arbeitsverzeichnis).

## 5. Historie (Kurzfassung)

| Phase | Ergebnis |
|---|---|
| 12 Härtungsrunden (2026-11-29) | Eingabelimit, Namenssanitizer, Budget mit Arbeitszähler und Rückerstattung nur nach Öffnen, Sparse-/Mehrstream-/Rekursionsfälle, EML-Vorprüfungen, MSG-/RTF-Grenzen, cp1252, 898 Tests (vorher 150). |
| Bestandsaufnahme | Zweite Linie (PR #2) entdeckt; Gegenprobe mit 18 Angriffen und Host-Suite; `main` bleibt Basis; PR #1 portiert; Klassifizierer-Fehler (`setuptools>=77`) vom Host-Test aufgedeckt. |
| Aufteilung | `budget.py`, `names.py`; Verhalten nachweislich unverändert (17 Angriffe, 111 Fälle, 2000 Zufallsfälle identisch). |
| Abschluss-Audit, Schleife 1–4 | 24 → 9 → 9 → 11 Befunde. Muster: **eigene Schutzschichten führten Fehler ein** (Budget-Rückerstattung, Regex-Header-Spans, Merk-Funktion mit 2000-fachem Speicher); Heuristiken wurden durch gemessene Modelle ersetzt. Letzter Durchlauf: Zeilen × Multipart-Tiefe (22 s → 1,1 s), Rekursions-Neuparses, Datenverlust bei Teilen ohne Header (seit 0.1.0). |
| Release | 0.2.0 mit `CHANGELOG.md` (Commit `b72042d`); Tag `v0.2.0` lokal angelegt, Push scheiterte an der Sitzungsrichtlinie (403) und steht beim Eigentümer aus. |

## 6. Schnellstart für den neuen Chat

```bash
cd belegtool-archives && git pull
python3 -m pytest -q && python3 -m mypy belegtool_archives          # Erwartung: 898 passed, 0 mypy-Fehler
python3 tools/audit/attacks.py --pkg . --strict                      # Angriffe (siehe tools/audit/README.md)
gh api repos/tobiasheinrichfaska/belegtool-archives/commits/$(git rev-parse HEAD)/check-runs --jq '.check_runs[]|[.name,.conclusion]|@tsv'
```
