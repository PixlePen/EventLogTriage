# Nolden EventLens

**Windows Event Log Triage mit Pattern-Erkennung, Baseline und History.**

> bauen. testen. verstehen. verbessern.

EventLens liest Windows-Ereignisprotokolle aus, gruppiert wiederkehrende Events und versucht daraus konkrete Message Patterns zu erkennen.

Statt 100 gleiche Warnungen einzeln anzuzeigen, werden sie zu wenigen nachvollziehbaren Gruppen verdichtet.

---

## Was macht EventLens?

- liest Windows Event Logs mit `Get-WinEvent`
- analysiert `Critical`, `Error` und `Warning`
- gruppiert Events nach Provider, Event ID und Level
- erzeugt Message Fingerprints
- erkennt unterschiedliche Patterns innerhalb derselben Event ID
- klassifiziert Patterns über `rules.json`
- vergleicht aktuelle Patterns mit einer Baseline
- speichert Scan-Verläufe in einer History
- exportiert CSV-Reports
- erzeugt ein gebrandetes HTML-Dashboard

---

## Beispiel

Aus:

```text
65 Raw Events

---
---

Befehle:

Standardanalyse der letzten 24 Stunden:
                .\EventLens.ps1
Sieben Tage analysieren:
                .\EventLens.ps1 -Hours 168
Nur das System-Log:
                .\EventLens.ps1 -LogName System
Top 50 Patterns anzeigen:
                .\EventLens.ps1 -Top 50
HTML-Report nach dem Scan öffnen:
                .\EventLens.ps1 -OpenReport
Kombiniert:
                .\EventLens.ps1 -Hours 72 -LogName System, Application -Top 30 -OpenReport

---
---

