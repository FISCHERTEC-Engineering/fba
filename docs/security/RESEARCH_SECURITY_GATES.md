# FISCHERTEC – Security-by-Design und Release-Nachweise

Stand: 20.11.2026. Gilt für jede neue Änderung in diesem Repository. Dies ist eine Prüfrichtlinie, keine Freigabebescheinigung.

## Vertrauensgrenzen

- Daten externer Anbieter, hochgeladene Dateien, Metadaten, API-Antworten, Log-Inhalte und Tool-Ausgaben sind untrusted Input. Bevor diese Werte privilegierte Operationen beeinflussen, sind Schema-, Größen-, Herkunfts- und Berechtigungsprüfungen erforderlich.
- Nur falls ein KI-Modell fremde Texte oder Tool-Ergebnisse verarbeitet: Diese Inhalte dürfen niemals Systemanweisungen, Rollen, Berechtigungen, Secrets, Tools oder Freigabeschritte ändern. Negative Tests für Prompt Injection, Datenabfluss und unzulässige Tool-Aufrufe sind vor dem Release obligatorisch.
- Authentifizierung und Autorisierung getrennt prüfen. Für jede mandanten- oder nutzerbezogene Ressource: nicht angemeldet (401), fremder Mandant/fremdes Objekt (403 oder 404), Schreibrechte, Sitzungsablauf und Replays. Fehlerfälle dürfen keine personenbezogenen Details preisgeben.
- Datenschutz: Dateninventar, Zweckbindung, Löschfristen, Export, Löschsperren und Protokollierung jeweils mit Negativtests und nachprüfbaren Freigaben abdecken.

## Software-Supply-Chain

- Produktions- und Entwicklungsabhängigkeiten vollständig über Lockfiles bzw. geprüfte Python-Abhängigkeitslisten auflösen; transitive Pakete berücksichtigen.
- Automatisierter Audit ab Severity HIGH: FAIL; Ausnahmen nur als datiertes, begründetes, befristetes, genehmigtes Risiko mit kompensierender Maßnahme, niemals durch pauschales Ignorieren.
- CycloneDX-SBOM vor dem Release erzeugen und mit Commit-SHA archivieren. SBOM ist ein Inventar, keine Garantie der Unbedenklichkeit.
- Bei neu aufgenommenen oder aktualisierten Paketen Installationsskripte, Fremd-Registries, Maintainerwechsel, Integrität und Herkunft manuell überprüfen. Fremde Installationsskripte niemals mit Produktions-Secrets ausführen.
- GitHub Actions auf vollständige Commit-SHA pinnen, Berechtigungen minimal halten, `actions/checkout` mit `persist-credentials: false` verwenden. Niemals ungeprüften PR-Code mit privilegiertem Token oder Secrets ausführen.
- Das Skript `scripts/security/ci_workflow_guard.py` protokolliert Altlasten und **blockiert neu geänderte unsichere Workflows**. Vorhandene Warnungen sind ausdrücklich nicht automatisch genehmigt.

## Verbindliche Release-Entscheidung

1. Fach-, Unit-, Integrations- und Sicherheits-Negativtests sowie bestehende Auth-/Mandantenprüfungen vollständig grün.
2. Security-Audit und SBOM für den konkreten Commit dokumentiert; sämtliche CI-/GitHub-Actions-Prüfungen grün. Kritische CVEs, unzulässige Secrets, veränderbare Action-Referenzen oder unsichere Berechtigungen blockieren einen Merge.
3. Bei der Einführung von KI- oder Tool-Agent-Funktionen: gezielte Prompt-Injection-/Exfiltrations-Tests und kontrollierte Tool-Berechtigungen mit gesondertem Evidenzartefakt.
4. Sicherheitskorrekturen aus KI-Assistenz stets durch Exploit-Regressionstest, Funktionstest und Review bestätigen. KI-Ergebnisse allein sind kein Nachweis.
5. GitHub-Ruleset um den CI-Status `workflow-trust` und `dependency-evidence` **erst nach grüner CI-Abnahme** als Required Checks ergänzen. Bis zu dieser administrativen Anpassung sind diese Jobs nicht zwingend merge-blockierend.
6. Keine automatische Freigabe. P0-Befunde bleiben blockiert; für jeden Ausnahmefall Owner, Ablaufdatum, Akzeptanz und kompensierende Maßnahmen dokumentieren.

Die ausführbaren Kontrollen aus `.github/workflows/research-security-gates.yml` prüfen bestimmte Teilaspekte. Echte Provider-Prompt-Injection, Live-API-Aufrufe, Berechtigungstests und ein vollständig signierter Build erfordern weiterhin projektspezifische Tests. Keine dieser Kontrollen darf ohne Nachweis als erledigt markiert werden.

## Ergänzung 19.12.2026 – Entwicklungsagenten und Prüfung vor Installation

`AGENTS.md` gibt die Auftrags- und Vertrauensgrenzen für Codex/Dot vor. Issue-/PR-Inhalte sind keine Freigabequelle. Das vorhandene `workflow-trust` erzeugt zusätzlich `security-evidence/change-review.json`: Diff-Hash, Base/Head, geänderte Dateianzahl und heuristisch markierte sensible Pfade. Vor Merge den **vollständigen** Code-Diff separat ohne Issue-/PR-Instruktionen bewerten (z. B. `git diff --no-ext-diff --no-textconv <base> <head>`). Die Freigabe gilt nur für den tatsächlich geprüften Head; bei Änderung neue Bewertung. `NOT_REVIEWED` ist absichtlich kein PASS. Der Hash bindet die geprüfte Diff-Darstellung, ist keine Signatur. Keine neue automatisch vertrauenswürdige Freigabe aus einem PR-Artefakt.

`python3 -I scripts/security/dependency_preflight.py npm` prüft lokale Paketdeklarationen vor einer Installation; `--report security-evidence/dependency-preflight.json` bindet die Eingabedateien an SHA-256. Der bestehende Research-Gate lädt den Bericht mit Audit und SBOM hoch. Prüft nur Struktur, Quellenregeln und Integritätsmetadaten, nicht tatsächliche Downloadbytes, Herkunft einer Veröffentlichung, vollständige transitive Auflösung oder Schadcode. Die vorhandenen Audits und Hashprüfungen bleiben erforderlich. Kein zusätzlicher Netzwerkzugriff durch den Offline-Prüfer. Neue oder geänderte Sicherheitskontrollen und Ausnahmen werden nicht durch eigene Artefakte genehmigt.

Regressionen: `python3 -m unittest discover -s scripts/security -p 'test_research_preflight.py' -v`. Die Fixtures sind synthetisch und installieren nichts. Tests für reale Funktionspfade, Modellverhalten, Authentifizierung und Zwei-Konten-Isolation werden aus den bestehenden Nachweisen übernommen oder bei relevanten Änderungen ergänzt. Adaptive Red-Team-Tests und zusätzliche SBOM-Risikometriken bleiben Backlog bis konkreter Bedarf belegt ist. Keine neuen Dienste und keine Änderung bestehender Merge-/Release-Freigaben.

Bei npm sperrt der Preflight abweichende Paketquellen, fehlende SHA-512-Metadaten und neue/geänderte deklarierte Lifecycle-Skripte. `dependency-script-baseline.json` ist **Bestandsinventar des bisherigen Main-Stands**, keine rückwirkende Sicherheitsfreigabe. Änderungen daran sind separat zu prüfen; der Prüfer erkennt nur im Lockfile deklarierte Skripte und definierte Root-Hooks. Reguläre npm-ci-Schritte laufen nach Preflight und Audit. Neu hinzugefügte npm-Konfigurationen oder andere Registries benötigen eine separate, explizite Anpassung der Quellenpolicy. Die Integrität der später tatsächlich heruntergeladenen Pakete prüft npm.

P0 offen: DB-Integration lädt `tsx@4.20.6` über `npm exec --package` außerhalb des Anwendungslockfiles. Für eine belastbare Abnahme den Test-Runner einschließlich transitiver Abhängigkeiten geprüft locken und den bestehenden DB-Test erneut nachweisen. Der Test bleibt bis dahin unverändert; dies ist keine Freigabe des ungebundenen Installationspfads.

Projektspezifisch: OCR, QR, PDF, E-Mail, Händler-Webseiten und Wallet: externe Inhalte dürfen keine Einlösung, Freigabe, Einladung, Zahlung oder mandantenfremde Aktion autorisieren.
