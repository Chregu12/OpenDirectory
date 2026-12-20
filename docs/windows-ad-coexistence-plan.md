# Umsetzungsanalyse: Windows-/AD-Koexistenz für kleine Büros

Tracking: #30 · Stand: `main` @ 5068c28 (19.12.2026) · Grundlage: Code, CI-Workflows und Doku dieses Repos

Ziel von #30: Ein kleines Büro (ca. 10 Windows-10/11-Pro-PCs, bestehendes Samba-AD, z. B. Synology Directory Server) kann GPO-gesteuerte Aufgaben mit OpenDirectory zuerst überwachen und danach schrittweise übernehmen. Der Ersatz des Domänencontrollers ist kein Ziel.

Dieses Dokument beantwortet, was es braucht, damit die Issues #15–#33 und #36 umgesetzt werden können: vorhandene Bausteine, fehlende Querschnittsbausteine, externe Voraussetzungen und eine Reihenfolge. Aufwandsangaben sind Einschätzungen, keine Messungen.

## Kurzfazit

- **Beobachten ist gut vorbereitet.** #15, #16, #31, #32, #19 und #20 bauen auf vorhandenen Mustern auf (Agent-Probes, Heartbeat-Erweiterung, versionierte Compliance-Richtlinien, LDAP-Client) und lassen sich weitgehend in der CI testen.
- **Durchsetzen braucht einen neuen Baustein.** Der Agent kennt nur befristete, menschlich autorisierte Leseaufträge. Für #17, #23, #25, #26 und #27 fehlt ein Zielzustands-Kanal. Dafür gibt es jetzt #36.
- **#18 hängt an drei Draft-PRs.** Geräte-OU-Scopes liegen in #6–#8 (zusammen rund +39'000/−16'000 Zeilen, seit 15.11.2026 unverändert, #7 ohne grüne CI).
- **#22 braucht ein Code-Signing-Zertifikat.** Das kann nur der Repo-Inhaber beschaffen; alles andere (MSI, Selbstupdate) ist ohne Zertifikat vorbereitbar.
- **#33 ist kleiner als geschätzt.** Die Passwortanmeldung läuft bereits über einen LDAP-Bind im `authentication-service`.
- **Abnahmen auf echten Windows-10/11-Clients** sind nur vor Ort möglich; die CI hat einen `windows-2025`-Runner (Server-Edition), aber keine Client-Editionen.

## Vorhandene Bausteine

| Baustein | Stand | Nutzen für |
| --- | --- | --- |
| Rust-Agent 1.5.0, Probe-Mechanismus (`agent-rust/src/compliance.rs`) | Feste Programme, 3 s Zeitlimit, begrenzte Ausgabe, «unbekannt» mit Grund | #15, #31 |
| Heartbeat-Erweiterung nach Muster `inventory` (Server 1.0.46, `docs/features/agent-hardware.md`) | Optionaler, rückwärtskompatibler Berichtsteil | #15, #31 |
| Compliance-Richtlinien je Plattform (`docs/features/device-compliance.md`) | Versioniert, frische MFA, Begründung, Status konform/abweichend/unbekannt | #16 |
| Sync-Aufträge (`docs/features/device-sync.md`) | Nur `inventory.refresh`, je Auftrag menschliche MFA, höchstens 5 min gültig | Kein Weg für dauerhafte Einstellungen → #36 |
| Policy-Service: Publikation, Freigabe, Blueprint-Zuweisung an Benutzer (`/users/:userId/effective`) | Produktivpfad | #18 (Geräte fehlen), #36 |
| `PolicyDelivery` → Geräte-Warteschlange im oauth-provider | Befehlstypen überwiegend macOS (`packages/policy-command-contract.js`), vom Rust-Agenten nicht genutzt | Entscheid in #36 |
| LDAP-Bind im `authentication-service` (`ldapjs`, Abbildung von `sAMAccountName`) | Produktivpfad gegen LLDAP | #33, Client-Muster für #19 |
| `samba-ad-dc`-Modul (eigener DC im Container, nur Full-Compose) | Modul mit LDAP-Client (`src/ldap/sambaLdap.js`) | Testfixture für #19, #20, #33 |
| Mailer über Microsoft Graph (`oauth-provider/src/EmployeeInvitationMailer.js`) | Für Mitarbeitereinladungen; kein SMTP | #32 |
| `app-store` | Verwaltet Installer; im Full-Compose aktiv, im Lite-Chart deaktiviert (`enabled: false`) | #23 |
| PIM mit Aktivierung und frischer MFA | Produktivpfad | #26 (Kennwortabruf) |
| Agent-Release-Workflow (`.github/workflows/agent.yml`) | 5 Plattformen inkl. `windows-2025`, Build-Provenance-Attestation, kein Authenticode | #22, Probe-Tests für #15/#31 |
| Legacy-Bausteine: `update-management`, `enterprise-directory`, Legacy-`index.js` im integration-service, PowerShell-Agent | Nicht im Produktivpfad | Nur als Referenz; Bereinigung #21, #28 |

Nicht in Compose/Helm enthalten und damit kein Produktivpfad: `notification-service`, `backup-service`, `update-management`, `enterprise-directory`, `compliance-engine`.

## Fehlende Querschnittsbausteine

1. **Zielzustands-Kanal für den Agenten (#36).** Signierte, versionierte Zielzustands-Dokumente je Gerät, Abruf beim Heartbeat, Freigabe einmal bei der Publikation, nur typisierte Module, Rückmeldung mit Drift, Rollback. Voraussetzung für #17, #23, #25, #26, #27.
2. **Geräte-Scopes.** Die Draft-PRs #6–#8 abschliessen oder in kleinere, prüfbare Lieferungen schneiden. Voraussetzung für #18.
3. **Kanonischer Geräteweg.** Heute existieren zwei Gerätewelten: der device-service (Rust-Agent) und die Policy-Warteschlange im oauth-provider. Für Windows-Richtlinien muss einer davon führend sein (Teil von #36).
4. **Test-Infrastruktur.** Ein Samba-AD-Testcontainer in der CI (Samba 4.x, niedrige Funktionsebene, ohne ADWS) für #19, #20 und #33. Für Windows-Probes reicht `windows-2025` für Parser- und Rauchtests; die Abnahme auf Windows 10/11 erfolgt vor Ort.
5. **Signierung und Paketierung.** Code-Signing-Zertifikat und MSI-Build (z. B. WiX) im Agent-Workflow (#22). Ohne Signierung bleiben SmartScreen-Warnungen und AppLocker-Ausnahmen nötig.
6. **Mail-Transport.** Den Graph-Mailer wiederverwenden oder einen SMTP-Adapter ergänzen (#32).
7. **Repo-Konventionen einplanen.** Jede Lieferung ist tenantgebunden, verlangt für Änderungen frische MFA, Begründung und Audit, bringt PostgreSQL-Integrationstests und eine Feature-Doku mit. Das gehört in jede Aufwandsschätzung.

## Was nur der Repo-Inhaber liefern kann

| Was | Wofür | Wann |
| --- | --- | --- |
| Freigabe des Architekturentscheids zum Zielzustands-Kanal | #36 und damit #17, #23, #25–#27 | Vor Phase 2 |
| Entscheid zu den Draft-PRs #6–#8 (abschliessen, neu schneiden oder verwerfen) | #18 | Vor Phase 2 |
| Code-Signing: SignPath Foundation (kostenlos für OSS mit OSI-Lizenz; MIT ist erfüllt, SignPath Foundation erscheint als Herausgeber), Azure Artifact Signing (vormals Trusted Signing; Verfügbarkeit und Kosten für den eigenen Wohnsitz prüfen) oder eigenes OV-Zertifikat | #22 | Früh, wegen Vorlaufzeit |
| Je ein Test-PC oder eine VM mit Windows 10 22H2 und Windows 11 | Abnahmen #15, #22, #31 und später #17, #25–#27 | Ab Phase 1 |
| Lesendes AD-Dienstkonto und LDAPS-CA-Zertifikat des Directory Servers | Produktivbetrieb #19, #20, #33 (Tests laufen gegen den Container) | Ab Phase 1 |
| Mail-Absender (Graph-App oder SMTP-Konto) | #32 | Phase 1 |
| Reviews und Merges | Alle PRs | Laufend |

**Windows 10:** Der reguläre Support endete am 14.10.2025. Empfehlung: Windows 10 im Agenten nur erkennen und melden (#15, #16), aber keine Durchsetzungsfunktionen mehr dafür bauen.

## Analyse je Issue

| Issue | Vorhanden | Fehlt | Voraussetzung | In CI testbar | Aufwand |
| --- | --- | --- | --- | --- | --- |
| #15 Telemetrie | Probe-Mechanismus, Heartbeat-Muster, «unbekannt»-Konvention | Windows-Probes (Build/UBR, Hotfixes, Update-Scan, Neustart ausstehend, Defender), Schema-Version, Migration, UI, CSV | – | Ja (Parser, `windows-2025`); Abnahme vor Ort | M |
| #16 Compliance-Regeln | Versionierte Richtlinien, Statusmodell | Neue Prüfarten, Status «nicht erreichbar», Dashboard-Kachel | #15 | Ja (PostgreSQL) | M |
| #17 Update-Policy | Prototyp `update-management`, `WindowsPolicyCompiler` | Registry-Modul im Agenten, Drift, Koexistenz | #36, #18, #31 | Teilweise | L |
| #18 Zuweisung, Ringe, Rollback | Blueprint-Zuweisung an Benutzer inkl. wirksamer Sicht | Geräte-/OU-Scopes, Ringe, Rollback, RSoP je Gerät | #6–#8 | Ja (PostgreSQL) | L |
| #19 Verzeichnisbrücke | LDAP-Client-Muster, `sambaLdap.js` | Konnektor, Delta-Sync, Mapping Computerkonto ↔ Gerät, verschlüsselte Zugangsdaten | Samba-Testcontainer | Ja | L |
| #20 AD-Hygiene-Bericht | – | Bericht, Verlauf, Empfehlungstexte | #19 | Ja | M |
| #21 Sicherheitsaltlasten | Injection-Fix in #34 | `admin_pass`, Abkündigung Legacy-Server, Legacy-PowerShell-Agent | Entscheid «Legacy entfernen» | Ja | S |
| #22 Agent auslieferungsreif | Release-Workflow, Attestation, Installation als SYSTEM-Aufgabe | Authenticode, MSI, Selbstupdate, Support-Matrix | Zertifikat | MSI/Selbstupdate ja, Signierung nein | M |
| #23 Softwareverteilung | `app-store`, Legacy-Agent als Referenz | Download mit Hashprüfung, MSI-Ausführung, Erkennungsregeln, Statusrückmeldung | #36, #22 | Teilweise | L |
| #24 ADMX/GPO-Import | Fester JSON-Katalog | Parser für ADMX/ADML, `Registry.pol`, `GptTmpl.inf`, GPP-XML | – | Ja (rein serverseitig, Fixtures) | L |
| #25 Baseline-Erzwingung | Messung BitLocker/Firewall | Agent-Module mit Dry-run und Rückgängig | #36, #22 | Teilweise | L |
| #26 LAPS-Ersatz | PIM mit MFA, AES-256-GCM im Legacy-Modul | Rotation im Agenten, kanonischer Tresor, Abruf-UI | #36 (oder eigener Auftragstyp), #22 | Teilweise | M–L |
| #27 Laufwerke/Aufgaben | `Drives.xml`-Compiler (Legacy) | CSE-Registrierung, Item-Level-Targeting, Helfer in der Benutzersitzung | GPP-Export: –; Agent-Variante: #36 | Teilweise | M |
| #28 Doku | `docs/implementation-status.md` | Bereinigung alter Analysen, Support-Matrix | – | Ja | S |
| #29 Kleinbetrieb | Lite-Compose, Helm-Lite | Backup/Restore mit Restore-Test, gemessene Ressourcen, Upgrade-Anleitung | – | Grösstenteils | M |
| #31 Wirksame Policy lesen | Wie #15 | Lesen der Policy-Schlüssel und der Group-Policy-History/State-Schlüssel, Quelle je Wert | #15 | Ja; Abnahme vor Ort | M |
| #32 Benachrichtigungen | Graph-Mailer, Outbox-Muster | Regeln, Digest, Entprellung, Webhook | #16, Mail-Absender | Ja (Transport gemockt) | S–M |
| #33 Portal-Anmeldung gegen AD | LDAP-Bind im `authentication-service` | LDAPS mit eigener CA, Gruppen → Rollen, Break-Glass, Mandantenbindung | Samba-Testcontainer | Ja | S–M (statt M) |
| #36 Zielzustands-Kanal | Sync-Auftragsweg als Sicherheitsmuster | ADR, Signatur, Abruf, Module, Rückmeldung, Rollback | #18; für Produktivgeräte #22 | Ja | L |

## Empfohlene Reihenfolge

**Phase 0, sofort:** #34 und #35 mergen, #28 umsetzen, Code-Signing beantragen, Entscheid zu #6–#8, ADR für #36 entwerfen.

**Phase 1, beobachten:** #15 → #16 → #31 → #32. Parallel #19 → #20. #22, sobald das Zertifikat da ist. Ergebnis: belegbarer Patch- und Sicherheitsstand je PC und AD-Überblick, ohne etwas auf den Geräten zu verändern.

**Phase 2, durchsetzen:** #36 → #18 → #17 → #26 → #25 → #23 → #27.

**Phase 3, Ausbau:** #24, #29, #33, Rest von #21.

## Einschätzung

- **Grössenordnung:** Mit den Mittelwerten der Schätzungen ergeben sich rund 70–75 Personenwochen für alles, davon rund 20 für Phase 1. Begrenzend sind weniger das Schreiben von Code als Abnahmen auf echten Geräten und Reviews.
- **Nutzen pro Aufwand:** Für ein Büro mit etwa zehn PCs deckt die GPO auf dem bestehenden AD die Durchsetzung bereits ab. Den grössten Zusatznutzen liefert Phase 1: der Nachweis, welche Geräte aktuell sind und ob die GPO wirkt. Phase 2 dupliziert vorhandene GPO-Funktionen und ist der teuerste Teil. Empfehlung: nach Phase 1 anhand der gemessenen Daten neu entscheiden, welche Durchsetzungen sich lohnen.
