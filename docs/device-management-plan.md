# Gesamtplan: Geräte mit OpenDirectory verwalten (Windows, macOS, Linux)

Tracking: #38 · Stand: `main` @ 5068c28 (19.12.2026) · Ergänzt die [Windows-/AD-Analyse](windows-ad-coexistence-plan.md) (#30)

Dieses Dokument fasst vier Analysen zusammen: plattformübergreifender Kern, Windows, macOS und Linux. Es beschreibt, was fehlt, damit OpenDirectory Geräte tatsächlich verwaltet und nicht nur inventarisiert, und welche Issues das abdecken. Aufwandsangaben sind Einschätzungen, keine Messungen.

## Ausgangslage

- **Keine Richtlinie erreicht heute ein Gerät.** Veröffentlichte GPOs und Blueprints gehen über `PolicyDelivery` in die Befehlswarteschlange des oauth-provider. Diese fragt nur der Legacy-Go-Agent ab (`agent/internal/commands/executor.go`), und dessen `applyPolicy` ist ein No-op.
- **Der Rust-Agent misst nur.** Er meldet Inventar und Sicherheitszustand (BitLocker/FileVault/LUKS, Firewall) und kennt als einzigen Auftrag `inventory.refresh` mit menschlicher MFA und höchstens fünf Minuten Gültigkeit.
- **Zwei Geräteregister.** Der device-service ist tenantgebunden und folgt ADR-013; die Geräteliste des oauth-provider hat keine Tenant-Spalte.
- **Apple-MDM ist ein Prototyp.** `services/core/apple-mdm` läuft nicht im Lite-Pfad, setzt das Apple-Protokoll fehlerhaft um und ist nicht tenantgebunden.
- **Linux-Agent mit enger Laufzeitbasis.** Die Pakete verlangen glibc 2.39 und OpenSSL 3; Debian 12, Ubuntu 22.04 und RHEL 9 fallen heraus.

## Gemeinsamer Kern

| Baustein | Inhalt | Issue | Aufwand |
| --- | --- | --- | --- |
| Legacy einfrieren | oauth-provider-Warteschlange, Go-Agent, Node-`apple-mdm`, Route `/` in `nanomdm-scep.yaml`; ehrliche Statusanzeige | #39 | S |
| Agent-Protokoll | Fähigkeitsaushandlung, weil der Agent unbekannte Antwortfelder ablehnt (`deny_unknown_fields` in `agent-rust/src/enrollment.rs`); neue Maschinenpfade; Berichtsschema v2 | #41 | S–M |
| Zielzustands-Kanal | device-service führend; signiertes Dokument je Gerät (Ed25519), Freigabe einmal bei der Publikation, nur typisierte Module, Drift-Rückmeldung, Rollback als neue Version, fail-static nach Ablauf | #36 | L |
| Profilmodell | Tenantgebundene Profil-Releases aus typisierten Modulen mit Fähigkeitsmatrix je Plattform und Transport `agent` oder `apple-mdm` | #40 | M |
| Zuweisung | Gerät, Geräte-OU, Plattform; Ringe Pilot → Breit; Konflikt blockiert die Publikation | #18 (hängt an #6–#8) | L |
| Fernaktionen | Neustart, Sperren, Update-Scan, Policy-Refresh über den bestehenden Sync-Auftragsweg | #43 | S–M |
| Lieferkette | Release-Manifest mit eigenem Ed25519-Schlüssel, Kanäle `pilot`/`stable`, Selbstupdate je Plattform | #42 | M |

Architekturentscheid: Variante «Zielzustand im device-service». Verworfen: die oauth-provider-Warteschlange ausbauen (IdP würde zum MDM, keine Tenant-Bindung, zweites Register bleibt) und ein vollständiger Umstieg auf native OS-Protokolle (sehr gross, nur ein MDM je Windows-Gerät, kein Linux). Native Protokolle bleiben als Transport-Adapter möglich; für Apple ist MDM/DDM ohnehin Pflicht.

## Je Plattform

| | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Heute | Inventar, BitLocker und Firewall lesen | Inventar, FileVault und Firewall lesen | Inventar, LUKS und UFW lesen |
| Empfohlener Weg | Hybrid: GPO setzt durch, OpenDirectory beobachtet (#15, #31) und erzeugt echte `Registry.pol`. Agent-Module nur für Lücken: Software (#23), BitLocker-Schlüsselablage (#25), LAPS (#26), Fernaktionen (#43) | NanoHUB (NanoMDM + KMFDDM) als Apple-Motor hinter OpenDirectory (#44–#47); Agent ergänzt die Messung | Typisierte Rust-Module mit eigenen Drop-in-Dateien und Paket-Backends (#53), signierte deb/rpm-Repos (#52), SSSD am Samba-AD (#54) |
| Nicht empfohlen | Eigener Windows-MDM-Server (OMA-DM) | Node-Prototyp weiterbauen; MicroMDM (abgekündigt); nur Agent | Ansible, Salt oder Puppet auf Endgeräten |
| Erster Schritt | Telemetrie #15, #31; Windows-Dienst und MSI (#22) | ADR und NanoHUB im Lite-Chart, standardmässig aus (#44) | Build-Basis und Pakete (#50), Compliance v2 (#51) |
| Signierung | Authenticode (#22), z. B. SignPath Foundation | Developer ID und Notarisierung (#49) | GPG-signierte Repos (#52) |

### Windows im Detail

- Neue Agent-Module ohne PowerShell: windows-rs (COM/WMI), `winreg`; Windows-Dienst statt geplanter Aufgabe, MSI mit WiX.
- Vor jedem Schreiben prüft der Agent per RSoP, ob die GPO den Wert verwaltet; dann nur beobachten, sonst wechselt der Wert hin und her.
- BitLocker: Wiederherstellungsschlüssel zuerst beim Server ablegen, erst nach Bestätigung verschlüsseln. LAPS zweiphasig über `NetUserSetInfo`.
- Software zuerst über MSI (winget ist unter SYSTEM nicht offiziell unterstützt); der SHA-256 stammt aus dem signierten Zielzustand, nicht aus einem HTTP-Header.

### macOS im Detail

- Profile, FileVault-Hinterlegung, Software-Updates, Sperren und Löschen gehen nur über MDM bzw. DDM; seit macOS 11 lassen sich Profile nicht mehr still per Kommandozeile installieren.
- Reihenfolge: Aufnahme mit Benutzerzustimmung (#45) → Befehle, FileVault, Agent-Verteilung (#46) → DDM (#47) → ADE über Apple Business (#48).
- Übergang für wenige Macs: das in Apple Business eingebaute MDM. Ein Gerät kann nur in einem MDM sein; ein späterer Wechsel heisst neu aufnehmen.

### Linux im Detail

- Distro-Matrix: zuerst Ubuntu LTS und Debian, danach Fedora und RHEL-kompatible, später openSUSE; x86_64 und aarch64.
- OpenDirectory besitzt nur eigene Dateien (`60-opendirectory-*.conf`) und ändert nie Distro-Dateien; Validierung vor Aktivierung (`visudo -cf`, `sshd -t`).
- Prozesstrennung: unprivilegierter Netzwerkteil prüft Signaturen, Root-Executor nimmt nur verifizierte Pläne an.

## Reihenfolge

| Phase | Inhalt |
| --- | --- |
| 0 – Entscheide und Anträge | ADR zu #36, #39, Entscheid zu #6–#8; Code-Signing und Apple-Konten beantragen (Vorlaufzeit) |
| 1 – Beobachten | #15, #31, #41, #50, #51, #55, #56 |
| 2 – Kern | #36, #40, #18, #43, #57 |
| 3 – Durchsetzen | Windows-Lücken (#23, #25, #26), #53, #44–#47, #42, #52, #49 |
| 4 – Ausbau | #48, #54, Ringe, #24, #29 |

## Was nur der Repo-Inhaber liefern kann

| Bereich | Was |
| --- | --- |
| Entscheide | ADR zu #36 (stehende Freigabe als bewusste Ausnahme vom 5-Minuten-Prinzip), Draft-PRs #6–#8, Hybrid für Windows, NanoHUB für Apple, Linux-Matrix und AD-Anmeldung |
| Windows | Code-Signing (#22), Test-VM mit Windows 11 und vTPM, Schlüsselverwahrung für BitLocker und LAPS |
| macOS | Öffentlicher HTTPS-Endpunkt (kein `.local`), Apple Developer Program als Organisation für das MDM-Vendor-Zertifikat (Freigabe durch Apple nicht garantiert), APNs-Zertifikat (jährlich), Developer ID, löschbarer Test-Mac |
| Linux | Geräteliste (Distribution, Version), Repo-Signierschlüssel und Hosting, Test-Laptop |
| Allgemein | Secret-Store (z. B. OpenBao), Reviews und Merges |

## Abgleich mit Microsoft Intune

Microsoft beschreibt Intune als Verwaltung von Identitäten, Geräten und Apps; Entra ID liefert Conditional Access, Defender liefert Signale ([What is Microsoft Intune?](https://learn.microsoft.com/en-us/intune/fundamentals/what-is-intune)). Der Abgleich zeigt, wo OpenDirectory steht. Produktivpfad ist der Chart `opendirectory-lite`.

| Intune-Bereich | OpenDirectory heute | Abgedeckt durch | Lücke ohne Issue |
| --- | --- | --- | --- |
| Identität und Zugriff | Verzeichnis, OUs, Gruppen, OIDC, MFA, PIM, LDAP-Bind | #19, #33 | – |
| Enrollment | Einmalcode je vorher erfasstem Gerät; unsignierte Pakete | #22, #42, #45, #48, #49, #50, #52 | Massenaufnahme |
| Konfiguration | Blueprints nur an Benutzer; nichts wirkt auf Geräten | #36, #40, #18, #39, #24, #17, #27, #47, #53 | – |
| Compliance | Regeln je Plattform; «unbekannt» ist nie konform | #15, #16, #51, #32, #55 | – |
| Conditional Access | Dienst `conditional-access` nur Prototyp, nicht ausgeliefert. Der Token-Check im oauth-provider übernimmt eine vom Client mitgeschickte `device_id` ohne Nachweis | – | Konformitätsbasierter Zugriff |
| Apps (MDM) | Lizenzpools und SSO-Apps; `app-store` im Lite-Chart deaktiviert | #23, #46, #53, #56, #55 | – |
| App-Schutz (MAM) | Prototyp, nicht ausgeliefert | bewusst nicht | – |
| Endpoint-Sicherheit | Verschlüsselung und Firewall nur lesend | #15, #25, #26, #46 | – |
| Updates | `update-management` nur Prototyp | #17, #47, #53 | – |
| Fernaktionen | Nur `inventory.refresh` | #43, #46 | – |
| Berichte | Flotten-CSV, Compliance-Übersicht; Audit-Viewer fehlt | #16, #20, #32, #57 | – |
| Admin und RBAC | Firmenrollen nur tenantweit; PIM | #18 regelt nur Zuweisungsziele | Admin-Scopes auf Objekte (wie Scope-Tags) |
| Integrationen | Gateway, API-Clients; GPO-Koexistenz als Gegenstück zu Co-Management | #30, #19, #31 | – |

`ANALYSIS_INTUNE_AD_COMPARISON.md` (März 2026) nennt «~80 %» Abdeckung und Conditional Access sowie Remote Lock/Wipe als vollständig. Das widerspricht dem Code; die Tabelle oben ersetzt diese Aussage (#28).

### Zielbild

```mermaid
flowchart LR
  UI[web-app] --> GW[api-gateway]
  GW --> ID[identity-service<br/>Verzeichnis, Rollen]
  GW --> OP[oauth-provider<br/>OIDC, MFA, PIM]
  GW --> PS[policy-service<br/>Profil-Releases #40]
  GW --> DS[device-service<br/>Register, Zuweisung #18,<br/>Compliance, Berichte]
  AD[(Samba-AD / GPO)] -. lesend #19 .-> ID
  PS -- freigegebene Releases --> DS
  DS -- signierter Zielzustand #36,<br/>Aufträge #43 --> AG[Rust-Agent<br/>Windows, Linux, macOS]
  DS -- Adapter #44 --> NH[NanoHUB MDM/DDM] --> MAC[Mac]
  AD -- GPO bleibt führend --> WIN[Windows-PC]
  AG -- Inventar, Drift, Quelle je Wert #31 --> DS
  DS -- Abweichungen #32 --> N[Mail / Webhook]
```

Ablauf: Absicht (Profil, Regel, Software) → Freigabe einmal mit frischer MFA, Begründung und Audit → je Gerät aus Zuweisungen und Ringen kompiliert → Transport über Agent, NanoHUB oder GPO-Export (#24) → Rückmeldung → Bewertung → Wirkung (Benachrichtigung, später Zugriffsentscheid).

### Bewusst anders als Intune

- **Selbst gehostet.** Fremde Cloud braucht es nur für Macs (APNs, Apple Business).
- **Koexistenz statt Ablösung.** Nach dem Vorbild von Co-Management gibt es je Bereich (Updates, Baseline, Software, Laufwerke) und Gerätegruppe eine Hoheit: `gpo`, `opendirectory` oder `beobachten`, umgeschaltet zuerst im Pilotring (#40, #18).
- **Typisierte Module, keine Skripte.** Intune kennt Skripte und Remediations, OpenDirectory nicht.
- **Signierte Zielzustände.** Rollback entsteht als neue Version.
- **«Unbekannt» ist nie konform.**

### Bewusst nicht bauen

- **App-Schutz-SDK (MAM):** wirkt nur mit Herstellerunterstützung; für BYOD reichen Web-Apps mit OIDC-Sitzungsregeln.
- **Android Enterprise:** setzt die Google-Cloud voraus und passt nicht zu selbst gehostet; im Kleinbüro selten nötig.
- **Eigener Windows-MDM-Server und ein Autopilot-Gegenstück:** Samba-AD-PCs laufen über GPO und den Agenten.
- **Windows-Fernlöschen ohne MDM:** zu riskant; «Retire» heisst Gerätezugang widerrufen.
- **Skript-Remediations, eigenes EDR, KI-Automatisierung:** Defender-Status wird nur gelesen (#15).

### Lücken aus dem Abgleich

Die drei P2-Lücken sind als #55–#57 angelegt; die P3-Vorschläge haben noch kein Issue.

| Vorschlag | Prio | Aufwand | Abhängigkeiten | Nutzen fürs Kleinbüro |
| --- | --- | --- | --- | --- |
| #55 macOS: Patch-, Sicherheits- und Software-Telemetrie über den Agenten | P2 | S–M | #41 | Hoch: Macs werden in Phase 1 sichtbar, ohne Apple-Konten |
| #56 Windows: Software-Inventar | P2 | S | #41, #15 | Hoch: Überblick, Grundlage für #23 |
| #57 Plattformübergreifende Berichte und Verlauf | P2 | M | #15, #51, #55, #56 | Hoch: Monatsbericht, Nachweis |
| Konformitätsbasierter Zugriff auf OIDC/SAML-Apps mit nachgewiesener Geräteidentität | P3 | L | #41, #42, #16, #51, #33 | Erst, wenn OpenDirectory IdP für Cloud-Apps ist |
| Admin-Scopes für Geräte, Profile und Regeln | P3 | M | #6–#8, #18, #40 | Gering; relevant bei delegierten Admins |
| Enrollment-Profile für Massenaufnahme | P3 | M | #22, #50, #52, #18 | Gering bei 10 Geräten |
| iOS/iPadOS über den Apple-MDM-Adapter | P3 | M | #44–#46, #48 | Nur bei Firmen-iPhones/iPads |
| Betreuung mehrerer Mandanten durch Partner | P3 | L | Admin-Scopes, #32 | Gering; relevant für einen Betreiber mehrerer Büros |

Quellen: [What is Microsoft Intune?](https://learn.microsoft.com/en-us/intune/fundamentals/what-is-intune) · [Scope tags](https://learn.microsoft.com/en-us/intune/fundamentals/role-based-access-control/scope-tags) · [Device compliance](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview) · [Remote actions](https://learn.microsoft.com/en-us/intune/device-management/actions/) · [Co-management](https://learn.microsoft.com/en-us/sccm/comanage/overview)

## Einschätzung

- Je Plattform rund 4–6 Monate für eine Person bei der Prüftiefe dieses Repos; insgesamt deutlich mehr als ein Personenjahr. Begrenzend sind Abnahmen auf echten Geräten und Reviews.
- Für ein Büro mit etwa zehn PCs liefert Phase 1 den grössten Zusatznutzen. Windows wird bereits per GPO durchgesetzt; für wenige Macs ist das MDM von Apple Business eine sofort nutzbare Übergangslösung.
- Grösstes Risiko für macOS: Ohne das MDM-Vendor-Zertifikat von Apple ist der Weg blockiert.
- Grösstes Sicherheitsrisiko: Ein gestohlener Signaturschlüssel des Zielzustands-Kanals bedeutet Codeausführung auf der ganzen Flotte. Schlüssel offline oder im HSM, nur typisierte Module.
