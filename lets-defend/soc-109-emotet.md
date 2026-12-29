---
title: 'One computer, two incidents'
summary: 'An Emotet alert leads me to an older attack on the same computer. In 32 minutes, it goes from an invoice email to a tool for taking full control.'
platform: 'LetsDefend'
topic: 'Malware investigation'
tools: ['LetsDefend SIEM', 'Endpoint security', 'VirusTotal']
---

On 22 March 2021 at 21:06, an alert reports Emotet on a computer called `RichardPRD`. The file is `1word.doc`. Emotet is known for arriving in office documents and bringing other malware with it, so this is an alert to take seriously.

This is SOC109, a simulated case on LetsDefend, a training platform that works like a real security operations center. I had the alert, the network logs, the endpoint records and the mailbox.

## What the alert says

I started with the file's fingerprint, its MD5 hash `349d13ca99ab03869548d75b99e5a1d0`, and looked it up on VirusTotal. It came back as malware, so the alert was real.

The next question was what else had happened on Richard's computer, `172.16.17.45`. The logs had a lot to say, but about a different day.

## Seven weeks earlier

On 31 January 2021, the same computer went through an attack of its own.

**15:48. An invoice arrives.** Richard receives an email about an invoice. An unexpected invoice is a classic phishing theme, because it gives people a reason to open the attachment quickly.

**16:15. A spreadsheet starts something it shouldn't.** The log shows this chain:

```text
excel.exe
└── EQNEDT32.EXE
    └── hxxp://andaluciabeach[.]net/image/network.exe
```

`EQNEDT32.EXE` is the old Equation Editor in Microsoft Office. It exists to write mathematical formulas and has no reason to download a program. It also had a well-known flaw, CVE-2017-11882, which lets a prepared document run the attacker's code. The document doesn't bring the editor along. It abuses the one already installed with Office.

The address is misleading as well. The folder is called `image`, but what sits in it is a program. The request went to `5.135.143[.]133` on port 443.

**16:20. Reaching for full control.** Five minutes later, the endpoint records show `Potato.exe` running under `NT AUTHORITY\SYSTEM`, the most powerful account on a Windows computer. It is JuicyPotato, a tool that abuses the way Windows lets some services act on behalf of other users.

From email to SYSTEM took 32 minutes.

## Two incidents, not one

It is tempting to draw one line through all of this: the document, the exploit, the download, the takeover. The dates don't allow it. The Emotet document belongs to March. The invoice, the spreadsheet and JuicyPotato belong to January. The March alert names a Word file, while the January chain starts in Excel.

They share a computer, and that is all the evidence shows. It still matters. A machine that was taken over in January and raises a malware alert in March should not be treated as a simple cleanup.

## The January attack as a kill chain

The Cyber Kill Chain by Lockheed Martin splits an attack into seven stages. I like it because it also shows where the evidence stops.

| Stage | What the evidence showed | MITRE ATT&CK |
| --- | --- | --- |
| Reconnaissance | Nothing in the logs | |
| Weaponization | A spreadsheet prepared for CVE-2017-11882 | |
| Delivery | Invoice email at 15:48 | T1566.001 Spearphishing Attachment |
| Exploitation | Excel starts Equation Editor at 16:15 | T1203 Exploitation for Client Execution |
| Installation | `network.exe` requested, JuicyPotato at 16:20 | T1105 Ingress Tool Transfer, T1134.001 Token Impersonation/Theft |
| Command and control | Not confirmed. The one outside connection I found fits the download | |
| Actions on objectives | Nothing in the logs | |

I found no trace of what `network.exe` did after the download, or of how JuicyPotato reached the computer. The likely story is that one brought the other, but that is a guess, and a report should say so.

## What a company can take from this

- **Update Office, or disable Equation Editor.** The flaw has had a fix since 2017. Computers that miss it remain easy targets.
- **Alert when `EQNEDT32.EXE` connects to the internet.** There is no good reason for it.
- **Stop Office from starting other programs,** but don't rely on that alone. Windows starts Equation Editor as a separate process, so test whether your rule catches it.
- **Look back when an alert fires.** The history of a computer can be more serious than the alert that led you there.

The alert was about Emotet. The bigger story had been waiting on the same computer for seven weeks.

## Sources

- [LetsDefend](https://letsdefend.io/), SOC109: Emotet Malware Detected
- [Equation Editor vulnerability, VU#421280](https://kb.cert.org/vuls/id/421280), CERT Coordination Center
- [JuicyPotato](https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=HackTool:Win32/JuicyPotato.A&ThreatID=2147905851), Microsoft
- [MITRE ATT&CK](https://attack.mitre.org/)
