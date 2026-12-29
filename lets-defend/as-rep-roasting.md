---
title: 'A ticket for anyone who asked'
summary: 'One Active Directory account hands out crackable data without asking for a password first. I follow the attack from the domain controller to the first command.'
platform: 'LetsDefend'
topic: 'Incident response'
tools: ['Event Log Explorer', 'Windows Security logs', 'Prefetch']
---

At 14:42:44 UTC on 5 October 2024, a computer at `192.168.110.129` asks a domain controller for a Kerberos ticket in the name of a user called Corrado. It doesn't prove that it is Corrado. The domain controller answers anyway.

This is a LetsDefend lab about AS-REP roasting, an attack on Windows logins that I already knew from my CDSA training. I had two sets of logs, one from the domain controller and one from Corrado's computer, and had to connect them.

## Why the domain controller answered

Normally, a user who wants a Kerberos ticket first has to prove they know the password. Their computer encrypts the current time with a key made from the password, and the domain controller checks it. This step is called pre-authentication.

It can be switched off for an account. Then anyone on the network can ask for a ticket in that user's name, and part of the reply is encrypted with a key made from the user's password. The attacker takes that reply home and guesses passwords against it. No failed logins, no locked account.

## Finding the request

Windows records every request for a first Kerberos ticket as event 4768. I opened the domain controller's log in Event Log Explorer, which I find easier to filter than the built-in Event Viewer, and narrowed it down:

- **Event ID:** 4768
- **Pre-Authentication Type:** 0, meaning there was none

The event that remained had everything I needed:

| Field | Value |
| --- | --- |
| Time | 2024-10-05 14:42:44 UTC |
| Account | Corrado |
| Account SID | `S-1-5-21-3079141193-1468241477-2901848075-1108` |
| Source | `192.168.110.129`, port `49684` |
| Ticket encryption | `0x17`, RC4-HMAC |

The last row matters. Modern Windows normally uses AES, shown as `0x12`. RC4 is older, and passwords behind it can be guessed much faster, so attackers like to ask for it. No pre-authentication and RC4 together are a strong sign of AS-REP roasting.

The SID is worth writing down too. A user can be renamed, but the SID stays the same, so it is the safer way to follow an account through different logs.

## Six minutes later

The lab says the attacker cracked the password and used it, so I moved to the logs from Corrado's computer. I searched for successful logons, event 4624, coming from the same address.

The first one was at 14:48:58, a little over six minutes after the ticket request. It was logon type 3, a logon over the network with no one sitting at the screen.

One detail deserves care. The account on this event was `ANONYMOUS LOGON`, with the SID `S-1-5-7`, not Corrado. It shows that the attacker's computer had reached the machine. By itself, it doesn't show that the cracked password worked.

## Hours in the wrong log

The next question was what the attacker did first. I searched the same event logs for hours and found nothing.

The answer was in a different kind of evidence. Windows keeps small Prefetch files to help programs start faster, and they also record when a program was run. For an investigator, they are a diary that nobody meant to write. They gave me the time of the attacker's first command: 15:01:28, less than 19 minutes after the ticket request.

## The attack on one page

| Time (UTC) | What the evidence showed | MITRE ATT&CK |
| --- | --- | --- |
| 14:42:44 | Ticket requested for Corrado without pre-authentication, RC4 | T1558.004 AS-REP Roasting |
| In between | Password cracked offline, according to the lab | T1110.002 Password Cracking |
| 14:48:58 | First network logon from the same address | T1078.002 Domain Accounts (from the lab's story) |
| 15:01:28 | First command on Corrado's computer | Prefetch evidence |

## What a company can take from this

- **Find accounts without pre-authentication.** The setting is called "Do not require Kerberos preauthentication". Few accounts need it, and every one that has it is open to this attack.
- **Alert on event 4768 with pre-authentication type 0.** Add RC4 encryption to the rule to raise its priority.
- **Move from RC4 to AES,** after checking which old systems still depend on it.
- **Use long passwords.** The guessing happens where you can't see it, so a password that takes too long to guess is the last defence.

I took two things from this lab. One quiet event on the domain controller was the best warning anyone would get. And when a log has no answer after an hour, the better question is where else Windows might have written it down.

## Sources

- [LetsDefend](https://letsdefend.io/), AS-REP challenge
- [AS-REP Roasting, T1558.004](https://attack.mitre.org/techniques/T1558/004/), MITRE ATT&CK
- [Event 4768: a Kerberos authentication ticket was requested](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4768), Microsoft
