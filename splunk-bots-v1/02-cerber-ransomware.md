---
title: 'It started with a USB stick'
summary: 'One document on a USB drive leads to encrypted files. I follow the Cerber ransomware through DNS, Sysmon and Suricata logs to a picture that was more than a picture.'
platform: 'Splunk Boss of the SOC v1'
topic: 'Ransomware investigation'
tools: ['Splunk', 'Sysmon', 'Suricata', 'Splunk Stream']
---

On 24 August 2016, Bob Smith plugs a USB drive into his Windows workstation and opens a document called `Miranda_Tate_unveiled.dotm`. About half an hour later, his computer is being sent to a ransom page.

Bob works at the fictional Wayne Enterprises, and this is the second scenario of Boss of the SOC (BOTS) version 1, a public training dataset from Splunk. My job was to work out what happened between the document and the ransom demand.

## Finding Bob's computer

All I had at first was a computer name, `we8105desk`. I went through the log sources one after another until a Nessus vulnerability scan gave me its address: `192.168.250.100`. From then on I could follow the machine through every other log.

## Too much noise

A Windows computer asks for a surprising number of domain names, even when nobody is using it. My first look at the DNS logs led me down a rabbit hole of strange-looking strings that turned out to have nothing to do with the attack.

So I turned the question around. Instead of searching for something bad, I removed everything I could explain.

```spl
index="botsv1" sourcetype="stream:dns" earliest="08/24/2016:00:00:00"
| where src_ip="192.168.250.100" and isnotnull(query) AND query!=""
    and NOT like(query, "%.in-addr.arpa%")
    and NOT like(query, "%.waynecorpinc.local%")
    and NOT like(query, "%microsoft%")
| sort + _time
| table _time, dest_ip, query
```

Two names in what was left framed the attack:

- `solidaritedeproximite[.]org` was the first suspicious one. This is where the malware came from.
- `cerberhhyed5frqa.xmfir0[.]win` came at the end, at 17:15. Cerber sends its victims to addresses like this to pay. They act as a bridge to a hidden site on the Tor network, so the victim needs no special browser.

## A script inside a command

Sysmon records which program starts which, and it filled in the middle of the story. I searched for scripts on Bob's machine and found one enormous command. In a single line, `cmd.exe` wrote a Visual Basic script to disk and started it. The script was deliberately hard to read, with random names, mixed capitals and lines that do nothing.

The chain looked like this:

1. `cmd.exe` writes and starts `20429.vbs`.
2. The script launches `121214.tmp`.

A file ending in `.tmp` should be temporary data. Here it was a running program.

## A picture that was more than a picture

What had the script downloaded? I asked Suricata, the intrusion detection system, which files it had seen going to Bob's computer.

```spl
index="botsv1" sourcetype="suricata" ("we8105desk" OR "192.168.250.100") event_type=fileinfo
| table filename
```

The answer was `mhtr.jpg`. Ransomware code had arrived dressed as an image. Hiding data inside something harmless is called steganography, and it works because nobody is surprised when a computer downloads a picture.

Suricata had noticed the attack too. Three of its Cerber rules fired. The one that fired least often, signature `2816763`, had caught the malware checking in with its operators. The quietest alert can be an important one.

## Beyond one computer

Ransomware on one laptop is a bad day. Ransomware that reaches a file server is a bad month. My first attempt, searching the Windows security logs, went nowhere. Then I remembered that Windows shares files over SMB, on port 445.

```spl
index=botsv1 (we8105desk OR 192.168.250.100) sourcetype="stream:smb" src_ip="192.168.250.100"
| stats count by dest_ip, dest_port
```

That led me to `192.168.250.20`, and Sysmon gave me its name: `we9041srv`. Bob's computer had been connected to the company's file server during the outbreak.

The lab then asks how many PDF files were encrypted on that server. I spent a long time on it and did not solve it, so I left it open. <mark>Optional: go back and solve it, then replace this paragraph.</mark>

## The attack on one page

| Step | What the logs showed | MITRE ATT&CK |
| --- | --- | --- |
| Arrive | A document on a USB drive | T1091 Replication Through Removable Media (closest match) |
| Open | Bob opens `Miranda_Tate_unveiled.dotm` | T1204.002 Malicious File |
| Run | `cmd.exe` writes and starts a script | T1059.003 Windows Command Shell, T1059.005 Visual Basic |
| Hide | Scrambled script, code inside `mhtr.jpg` | T1027.010 Command Obfuscation, T1027.003 Steganography |
| Download | `mhtr.jpg` from an outside website | T1105 Ingress Tool Transfer |
| Encrypt | Files in Bob's profile | T1486 Data Encrypted for Impact |

## What a company can take from this

- **Stop Office from starting other programs.** A document has little reason to launch `cmd.exe`. Microsoft Defender has [a rule that blocks exactly this](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference).
- **Decide who may use USB drives.** Where they aren't needed, block them.
- **Alert on odd parents and children.** `cmd.exe` starting a script that starts a `.tmp` file is rare in normal work and easy to describe in a detection rule.
- **Limit what one user can change on a file server,** and keep backups that no workstation can reach.

What stayed with me is the order of things. The ransom demand is what everyone sees, but the USB drive, the script, the strange domain and the fake picture all came first. Each was a chance to stop the attack.

## Sources

I worked through this lab with hints from the competition and got help where I was stuck.

- [BOTS v1 dataset](https://github.com/splunk/botsv1) by Ryan Kovar, David Herrald and James Brodsky, Splunk
- [Ransomware investigation using Splunk: BOTS v1 scenario 2](https://medium.com/@m00hamedw0rk/ransomware-investigation-using-splunk-botsv1-scenario-2-walkthrough-23465aa33c71) by m00hamedw0rk
- [Removable devices connected to a machine](https://lantern.splunk.com/Security_Use_Cases/Advanced_Threat_Detection/Investigating_a_ransomware_attack/Removable_devices_connected_to_a_machine), Splunk Lantern
- [How Cerber's payment domains work](https://spletinckx.github.io/papers/cns18_pletinckx.pdf), research paper (PDF)
- [MITRE ATT&CK](https://attack.mitre.org/)
