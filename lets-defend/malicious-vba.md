---
title: 'What the macro was hiding'
summary: 'A document contains a scrambled macro. I decode it in CyberChef, without running it, and read the attack plan step by step.'
platform: 'LetsDefend'
topic: 'Phishing analysis'
tools: ['CyberChef']
---

An employee receives an invoice by email, with a document attached. Inside the document is a macro, a small program written in Visual Basic for Applications (VBA). Nobody can read it, and that is the point.

In this LetsDefend challenge I had only the text of the macro. I didn't run it. I wanted to find out what it would do by reading it.

## Making it readable

The important words in the macro were scrambled, so that neither a person nor a simple scanner would notice them. I decoded them in CyberChef, a free tool for this kind of puzzle.

Two pieces stood out. A web address appeared near the beginning of the main function, and a reference to Windows' own management system near the end. A download at the start, an execution at the end. Everything in between had to connect the two.

## The plan, step by step

**1. Fetch a file.** The macro contacts `hxxps://tinyurl[.]com/g2z2gh6f` and asks for a file named `dropped.exe`. TinyURL is a normal link shortener. That is useful to an attacker, because the link hides where it really leads and the domain looks familiar.

**2. Use Windows' own tools for it.** The connection is made with `MSXML2.ServerXMLHTTP`, a Microsoft component for sending web requests. The attacker doesn't need to bring a download tool.

**3. Pretend to be a browser.** The request introduces itself like this:

```text
Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0)
```

That is Internet Explorer 6 on Windows 2000. The disguise is meant to look ordinary, but today it does the opposite. Hardly any real computer still says this.

**4. Save it to disk.** `ADODB.Stream`, another Microsoft component, takes the downloaded data and writes it to a file.

**5. Start it quietly.** The last piece is the most interesting one:

```text
winmgmts:\\.\root\cimv2:Win32_Process
```

This is Windows Management Instrumentation (WMI), which administrators use to manage computers. Here it starts the program. If the document started it directly, a security tool would see Office launching an unknown program, which is a well-known warning sign. Through WMI, the new program no longer appears as a child of Office.

## The attack on one page

| Step | What the macro contained | MITRE ATT&CK |
| --- | --- | --- |
| Open | A document that relies on a person opening it | T1204.002 Malicious File |
| Run | A VBA macro | T1059.005 Visual Basic |
| Hide | Scrambled text | T1027.010 Command Obfuscation |
| Download | `ServerXMLHTTP` requests `dropped.exe` | T1105 Ingress Tool Transfer, T1071.001 Web Protocols |
| Start | A new process created through WMI | T1047 Windows Management Instrumentation |

The macro shows what the attacker planned. I didn't have `dropped.exe` itself, so what it would have done stays open.

## What a company can take from this

- **Block macros in files that come from outside.** For most employees, nothing is lost.
- **Block programs started through WMI as well.** Microsoft Defender has [separate rules](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference) for programs started by Office and for programs started through WMI. This macro shows why one isn't enough. Test the WMI rule first, because some management software depends on it.
- **Search web logs for very old browsers.** Internet Explorer 6 in 2026 is either a museum piece or a disguise.
- **Be careful with link shorteners.** Resolve where they lead before trusting the familiar name.

None of the building blocks in this macro is malware. A web request, a file writer and a management tool all come from Microsoft. The attack is in the order they are used.

## Sources

- [Malicious VBA](https://app.letsdefend.io/challenge/Malicious-VBA), LetsDefend challenge by @RussianPanda
- [ServerXMLHTTP](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ms766431(v=vs.85)), Microsoft
- [MITRE ATT&CK](https://attack.mitre.org/)
