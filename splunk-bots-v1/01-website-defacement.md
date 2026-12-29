
**Title:** The answer was in the traffic going out

**Summary:** A Joomla website is scanned, broken into and defaced. I retrace the attack in Splunk, including the part where I looked in the wrong direction.

**Platform:** Splunk Boss of the SOC v1

**Topic:** Web attack investigation

**Tools:** Splunk, Sysmon, Suricata, CyberChef


Somebody has defaced imreallynotbatman.com. The site belongs to the fictional Wayne Enterprises, and a group calling itself Po1s0n1vy is the suspect. What remains is a pile of logs in Splunk and one question: how did they do it?

This is the first scenario of Boss of the SOC (BOTS) version 1, a public training dataset from Splunk.

## Someone is knocking on every door

I started by asking who was talking to the website.

```spl
index=botsv1 sourcetype="stream:http" imreallynotbatman.com
| stats count by c_ip
```

One address stood out: `40.80.148.42`. Its requests gave away two more things. The paths contained `/joomla/`, so the site runs on Joomla. The requests also carried the name of Acunetix, a commercial web vulnerability scanner. The attacker was trying the doors one by one to see which was unlocked.

## Two addresses, two jobs

Next I looked for password guessing. A login form sends its data with a POST request, so I counted those by sender.

```spl
index=botsv1 sourcetype=stream:http dest_ip=192.168.250.70
| where http_method="POST"
| stats count by src_ip
```

I expected the scanner's address to be the answer. It wasn't. The guessing came from a second address, `23.22.63.114`. If I had blocked only the first one, the password attack would have carried on.

The passwords themselves were readable in the form data, so I pulled them out.

```spl
index=botsv1 sourcetype=stream:http "username=admin"
| where http_method="POST"
| rex field=form_data "passwd=(?P<password>[^&]+)"
| stats count by password
| where count > 1
```

There were 413 login attempts and 412 different passwords, starting with `12345678`. Only one password appeared twice: `batman`.

That repeat tells the story. The first `batman`, at 21:46:33, was the guessing tool finding the right password. The second, at 21:48:05, was the attacker using it to log in. Between the guess and the break-in lay 92 seconds.

## Moving in

With the admin password, the attacker could use Joomla the way an administrator does. One POST request to the admin area caught my eye because its `install_package` field contained scrambled PHP code. I worked on it in CyberChef and recognised a web shell: a small script that lets an attacker run commands on the server through ordinary web requests. It had been sent through Joomla's own extension installer.

A second upload was a Windows program named `3791.exe`. Suricata, the intrusion detection system, linked it to Swrort, a family of backdoors. Sysmon had recorded the program running, along with its MD5 hash: `AAE3F5A29935E6ABCC2C2754D12A9AF0`.

## Looking the wrong way

I still had no defacement file. I had assumed it would be a `.php` or `.html` page that the attacker uploaded, so I kept searching the requests coming *into* the server. I exhausted myself and found nothing.

A walkthrough turned me around, with one short query:

```spl
index=botsv1 sourcetype=stream:http src_ip=192.168.250.70
```

Here the web server is the *sender*. It had gone out and fetched `poisonivy-is-coming-for-you-batman.jpeg` from `prankglassinebracket.jumpingcrab[.]com`, on port 1337. That name uses dynamic DNS, which lets an attacker move it to a new address quickly. On this day it pointed to `23.22.63.114`, the same address that had guessed the password.

## The attack on one page

| Step | What the logs showed | MITRE ATT&CK |
| --- | --- | --- |
| Scan | Acunetix requests from `40.80.148.42` | T1595.002 Vulnerability Scanning |
| Guess | 412 different passwords from `23.22.63.114` | T1110.001 Password Guessing |
| Log in | `batman` used again 92 seconds later | T1078 Valid Accounts |
| Stay | PHP web shell sent through the extension installer | T1505.003 Web Shell |
| Bring tools | `3791.exe` uploaded and run | T1105 Ingress Tool Transfer |
| Deface | Image fetched from the attacker's server | T1491.002 External Defacement |

## What a company can take from this

- **Slow down guessing.** Login limits and a second factor on the admin page would have made one weak password far less useful.
- **Hide the admin page.** It rarely needs to be reachable from the whole internet.
- **Alert on success after failure.** Hundreds of failed logins are noise. A successful login right after them is an incident.
- **Watch what your servers fetch.** A web server mostly answers. When it starts downloading files from an unknown address on port 1337, someone should know within minutes.

The last point is the one I kept. I had spent my time on what came in, and the answer was in what went out.

## Sources

I worked through this lab with hints and got help where I was stuck. The query that found the defacement image came from a tutorial.

- [BOTS v1 dataset](https://github.com/splunk/botsv1) by Ryan Kovar, David Herrald and James Brodsky, Splunk
- [Cracking Samsclass BOTSv1](https://medium.com/@jessicajoseph_29625/cracking-samsclass-botsv1-a-2025-guide-to-threat-hunting-with-splunk-7e9e91840210) by Jessica Joseph
- [Reconstructing a website defacement](https://lantern.splunk.com/Security_Use_Cases/Threat_Investigation/Reconstructing_a_website_defacement), Splunk Lantern
- [MITRE ATT&CK](https://attack.mitre.org/)
