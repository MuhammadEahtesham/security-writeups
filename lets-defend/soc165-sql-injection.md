---
title: 'Knocking until the server breaks'
summary: 'Someone tries to talk a web server into opening its database. I read the requests, and the errors that came back, to decide whether it worked.'
platform: 'LetsDefend'
topic: 'Web attack investigation'
tools: ['LetsDefend SIEM', 'Log management', 'IP reputation lookup']
---

On 25 February 2022 at 11:34, someone searches a company website for something nobody would normally search for: `" OR 1 = 1 -- -`.

An alert fires. This is SOC165, a simulated case on LetsDefend, and there are two questions to answer. Is this an attack? And if it is, did it work?

## Reading the request

The alert contained this address:

```text
https://172.16.17.18/search/?q=%22%20OR%201%20%3D%201%20--%20-
```

Browsers replace special characters in addresses with codes. `%22` is a quotation mark, `%20` a space and `%3D` an equals sign. Decoded, the search term is:

```text
" OR 1 = 1 -- -
```

This is SQL injection. If a website pastes a search term directly into a database query, the term can change the query itself. Each part has a job:

- `"` ends the text the website expected.
- `OR 1 = 1` adds a condition that is always true, so the database may return everything.
- `-- -` turns the rest of the original query into a comment.

Nobody types this by accident. The first question was answered.

## Who was asking

The requests came from `167.99.169.17` and went to `172.16.17.18`, a server called `WebServer1001`. A reputation check listed the sender as malicious. The address belongs to DigitalOcean, a company that rents out servers.

That tells me where the traffic came from, not who sent it. Anyone can rent a server for a few hours.

## Did it work?

The alert showed one request. The logs showed that the attacker kept trying, with one SQL injection attempt after another.

The server gave the same answer to the injection attempts: status `500`, an internal server error. A successful attack would more likely have shown a normal page, status `200`, with more data in it than usual. I found no sign of that, so I judged this a real attack that did not succeed.

An error is not a clean result, though. A `500` means the server failed while handling the input. It may be that the quotation mark reached the database query and broke it. This attacker got nothing, but a more patient one might read those errors as encouragement.

In MITRE ATT&CK, this is T1190, Exploit Public-Facing Application.

## What a company can take from this

- **Fix the code, not only the firewall.** Parameterized queries keep the search term and the database command apart, so input can't become a command.
- **Follow up on the errors.** Developers should find out why a quotation mark can make the search page fail.
- **Block the address, but expect another.** A rented server is easy to replace.
- **Compare answers, not only requests.** Status codes and response sizes show quickly whether one attempt was different from the rest.

The request tells you what the attacker wanted. The response tells you what they got.

## Sources

- [LetsDefend](https://letsdefend.io/), SOC165: Possible SQL Injection Payload Detected
- [Exploit Public-Facing Application, T1190](https://attack.mitre.org/techniques/T1190/), MITRE ATT&CK
