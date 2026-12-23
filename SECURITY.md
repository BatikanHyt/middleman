# Security

Please do not report a vulnerability in a public issue. Use "Report a
vulnerability" on the Security tab of this repository, which only the maintainer
can read. Say which version you use and how to reproduce the problem.

These are examples of vulnerabilities:

- a client or server can crash the proxy or use up its memory
- the proxy and a server disagree about where a request ends (request smuggling)
- the traffic, login or certificate key of one client reaches another

With `Config.AllowMalformed`, broken messages pass on purpose. That alone is not
a vulnerability.
