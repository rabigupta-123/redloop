---
name: ctf-flag-hunter
description: Fast CTF flag-hunting and offensive writeup methodology across Web, API, Auth, Crypto, Forensics, Pwn, and Privilege Escalation.
---

# CTF Flag Hunter (Fast-Path Methodology)

Use this playbook to locate and capture flags (`flag{...}`, `CTF{...}`, `HTB{...}`, `THM{...}`) as quickly as possible.

## 1. Consult RedLoop Brain & Writeup RAG First
- Call `knowledge_lookup(source="ctf", query="<service/port/tech/challenge>")` for known HTB/THM/Red-Team writeup patterns.
- Call `knowledge_lookup(source="wstg", query="<vuln>")` or `knowledge_lookup(source="attack", query="<technique>")` when planning exploitation.

## 2. Rapid Enumeration & Flag Grepping
- **Local / Downloaded Files / Artifacts:**
  - Always check strings, metadata, hidden files, git history, and decode base64/hex/rot13/JWT immediately:
    `rg -a -i -E "(flag|ctf|htb|thm)\{[^}]+\}" .`
- **Network / Web Services:**
  - Run fast port/service fingerprint (`nmap -sV -T4`, `httpx`), check `robots.txt`, `.git/`, `.env`, `sitemap.xml`, source comments, JS bundles, and response headers.
  - Test default/weak credentials (`admin:admin`, `guest`, Redis/FTP/SMB anonymous) before brute-forcing.

## 3. High-Yield Flag Paths by Category
- **Web / API:** IDOR (`/api/users/1`, `/profile?id=`), LFI/path traversal (`../../etc/passwd`, `php://filter`), SSTI (`{{7*7}}`), SQLi auth bypass & union, SSRF (`127.0.0.1`, metadata), JWT `alg=none` / weak secret, deserialization.
- **Linux / Privesc:** `id`, `sudo -l`, `find / -perm -4000 2>/dev/null`, `getcap -r / 2>/dev/null`, readable `/etc/shadow`, cronjobs, env vars (`env`), `/root/root.txt`, `/home/*/user.txt`.
- **Crypto / Forensics:** `file`, `exiftool`, `binwalk -e`, `strings`, `steghide`, `tshark`/`pcap` HTTP stream extraction, XOR/RSA small-e/Wiener.
- **Binary / Reverse:** Use `ghidra_*` tools (`ghidra_decompile`, `ghidra_strings`) or `objdump`/`radare2`/`gdb` to locate `main`, `win()`, or `strcmp` flag checks.

## 4. Record & Prove
- Record every discovered clue with `record_fact`, store captured flags in `report_finding` with verbatim proof, and close via `prove_goal`.
