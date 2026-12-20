#!/usr/bin/env python3
"""Read the DeepSeek verification code from a Gmail inbox over IMAP.

Creds (env or args):
  GMAIL_USER        e.g. wap58130@gmail.com
  GMAIL_APP_PASS    16-char Google App Password (NOT the account password)

Usage:
  python ds_email_code.py                 # print latest DeepSeek code
  python ds_email_code.py --wait 180      # poll up to 180s for a fresh code
  python ds_email_code.py --since 600     # only messages from the last 10 min
"""
import argparse, email, imaplib, os, re, sys, time
from email.header import decode_header

HOST, PORT = "imap.gmail.com", 993

def _decode(s):
    out = []
    for part, enc in decode_header(s or ""):
        if isinstance(part, bytes):
            out.append(part.decode(enc or "utf-8", "replace"))
        else:
            out.append(part)
    return "".join(out)

def _body_text(msg):
    parts = []
    if msg.is_multipart():
        for p in msg.walk():
            if p.get_content_type() in ("text/plain", "text/html"):
                try: parts.append(p.get_payload(decode=True).decode(p.get_content_charset() or "utf-8", "replace"))
                except Exception: pass
    else:
        try: parts.append(msg.get_payload(decode=True).decode(msg.get_content_charset() or "utf-8", "replace"))
        except Exception: pass
    return "\n".join(parts)

def fetch_code(user, app_pass, since_seconds=600, debug=False):
    c = imaplib.IMAP4_SSL(HOST, PORT, timeout=30)
    c.login(user, app_pass)
    c.select("INBOX", readonly=True)
    typ, data = c.search(None, "ALL")
    ids = (data[0].split() if data and data[0] else [])[-25:]
    found = None
    now = time.time()
    for mid in reversed(ids):
        typ, d = c.fetch(mid, "(RFC822)")
        if typ != "OK" or not d: continue
        msg = email.message_from_bytes(d[0][1])
        ts = email.utils.parsedate_to_datetime(msg.get("Date")).timestamp() if msg.get("Date") else 0
        if since_seconds and ts and (now - ts) > since_seconds: continue
        frm = _decode(msg.get("From"))
        subj = _decode(msg.get("Subject"))
        body = _body_text(msg)
        if debug: print("  mail:", frm, "|", subj[:60], "| age:", int(now-ts), "s")
        if "deepseek" in (frm + " " + subj + " " + body).lower():
            m = re.search(r"\b(\d{6})\b", body) or re.search(r"\b(\d{6})\b", subj)
            if m:
                found = m.group(1); break
    c.logout()
    return found

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", default=os.environ.get("GMAIL_USER", ""))
    ap.add_argument("--pass", dest="pw", default=os.environ.get("GMAIL_APP_PASS", ""))
    ap.add_argument("--since", type=int, default=600)
    ap.add_argument("--wait", type=int, default=0)
    ap.add_argument("--debug", action="store_true")
    a = ap.parse_args()
    if not a.user or not a.pw:
        sys.exit("need --user and --pass (or GMAIL_USER / GMAIL_APP_PASS)")
    deadline = time.time() + a.wait
    while True:
        try:
            code = fetch_code(a.user, a.pw, a.since, a.debug)
        except Exception as e:
            print("IMAP error:", type(e).__name__, str(e)[:120]); code = None
        if code:
            print(code); return
        if time.time() >= deadline:
            print("no code found"); sys.exit(1)
        time.sleep(5)

if __name__ == "__main__":
    main()
