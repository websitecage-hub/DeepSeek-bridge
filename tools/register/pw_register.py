import re, sys, time, json, requests, os
sys.path.insert(0, "/home/codespace/Dshtest")
from playwright.sync_api import sync_playwright
EXE="/home/codespace/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
KEY=os.environ.get("GEMINI_API_KEY","")
GMAIL_USER="wap58130@gmail.com"; GMAIL_APP=os.environ.get("GMAIL_APP_PASS","")
MENU='button[aria-label*="Accessibility"], button[aria-label*="无障碍"], button[aria-label*="hCaptcha"], button[aria-label*="hcaptcha"]'
NEXT=['next','verify','submit','continue']
EMAIL = sys.argv[1]; PASSWORD = sys.argv[2] if len(sys.argv)>2 else "Anshusingh99x"
DS = json.load(open("/home/codespace/Dshtest/bridge/.live-creds/deepseek.json"))
SHUMEI = DS["shumei_device_id"]  # 89 chars, "B" + 88 base64
cap={}
def ask(q):
    r=requests.post("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
        headers={"x-goog-api-key":KEY,"content-type":"application/json"},
        json={"contents":[{"parts":[{"text":f"Answer this hCaptcha accessibility question with the shortest correct answer (one word/number). Question: {q}\nReply with ONLY the answer."}]}],"generationConfig":{"temperature":0,"maxOutputTokens":30}}, timeout=60)
    try: return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip().split("\n")[0].strip().strip('"')
    except Exception: return ""
def frame_of(p):
    for f in p.frames:
        if "hcaptcha" in f.url and "#frame=" in f.url: return f
    return None
def solve_captcha(p):
    f=frame_of(p)
    if not f: return False
    for attempt in range(4):
        try:
            if f.query_selector("input.input-field"): break
        except Exception: pass
        try:
            btn=f.query_selector(MENU)
            if btn: btn.click(force=True)
        except Exception: pass
        time.sleep(0.4)
        try: f.get_by_text(re.compile(r"accessibility challenge|无障碍挑战", re.I)).first.click(timeout=2500, force=True)
        except Exception: pass
        time.sleep(1.2); f=frame_of(p)
        if not f: return False
    for qi in range(3):
        try: body=f.locator("body").inner_text()
        except Exception: body=""
        lines=[l.strip() for l in body.split("\n") if l.strip() and not re.search(r"please try again|skip|^en$|verify|next|question \d of \d", l.strip(), re.I)]
        q=" ".join(lines)[:300]
        if not q: break
        ans=ask(q); print(f"  q{qi+1}: {q[:55]} -> {ans}")
        inp=f.query_selector("input.input-field")
        if not inp: break
        inp.click(force=True); inp.fill(ans); p.wait_for_timeout(120)
        for el in f.query_selector_all("div.button, button"):
            try:
                t=(el.inner_text() or "").strip().lower()
                if t in NEXT: el.click(force=True); break
            except Exception: pass
        p.wait_for_timeout(700)
    return True

with sync_playwright() as pw:
    b=pw.chromium.launch(executable_path=EXE, headless=True, args=["--no-sandbox","--disable-blink-features=AutomationControlled"])
    PX=proxy_from_env()
    ctx=b.new_context(locale="en-IN", timezone_id="Asia/Kolkata", user_agent=UA, viewport={"width":1366,"height":900}, **({"proxy":PX} if PX else {}))
    print("PROXY:", PX["server"] if PX else "(direct)")
    ctx.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined});")
    ctx.route("**/api/v0/users/mfa/trusted_device/**", lambda r: r.abort())
    def fix_register(route):
        try:
            body = json.loads(route.request.post_data or "{}")
            old = body.get("device_id")
            body["device_id"] = SHUMEI
            print("  PATCH register device_id:", str(old)[:12], "->", SHUMEI[:12], "len", len(SHUMEI))
            route.continue_(post_data=json.dumps(body))
        except Exception as e:
            print("  route err", str(e)[:80]); route.continue_()
    p=ctx.new_page()
    def on_resp(r):
        if "/api/v0/users/" in r.url:
            try:
                print("  NET", r.status, r.url.split("/api/v0")[-1].split("?")[0], (r.text() or "")[:160].replace("\n"," "))
            except Exception: pass
            try:
                j=json.loads(r.text()); bd=(j.get("data") or {}).get("biz_data") or {}
                if isinstance(bd,dict):
                    if bd.get("mfa_ticket"): cap["mfa_ticket"]=bd["mfa_ticket"]
                    if (bd.get("user") or {}).get("token"): cap["token"]=bd["user"]["token"]
            except Exception: pass
    ctx.on("response", on_resp)
    p.goto("https://chat.deepseek.com/sign_up", wait_until="domcontentloaded", timeout=60000)
    p.wait_for_timeout(3000)
    ins=p.locator("input")
    ins.nth(0).fill(EMAIL); ins.nth(1).fill(PASSWORD); ins.nth(2).fill(PASSWORD)
    p.wait_for_timeout(300)
    SEND_T0 = time.time()
    p.locator('text="Send code"').last.click()
    p.wait_for_timeout(5000)
    print("captcha solving…")
    solve_captcha(p)
    p.wait_for_timeout(3500)
    txt=p.locator("body").inner_text()
    print("sent?", "code has been sent" in txt or "sent" in txt.lower())
    # read code
    code=None
    from ds_email_code import fetch_code
    for i in range(50):
        try: code=fetch_code(GMAIL_USER, GMAIL_APP, since_seconds=600, after_ts=SEND_T0-5)
        except Exception as e: code=None
        if code: break
        time.sleep(8)
    print("code:", code)
    if code:
        try:
            p.locator('input[placeholder*="Code" i]').first.fill(code)
            p.wait_for_timeout(300)
            p.locator('text="Sign up"').last.click()
        except Exception as e: print("signup click err", str(e)[:100])
        p.wait_for_timeout(9000)
    try: print("PAGE:", p.locator("body").inner_text()[:300].replace("\n"," | "))
    except Exception: pass
    tok=p.evaluate("() => { try { return JSON.parse(localStorage.getItem('userToken')).value } catch(e){ return '' } }")
    if tok: cap["token"]=tok
    print("url:", p.url, "| keys:", list(cap.keys()), "| token len:", len(cap.get("token","")))
    if cap.get("token"):
        out={"email":EMAIL,"password":PASSWORD,**cap}
        fn=f"/home/codespace/Dshtest/.acct_{re.sub(r'[^a-z0-9]','_',EMAIL.lower())}.json"
        open(fn,"w").write(json.dumps(out)); os.chmod(fn,0o600)
        print("saved", fn)
        b.close()

