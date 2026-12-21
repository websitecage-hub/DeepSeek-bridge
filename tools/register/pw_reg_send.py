import re, sys, time, json, requests, os
sys.path.insert(0, "/home/codespace/Dshtest")
from playwright.sync_api import sync_playwright
EXE="/home/codespace/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome"
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
KEY=os.environ.get("GEMINI_API_KEY","")
GMAIL_USER="wap58130@gmail.com"; GMAIL_APP=os.environ.get("GMAIL_APP_PASS","")
MENU='button[aria-label*="Accessibility"], button[aria-label*="无障碍"], button[aria-label*="hCaptcha"], button[aria-label*="hcaptcha"]'
NEXT=['next','verify','submit','continue']
EMAIL=sys.argv[1]; PASSWORD=sys.argv[2] if len(sys.argv)>2 else "Anshusingh99x"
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
with sync_playwright() as pw:
    b=pw.chromium.launch(executable_path=EXE, headless=True, args=["--no-sandbox","--disable-blink-features=AutomationControlled"])
    ctx=b.new_context(locale="en-IN", timezone_id="Asia/Kolkata", user_agent=UA, viewport={"width":1366,"height":900})
    ctx.add_init_script("Object.defineProperty(navigator,'webdriver',{get:()=>undefined});")
    p=ctx.new_page()
    p.goto("https://chat.deepseek.com/sign_up", wait_until="domcontentloaded", timeout=60000)
    p.wait_for_timeout(3000)
    ins=p.locator("input"); ins.nth(0).fill(EMAIL); ins.nth(1).fill(PASSWORD); ins.nth(2).fill(PASSWORD)
    p.wait_for_timeout(300)
    T0=time.time()
    p.locator('text="Send code"').last.click()
    p.wait_for_timeout(5000)
    f=frame_of(p)
    for attempt in range(4):
        if not f: break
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
    for qi in range(3):
        try: body=f.locator("body").inner_text()
        except Exception: body=""
        lines=[l.strip() for l in body.split("\n") if l.strip() and not re.search(r"please try again|skip|^en$|verify|next|question \d of \d", l.strip(), re.I)]
        q=" ".join(lines)[:300]
        if not q: break
        ans=ask(q); print(f"q{qi+1} -> {ans}")
        inp=f.query_selector("input.input-field")
        if not inp: break
        inp.click(force=True); inp.fill(ans); p.wait_for_timeout(120)
        for el in f.query_selector_all("div.button, button"):
            try:
                t=(el.inner_text() or "").strip().lower()
                if t in NEXT: el.click(force=True); break
            except Exception: pass
        p.wait_for_timeout(700)
    p.wait_for_timeout(3000)
    code=None
    from ds_email_code import fetch_code
    for i in range(50):
        try: code=fetch_code(GMAIL_USER, GMAIL_APP, since_seconds=600, after_ts=T0-5)
        except Exception: code=None
        if code: break
        time.sleep(8)
    print("code:", code)
    if code:
        json.dump({"email":EMAIL,"password":PASSWORD,"code":code}, open("/home/codespace/Dshtest/.reg_pending.json","w"))
        os.chmod("/home/codespace/Dshtest/.reg_pending.json",0o600)
        print("saved .reg_pending.json")
    b.close()
