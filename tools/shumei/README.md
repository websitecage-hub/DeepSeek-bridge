# Shumei spatial-select solver (DeepSeek login gate)

Vendored from https://github.com/ttwyce/deepseek-reverse-notes (tools/):
shumei_solver.py, sm_cv4.py, sm_solve.py, sm_verify_probe.py, sm_crypto.py.
Pure-HTTP solve: register -> image -> CV target -> DES JSONP verify -> rid.
Proven here: PASS on first attempt, 2.6-7.6 s.

Chain proven on this account:
  AWS WAF (solved, bridge/lib/waf.js) -> password login -> biz_code 14 + mfa_session_id
  -> guest PoW for /api/v0/users/mfa/create_verification_code (difficulty 20, solved)
  -> Shumei solve (rid, PASS) -> POST mfa/create_verification_code
  => still biz_code 2 RECAPTCHA_VERIFY_FAILED. Last inch unsolved.

Run: .venv/bin/python tools/shumei/run_solver.py  (needs numpy scipy requests cryptography Pillow)
