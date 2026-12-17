# Live verification — 2026-12-17

Both lanes serving real accounts through a single OpenAI-compatible endpoint,
at the same time, on the same host. Not a mock; not a recorded fixture.

```
GET /health
  chatgpt   usable=true  hasCredential=true
  deepseek  usable=true  token={valid:true, code:0}
```

```
POST /v1/chat/completions   {"model":"deepseek-chat", ...}
  {"choices":[{"message":{"content":"64"}}], "_lane":"deepseek"}

POST /v1/chat/completions   {"model":"gpt-4o", ...}
  {"choices":[{"message":{"content":"81"}}], "_lane":"chatgpt"}
```

Asked "8 times 8" and "9 times 9". Both answered correctly.

## What each lane actually did to get there

**deepseek** — sidecar TLS, then: token check (`code 0`) → `chat_session/create`
→ `chat/create_pow_challenge` (difficulty 144000) → DeepSeekHashV1 solved locally
→ `chat/completion` with `X-DS-PoW-Response` **and** a body carrying
`shumei_device_id` (89 chars), the full cookie jar, the captured
`accept-language`, and `x-client-version 2.10.2`.

**chatgpt** — browser session cookie → fresh 2098-char accessToken (`/api/auth/session`)
→ sentinel chat-requirements → 25-opcode Turnstile VM → SHA3-512 proof →
`f/conversation/prepare` for the 60-second conduit token → SSE conversation.

## The DeepSeek account

Captured 2026-12-14T10:27Z, **still alive 2026-12-17** and still answering. The
two previous accounts died within ~3 minutes of their first chat. The only thing
that changed was identity: the 89-char `shumei_device_id` in the body (instead of
a 63-char `smidV2` cookie value), the matching cookie jar, the real
`accept-language`, and `x-client-version 2.10.2`.

So it was never the datacenter IP. That theory is dead: the egress was India and
the identity was `en_IN` on every attempt, including the ones that died. The risk
engine objected to a client whose body device id disagreed with its own cookies.

## Reproduce

```bash
cd bridge
DEEPSEEK_TOKEN=$(node -e 'console.log(require("./.live-creds/deepseek.json").userToken)') \
DEEPSEEK_SHUMEI_ID=$(node -e 'console.log(require("./.live-creds/deepseek.json").shumei_device_id)') \
DEEPSEEK_DEVICE_ID=$(node -e 'console.log(require("./.live-creds/deepseek.json").device_id)') \
DEEPSEEK_ACCEPT_LANGUAGE="en-IN,en-US;q=0.9,en;q=0.8" \
ADMIN_KEY=k PORT=8099 DS_EGRESS=direct DS_NO_PROXY=1 node start.js

cd ../re_lab
CGPT_SESSION_COOKIE="$(cat .live-creds/cookie.txt)" \
CGPT_ACCOUNT_ID=6fa49d73-1a4f-4b4c-b679-b54ce89a0ab9 \
CGPT_DEVICE_ID=9cbb2120-19ae-44ff-938d-a30c819a8a91 \
PORT=8090 node unified/relay.js
```

Then `POST http://127.0.0.1:8090/v1/chat/completions` with either model family.
