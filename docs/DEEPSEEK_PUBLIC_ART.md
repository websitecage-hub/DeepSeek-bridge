# DeepSeek: public prior art, and where it stops

Survey run 2026-12-12 against GitHub (unauth search API) plus source reads of every
repo cloned into `../research/gh/`. Nothing here is hearsay: each claim names the file
it came from, and the repo is on disk.

## The one-line summary

**Nobody has solved token re-mint.** Every public project requires a human to paste a
`userToken` out of a browser, treats expiry as fatal, and tells you to use a throwaway
account. The PoW layer, by contrast, is fully solved in public and I verified our port
against it. So the split is: *transport and PoW are commodity; re-mint is the novel
part, and it is exactly what this goal needs.*

## The repos, ranked by usefulness to us

| repo | ★ | what it gives us | verdict |
|---|---|---|---|
| `AmanCode22/deeperseeker` | 228 | own-account web session → OpenAI+Anthropic API. The closest thing to our target. **Archived** | read it, it is the state of the art |
| `AmanCode22/deepseek_pow_solver` | – | clean-room Rust/wasm DeepSeekHashV1 + a published test vector | **verified our PoW** |
| `masterzerno-commits/deepseek-2api` | 5 | independent Go DeepSeekHashV1 sponge | second confirmation |
| `reth-team/OpenSeek` | 1 | Python solver + header construction | third confirmation |
| `LYmycot/deepseek-web-api-reverse` | 0 | a written RE walkthrough (DevTools → wasm → local port) | the method, documented |
| `xtekky/deepseek4free` | 411 | PoW + chat completion wrapper, tests | good structure |
| `xushaohuaq/deepseek-web-api-proxy` | 0 | Chrome extension that captures `token`, `ds_session_id`, `smidV2` | **the capture recipe** |
| `rabilrbl/deepseek-api` | 82 | chat wrapper, JWT-expiry timer | confirms expiry is the pain point |
| `smkttl/deepseek-api` | 23 | older web-interface wrapper | historical |

## What deeperseeker actually does (the honest version)

`functions.py` is the interesting file. It stores, per token, three things:

```
token        # the userToken the human pasted
device_id    # uuid4() — NOT the shumei id
shumei_id    # "B" + <88-char shumei id>
```

And it holds one **shared** `aws-waf-token` cookie, read from a cookie file or
`DEEPSEEKER_WAF_COOKIE`, with an `expiry` field and a regeneration path
(`_read_cookie_file`, `get_cookies`) — plus a per-token *isolated* cookie jar
(`get_isolated_cookies_for_token`). Its own test names the model outright:
`tests/test_waf_shared_shumei_stealth.py` — *"waf shared across tokens while shumei
isolated"*. That is the design in one sentence.

Three things follow, and they are the useful part:

1. **The WAF token is shared; the Shumei fingerprint is per-account.** Sharing the
   `aws-waf-token` across accounts is what the working implementation does. The thing
   that must be unique per account is `smidV2` / `shumei_id` and `device_id`.
2. **`generate_device_id()` is a plain `uuid4()`** and `is_valid_deepseek_device_id`
   checks a UUIDv4 regex. So the *API-body* `device_id` is a UUID. The `B`-prefixed
   88-char value is the **Shumei** id, stored separately, and sent as the `smidV2`
   cookie with the `B`/`D` prefix **stripped** (`_strip_shumei_b_prefix`). Both values
   exist; they are not the same field. Our earlier note conflated them.
3. **They never refresh.** There is no refresh call anywhere in the repo. A captured
   `userToken` is used until it dies, then the pool cools the token down and asks for a
   new one. Their README says web sessions last ~1–2 h.

## The README that tells you the timeline

> "Due to restrictions and limits applied on deepseek after November start it's very
> difficult to maintain this reverse proxy so I am archiving it."
> — `deeperseeker/README.md`

with issues #105/#106 and PR #107 as the running record of the anti-bot work. That is
the same November hardening whose fingerprints we have been tripping: the guest
challenge, the request-body envelope, per-target MFA, the AWS WAF rule on login.

## What the public repos do NOT contain

Grepped all ten clones for the strings that matter:

| string | found in |
|---|---|
| `create_guest_challenge` | **nowhere** |
| `x-request-encryption-key` | **nowhere** |
| `X-DS-Guest-PoW-Response` / guest PoW | **nowhere** |
| `verify_signature` | one repo, unrelated use |
| `/users/refresh_token` | **nowhere** |
| `/api/v0/auth/ticket` | **nowhere** |
| `smidV2` / `shumei` | deeperseeker, xushaohuaq, OpenSeek |

So the guest-PoW lane, the request envelope, and the `auth/ticket` endpoint are not
public knowledge. They came out of the bundle (below) and out of live probing.

## Where the endpoints actually come from

Do not trust endpoint lists in blog posts; read the client. The SPA shell is reachable
from a datacenter exit at the one path the WAF does not gate, which is how
`fe-static.deepseek.com/chat/static/main.7fa3602dac.js` was pulled and searched:

```
GET https://chat.deepseek.com/api/v0/users/refresh_token   ->  200, text/html, the SPA
```

`/api/v0/users/login` and `/api/v0/users/refresh_token` **are both absent from the
bundle**. `login` is legacy-but-WAF-gated; `refresh_token` is not an API at all.
The modern credential endpoints are `create_email_verification_code`,
`create_sms_verification_code`, and `/api/v0/auth/ticket`.

## Credit

The PoW arithmetic is theirs to claim; I only verified it. Eleven public projects got
there first for the chat lane, and their published vector is what let a from-scratch
BigInt port be checked against a blob in under a second.
