# deploy — one image, both accounts, and the one decision left

## What the artifact is

One container running three processes, one published port:

```
        :8090  unified relay          <- the only published port
          |
        :8080  DeepSeek bridge        <- loopback
          |
        :8787  Go uTLS sidecar        <- loopback
```

```bash
sh deploy/assemble.sh
cd deploy/context
DOCKER_BUILDKIT=0 docker build -f ../Dockerfile -t unified-relay .
sh ../verify-image.sh
```

`verify-image.sh` boots the built image at Render's real limits and asserts both
lanes, routing and streaming. Last run: **ALL GREEN**, 42.94 MiB / 512 MiB.

## The decision that is still open

**Render builds one service from one repository. This stack needs both
checkouts** — `bridge` owns the DeepSeek lane and the Go sidecar source, `re_lab`
owns the ChatGPT lane and the unified relay. So one of these has to happen first,
and it is the user's call, not mine:

| option | what it needs | tradeoff |
|---|---|---|
| **A. push the assembled tree as one repo** | `sh deploy/assemble.sh`, then commit `deploy/context/` as a private repo | simplest and fully self-contained; the repo is a build artifact, so it drifts from the two sources |
| **B. push `re_lab`, clone `bridge` at build time** | `re_lab` on GitHub; a `RUN git clone` for the public bridge repo | single source of truth, but the image build now depends on GitHub being reachable |
| **C. two services, two endpoints** | bridge repo as-is + a small service for the ChatGPT relay | no new repo, but you lose the single surface — which is the whole point |

I have not pushed `re_lab` anywhere. It is the reverse-engineering lab and
publishing it is a decision I am not making on the user's behalf.

## Environment

Only three values are strictly required. Everything else has a working default.

| var | required | meaning |
|---|---|---|
| `CGPT_SESSION_COOKIE` | yes | `__Secure-next-auth.session-token=...` — the **only** long-lived ChatGPT secret. No access token: it is re-minted from this. |
| `DEEPSEEK_TOKEN` | yes | the DeepSeek `userToken` |
| `DEEPSEEK_DEVICE_ID` | yes | the `x-device-id` UUID; account-bound, must match the token |
| `DEEPSEEK_SHUMEI_ID` | no | Shumei blob, also account-bound |
| `DEEPSEEK_LOCALE` | no | default `en_IN`; must match the account |
| `DEEPSEEK_TZ_OFFSET` | no | default `19800` (+05:30) |
| `RELAY_API_KEY` | no | bearer for `/v1/*`; unset = keyless |
| `DS_EGRESS` | no | defaults to **`direct`** — see `re_lab/harness/egress/EGRESS.md` |
| `DS_BASE` | no | upstream origin; only set to point at a mock |

`PORT` defaults to 8090 and is the only port to publish.

## After the deploy

```bash
curl -s https://<service>/health          # per-lane status; both must say usable:true
curl -s https://<service>/v1/models       # every model tagged with its lane
```

A 200 from `/v1/chat/completions` is not sufficient on its own — check `_lane` in
the body. A relay that silently answered a DeepSeek request with the ChatGPT
account would look identical at the HTTP level.

If the DeepSeek lane reports down, that is expected to be the token, not the
code: `POST /users/login` answers `202` with an empty body (risk verification),
so a dead DeepSeek token cannot be re-minted headlessly. ChatGPT re-mints from
its ~90-day cookie with no human involved. That asymmetry is upstream and
`/health` states it rather than hiding it.

## What is deliberately not here

- **No `render.yaml` for the unified service.** Writing one before the deploy
  topology is chosen would encode a guess. The existing `bridge/render.yaml`
  still describes the DeepSeek-only service and remains valid for option C.
- **No secrets in the build context.** `assemble.sh` refuses to stage a context
  containing anything credential-shaped, and it checks before writing.
