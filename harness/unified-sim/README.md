# unified-sim — the deployable stack, under Render's real limits

`harness/suite.js` validates the **ChatGPT relay alone**. That is not what we
deploy. What we deploy is three processes in one 512 MB cgroup:

```
Go uTLS sidecar  +  DeepSeek bridge  +  unified relay
```

Nobody had measured whether that fits. "Does it fit" is the difference between a
working deploy and one that OOMs on the first request, so this measures the
deployable thing rather than a convenient subset of it.

```bash
sh harness/unified-sim/run.sh      # 24/24
```

## Layout, and why it is split this way

| where | what | why there |
|---|---|---|
| **host** | `mockopenai`, `mockds` | the "remote" upstreams. Deliberately **outside** the cgroup: running them in-container would inflate the very memory number under test. |
| **container** | sidecar, bridge, relay | the actual deployable artifact, under kernel-enforced 0.1 CPU / 512 MB |

`--network=host` lets the container reach the host mocks at `127.0.0.1`, which is
faithful — on Render the real upstreams are remote too.

## Measured

```
full-stack cold start   4992 ms   (bridge ready at 2797 ms)
6 concurrent turns      6/6       3 per lane, ~899 ms/turn
memory high-water       79 MB / 512 MB   (85% headroom)
streaming               real content on both lanes
credential leakage      none
```

## The base image matters, and this is where that bites

The sim uses `node:24-alpine`. That is safe **only** because the sidecar is built
with `CGO_ENABLED=0`, exactly as `bridge/Dockerfile` builds it — the checked-in
`sidecar/ds-sidecar` is glibc-linked and will not start on musl. The suite asserts
the static binary exists so a missing build fails loudly instead of silently
skipping the DeepSeek lane.

Building it:

```bash
cd bridge/sidecar
CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o ds-sidecar-static .
```

This also verifies the Dockerfile's own build stage: the same flags produce a
statically linked binary, which is what that stage claims.

## Two failure modes this suite was written blind to, and now catches

Both were found by running it, not by reading it.

**1. `SIDECAR` and `SIDECAR_LISTEN` are different variables.**
`SIDECAR_LISTEN` is where `start.js` *binds* the sidecar; `SIDECAR` is the address
the bridge *dials*. Setting only the first leaves the bridge dialling its `8787`
default, so every DeepSeek call goes to a port nobody serves. The first version
of this suite did exactly that and reported:

```
FAIL every request answered 200  — 3/6 ok 502:deepseek lane HTTP 502 ...
```

which reads like CPU starvation on a 0.1-CPU box and is not. `repro-ds-concurrency.js`
exists to tell those apart: it runs the same shape **unconstrained**, and 3/3
pass in 1645 ms, which rules out the protocol and points at the environment.

**2. `[DONE]` does not mean success.**
The streaming check originally asserted only that the stream terminated with
`[DONE]`. The bridge terminates *error* streams with `[DONE]` too, so the check
passed on a stream carrying nothing but `{"error":...}`. It now asserts on
delivered content and fails on any error frame.

The lesson generalises: every green check in this repo was written by the same
person who wrote the bug, so a check that cannot fail is worse than no check.

## Reproduce a lane failure in isolation

```bash
node harness/unified-sim/repro-ds-concurrency.js 3     # unconstrained, 3 turns
```

Passes unconstrained ⇒ any in-container failure is environmental; check the dial
address first, then only-one-sidecar, then CPU. Fails unconstrained ⇒ it is a real
concurrency bug and no CPU budget will fix it.
