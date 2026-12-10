# virtual-Render harness

Runs the relay inside a container with the **actual** free-tier limits, not
simulated ones:

```
docker run --cpus=0.1 --memory=512m --memory-swap=512m --pids-limit=128 ...
```

`cpu.max` reads `10000 100000` and `memory.max` reads `536870912` inside, so the
kernel is doing the policing. `./run-render-sim.sh` is the entrypoint.

## The hostile exit IP

`chaos.js` sits between the relay and the upstream and injects what a shared
datacenter IP actually gets, deterministically per seed:

| injection | what it models |
|---|---|
| `cf403` | Cloudflare interstitial — HTML body, `server: cloudflare`, `cf-mitigated: challenge` |
| `ratelimit429` | 429 with a real `Retry-After` |
| `reset` | socket destroyed mid-flight |
| `slow` | stall, then a normal answer |

Default rate is 35% of upstream calls.

## Measured on 0.1 CPU / 512 MB

```
cold start            1000 ms        (64 ms unconstrained — 0.1 CPU costs ~16x)
6 concurrent turns    7003 ms        ~1167 ms/turn   (4114 ms unconstrained)
memory high-water     74 MB / 512 MB
chaos                 12 of 28 upstream calls failed; 6/6 conversations succeeded
```

## Two bugs this found that nothing else would have

1. **Auth had no retry.** A Cloudflare 403 or a 429 on `/api/auth/session`
   failed the whole conversation, because token minting sat outside every retry
   path. This is the single call that must never give up on a transient error.
2. **No single-flight.** Six concurrent chats at cold start fired six separate
   remints. Wasteful, and exactly the traffic shape a risk engine flags as a
   bot. Concurrent callers now share one in-flight mint.

Both were invisible in the clean-room tests, which pass either way.

## Deliberate non-goals

- It does not try to change the egress IP. That is the $0 proxy problem, and it
  is the next piece.
- It does not assert latency SLOs beyond cold start. 0.1 CPU makes every number
  a function of the injection seed.
