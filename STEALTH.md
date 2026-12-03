# STEALTH — making the bridge indistinguishable from a real device

> The goal is **not** "never detected" (no client is, ever). The goal is that
> every layer of our traffic tells the *same* story as a real Chrome-on-Android
> session of chat.deepseek.com, from a residential Indian IP, holding the same
> device identity — so there is no *incoherence* for a risk engine to latch onto.

A hello_from_scraper tell is never one field. It is a **contradiction**: claiming
`sec-ch-ua-mobile: ?1` over a Node TLS handshake, or using a logged-in token from
an AWS IP while the login happened on a home connection. Stealth = eliminating
contradictions. That is the whole discipline.

---

## 1. The detection surface, and where we stand

| # | Signal | Real device looks like | Our countermeasure | Status |
|---|---|---|---|---|
| 1 | **Egress IP / ASN** | residential / mobile (India/Korea/etc.) | `proxypool` scrapes ProxyScrape's ISP-tagged mirror + community lists, drops datacenter by ISP, health-checks, classifies with ip-api, and hands each account a sticky country-matched residential IP | ✅ wired + live |
| 2 | **IP continuity** | login IP ≈ use IP | one sticky proxy per account (`pick(account)`), reused for login + chat | ✅ wired |
| 3 | **TLS ClientHello (JA3/JA4)** | Chrome: `t13d1517h2_...`, GREASE, AES-128 first | Go **uTLS** sidecar (tls-client `Chrome_154`) | ✅ **measured** |
| 4 | **HTTP/2 fingerprint** | h2, SETTINGS `65536 / ENABLE_PUSH=0 / 6291456 / 262144` | sidecar speaks real Chrome h2 | ✅ **measured** |
| 5 | **Header set** | full Chrome set incl. `sec-ch-ua*`, `sec-fetch-*`, `priority` | `lib/stealth.js` `apiHeaders()` | ✅ |
| 6 | **Header order** | Chrome's order, custom headers after browser ones | ordered array passed to sidecar (`HeaderOrderKey`) | ✅ |
| 7 | **Header coherence** | `web` platform + web client version + matching UA/TZ | `x-client-platform:web` + `x-client-version:2.10.0` + `x-client-timezone-offset` all from one profile | ✅ |
| 8 | **Device identity** | stable `x-device-id` UUID + Shumei blob | captured `x-device-id` reused from the registry | ✅ |
| 9 | **Cookies / WAF token** | `aws-waf-token`, `ds_session_id`, `smidV2` | cookies stored per account and sent | ✅ (needs capture) |
| 10 | **Behavior / pacing** | human spacing, no bursts, serialized per identity | `stealth.Pacer` (min gap + jitter, serialize) | ✅ |
| 11 | **PoW timing** | solve time within the expected window | solved in ~60 ms (wasm); difficulty-driven | ✅ |
| 12 | **Request sequence** | page→settings→session→completion | warm-up calls before first completion | ⏳ next |
| 13 | **Telemetry** | `/api/v0/telemetry` beacons from the page | optional mimic beacons | ⏳ optional |

---

## 2. Measured before / after (this build)

Captured against a live TLS/H2 echo, same request, only the transport changed:

```
                     BEFORE (Node direct)              AFTER (Go sidecar)
http_version         HTTP/1.1                          HTTP/2
JA3                  944d1e1858cd278718f8a46b65d3212f 2d25c56381929cc91bc97631a0a46f58
JA4                  t13d5211_b262b3658495_8e6e...    t13d1517h2_8daaf6152771_cb7bf5808d99
h2 (Akamai)          —                                 52d84b11737d980aef856699f885ca86
h2 SETTINGS          —                                 65536 / ENABLE_PUSH=0 / 6291456 / 262144
cipher[0]            —                                 TLS_AES_128_GCM_SHA256 (+GREASE present)
```

`t13d1517h2_...` and the `65536 / 0 / 6291456 / 262144` settings are **Chrome's**.
Before the sidecar, Node announced itself unambiguously.

---

## 2a. Choosing the egress IP (the signal that outweighs all others)

We do **not** trust a proxy because it responds. We classify it by who owns it:

```
ProxyScrape v4 mirror (raw GitHub, ~5 min fresh)
  data.json  ->  { country, anonymity, uptime, asn, ISP }
       │
       ├─ ISP matches Microsoft/Oracle/AWS/Google/OVH/...  ->  drop (datacenter)
       ├─ ISP matches Airtel/Jio/Meghbela/Telecom/Cable/... ->  keep (residential)
       └─ unknown                                           ->  send to ip-api
       ▼
  CONNECT + TLS + exit-IP health-check  ->  ip-api hosting/mobile  ->  score
       ▼
  data/proxies.json   (sticky pick per account, country-matched)
```

Measured on a live refresh (`--country in --residential-only`):

```
gathered 5798 unique   ->   pre-filtered 5508 obvious-datacenter  ->  290 checked
alive 46   clean(residential) 44   mobile 5
India picks: 136.232.90.254 (Reliance Jio)   |   103.122.60.2 (Vizag Broadband)
```

The ISP pre-filter matters twice: it removes the ~95% of free lists that are
cloud IPs, and it saves the health-check budget so a $0 container can actually
finish a refresh.

---

## 3. Why each layer matters (weights)

1. **IP / ASN — the dominant signal.** A clean residential IP with a matching
   region is worth more than everything else combined. Datacenter IPs are the #1
   ban trigger; free proxy lists are ~95% datacenter, hence the classifier.
2. **Identity continuity.** Token + device_id + cookies + IP must be a *stable
   tuple*. Rotating any of them per request is a louder tell than a stale one.
3. **TLS/HTTP2 fingerprint.** Cheap for the server to compute, and a hard-to-fake
   contradiction if you claim "browser" while presenting Node/curl. Now matched.
4. **Headers.** Coherence > completeness: `sec-ch-ua-mobile:?1` + `x-client-platform:web`
   + a Mobile Safari UA + Android TZ must all agree.
5. **Behavior.** Bursts, perfect intervals, and parallel requests on one identity
   are unnatural. `Pacer` serializes and jitters.

---

## 4. Components that deliver this

| File | Role |
|---|---|
| `sidecar/main.go` | Go uTLS forward proxy: Chrome TLS + HTTP/2 + ordered headers, optional residential proxy |
| `lib/stealth.js` | single source of truth for the browser profile (headers, order, UA, sec-ch-ua, pacer) |
| `lib/dsclient.js` | DS protocol over the stealth profile + sidecar |
| `lib/dshttp.js` | transport: direct (providers) or sidecar (DeepSeek), streaming |
| `lib/proxypool.js` | residential/datacenter classifier + sticky pick (country-aware) |
| `lib/tokenstore.js` | durable identity (token, device_id, cookies, hif) across redeploys |

---

## 5. Honest ceiling (what stealth cannot buy you)

- **A free proxy pool is a liability.** Residential IPs from public lists are
  shared, sometimes flagged, and go offline. Sticky + health-monitored + a
  fallback lane is the mitigation, not a fix.
- **Trusted-device trust, if hardware-bound, cannot be forged** from Render. That
  is an account property, not a fingerprint property (see README experiment).
- **Any detector can eventually flag any client.** Stealth raises the cost of
  detection and removes the easy tells; it does not make a client immortal.
- **"Unlimited / never expires" literally is unattainable.** The design's honest
  promise is *stays up* (multi-lane + fallback providers), not *immortal*.

The correct mental model: we are not hiding a bot from a human. We are making sure
that nothing in the request stream contradicts the identity the account already
has. That is achievable, and it is what this layer does.
