# ocpplint

Zero-dependency OCPP 1.6-J & OCPP 2.0.1 virtual EV charger CLI simulator (`sim`), stateful `.jsonl` trace linter (`check`), offline fault/measurand encyclopedia (`explain`), PII/secret redactor (`redact`), zero-float `int64` normalizer (`normalize`), stdio MCP server (`mcp`), pure-stdlib RFC 6455 WebSocket stack (`pkg/ws`), and golden conformance suite (`pkg/conformance` + `ocppconform`).

**[ocpphook.dev](https://ocpphook.dev)** (Live OCPP Inspector) · **[Hardware & Error Docs](https://ocpphook.dev/docs)** · **[LLMs.txt](https://ocpphook.dev/llms.txt)**

## Install

```bash
brew install dnoe/tap/ocpplint
# or
go install github.com/dnoe/ocpplint/cmd/ocpplint@latest
go install github.com/dnoe/ocpplint/cmd/ocppconform@latest
```

## GitHub Action (Offline CI/CD)

Validate OCPP 1.6-J and 2.0.1 `.jsonl` charger traces directly in GitHub Actions — **100% offline** in your runner with zero API keys and zero data egress:

```yaml
- name: Validate OCPP session traces
  uses: dnoe/ocpplint@v0
  with:
    files: |
      traces/**/*.jsonl
    proto: auto
```

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `files` | Yes | — | Newline- or space-separated file paths, directories, or globs |
| `proto` | No | `"auto"` | OCPP protocol hint (`auto`, `1.6`, or `2.0.1`) |
| `extra-args` | No | `""` | Additional flags passed to `ocpplint check` |
| `version` | No | `"latest"` | Release tag to install (or `source` to build from the action checkout) |

The action emits inline PR file/line annotations (`::error` / `::warning`), writes a Markdown table to the GitHub Actions job summary, and exposes `checked` and `failed` outputs.

## Subcommands (`ocpplint`)

```bash
# Virtual EV charger CLI simulator (OCPP 1.6-J & 2.0.1 over ws:// or wss:// with Basic Auth)
ocpplint sim --proto ocpp2.0.1 --target wss://ws.ocpphook.dev/my-tenant/CP-01 --cp-id CP-01 --password "$CP_PASS" \
  --evse 1 --flow boot,plug,auth:TAG01,charge:32A:15m,unplug

# Inject mid-session faults or cellular 4G offline MeterValues bursts
ocpplint sim --proto ocpp1.6 --target ws://127.0.0.1:8080/ws/demo/CP-02 --cp-id CP-02 --password demo \
  --flow boot,plug,auth:TAG01,charge:16A:5m --fault GroundFailure --offline-burst 25

# Stateful .jsonl trace linter (1-in-flight CALL mutex, legal transitions, Wh monotonicity, SetChargingProfile)
ocpplint check session.jsonl

# Offline encyclopedia lookup (actions, CALLERROR, ChargePointErrorCode, 25+ measurands, Wallbox/ABB/Autel/Kempower/Alpitronic/Schneider faults)
ocpplint explain FormationViolation
ocpplint explain Wallbox

# Scrub idTag/idToken/eMAID, serials, ICCID/IMSI, MAC/VIN, Basic Auth while keeping UniqueId and int64 Wh curves
ocpplint redact capture.jsonl -o safe_fixture.jsonl

# Zero-float int64 normalization (offline or via https://api.ocpphook.dev/v1/normalize)
ocpplint normalize frame.json
export OCPPHOOK_API_KEY="ocp_live_..."
ocpplint normalize --api frame.json

# JSON-RPC 2.0 stdio MCP server
ocpplint mcp
```

## Conformance Suite (`ocppconform`)

```bash
ocppconform --profile offline
ocppconform --base-url https://api.ocpphook.dev --web-url https://ocpphook.dev --profile public
```

## OCPP Protocol & Charger Guides (`ocpphook.dev/docs`)

- [OCPPHook vs. SteVe, CitrineOS & Monta](https://ocpphook.dev/docs/ocpphook-vs-steve-citrineos-monta)
- [OCPP-J `CALLERROR` Codes Explained (`FormationViolation` vs `FormatViolation`)](https://ocpphook.dev/docs/ocpp-callerror-codes-explained)
- [ChargePointErrorCode & Hardware Vendor Fault Troubleshooting](https://ocpphook.dev/docs/charge-point-error-codes-troubleshooting)
- [OCPP 1.6-J vs 2.0.1 JSON-RPC Framing & 1-In-Flight Mutex Rules](https://ocpphook.dev/docs/ocpp-1-6j-vs-2-0-1-json-rpc-framing)
- [`MeterValues` Wh Reconciliation & 4G Offline Replay Guide](https://ocpphook.dev/docs/metervalues-wh-reconciliation-offline-replay)
- [Virtual EV Charger CLI Simulator for CI & Local Testing](https://ocpphook.dev/docs/virtual-ev-charger-simulator-cli)
- [Wallbox Pulsar Plus / Commander OCPP 1.6-J Setup](https://ocpphook.dev/docs/wallbox-pulsar-ocpp-setup)
- [Complete OCPP Docs Index](https://ocpphook.dev/docs) · [LLMs.txt](https://ocpphook.dev/llms.txt)

## Free Local CLI & GitHub Action (`ocpplint`) vs. Hosted CSMS Proxy (`ocpphook.dev`)

| Capability | `ocpplint` (MIT CLI / Action / MCP, `$0`) | [`ocpphook.dev`](https://ocpphook.dev) Hosted Gateway |
| --- | --- | --- |
| Best for | Offline `.jsonl` trace linting, `dnoe/ocpplint@v0` CI gating, `sim` virtual charger tests, RFID redaction, vendor lookups & `ocpplint mcp` | Always-on public `wss://ws.ocpphook.dev/{tenant}/{cp_id}` termination for real EV chargers |
| Charger Fleet & Downlink | Simulated chargers, offline GitHub Action & offline trace normalization | Managed OCPP 1.6-J/2.0.1 WebSocket proxy, edge Heartbeat absorption, serialized 1-in-flight `CALL` queue, HMAC webhooks & `Authorize` callouts |
| Pricing & OEM Rights | `$0` (MIT open source) | `$0/mo` Sandbox (2 chargers); `$19/mo` Starter (15 chargers + `$1.50`/extra); `$89/mo` Network (100 chargers + `$1.00`/extra); `$249/mo` Scale (400 chargers + `$0.60`/extra); `$0` OEM royalties |

## Exit Codes

- `0`: Validation, simulation, or command succeeded.
- `1`: Protocol/linting error (`ERR_CONCURRENT_CALL`, `ERR_METER_REGISTER_REGRESSION`, illegal state transition, etc.).
- `2`: CLI usage, WebSocket connection, or file I/O error.
- `3`: API quota/spend cap exceeded (`429`) or invalid `$OCPPHOOK_API_KEY` (`401`).

## Composable Webhook Pipeline & Related Tools

When pairing `ocpphook.dev` webhooks with downstream billing, roaming, or energy-management systems, you can compose optional [isomerica.net](https://isomerica.net) pipeline mix-ins:

- **Webhook Pipeline Mix-Ins:** [sievehook.dev](https://sievehook.dev) / [`sievelint`](https://github.com/dnoe/sievelint) (exact-decimal filtering, deduplication & HMAC verification) · [maphook.dev](https://maphook.dev) / [`maplint`](https://github.com/dnoe/maplint) (deterministic JSON field mapping) · [spoolhook.dev](https://spoolhook.dev) / [`spoolctl`](https://github.com/dnoe/spoolctl) (durable buffering, rate-limited drain & DLQ replay)
- **Fleet, Logistics & Hardware:** [cargohook.dev](https://cargohook.dev) / [`cargolint`](https://github.com/dnoe/cargolint) (IATA Cargo-IMP/XML) · [gpshook.dev](https://gpshook.dev) / [`gpslint`](https://github.com/dnoe/gpslint) (GPS telematics) · [xerhook.dev](https://xerhook.dev) / [`xerlint`](https://github.com/dnoe/xerlint) (Primavera P6 XER)
- **Commerce & EDI:** [x12hook.dev](https://x12hook.dev) / [`x12lint`](https://github.com/dnoe/x12lint) (ANSI X12) · [edifacthook.dev](https://edifacthook.dev) / [`edifactlint`](https://github.com/dnoe/edifactlint) (UN/EDIFACT) · [cxmlhook.dev](https://cxmlhook.dev) / [`cxmllint`](https://github.com/dnoe/cxmllint) (cXML) · [zughook.dev](https://zughook.dev) (ZUGFeRD/Factur-X) · [ledeshook.dev](https://ledeshook.dev) / [`ledeslint`](https://github.com/dnoe/ledeslint) (LEDES legal billing) · [as2hook.dev](https://as2hook.dev) (AS2)
