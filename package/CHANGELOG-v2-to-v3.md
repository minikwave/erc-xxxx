# ERC-XXXX v3 초안 패키지 — v2 → v3 변경 요약 (CHANGELOG)

- **기준(v2)**: `minikwave/erc-xxxx` `v2-draft` 태그의 `package/` (17필드, type hash `0xb63ce326…c816ea86`, 18벡터, 공개 릴리스 `v2-draft`).
- **v3 상태**: 공개 릴리스 `v3.0.0-draft` (2027-01-01) — `minikwave/erc-xxxx` 공개 저장소의 `package/`. 직전 공개본은 `v2-draft` (2026-12-25, 18벡터).
- **2027-01-01 2차 빌드**: post #18에서 약속하고 1차 초안에서는 비워 두었던 **`V19~V30` 12개**를 추가 — **38벡터**(V01–V18, V19–V30, V31–V38)로 확장·재검증. 상세는 §5-1.
- **근거(약속한 피드백)**:
  - `#30939` post #18 (minikwave, 2026-12-26): v3 계획 — V01/V11은 signed-disclosure-only 게이트이며 사전 검증된 attestation을 가정하지 않음, 정책 필드 명시, attestation A/B 별도 벡터.
  - `#30939` post #19 (biubrave, 2026-12-31 10:55 KST): `Binding shape` — `boundBy: authorization | amount-only` 규칙 식별자, 최종성/가역성(quote / in-flight claim / finalized settlement) 분리.
  - `#30939` post #20 (minikwave, 2027-01-01 13:06 KST): 규칙 식별자를 서명 preimage에 넣고, 관측 지점의 final/reversible을 서명 진술로 넣겠다고 답변.
  - PM `#30952` post #3 (pipavlo82, 2026-12-25) 및 post #4 (minikwave, 2027-01-01 13:57 KST): v1·v2 ZIP/manifest 검증, EIP-712 독립 재계산(10/10, 18/18), 독립성 A/B 실험(영수증만 → HOLD / +신뢰 attester 서명 진술 → EXECUTE, 부정 통제 26건), 인용 정정(census = Vijay #419, 독립성 함의 = Pavlo #420).
  - `#27902` post #419 (vijaygopalbalasa, 2026-09-28) · #420 (pipavlo82, 2026-09-29) · #494 (freeday, 2026-12-04) 원문 직접 확인.
  - `#30939` post #14·#16 (babyblueviper1): V05는 서명된 STALE, V01/V11의 기대 결과는 정책 읽기에 따라 갈림 → 정책 필드 명시의 근거.

## 0. 한눈에 — 반드시 반영할 4가지

| # | 요구 | 상태 | 주요 위치 |
|---|---|---|---|
| 1 | 인용 정정(Vijay #419 / Pavlo #420) + Acknowledgements(Vijay · Pavlo · biubrave) | ✅ | `erc-xxxx-v3.md` Motivation·Rationale·Acknowledgements |
| 2 | 정책 필드 명시 + attestation A/B 별도 벡터 + 부정 통제 설계 메모 | ✅ | `erc-xxxx-v3.md` *Independence policy and attestation*·Effective verdict 5, 벡터 **V31·V32**(+V33–V35·V37), `notes/negative-controls-design.md` |
| 3 | V01·V11 서술 명확화(사전 검증 attestation 가정 없음, signed-disclosure-only 게이트) | ✅ | `erc-xxxx-v3.md` Test Cases·Effective verdict 5, 벡터 V01·V11 `notes`/`expected` |
| 4 | biubrave #19 Binding shape(`boundBy` 규칙 식별자 + finality/reversibility) | ✅ | `erc-xxxx-v3.md` *Evidence rule and observation finality*·EIP-712·Effective verdict 2/6, 신규 필드 2개(19필드), 벡터 **V36·V38** |
| 5 | post #18 약속 시간창·구조 witnesses **V19–V30** (1차 초안에서 비워 둔 12개) | ✅ 2차 빌드 | `test-vectors/verdict-vectors-v3.json` V19–V30, `signedPassFixture`·`witnessVectors` 메타, `erc-xxxx-v3.md` Test Cases, 이 문서 §5-1 |

---

## 1. 인용(attribution) 정정 + Acknowledgements

**before (v2)**
- Motivation: "…97.62% client-as-evaluator in the latest 18,299 jobs (**#420**). … address distinctness alone does not establish independence (**#420**)."
- Rationale: "…(#494: 94.85% …; **#420**: 97.62% of the latest 18,299 jobs), and #420 argued that the independence relation is a separate claim…"
- Acknowledgements: "**Post #420 — Pavlo Tvardovskyi (@pipavlo82)**: the longitudinal census (27.48% … vs 97.62% in the next 18,299 jobs) and the statement that…"

**after (v3)**
- **census 수치 = Vijay의 `#419`** (@vijaygopalbalasa, 2026-09-28): 15,850 completed jobs 기준 38.00% no evaluator / 61.89% client / 0.11% third party, 99.84 vs 0.05 USDC evaluator fee, jobs 1–62,953 27.48% client, **97.62% of the next 18,299 jobs**, Circle Arc testnet 186,776 jobs 71.79% client-or-provider.
- **독립성 함의 = Pavlo의 `#420`** (@pipavlo82, 2026-09-29): "the independence relation is a separate claim from the settlement result … A third-party address should not silently be interpreted as independent authority either; that property needs its own evidence."
- **`#494` = freeday의 독립 리뷰·자체 census**(83,131 jobs, 94.85% = $2,093.02/$2,206.56)로 분리 유지.
- Acknowledgements에 `Post #419 — Vijay`, `Post #420 — Pavlo`, `Private review (2026-12-25) — Pavlo Tvardovskyi (@pipavlo82)`(독립 재계산 10/10·18/18, A/B 실험, 26 부정 통제, 인용 정정 포함), `Post 19 of topic #30939 — biubrave`(`boundBy` 규칙·finality 피드백, verifier/fixtures/endpoint는 **본인이 직접 실행하지 않은 선언으로만 기록**), `Posts 14, 16 — Baby Blue Viper` 추가. Acknowledgement 문구에 v2가 #420에 census를 잘못 붙였고 v3가 고친다고 명시.

## 2. 정책 필드 명시 + attestation A/B 벡터

**정책 필드 (consumer policy, `context.policy`)**
- v2: `{ "requireIndependentForAction": true | false }` — 이름은 "require independent"인데 실제로는 signed disclosure만 확인 → 모호.
- v3: `independenceRequirement` ∈ `none` | `signed-disclosure-only` | `attestation-required` (+ `trustedAttesters: address[]`, `requireFinalObservation: boolean`).
  - `none` → 게이트 없음, 절대 independent quality signal 아님.
  - `signed-disclosure-only` → `INDEPENDENT` 서명 공개가 게이트(EXECUTE 가능하나 `countsAsIndependentQualitySignal=false`).
  - `attestation-required` → `INDEPENDENT` **그리고** 정책이 신뢰하는 attester의 유효한 `IndependenceAttestation` 필요. 충족 시에만 `countsAsIndependentQualitySignal=true`.
- v2 벡터의 `requireIndependentForAction: true/false`는 각각 `signed-disclosure-only`/`none`으로 일괄 치환(V01·V03–V14·V16–V18 등).

**`IndependenceAttestation` (신규 서명 객체, VerdictReceipt와 별개)**
- 필드: `requestId, targetContract, subjectId, evaluator, client, provider, attester, attestedAt, validUntil` (9필드).
- EIP-712: 같은 도메인(`VerifiableAbstention`,`1`,chainId,verifyingContract), 자체 type string/type hash **`0x3f3a1bfa…2e52775b`**.
- 검증 규칙: (1) `attester != 0`, `attester != evaluator`, `attester ∈ trustedAttesters` (2) EIP-712 서명(ECDSA low-s 또는 ERC-1271) (3) 6개 바인딩 필드가 영수증과 동일 (4) `validUntil > attestedAt` 및 `attestedAt <= now < validUntil` (5) 신뢰 목록은 정책이 정하고 영수증은 자기 attester의 신뢰를 부여할 수 없음. 실패는 모두 `HOLD` + `INDEPENDENCE_REQUIRED`.

**벡터 A/B (pipavlo82의 두 케이스, 같은 영수증·같은 now·같은 정책, attestation만 다름)**
- **V31 (A)** — V01 영수증 그대로, attestation 미제시, `attestation-required` → `HOLD` / `INDEPENDENCE_REQUIRED` / `actionAllowed=false` / `countsAsIndependentQualitySignal=false` / `attestationCheck={present:false, valid:false, reason:"ATTESTATION_MISSING"}`.
- **V32 (B)** — 같은 영수증 + `trustedAttesters`에 있는 attester `0x19E7E376E7C213B7E7e7e46cc70A5dD086DAff2A`(합성 테스트 키)의 실제 서명 attestation(attestedAt 1798023400 ≤ now 1798023600 < validUntil 1798024600) → `EXECUTE` / `countsAsIndependentQualitySignal=true` / `attestationCheck.valid=true`.
- 부정 통제 벡터: **V33** 다른 `subjectId`에 결속된 유효 attestation → `ATTESTATION_BINDING_MISMATCH`; **V34** `trustedAttesters` 밖의 attester가 서명 → `ATTESTER_NOT_TRUSTED`; **V35** `validUntil == now`(만료) → `ATTESTATION_EXPIRED`; **V37** attester == evaluator(자기 자신 서명, 정책이 그 주소를 나열해도) → `ATTESTER_IS_EVALUATOR`.
- 부정 통제 설계 메모(벡터화하지 않은 후보 포함): `notes/negative-controls-design.md`.

## 3. V01·V11 서술 명확화

- v2 V01: `expected.countsAsIndependentQualitySignal = true`, policy `requireIndependentForAction: true` → "사전 검증된 attestation을 이미 통과했다"는 오해를 낳음.
- v3 V01: policy `independenceRequirement: "signed-disclosure-only"`, `countsAsIndependentQualitySignal = **false**`, `notes`에 "**V01 does NOT assume a pre-verified attestation**; EXECUTE is the signed-disclosure-only gate; under attestation-required the same receipt alone is HOLD (V31), with a trusted attestation EXECUTE (V32)" 명시. Test Cases 표·본문 문단("`V01` and `V11` do not assume a pre-verified attestation…")에도 반영.
- v3 V11: paired PASS(=V01 영수증)의 `expected.countsAsIndependentQualitySignal = false`, `notes`에 "EXECUTE under the signed-disclosure-only gate, not counted as an independent quality signal — no attestation is assumed. Both receipts name `erc8183/deliverable-file-v1` and observationFinality FINAL." 명시.
- Effective verdict 5항에 "V01 and V11 describe this gate and do not assume a pre-verified attestation." 문장 추가.

## 4. biubrave #19 Binding shape — 규칙 식별자 + 최종성/가역성

**수신 영수증 스키마 17 → 19필드** (기존 17필드 순서 유지, 끝에 2필드 추가)
```text
… reviewDeadline, bytes32 evidenceRuleHash, uint8 observationFinality
```
- `evidenceRuleHash` = `keccak256(UTF-8 bytes of the evidence-rule identifier)`. 식별자는 버전 붙은 이름(예: `erc8183/deliverable-file-v1`, `x402-settlement/authorization-v1`, `x402-settlement/amount-only-v1`, `x402-quote/payment-required-v1`)이고 규칙 본문은 영수증 밖의 고정·버전 정의. `evidenceRoot`(다이제스트)에서 유도 불가 → 별도 서명 필드. `PASS`/`FAIL`은 non-zero 필수, 그 외 verdict는 0 허용.
- `observationFinality` enum: `0 UNSPECIFIED` / `1 REVERSIBLE` / `2 FINAL`. 규칙이 허용하는 관측 지점이 최종인지 가역인지에 대한 evaluator의 서명 진술. `PASS`/`FAIL`은 `UNSPECIFIED` 불가. "final의 의미"는 ERC가 아니라 규칙 본문이 정의.
- **type string/type hash**: `0xb63ce326…c816ea86` → **`0x8311fa474beefb7d584cb37989aa727ed1831438421f6a613ee664371c5408ec`** (domain separator 불변 `0xe1e2132722488db39ffae7aea47d6805767d3f8fe0d17f8c9985510fb2503959`).
- **구조적 유효성 5항 신설**: `PASS`·`FAIL`은 `evidenceRuleHash != 0` 그리고 `observationFinality ∈ {REVERSIBLE, FINAL}`. 위반은 레퍼런스 레지스트리에서 `InvalidBinding`. (out-of-range enum 값은 Solidity ABI 디코딩이 거부.)
- **바인딩 비교(Effective verdict 2항)**: 정책이 허용 규칙을 고정하면 `evidenceRuleHash`를 소비자 기대값과 비교, 불일치 → `REJECT`/`BindingMismatch` (**V38**: `amount-only` 영수증을 `authorization`만 받는 소비자가 거부).
- **최종성 정책 필드**: `policy.requireFinalObservation`. true이면 `observationFinality != FINAL`인 PASS는 `HOLD` + **신규 reason code 16 `OBSERVATION_NOT_FINAL`** (FAIL 아님·자동 PASS 승격 없음). false면 disposition 불변, finality 코드는 소비자에게 보고. (**V36**: REVERSIBLE PASS → requireFinalObservation true면 HOLD/OBSERVATION_NOT_FINAL, false면 EXECUTE.)
- **3층 구분 설명 추가**: 402 quote(제시 조건, 지불 증명 아님) / facilitator·in-flight claim(가역) / finalized settlement(L1 finalized 관측). finalized settlement조차 납품물 수락(PASS on deliverable)이 아니며 `evidenceRoot` 쪽 증거다.
- **레지스트리 경계**: `ReferenceVerdictRegistry`는 구조·신선도·signed-disclosure 게이트(`requireIndependentForAction` = on-chain `signed-disclosure-only`)까지. `attestation-required` 검증과 `requireFinalObservation`은 소비자 측 정책. `IndependenceAttestation` 구조체·`INDEPENDENCE_ATTESTATION_TYPEHASH`는 `IVerifiableAbstention.sol`에 정의만 하고 레지스트리는 저장하지 않음.
- 결정·대안·남은 열린 질문: `notes/binding-shape.md`.

## 5. 벡터 재생성 (v2 다이제스트 전부 무효)

- 19필드 + 타입해시 변경 ⇒ **v2의 18개 다이제스트는 v3에서 전부 무효**. V01–V18을 새 필드로 재빌드(다이제스트 재계산, V08/V09/V10/V12/V13/V17/V11 paired의 내부 다이제스트 참조도 전부 치환).
- **38 벡터**: V01–V18 + **V19–V30**(2차 빌드 추가, §5-1) + **V31–V38**. V19–V30은 post #18에서 공개 약속한 시간창 4시점(V19·V20·V29·V30)과 구조 witnesses 8건(V21–V28).
- 주요 v3 다이제스트(전체는 `test-vectors/verdict-vectors-v3.json`):
  - V01/V08/V10/V12/V17/V31–V35 `0xaa768b33ba3cbf663699f9369a40f480c44c103125efadee813f0726e4e576a6`
  - V11 `0xaff52f1b759483b454f8400b4a7943ad3d5574ba958c561421e47945396d94f7`
  - V36 `0xe6543890492410003fe002434c376364d373bf4b6bd7c9c70d4113379ed9d9e6`
  - V37 `0xb268c4f38b3bead5061973df3f4db9ce1856aa7cdf1da6a5078538bf076fe6e3`
  - V38 `0x74143ec73c1cb0e060c0267c2161f5a44d56699c51c6dfa285ea1f68f98eb3ea`
  - V19/V20/V29/V30 (signed PASS fixture 공용) `0x3f9cc73e1bbedf040d1f0e4353eafd4838967733cfe877c4ca4e02d79405a9ae`
  - V21 `0x0765de53…`, V22 `0xd38f204b…`, V23 `0xe678a25d…`, V24 `0x4258ca6e…`, V25 `0xa3ab4055…`, V26 `0xdd25b193…`, V27 `0x2f98923e…`, V28 `0xac0604b2…` (전문은 §5-1 표)
- 기준(criteria A/B) 해시는 v2와 동일(`0x96a042…6ffec`, `0xf2fa10…26a7`). 규칙 해시 worked value 4개 추가(`evidenceRuleHashEncoding.workedExamples`): `erc8183/deliverable-file-v1` `0x4645f515…c5cd0d` (27B), `x402-settlement/authorization-v1` `0xbbfd63fc…7b5eb5119` (32B), `x402-settlement/amount-only-v1` `0x7318f762…bd8b4d89` (30B), `x402-quote/payment-required-v1` `0x441ac106…0df372540` (30B).
- 벡터 context/expected 형식 추가: `policy.independenceRequirement`, `policy.trustedAttesters`, `policy.requireFinalObservation`, `context.attestation = {signed, digest, signature}`, `expected.attestationCheck = {present, valid, reason, attester?}`, `context.expectedEvidenceRuleHash`(V38).
- V05·V18·V06 등 비-PASS/FAIL 벡터는 `evidenceRuleHash=0`, `observationFinality=0` 유지(허용 규칙 확인용). V14(PASS, InvalidIndependence)는 새 필드를 채워 구조 오류가 여전히 `InvalidIndependence`로 나오게 함.

## 5-1. `V19~V30` 추가 — post #18 시간창·구조 witnesses (2차 빌드)

post #18(2026-12-26)에서 공개 약속한 12개를 `build-vectors-v3.py`가 생성한다. 19필드 v3 리시트이므로 v2 후보 때의 다이제스트는 전부 새로 계산됐다.

### ① 시간창 4시점 — 서명 PASS 영수증 1개를 네 `now`가 공유 (`V19`·`V20`·`V29`·`V30`)

- **픽스처**: `VerdictReceipt` 19필드, `PASS`·`INDEPENDENT`·`reasonCode OK`(1), `observedAt 1798023480`, `validUntil 1798024200`, criteria A(`0x96a042c1…6ffec`), rule `erc8183/deliverable-file-v1`, `observationFinality FINAL`(2), evaluator `0x7564105E977516C53bE337314c7E53838967bDaC`, criteriaHash·evidenceRoot·deliverableHash·requestId·attemptId는 V01과 같은 픽스처 값.
- **다이제스트**: `0x3f9cc73e1bbedf040d1f0e4353eafd4838967733cfe877c4ca4e02d79405a9ae` (V19·V20·V29·V30 공용).
- **서명**: `0x2b2a33d30afd8d2251ae8fabaedf9af078448d1588f1f2e5e4adebf7926411df555f5ec7d3bcaa51b8c3bfad4d3d416f858cb6a37118a76fbccbbab5370c62ee00` (65B, low-s). 합성 테스트 키 `0x4444…4444`(공개, `signedPassFixture.privateKey`)로 서명했고 `eth_keys` 복구 = evaluator.
- **v2 픽스처와의 차이**: 검토자 `pair/v2.json`의 서명 PASS(evaluator `0xaa41acbe…fb1fc`, 다이제스트 `0xad2836db…f35be`)는 **17필드 v2 타입 문자열**용 서명이라 19필드 v3에서 검증되지 않고, 그 테스트 개인키는 이 패키지에 없다. 그래서 v3는 **자체 공개 합성 키**로 재서명했다(구 서명 `0x6d70d0ae…`는 재사용하지 않음). `signedPassFixture.replacesV2Fixture`에 명시.
- 정책: 네 벡터 모두 `independenceRequirement = signed-disclosure-only`, `requireFinalObservation = false`.

| 벡터 | `context.now` | 관계 | `effectiveVerdict` / reason | disposition | 비고 |
|---|---|---|---|---|---|
| **V19** | 1798023479 | observedAt − 1 | `UNKNOWN` / `NOT_YET_OBSERVED` | `HOLD` | witness `f_now_before_observed` |
| **V29** | 1798023480 | observedAt (포함 시작) | `PASS` / `OK` | `EXECUTE` (1회) | `countsAsIndependentQualitySignal=false`; attestation-required면 `HOLD`(alt) |
| **V30** | 1798024199 | validUntil − 1 | `PASS` / `OK` | `EXECUTE` (1회) | V29와 동일, 같은 영수증 |
| **V20** | 1798024200 | validUntil (배타 끝) | `STALE` / `EXPIRED` | `HOLD` | witness `f_expired`; 만료 PASS 갭 닫음 |

- V29·V30에는 `alternativePolicyOutcome`으로 `attestation-required`(`trustedAttesters=[0x19E7…ff2A]`)에서 같은 영수증 단독이 `HOLD`/`INDEPENDENCE_REQUIRED`/signal false임을 함께 기록(V01·V11 서술과 같은 정책 구분).
- 네 벡터는 각각 독립된 초기 상태(`state {stored:false, consumed:false}`)에서 평가되며 서로 이어지는 시퀀스가 아니다.

### ② 구조 witnesses 8건 (`V21`~`V28`, 무서명 모델 입력)

출처: **Pavlo Tvardovskyi(@pipavlo82) `witnesses.json`** (SHA-256 `914652069916ec08b31feeb6ebb8d4ec2ddbe67da9691563f1f761df356098be`, 18,747 B, 2026-12-25 #30939 post 15). 규칙 이름은 Baby Blue Viper(@babyblueviper1) 체커 `1da2f117`의 21규칙 이름. 각 입력은 **자기 규칙 하나만** 포착한다(원 witness의 `scope`: unsigned model inputs, implicit signer = evaluator).

| 벡터 | witness key | 한 필드 변조 (기준 = 서명 픽스처 19필드) | `structuralError` | 다이제스트 |
|---|---|---|---|---|
| **V21** | `s2_evaluator` | `evaluator = 0x0` | `InvalidEvaluator` | `0x0765de5378a2b361…6fdae8` |
| **V22** | `s2_target` | `targetContract = 0x0` (소비자 기대값도 0) | `InvalidBinding` | `0xd38f204b90aeb1d5…0dd55c` |
| **V23** | `s3_deliverable` | `deliverableHash = 0x0` | `InvalidBinding` | `0xe678a25da2287005…0f87c5` |
| **V24** | `s3_evidence` | `evidenceRoot = 0x0` | `EvidenceRequired` | `0x4258ca6ed8b8107d…232ebb` |
| **V25** | `s3_window` | `validUntil = 0` (PASS) | `InvalidFreshness` | `0xa3ab4055d116f1f3…fed1b2` |
| **V26** | `s5_deadline` | `reviewDeadline = observedAt` | `InvalidFreshness` | `0xdd25b1939330fc8a…9eb6ed` |
| **V27** | `s5_validUntil` | `FAIL`·`MISMATCH`, `validUntil = observedAt` | `InvalidFreshness` | `0x2f98923e4c77d077…9e2c78` |
| **V28** | `s7_unspecified` | `independence = 0 (UNSPECIFIED)` | `InvalidIndependence` | `0xac0604b2035035b7…c7be70` |

- 8건 모두 `structuralValid=false`, `bindingValid=true`, `disposition=REJECT`, `effectiveVerdict=null`, `recordResult {error, stored:false, newEvent:false}`. `PASS`/`FAIL` witness는 19필드 규칙대로 `evidenceRuleHash=RULE_CSV`, `observationFinality=FINAL`을 채워 구조 오류가 새 필드가 아니라 원래 규칙에서 나오게 했다.
- `verdict-vectors-v3.json`에 `witness` 태그(각 벡터)와 `witnessVectors.mapping`(V19–V28 → 규칙 이름), `signedPassFixture`(키·다이제스트·서명·네 시점) 메타를 추가.
- `verify-vectors-v3.py` 추가 검사: V19–V30 존재, 4시점 `context.now`·기대 결과, 영수증 1개·서명 1개 공유, 서명 65B, witness 태그·구조 오류 매핑, `now<observedAt → UNKNOWN`, `now==validUntil → STALE`, `now==observedAt`/`validUntil-1 → EXECUTE` 커버리지.
- `verify-v3-signatures.py` 추가 검사: V19·V20·V29·V30의 영수증 서명이 각각 evaluator로 복구되고, `signedPassFixture.privateKey`가 같은 주소를 유도하며, 네 벡터가 한 영수증·한 서명을 가리키는지.

## 6. 파일 목록 (v2 package → v3 패키지)

| 파일 | 변경 |
|---|---|
| `erc-xxxx-v3.md` | v2 `erc-xxxx.md`(487줄) → v3. Abstract/Motivation/Rationale/Acknowledgements/Interop/Test Cases(38벡터)·Security 수정, 신규 절 2개, Effective verdict 8단계, 19필드·새 타입해시·reason 16·enum·구조 규칙 |
| `contracts/IVerifiableAbstention.sol` | struct 2필드 추가, `ObservationFinality` enum, `IndependenceAttestation` struct, `INDEPENDENCE_ATTESTATION_TYPEHASH`, `VERDICT_RECEIPT_TYPEHASH` 19필드, `VerdictReason.OBSERVATION_NOT_FINAL=16`, 주석 갱신 |
| `contracts/ReferenceVerdictRegistry.sol` | `_encodeC`에 2필드 추가, `_validate`에 PASS/FAIL의 `evidenceRuleHash`/finality 필수 규칙(`InvalidBinding`) |
| `test-vectors/verdict-vectors-v3.json` | 38 벡터(V01–V38), 19필드, policy/attestation/evidenceRule/finality 메타 + `signedPassFixture`·`witnessVectors` |
| `test-vectors/verify-vectors-v3.py` | v3 검증기(순수 파이썬 keccak, 19필드, policy/attestation/finality/rule 검사, V19–V30 시간창·witness 커버리지) |
| `tools/build-vectors-v3.py` | v2 JSON → v3 재빌드(eth_utils.keccak, eth_account 서명) + V19–V30 생성·서명 픽스처 |
| `tools/verify-v3-signatures.py` | 독립 재계산(eth_utils/eth_keys) + attestation 5개 서명 + signed PASS fixture(4벡터 공용 1개) 복구 |
| `tools/solc-build-v3.py` | solc 0.8.24 컴파일·바이트코드 해시 기록 |
| `tools/Receipt-v3.t.sol`, `tools/foundry.toml` | v2 Foundry 테스트 15개 + v3 테스트 3개(test_16–18) |
| `verification/*` | 실제 실행 로그 6개 |
| `notes/*` | 부정 통제 설계 메모, Binding shape 결정 메모 |
| `draft-proposed-addendum-scope.md` | v2의 Scope addendum 원문 그대로 포함 (v3 `erc-xxxx-v3.md`의 addendum 참조 보완) |
| `MANIFEST.sha256` | 폴더 내 전체 파일 SHA-256 |

## 7. 검증 상태 — 실제 실행한 것만 (2027-01-01 2차 빌드 재실행)

| 실행 | 환경 | 결과 | 로그 |
|---|---|---|---|
| `python3 -I -S -B verify-vectors-v3.py` | Python 3.12.16 (표준 라이브러리만; keccak 순수 구현) | `vectors: 38` → OK (다이제스트·구조·정책·attestation·rule/finality·V19–V30 시간창·witness 커버리지) | `verification/verify-vectors-v3.log` |
| `python3 tools/verify-v3-signatures.py` | eth-utils 6.0.0, eth-account 0.14.0 | 38 다이제스트 독립 재계산 일치, attestation 5개(V32·V33·V34·V35·V37) 서명 복구 = attester, **signed PASS fixture V19·V20·V29·V30(영수증 1개, 서명 1개) 복구 = evaluator `0x7564…bDaC`** | `verification/signature-crosscheck-v3.log` |
| 타입 문자열/해시 일관성 | Python | 검증기 TYPE_STRING = JSON = 컨트랙트 리터럴; typehash `0x8311fa47…`/`0x3f3a1bfa…`; 38/38 리시트 19필드 순서 일치; `signedPassFixture` 4벡터 공유 | `verification/consistency-check-v3.log` |
| `forge test --offline --use solc-v0.8.24 --force` | Foundry 1.5.1, solc 0.8.24 | **18 passed; 0 failed; 0 skipped** (test_01–15 + test_16 evidenceRule/finality 필수, test_17 서명 결속, test_18 상수) | `verification/forge-v3.log` |
| `python3 tools/solc-build-v3.py` | solc 0.8.24+commit.e11b9ed9, optimizer 200, shanghai | `diagnostics: []`, runtime template 9,011 B, sha256 `e4908b424001661172b4d1090db78efc50d3aab0f90d571c53dad67e46392bb8`(컨트랙트 무변경) | `verification/solc-build-v3.json` |
| 검증기 변이 테스트(임시) | Python | 기대값 8종 변조 시 검증기 exit 1 (V19 UNKNOWN→PASS, V20 STALE→PASS, V29 signal, V21 structuralError, fixture 서명 0, V23 witness 태그 제거, V19 서명 길이, V27 창 변경→digest 불일치) — 로그 미보존(휘발성) | — |

## 8. 검증하지 않은 것 · 남은 일

- **v2 공개본과 혼용 불가**: v2 패키지(`v2-draft`)와 v3 패키지는 다이제스트가 전부 달라 서로 호환되지 않는다.
- **Node/ethers 재검증 없음**: 이 환경에 Node가 없어 v2 때의 ethers 독립 재계산은 못 돌림. 대신 eth_utils/eth_keys 로 keccak·서명을 독립 확인.
- **post #18의 나머지 약속(이번 2차 빌드 범위 밖, 미구현)**: 서명 형식 음성(high-s·오서명·ERC-1271 계약 서명자), V04/V07의 zero-criteriaHash ERC-8183 변형, V11 shared-state 두 순서(PASS 먼저/FAIL 먼저 → `AttemptConflict`, 첫 digest 유지) 회귀 테스트. post #18은 이들을 "벡터로 넣거나 pending으로 벡터 노트에 명시"로 약속했으며, v3 초안 패키지는 아직 pending 쪽이다.
- **서명 픽스처 주의(포럼 공개 전 확인 필요)**: V19·V20·V29·V30의 서명은 v2 검토자 픽스처(`0xaa41…`, 17필드 다이제스트 `0xad2836db…`)의 재서명이 아니라 **v3 공개 합성 테스트 키**(`0x4444…44` → evaluator `0x7564105E977516C53bE337314c7E53838967bDaC`)로 새로 서명한 것이다. 사유: 19필드 타입 문자열로 모든 v2 다이제스트가 무효이고, `0xaa41…`의 테스트 개인키는 패키지에 없음. 포스트/릴리스에 이를 밝혀야 한다.
- **레지스트리 on-chain에는 attestation 검증·requireFinalObservation 게이트가 없음**: 소비자 측 정책으로만 결정 절차/검증기에 구현. `ReferenceVerdictRegistry`는 v2와 같은 최소 구현(테스트 18개로 커버되는 부분만).
- **attestation 서명 키는 합성 테스트 키**(`0x11…`, `0x22…`, `0x33…`) — 실제 계정·자금 없음.
- **biubrave verifier/fixtures/endpoint 미실행**: 문서에 "선언으로만 기록" 명시.
- **외부 감사·법적 검토 없음**; v2 대비 모든 다이제스트가 바뀌어 v2 패키지와 혼용 불가.
