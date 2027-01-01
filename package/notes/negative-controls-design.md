# 부정 통제(negative control) 설계 메모 — IndependenceAttestation 정책 (v3.1 초안 패키지)

대상: `policy.independenceRequirement = "attestation-required"` 의 `IndependenceAttestation` 검증.
근거: pipavlo82의 PM `#30952` post #3 (2026-12-25) — v1·v2 패키지로 A(영수증만 → 독립성 미확립) / B(같은 영수증 + 신뢰 attester 서명 진술 → 충족) 실험, **부정 통제 26건 전부 실패**(그중 "다른 job용 유효 attestation" 포함). `#30939` post #20 (2027-01-01)에서 v3에 A/B를 별도 벡터로 넣기로 약속.

> 정직한 한계: pipavlo82의 26건 통제 **원문 목록**은 우리 문서에 없다(PM 요지에 언급된 항목만 확인). 따라서 아래는 "그의 26건에 1:1 대응"이라는 주장이 아니라, 우리 스키마 기준으로 다시 설계한 통제 매트릭스다.

## 1. 검증 순서 (구현과 동일 — `test-vectors/verify-vectors-v3.1.py::attestation_check`)

`attestation-required`에서 PASS가 나올 때, `r.independence == INDEPENDENT`(구조 규칙으로 이미 보장)를 전제로 다음을 순서대로 본다. 하나라도 실패 → `HOLD` + `INDEPENDENCE_REQUIRED`, `countsAsIndependentQualitySignal = false`, `attestationCheck.reason` 기록.

1. **present** — `context.attestation` 제시 여부 → 없으면 `ATTESTATION_MISSING`
2. **integrity** — 제시된 `digest` 필드가 signed 필드 9개로 재계산한 `attestation_digest`와 같은지 → 다르면 `ATTESTATION_DIGEST_MISMATCH` (벡터 파일 자체의 정합성 가드; 실제 소비자는 필드에서 직접 계산하므로 이 필드는 참고용)
3. **서명 (v3.1에서 추가)** — 65바이트, low-s(`s <= n/2`), ECDSA 복구 주소 == `attester` (ECDSA는 소비 측 오프체인 검증; ERC-1271 컨트랙트 attester는 magic `0x1626ba7e`) → 아니면 `ATTESTATION_SIGNATURE_INVALID`
4. **attester 신뢰** — `attester != address(0)` 그리고 `attester ∈ policy.trustedAttesters` → 아니면 `ATTESTER_NOT_TRUSTED`; 그 다음 `attester != evaluator` → `ATTESTER_IS_EVALUATOR`
5. **바인딩** — `requestId, targetContract, subjectId, evaluator, client, provider` 6개가 영수증과 같아야 함 → 다르면 `ATTESTATION_BINDING_MISMATCH`
6. **유효창** — `validUntil > attestedAt`(`ATTESTATION_INVALID_WINDOW`), `attestedAt <= now`(`ATTESTATION_NOT_YET_VALID`), `now < validUntil`(`ATTESTATION_EXPIRED`, 반열림)
7. 통과 → `attestationCheck = {present: true, valid: true, reason: null}` → (finality 정책 통과 시) `EXECUTE`, `countsAsIndependentQualitySignal = true`

(v3.0.0-draft까지는 서명 바이트의 ECDSA 복구를 `tools/verify-v3-signatures.py` 가 따로 확인했고 `attestation_check()` 는 서명을 보지 않았다. v3.1부터 검증기 본체가 서명을 검증하고 low-s를 강제한다 — 이 검사 순서 9단계가 스펙 `attestationCheck.reason` 고정 표와 같다.)

## 2. 벡터로 이미 구현한 통제 (v3 `verdict-vectors-v3.json` → v3.1.0 `verdict-vectors-v3.1.json`, V44–V51 추가)

| 벡터 | 깨는 속성 | 기대 |
|---|---|---|
| V31 | attestation 미제시 (A 케이스) | `HOLD` / `INDEPENDENCE_REQUIRED` / `ATTESTATION_MISSING` / signal false |
| V32 | (양성 통제 B) 같은 영수증 + 신뢰 attester 유효 서명 | `EXECUTE` / signal true / attestationCheck valid |
| V33 | `subjectId` 불일치 — 다른 job에 유효한 attestation | `HOLD` / `ATTESTATION_BINDING_MISMATCH` |
| V34 | `attester ∉ trustedAttesters` (서명·바인딩은 정상) | `HOLD` / `ATTESTER_NOT_TRUSTED` |
| V35 | 만료 — `validUntil == now` | `HOLD` / `ATTESTATION_EXPIRED` |
| V37 | 자기 서명 — `attester == evaluator` (정책이 그 주소를 trustedAttesters에 넣어도) | `HOLD` / `ATTESTER_IS_EVALUATOR` |
| (참고) V36 | (attestation 아님) `observationFinality = REVERSIBLE` + `requireFinalObservation=true` | `HOLD` / `OBSERVATION_NOT_FINAL` |
| (참고) V38 | (attestation 아님) `evidenceRuleHash` 불일치 | `REJECT` / `BindingMismatch` |
| V44 | attestation이 신뢰 attester(`0x19E7…ff2A`)를 이름하지만 다른 키(`0x1563…5508`)로 서명 | `HOLD` / `ATTESTATION_SIGNATURE_INVALID` |
| V45 | attestation을 attester 본인 서명의 high-s 형태로 제시 | `HOLD` / `ATTESTATION_SIGNATURE_INVALID` |
| V46 | `requestId` 불일치 (다른 logical action) | `HOLD` / `ATTESTATION_BINDING_MISMATCH` |
| V47 | `targetContract` 불일치 | `HOLD` / `ATTESTATION_BINDING_MISMATCH` |
| V48 | `evaluator` 불일치 | `HOLD` / `ATTESTATION_BINDING_MISMATCH` |
| V49 | `client` 불일치 | `HOLD` / `ATTESTATION_BINDING_MISMATCH` |
| V50 | `provider` 불일치 | `HOLD` / `ATTESTATION_BINDING_MISMATCH` |
| V51 | `now = attestedAt − 1` (아직 유효 전) | `HOLD` / `ATTESTATION_NOT_YET_VALID` |

> **2차 빌드(2027-01-01) 추가**: post #18의 시간창·구조 witness **V19–V30**이 `verdict-vectors-v3.json`에 들어갔다. V19·V20·V29·V30은 서명 PASS 픽스처의 네 `now`이고, V21–V28은 attestation 통제가 아니라 Pavlo `witnesses.json`의 구조 음성 8건(무서명 모델 입력: `InvalidEvaluator`·`InvalidBinding`×2·`EvidenceRequired`·`InvalidFreshness`×3·`InvalidIndependence`)이다.
>
> **v3.1.0 추가(2027-01-01)**: Baby Blue Viper의 13개 추가 입력(X01–X13)이 **V39–V51**로 들어갔다. 그중 V44·V45가 위 §3의 서명 계열 N01·N02(오서명·high-s)를, V46–V50이 바인딩 계열 N05–N09를, V51이 유효창 N11을 각각 벡터로 만든 것이고, V39–V41은 evidence-rule·finality 구조 음성, V42·V43은 receipt 서명 음성(오서명·high-s)이다. 남은 후보: N03(ERC-1271 컨트랙트 attester), N04(서명 없음/빈 bytes), N10(다른 체인 도메인), N12–N25.

## 3. 아직 벡터로 넣지 않은 통제 후보 (다음 라운드 — 각각 "한 속성만 깨는" 원칙)

**서명 계열** (post #18에서 "서명 음성은 다음에" 라고 예고한 몫과 함께 처리)
- N01 ~~서명은 유효하지만 `attester` 필드와 다른 키로 서명 (recovered ≠ attester)~~ → **V44** (v3.1.0)
- N02 ~~high-s~~ → **V45** (v3.1.0); 잘못된 길이(≠65) / v∉{27,28} 서명은 아직 벡터 없음(검증기·컨트랙트는 거부)
- N03 ERC-1271 컨트랙트 attester: magic 값 `0x1626ba7e` 반환(양성) / 다른 값(음성)
- N04 서명 없음 / 빈 bytes

**바인딩 계열** (V33의 형제들 — 한 필드씩)
- N05 ~~`requestId` 불일치 (같은 job, 다른 logical action request)~~ → **V46** (v3.1.0)
- N06 ~~`targetContract` 불일치~~ → **V47** (v3.1.0)
- N07 ~~`evaluator` 불일치 (다른 evaluator에 대한 유효 attestation)~~ → **V48** (v3.1.0)
- N08 ~~`client` 불일치~~ → **V49** (v3.1.0)
- N09 ~~`provider` 불일치~~ → **V50** (v3.1.0)
- N10 다른 체인 도메인(`chainId` 84532 등)에서 서명된 attestation → 도메인 불일치로 서명 복구 실패/attester 불일치

**유효창 계열**
- N11 ~~`attestedAt > now` (아직 유효 전) → `ATTESTATION_NOT_YET_VALID`~~ → **V51** (v3.1.0)
- N12 `validUntil <= attestedAt` → `ATTESTATION_INVALID_WINDOW`
- N13 경계 양성: `now == attestedAt` → 유효; `now == validUntil - 1` → 유효 (V35의 반대쪽 경계)
- N14 `validUntil == 0` → `validUntil <= attestedAt`로 거부

**신뢰 목록 계열**
- N15 `trustedAttesters` 비어 있음 → `ATTESTER_NOT_TRUSTED`
- N16 `trustedAttesters`에 zero address만 → `ATTESTER_NOT_TRUSTED` (attester != 0 규칙)
- N17 `attestation-required`인데 `trustedAttesters` 필드 자체가 없음 → 정책 설정 오류로 거부(테스트에서는 빈 목록과 동일 처리)
- N18 대소문자/체크섬만 다른 같은 주소 → 주소 비교는 lower-case로 동일 취급(양성)

**관계 계열**
- N19 영수증이 `SELF_REPORTED`인데 유효 attestation 제시 → `independence != INDEPENDENT`이므로 게이트 실패(HOLD). attestation이 자기 보고를 구제하지 못한다.
- N20 영수증이 `UNSPECIFIED` → 이미 구조 오류(`InvalidIndependence`), 정책 단계 도달 전.
- N21 `signed-disclosure-only` 정책에 attestation을 제시 → 정책이 attestation을 요구하지 않으므로 attestationCheck는 평가하지 않고(또는 무시) signal false. (경계: 정책 값별로 signal이 달라짐을 회귀 확인)

**재사용 계열 (양성 통제 — 설계 의도 확인)**
- N22 같은 `requestId` 에서 `attemptId`만 다른 두 PASS 영수증이 **같은 attestation 하나를 공유** → 허용. attestation은 특정 attempt/verdict가 아니라 "이 job·이 evaluator 관계"에 대한 진술이므로 `attemptId`를 서명 대상에 넣지 않았다. (V32와 V36/V31류를 같은 attestation으로 돌려도 됨 — `attemptId` 필드가 attestation에 없음)
- N23 서로 다른 `requestId` · 같은 `subjectId` → `requestId` 바인딩 때문에 거부(V33과 짝). 같은 job이라도 다른 logical action(ex. 부분 환불)은 새 attestation이 필요하다는 설계 선택. **이 선택은 검토 열려 있음**(아래 4).

**정책 값 계열**
- N24 알 수 없는 `independenceRequirement` 값 → 검증기/소비자는 설정 오류로 거부(우리 `decision()`은 ValueError). 정책 파서는 fail-closed여야 함.
- N25 `none` 정책에서 INDEPENDENT PASS → EXECUTE, signal false (attestation 무시)

## 4. 설계 선택 — 열어 둔 것

1. **attestation의 범위(attempt냐 request냐 job이냐)**: 현재는 `requestId + targetContract + subjectId + (evaluator, client, provider)`. + `attemptId`/verdict digest를 넣으면 "특정 영수증 전용"이 되어 재사용이 막히지만, pipavlo82의 실험이 "for this job" 이었고 재관측마다 attestation을 새로 받으라는 부담이 생긴다. 지금은 request 수준. `requestId`를 뺄지(subject 단위로 넓힐지)는 논의 여지.
2. **attester 신뢰 목록의 출처**: 정책(`trustedAttesters`)이 전부. 온체인 레지스트리에는 목록이 없다 — 소비자 컨트랙트/오프체인 정책 몫. 표준 레지스트리(예: ERC-8004 평판)와의 연동은 범위 밖.
3. **attester != evaluator 규칙은 하드 규칙**(V37). 정책이 일부러 evaluator를 trustedAttesters에 넣어도 거부. 예외(예: evaluator가 자기 운영 주체의 별도 키로 서명)를 허용할지는 정책이 아니라 스펙 결정 사항으로 남김.
4. **attestation의 진술 내용**: 현재 타입에는 "독립이다"라는 문장/열거형 필드가 없다 — 타입 정의 자체가 "attester가 이 관계(evaluator가 client/provider에 지배되지 않음)를 진술한다"는 의미. 정책별로 다른 진술 유형(예: 이해상충 없음, 실사 완료 등)을 구분해야 하면 별도 `statementType` 필드 또는 별도 type string이 필요.
5. **`validUntil == 0`**: 금지(> attestedAt 필수). 무기한 attestation을 허용할지는 정책 선택.
6. **제3자 attestation의 부정확/공모**: attestation은 서명된 진술이지 증명이 아니다 — Security Considerations에 명시. 부정 통제는 "형식·바인딩·신선도"를 보장할 뿐 "진실"을 보장하지 않는다.
