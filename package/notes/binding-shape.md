# Binding shape 결정 메모 — evidenceRuleHash · observationFinality (v3.1 초안 패키지)

## 1. 질문 (#30939 post #19, biubrave, 2026-12-31)

`Binding shape`의 미해결 질문: "the receipt should optionally name the evidence rule or method that produced the observation, and whether that observation point was final or reversible."

biubrave가 `biubrave/x402-settlement-verifier`에서 제시한 데이터 포인트(그의 게시물 기준; 우리가 직접 실행한 것은 아님):
- 증거 3층이 섞인다: ① pre-payment quote(HTTP 402 `PAYMENT-REQUIRED`, 서명 전 제시 조건, 송금 증명 아님) ② facilitator/in-flight claim(`X-PAYMENT-RESPONSE`의 `success: true`, 미확정 inclusion — 가역·반박 가능) ③ finalized settlement(베이스 L1 `finalized` 블록 태그 이하의 Circle USDC `Transfer` 로그, 서로 다른 RPC 2곳).
- ③에서도 `settled`는 규칙을 밝히지 않으면 모호: `boundBy: "authorization"`(정확한 금액·수신자 + 같은 tx에서 sender의 고유한 EIP-3009 `AuthorizationUsed(authorizer, nonce)` 이벤트) vs `boundBy: "amount-only"`(금액·수신자만; 같은 `payTo`로 같은 금액 두 건을 구분 못 함).
- `pending`(포함, L1 비확정) / `unavailable`(RPC 2개 미확보) / `contradictory`(제공자 불일치)는 `settled`·`rejected`로 붕괴하지 않음 — 우리 `UNKNOWN`/`HOLD` 분리와 같은 결.
- finalized payment evidence ≠ deliverable acceptance (그리고 quote도 지불 증명이 아님).

우리 post #20 답변(2027-01-01 13:06 KST)에서 약속한 것:
- 규칙은 **rule identifier**로 이름 붙이고, 그 텍스트는 고정·버전 정의를 가리키며, **식별자가 서명 preimage에 들어간다**. `evidenceRoot`(다이제스트)에서 유도하지 않는다.
- 관측 지점의 final/reversible을 **서명 진술**로 적는다. "final이 무슨 뜻인지"는 메서드 명세(규칙 텍스트)가 정의한다.
- 정산 관측은 deliverable에 대한 `PASS`가 아니라 `evidenceRoot` 쪽 증거다.

## 2. 결정한 스키마 (v3 = 19필드)

기존 17필드 순서를 그대로 두고 끝에 2필드를 append:

```solidity
bytes32 evidenceRuleHash;     // keccak256(UTF-8 of the evidence-rule identifier); 0 = not stated
uint8   observationFinality;  // 0 UNSPECIFIED, 1 REVERSIBLE, 2 FINAL
```

- type string: `…,string escalationURI,uint64 reviewDeadline,bytes32 evidenceRuleHash,uint8 observationFinality`
- type hash: `0x8311fa474beefb7d584cb37989aa727ed1831438421f6a613ee664371c5408ec`
- domain separator는 v2와 동일(`VerifiableAbstention`, `1`, chainId, verifyingContract).

### evidenceRuleHash
- `keccak256(UTF-8 bytes of the identifier)`, 쓴 그대로(정규화·trim·개행 없음) — `criteriaHash`와 같은 규약.
- 식별자는 버전 붙은 불투명한 이름. 예(worked value, `evidenceRuleHashEncoding.workedExamples`):
  - `erc8183/deliverable-file-v1` (27B) → `0x4645f515b7e0ce31dc3f9a192ee2799260a11b56a3cb041aa239863544c5cd0d`
  - `x402-settlement/authorization-v1` (32B) → `0xbbfd63fca58886cb8b463e11be6cf53a4b4a61eef69e3758beb2fc87b5eb5119`
  - `x402-settlement/amount-only-v1` (30B) → `0x7318f762ec22c671caa5165b4078402724a696a4eefa5f62ef4425c9bd8b4d89`
  - `x402-quote/payment-required-v1` (30B) → `0x441ac1067e4ce1a70addf7e3852792c747f76c302a21b02f1d0aa8d0df372540`
- ERC는 규칙 어휘집을 고정하지 않는다 — 규칙 텍스트는 영수증 밖의 버전 정의. 소비자는 자기가 신뢰하는 출처에서 텍스트를 resolve.
- `PASS`/`FAIL`은 non-zero 필수. `UNKNOWN`/`STALE`/`ABSTAIN`/`HOLD`는 0 허용(아직 규칙 선택 전일 수 있음).

### observationFinality
- `0 UNSPECIFIED`(PASS/FAIL 불가) / `1 REVERSIBLE`(in-flight claim, 미확정 inclusion 등 규칙이 가역이라고 보는 지점) / `2 FINAL`(규칙이 허용하는 최종 관측 지점).
- evaluator의 서명 진술. "FINAL의 정의"는 규칙 텍스트가 정한다(예: L1 finalized 블록 태그, 확정 정산 기록).
- reorg·사후 반박은 저장된 영수증을 고치는 게 아니라 새 `attemptId`의 새 관측으로 다룬다.

### 소비자 쪽 규칙
- **바인딩**: 정책이 허용 규칙을 고정하면 `evidenceRuleHash`를 기대값과 비교, 불일치 → `REJECT` / `BindingMismatch` (V38: `amount-only` 영수증 vs `authorization` 기대).
- **finality 정책 필드**: `policy.requireFinalObservation`. true + PASS + `observationFinality != FINAL` → `HOLD` / **reason code 16 `OBSERVATION_NOT_FINAL`** (FAIL 아님). false면 disposition 불변, finality는 보고용.
- **구조 오류**: PASS/FAIL에서 `evidenceRuleHash == 0` 또는 `observationFinality == UNSPECIFIED` → `InvalidBinding` (레지스트리 `_validate`), out-of-range enum은 ABI 디코딩이 거부.

### 컨트랙트 반영
- `IVerifiableAbstention.sol`: `VerdictReceipt`에 2필드, `ObservationFinality` enum, `VERDICT_RECEIPT_TYPEHASH` 19필드로 갱신, `VerdictReason.OBSERVATION_NOT_FINAL = 16`, `IndependenceAttestation` struct + `INDEPENDENCE_ATTESTATION_TYPEHASH`(같은 파일에 정의).
- `ReferenceVerdictRegistry.sol`: `_encodeC`에 2필드 추가(총 20 word), `_validate`에 PASS/FAIL 필수 규칙.
- 레지스트리는 `requireFinalObservation`을 on-chain에서 강제하지 않는다(소비자 정책). 필드 자체는 서명되어 저장되므로 소비자가 읽어 판단한다.

## 3. 고려한 대안과 기각 이유

| 대안 | 왜 안 했나 |
|---|---|
| rule/method를 `evidenceRoot` preimage에 넣기 | 해시만 남아 규칙을 식별할 수 없고, 소비자가 규칙 텍스트를 알 수 없음. post #20에서 "그 식별자는 다른 바인딩 필드들과 함께 서명 preimage에 들어간다. `evidenceRoot`에서 유도할 수 없다"고 공개 약속. |
| 규칙·finality를 영수증 밖 정책/메타데이터로만 | 서명되지 않아 evaluator가 바꿔치기 가능. 소비자끼리 같은 영수증을 다르게 읽게 됨. |
| 별도 companion receipt로 분리 | V36/V38처럼 같은 영수증에서 규칙/최종성만 다른 비교가 불가; "한 번의 서명된 verdict 객체"라는 이 ERC의 형태 유지. |
| `observationFinality`를 bool로 | `UNSPECIFIED`(비-PASS verdict용)와 3층(quote/claim/final) 구분 불가. |
| 규칙 식별자를 `string`으로 struct에 | EIP-712 structSlot 비용·크기 제한(gas) 부담. `criteriaHash`와 같은 해시 규약이 일관적. |

열린 질문: 규칙 식별자 레지스트리/해석(resolution) 표준, `requireFinalObservation`의 온체인 레지스트리 지원 여부, 규칙 어휘의 공유 목록(누가 `x402-settlement/*` 텍스트를 관리하는가).
