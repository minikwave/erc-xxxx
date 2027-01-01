# ERC-XXXX v3 초안 패키지 — Verifiable Abstention and Evidence Binding (2027-01-01)

**상태: v3 초안 패키지 (2027-01-01) — 공개 저장소 `minikwave/erc-xxxx` 릴리스 `v3.0.0-draft`.** 직전 공개본은 `v2-draft`(2026-12-25, 18벡터)이며, 이 `package/` 폴더가 v3 패키지입니다.

- **작성 기준**: 2027-01-01 KST
- **v2 기준본**: `minikwave/erc-xxxx` `v2-draft` 태그의 `package/` (17필드, type hash `0xb63ce326…c816ea86`)
- **약속 이행 대상**: Ethereum Magicians `#30939` post #20 (2027-01-01 13:06 KST, biubrave 답글: Binding shape는 v3에서 정리) · PM `#30952` post #4 (2027-01-01 13:57 KST, pipavlo82 답장: v3에서 정책 필드 명시 + A/B 별도 벡터 + 인용 정정) · `#30939` post #18 (2026-12-26, v3 계획)
- **이번에 반영한 4가지**: ① 인용 정정(Vijay #419 / Pavlo #420) + Acknowledgements ② 정책 필드 명시 + attestation A/B 별도 벡터(V31·V32) + 부정 통제 설계 메모 ③ V01·V11 서술 명확화 ④ biubrave #19 Binding shape(`evidenceRuleHash` 규칙 식별자 + `observationFinality` 최종성/가역성).
- **2차 빌드(2027-01-01)**: `#30939` post #18에서 약속한 **V19–V30 12개**를 추가해 **38벡터**로 확장 — 서명 PASS 픽스처 4시점(V19·V20·V29·V30) + 구조 witness 8건(V21–V28).
- 자세한 before→after: **`CHANGELOG-v2-to-v3.md`**

## 폴더 내용

| 경로 | 내용 |
|---|---|
| `erc-xxxx-v3.md` | v3 ERC 본문(영문). 19필드 `VerdictReceipt`, `IndependenceAttestation`, 정책 필드, Evidence rule·finality 절, 38벡터 Test Cases, 수정된 Rationale/Acknowledgements/Security |
| `CHANGELOG-v2-to-v3.md` | v2 → v3 항목별 변경 요약(한국어) + 검증 상태 + 미검증 항목 |
| `contracts/IVerifiableAbstention.sol` | v3 인터페이스·상수: 19필드 struct/typehash, `ObservationFinality` enum, `IndependenceAttestation` struct + typehash, reason 16 |
| `contracts/ReferenceVerdictRegistry.sol` | v3 레퍼런스 레지스트리: `_encodeC` 19필드 인코딩, PASS/FAIL의 `evidenceRuleHash`·finality 필수 검증 |
| `test-vectors/verdict-vectors-v3.json` | **38 벡터**(V01–V18 재빌드 + V19–V30 + V31–V38). 19필드, policy/attestation/evidenceRule/finality 메타, `signedPassFixture`·`witnessVectors` |
| `test-vectors/verify-vectors-v3.py` | v3 검증기(순수 파이썬 keccak, 표준 라이브러리만). V19–V30 시간창·witness 커버리지 포함 |
| `tools/build-vectors-v3.py` | v2 JSON → v3 재빌드 스크립트(eth_utils keccak, eth_account 서명) + V19–V30 생성 |
| `tools/verify-v3-signatures.py` | 독립 재계산(eth_utils/eth_keys) + attestation 5개 + signed PASS fixture(4벡터 공용 1개) 서명 복구 |
| `tools/solc-build-v3.py` | solc 0.8.24 컴파일·바이트코드 해시 기록 |
| `tools/Receipt-v3.t.sol`, `tools/foundry.toml` | Foundry 테스트(18개)와 설정 |
| `notes/negative-controls-design.md` | attestation 부정 통제 설계 메모(벡터화한 것 + 다음 라운드 후보 + 열린 선택) |
| `notes/binding-shape.md` | evidenceRuleHash·observationFinality 스키마 결정·대안·열린 질문 |
| `draft-proposed-addendum-scope.md` | v2의 Scope addendum 원문(2026-12-25) — v3 `erc-xxxx-v3.md`의 "see the scope addendum" 참조용 |
| `verification/` | 실제 실행 로그: `verify-vectors-v3.log`, `signature-crosscheck-v3.log`, `consistency-check-v3.log`, `forge-v3.log`, `solc-build-v3.json`, `manifest-check.log` |
| `MANIFEST.sha256` | 이 폴더 파일 SHA-256(자기 자신 제외) |

## v3 핵심 변경 (요약)

- **19필드**: `bytes32 evidenceRuleHash`, `uint8 observationFinality` 를 `reviewDeadline` 뒤에 append. type string/type hash `0x8311fa474beefb7d584cb37989aa727ed1831438421f6a613ee664371c5408ec`. **v2의 모든 다이제스트는 v3에서 무효**.
- **정책 필드**: `policy.independenceRequirement` ∈ `none` · `signed-disclosure-only` · `attestation-required` (+ `trustedAttesters`, `requireFinalObservation`). v2의 `requireIndependentForAction: true/false` → 각각 `signed-disclosure-only`/`none`.
- **`IndependenceAttestation`**(9필드, 같은 도메인, 자체 type hash `0x3f3a1bfa11453c26769b498a9368cf3c140c10965bf1afcbe253f2e2ae52775b`). `attestation-required`에서만 검증. `attester != evaluator`, `attester ∈ trustedAttesters`, 6개 바인딩 필드 일치, 반열림 유효창.
- **V31(A) / V32(B)**: 같은 V01 영수증, 같은 now·정책. 영수증만 → `HOLD`(`INDEPENDENCE_REQUIRED`, signal `false`); 신뢰 attester 서명 attestation 추가 → `EXECUTE`, signal `true`.
- **V01·V11**: `signed-disclosure-only` 게이트이며 사전 검증된 attestation을 가정하지 않음 — `countsAsIndependentQualitySignal = false`로 변경.
- **V33–V35, V37**: attestation 부정 통제(다른 subjectId / untrusted attester / 만료 / 자기 서명).
- **V36**: `observationFinality = REVERSIBLE` + `requireFinalObservation=true` → `HOLD` / `OBSERVATION_NOT_FINAL`(reason code 16). false면 `EXECUTE`.
- **V38**: `evidenceRuleHash` 불일치(`amount-only` vs `authorization` 기대) → `REJECT` / `BindingMismatch`.
- **V19–V30** (post #18 약속, 2차 빌드): **V19·V20·V29·V30**은 서명 PASS 영수증 1개(`0x3f9cc73e…05a9ae`)를 네 `now`가 공유 — `observedAt−1` → `UNKNOWN`/`NOT_YET_OBSERVED`/`HOLD`(V19), `validUntil` → `STALE`/`EXPIRED`/`HOLD`(V20), `observedAt`(포함) → `EXECUTE`(V29), `validUntil−1` → `EXECUTE`(V30). **V21–V28**은 Pavlo `witnesses.json`의 구조 음성 8건(`InvalidEvaluator`·`InvalidBinding`×2·`EvidenceRequired`·`InvalidFreshness`×3·`InvalidIndependence`), 무서명 모델 입력.

## 로컬 검증 명령

```sh
cd package
python3 -I -S -B test-vectors/verify-vectors-v3.py          # 38 vectors -> OK
python3 tools/verify-v3-signatures.py                        # 독립 재계산 + attestation 5/5 + PASS fixture 4벡터/1서명 복구
python3 tools/solc-build-v3.py /path/to/solc-0.8.24
# Foundry (오프라인): tools/foundry.toml 설정대로 contracts/ + test/ 를 두고
#   forge test --offline --use /path/to/solc-0.8.24 --force
# (test-vectors/ 로 이동해 실행할 때: python3 -I -S -B verify-vectors-v3.py)
sha256sum -c MANIFEST.sha256
```

## 실제로 검증한 것 (2027-01-01, 이 환경에서 실행)

| 실행 | 환경 | 결과 | 로그 |
|---|---|---|---|
| `verify-vectors-v3.py` | Python 3.12.16, 표준 라이브러리만 | `vectors: 38` · OK(다이제스트·구조 규칙·정책 필드·attestation·evidence rule/finality·V19–V30 시간창·witness·커버리지) | `verification/verify-vectors-v3.log` |
| `verify-v3-signatures.py` | Python 3.12.16, eth-account 0.14.0, eth-utils 6.0.0 | 38 다이제스트 독립 재계산 일치; attestation 5개(V32·V33·V34·V35·V37) 서명이 attester로 복구; signed PASS fixture(V19·V20·V29·V30, 영수증 1개·서명 1개)가 evaluator `0x7564…bDaC`로 복구 | `verification/signature-crosscheck-v3.log` |
| 타입 문자열/해시 일관성 검사 | Python | 검증기 `TYPE_STRING` = JSON = 컨트랙트 리터럴; typehash/att typehash 일치; 38/38 리시트 19필드 순서; 4벡터 fixture 공유 | `verification/consistency-check-v3.log` |
| Foundry 테스트 | Foundry 1.5.1, solc 0.8.24, offline | **18 passed; 0 failed; 0 skipped** | `verification/forge-v3.log` |
| solc 컴파일 | solc 0.8.24+commit.e11b9ed9, optimizer 200, shanghai | `diagnostics: []`, runtime template 9,011 B, sha256 `e4908b424001661172b4d1090db78efc50d3aab0f90d571c53dad67e46392bb8` | `verification/solc-build-v3.json` |
| MANIFEST 확인 | `sha256sum -c` | (아래 `verification/manifest-check.log` 참조) | `verification/manifest-check.log` |

## 검증하지 않은 것 (명시)

- **Node/ethers 독립 재계산 없음** — 이 환경에 Node가 없다(v2 때의 ethers 재검증은 미실행). 대신 eth_utils/eth_keys로 독립 확인.
- **post #18의 나머지 약속(미구현)**: 서명 형식 음성(high-s·오서명·ERC-1271 계약 서명자), V04/V07 zero-criteriaHash 변형, V11 shared-state 순서 회귀 — 이번 2차 빌드 범위 밖(pending).
- **V19–V30 서명 픽스처**: v2 검토자 픽스처(`0xaa41…`)의 개인키는 없고 그 서명은 17필드 v2 다이제스트용이라 v3에서 무효. 대신 **공개 합성 테스트 키**(`0x4444…44` → evaluator `0x7564105E977516C53bE337314c7E53838967bDaC`)로 19필드 다이제스트를 새로 서명함(`signedPassFixture.privateKey`에 공개).
- **v2 때의 ethers/node 재검증은 재실행하지 않음** — Node 없음.
- **레지스트리 on-chain 검증 범위**: `ReferenceVerdictRegistry`는 구조·신선도·signed-disclosure 게이트만. `attestation-required`·`requireFinalObservation`은 소비자 측 정책이며 `verify-vectors-v3.py`(결정 절차 모델)에서만 시험됨.
- **attestation 키는 합성 테스트 키**(`0x11…`, `0x22…`, `0x33…`)이며 실제 계정·자금과 무관.
- **biubrave의 `x402-settlement-verifier`·fixtures·엔드포인트는 실행하지 않음** — 문서에서 본인 선언으로만 인용.
- 외부 감사·법률 검토 없음. `ReferenceVerdictRegistry`는 감사되지 않은 최소 레퍼런스.
