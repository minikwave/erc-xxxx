# ERC-XXXX v3.1.0-draft 초안 패키지 — v3.0.0-draft → v3.1.0-draft 변경 요약 (CHANGELOG)

- **기준(v3.0.0-draft)**: `minikwave/erc-xxxx` 태그 `v3.0.0-draft` → commit `5a521d4a99f38bd46f20d13e0b138cff66229c12` (19필드, 38벡터 V01–V38, 공개 릴리스 `v3.0.0-draft`).
- **v3.1.0 상태**: 공개 릴리스 `v3.1.0-draft` (2027-01-01) — `minikwave/erc-xxxx` 공개 저장소의 `package/`. 직전 공개본은 `v3.0.0-draft` (2027-01-01, 38벡터).
- **근거**: Ethereum Magicians `#30939` post #22 (`babyblueviper1`, 2027-01-01T08:32:48Z = 17:32:48 KST) — 독립 conformance checker의 13번째 추가 입력 `extra-vectors.json` (`babyblueviper1/invinoveritas` commit `83d4972f77b7a69670546e581aea7efaaf2e963b`, SHA-256 `83c25b7246136dcbd50181ce5fff3ac3c799816bee9877cf2bfe7256a903ec2e`).
- **이번에 반영한 것**: ① X01–X13 → **V39–V51** 편입(51벡터) ② Python 검증기의 **receipt 서명 ECDSA 복구 + low-s** · **attestation 서명 복구 + low-s** ③ 스펙의 `REJECT` 사유 **`InvalidSignature`** · **`attestationCheck.reason` 9개 고정 표** · Test Cases V39–V51 · Acknowledgements · 범위 문단 ④ **Foundry 테스트 2건**(X04·X05 → 20 tests) ⑤ 전체 재검증·`MANIFEST.sha256`·민감정보 스캔.

## 0. 한눈에

| # | 요구 (post #22 / 검증 결과 §4–§5) | 상태 | 주요 위치 |
|---|---|---|---|
| 1 | 13개 추가 벡터 X01–X13 → V39–V51, `InvalidSignature` · `ATTESTATION_SIGNATURE_INVALID` · `ATTESTATION_NOT_YET_VALID` 기대값 | ✅ | `test-vectors/verdict-vectors-v3.1.json` (51), `tools/merge-extra-vectors-v3.1.py` |
| 2 | Python 검증기: receipt 서명 복구 + low-s 강제 / `attestation_check()` 서명 복구 + low-s 강제 | ✅ | `test-vectors/verify-vectors-v3.1.py` |
| 3 | `verify-v3.1-signatures.py`: low-s 강제 + 음성 서명 픽스처 분리 | ✅ | `tools/verify-v3.1-signatures.py` |
| 4 | 스펙: `REJECT` 사유 `InvalidSignature`(숫자 reasonCode 0–16 불변), `attestationCheck.reason` 9개 표, Test Cases V39–V51, Acknowledgements(commit `83d4972`·SHA-256), 범위 문단 | ✅ | `erc-xxxx-v3.1.0.md` |
| 5 | Foundry: X04(다른 키 서명)·X05(evaluator 본인 high-s) `InvalidSignature` revert 테스트 2건 + `forge test --offline` 전체 통과 | ✅ 20 passed | `tools/Receipt-v3.t.sol` test_19·test_20 |
| 6 | 51/51 OK · MANIFEST 재생성 · 민감정보/내부경로 0건 · 공개 repo 무변경 | ✅ | `verification/*.log`, `MANIFEST.sha256` |

---

## 1. 벡터 51개 — X01–X13 → V39–V51

`test-vectors/verdict-vectors-v3.1.json` = v3.0.0-draft의 `vectors` 38개(V01–V38) 그대로 + 13개. 병합 스크립트 `tools/merge-extra-vectors-v3.1.py`가 공개 v3.0.0-draft 벡터와 BBV `extra-vectors.json`을 입력으로 받아 생성하며, `extra-vectors.json`의 SHA-256(위 값)과 38,692바이트를 확인하고 모든 다이제스트를 다시 계산해 대조한다. `receipt`·`context`·`signature`와 `expected`의 모든 원본 키는 값 그대로 보존하고, `expected`에만 파생 필드 `isIndependent`·`fresh`를 더했으며 X04/X05에는 `structuralValid: true`·`bindingValid: true`를 더했다(원본에 없음).

| V | X | BBV rule | 입력(요지) | 기대 |
|---|---|---|---|---|
| V39 | X01 | `s5_rule` | PASS, `evidenceRuleHash = 0` | `REJECT` · `InvalidBinding` (구조 음성) |
| V40 | X02 | `s5_finality` | PASS, `observationFinality = 0` | `REJECT` · `InvalidBinding` (구조 음성) |
| V41 | X03 | `s5_range` | PASS, `observationFinality = 3` | `REJECT` · `InvalidBinding` (구조 음성) |
| V42 | X04 | `sig_signer` | 서명 PASS 픽스처(다이제스트 `0x3f9cc73e…05a9ae`)를 evaluator가 아닌 다른 키(`0x1563…5508`)로 서명 | `REJECT` · **`InvalidSignature`** |
| V43 | X05 | `sig_low_s` | evaluator 본인 서명의 high-s 형태 (`s' = n − s`, v 뒤집음) | `REJECT` · **`InvalidSignature`** |
| V44 | X06 | `a2_signer` | 신뢰 attester(`0x19E7…ff2A`)를 이름하지만 다른 키(`0x1563…5508`)로 서명한 attestation | `PASS` · `HOLD` · `INDEPENDENCE_REQUIRED` · **`ATTESTATION_SIGNATURE_INVALID`** |
| V45 | X07 | `a2_low_s` | attester 본인 서명의 high-s 형태 | `HOLD` · **`ATTESTATION_SIGNATURE_INVALID`** |
| V46 | X08 | `a3_requestId` | 다른 `requestId`용 유효 attestation | `HOLD` · `ATTESTATION_BINDING_MISMATCH` |
| V47 | X09 | `a3_targetContract` | 다른 `targetContract` | `HOLD` · `ATTESTATION_BINDING_MISMATCH` |
| V48 | X10 | `a3_evaluator` | 다른 `evaluator` | `HOLD` · `ATTESTATION_BINDING_MISMATCH` |
| V49 | X11 | `a3_client` | 다른 `client` | `HOLD` · `ATTESTATION_BINDING_MISMATCH` |
| V50 | X12 | `a3_provider` | 다른 `provider` | `HOLD` · `ATTESTATION_BINDING_MISMATCH` |
| V51 | X13 | `a4_not_yet` | V32 attestation을 `now = attestedAt − 1`(1798023399)에서 | `HOLD` · **`ATTESTATION_NOT_YET_VALID`** |

메타데이터:
- `version` `3.1.0-draft`, `status` v3.1.0-draft 릴리스 문구, `description` 51벡터.
- `conformanceVectors` — 출처(저장소·commit·경로·바이트 수·SHA-256·post #22), 범위 메모(**41개 규칙은 BBV 체커의 off-chain 규칙 스위치 기준이며 초안의 모든 요구사항 목록이 아님; ERC-1271 계약 서명자 경로와 Solidity 컨트랙트 2개는 이 13개 입력으로 검증되지 않음; 레지스트리는 receipt만 검증하고 attestation은 미검증**), `mapping`(V39→X01 … V51→X13), `rules`.
- `signatureNegatives` — `receipt`: `{V42: wrong_signer, V43: high_s}`, `attestation`: `{V44: wrong_signer, V45: high_s}` + 기대 라벨.
- 각 벡터의 `rule`(BBV 규칙 이름)과 `source`(X-id, repository, commit, path, sha256).

## 2. Python 검증기 수정

### 2.1 `test-vectors/verify-vectors-v3.1.py` — 이제 서명을 실제로 검증한다

v3.0.0-draft의 검증기는 `signature`의 **길이만** 확인했고(65바이트 hex), `attestation_check()`는 서명을 아예 보지 않았다. 그래서 X04–X07(V42–V45)에서 오판했다. v3.1은 표준 라이브러리만으로 secp256k1 ECDSA 복구를 넣는다(제3자 패키지 없음, `python3 -I -S -B`로 실행).

- **`recover_signer()` / `signature_error()`** (신규, 순수 파이썬 secp256k1):
  - 65바이트(=132 hex) 아니면 실패, `r`·`s` 범위(1..n−1) 확인, **`s > n/2`(high-s) 거부**, `v ∈ {0,1,27,28}`만 허용, `R = (r, y)`, `Q = r⁻¹(sR − zG)`, `address = keccak256(pub)[12:]`.
  - 복구 주소 ≠ 기대 서명자 → 실패.
  - 실패 문구는 `InvalidSignature: …` (사유: 길이 / high-s / 복구 주소 불일치 …).
- **receipt 서명 검증 (main)**: `signature`가 있는 벡터마다 `signature_error(digest(receipt, domain), signature, receipt.evaluator)`를 계산한다.
  - 기대 `rejectionReason = "InvalidSignature"`인 벡터(V42·V43)는 서명 검사가 **실패해야** 하고, `structuralValid`·`bindingValid`가 모두 true여야 한다.
  - 그 밖의 서명 보유 벡터(V19·V20·V29·V30·V39·V40·V41)는 서명이 **통과해야** 한다(실패하면 오류).
- **`attestation_check()`**: 다이제스트 검사 바로 뒤에 서명 검사를 넣고, 검사 순서를 스펙 표와 같은 9개 사유로 고정했다:
  `ATTESTATION_MISSING` → `ATTESTATION_DIGEST_MISMATCH` → **`ATTESTATION_SIGNATURE_INVALID`** → `ATTESTER_NOT_TRUSTED`(0 주소 또는 `trustedAttesters` 밖) → `ATTESTER_IS_EVALUATOR` → `ATTESTATION_BINDING_MISMATCH` → `ATTESTATION_INVALID_WINDOW` → **`ATTESTATION_NOT_YET_VALID`** → `ATTESTATION_EXPIRED`.
  실패 시 `valid=false`, `decision()`은 `PASS` · `INDEPENDENCE_REQUIRED`(15) · `HOLD` · `actionAllowed=false` · `countsAsIndependentQualitySignal=false`.
- **커버리지 검사 갱신(51벡터)**:
  - 서명 보유 벡터 = `V19,V20,V29,V30,V39,V40,V41,V42,V43` (v3의 하드코딩 "V19/V20/V29/V30만"을 교체).
  - 벡터 순서 V01..V51, `conformanceVectors.mapping`·`rules`, 각 벡터의 `rule`·`source`.
  - V39–V41 구조 음성(`InvalidBinding`·`REJECT`), V42/V43 `REJECT`·`InvalidSignature`·유효 verdict 없음, V44–V51 `HOLD`·`INDEPENDENCE_REQUIRED`·signal false.
  - `signatureNegatives`가 V42/V43/V44/V45를 지목하고, V42·V44는 **다른 서명자로 복구**되고 V43·V45는 **high-s(`s > n/2`)**이며 `recover_signer`가 거부하는지; V43은 `signedPassFixture.signature`의 high-s 형태(`s' = n−s`, v 뒤집음)이고 V45는 V32 attestation 서명의 high-s 형태인지.
  - `attestationCheck.reason`으로 쓰인 값은 모두 9개 고정 라벨 안에 있는지. 커버리지 음성 통제 목록에 `ATTESTATION_MISSING`·`ATTESTATION_SIGNATURE_INVALID`·`ATTESTATION_NOT_YET_VALID` 추가.

### 2.2 `tools/verify-v3.1-signatures.py` — 독립 재계산 + low-s + 음성 픽스처 분리

`eth_utils.keccak` / `eth_keys`(제3자)로 모든 다이제스트(receipt·attestation·paired)를 다시 계산하고:
- **low-s 강제**: 복구 전에 `s > n/2`를 거부한다(high-s 형태는 ecrecover가 같은 주소를 내므로 별도 규칙).
- **양성 서명 18개**: receipt 7개(V19·V20·V29·V30·V39·V40·V41 → evaluator `0x7564…bDaC`), attestation 11개(V32·V33·V34·V35·V37·V46–V51 → 각 attester).
- **음성 서명 픽스처 4개를 분리 표시**: V42(다른 서명자 `0x1563…5508`), V43(high-s), V44(attestation 다른 서명자), V45(attestation high-s). 이들은 "실패해야 정상"이며 실패 사유가 기대와 같은지 확인한다.
- V43·V45가 각각 `signedPassFixture`·V32 attestation 서명의 high-s 형태인지, `signedPassFixture` 개인키가 evaluator 주소로 유도되는지.

## 3. 스펙 본문 (`erc-xxxx-v3.1.0.md`)

1. **§Effective verdict and disposition step 2** — `REJECT` 사유를 `DomainChainMismatch` / `BindingMismatch` / **`InvalidSignature`**로 명시. `InvalidSignature`가 덮는 조건(길이 ≠ 65바이트, high-s `s > n/2`, 복구 주소 ≠ `evaluator`, ERC-1271 응답 ≠ `0x1626ba7e`)을 정의. 세 이름은 소비자 라벨이며 **유효 verdict도 숫자 `reasonCode`도 아니다** — 숫자 `reasonCode` 표(0–16)는 불변임을 step 2와 §Reason codes에 못박음. `InvalidSignature`는 registry 오류 `InvalidSignature(address recovered, address expected)`와 같은 이름.
2. **§Independence policy and attestation** — 검사 순서를 9단계 목록으로 다시 쓰고, **`attestationCheck.reason` 9개 고정 표**(검사 순서대로 `ATTESTATION_MISSING`, `ATTESTATION_DIGEST_MISMATCH`, `ATTESTATION_SIGNATURE_INVALID`, `ATTESTER_NOT_TRUSTED`, `ATTESTER_IS_EVALUATOR`, `ATTESTATION_BINDING_MISMATCH`, `ATTESTATION_INVALID_WINDOW`, `ATTESTATION_NOT_YET_VALID`, `ATTESTATION_EXPIRED`)를 추가. 서명 검사(3)가 신뢰 목록·바인딩보다 먼저 — 신뢰 attester를 이름하지만 다른 키/high-s로 서명한 attestation은 `ATTESTATION_SIGNATURE_INVALID`(V44·V45). 9개 중 어느 것도 숫자 reasonCode가 아님.
3. **§Registry interface** — `InvalidSignature(address recovered, address expected)` 오류가 소비자 `REJECT` 사유 `InvalidSignature`와 같은 이름임을 연결. **레지스트리는 receipt만 검증하고 attestation은 검증하지 않는다**(`ATTESTATION_*`는 소비자 측 결과)는 문장 명시.
4. **§Test Cases** — "Fifty-one deterministic decision vectors … `verdict-vectors-v3.1.json`". 표에 **V39–V51** 13행, 다이제스트 접두 표에 V39–V51 행, §V39–V41·V42/V43·V44–V51 설명 문단, 규칙 예외(V39·V40·V41), 마지막 문단에 V39–V43 receipt 서명 설명. **범위 문단**: "41개 규칙은 BBV 체커의 off-chain 규칙 스위치 기준(51개 입력에서 41/41 감지)이며 초안의 모든 요구사항은 아니다; ERC-1271 계약 서명자 경로와 Solidity 컨트랙트 2개는 이 13개 입력으로 검증되지 않았다; 레지스트리는 receipt만 검증하고 attestation은 미검증."
5. **§Acknowledgements** — `Post #22 of topic #30939 — Baby Blue Viper (@babyblueviper1), 2027-01-01` 항목: commit `83d4972f77b7a69670546e581aea7efaaf2e963b`, `extra-vectors.json` SHA-256 `83c25b72…03ec2e`, V39–V51 채택, 오류 이름 3종(`InvalidSignature`, `ATTESTATION_SIGNATURE_INVALID`, `ATTESTATION_NOT_YET_VALID`), 41/41은 체커 본인 측정.
6. **§Security Considerations** — Signature handling에 high-s(같은 주소로 복구되므로 low-s가 별도 검사, V43)·다른 키(V42) 규칙과 attestation 서명(V44·V45) 언급.

## 4. Foundry 테스트 2건 (`tools/Receipt-v3.t.sol`)

컨트랙트 로직 변경은 없다(`ReferenceVerdictRegistry._recover`는 이미 `s > n/2` → `address(0)` → `InvalidSignature` revert). 테스트만 추가:

- **`test_19_signature_by_another_key_is_InvalidSignature_X04`** — X04(V42). `sample(1, PASS)` 영수증을 다른 합성 키(`OTHER_KEY = 0x8184`)로 서명 → `ecrecover`가 그 키 주소인지 확인 → `recordVerdict`가 `InvalidSignature(other, examiner)`로 revert, 저장되지 않음(`VerdictNotFound`), evaluator 본인 low-s 서명은 정상 기록·`isActionable` PASS.
- **`test_20_evaluator_high_s_signature_is_InvalidSignature_X05`** — X05(V43). `vm.sign`의 `(v,r,s)`를 `s' = N − s`, `v` 뒤집기 → `ecrecover(d, flipped, r, highS) == examiner`(high-s도 같은 주소로 복구됨) 확인 → `recordVerdict`가 `InvalidSignature(address(0), examiner)`로 revert, 저장되지 않음, low-s 서명은 정상 통과.

결과: `forge test --offline` **20 passed; 0 failed; 0 skipped**, solc 경고 0 (`verification/forge-v3.1.log`).

## 5. 파일 목록 (v3.0.0-draft package → v3.1.0 패키지)

| v3.1.0 파일 | v3.0.0-draft 대비 |
|---|---|
| `erc-xxxx-v3.1.0.md` | 개정(§3) |
| `README.md` | v3.1.0용으로 다시 씀 |
| `CHANGELOG-v3-to-v3.1.md` | 신규(이 문서) |
| `draft-proposed-addendum-scope.md` | 동일(변경 없음) |
| `contracts/IVerifiableAbstention.sol` | 동일(변경 없음) |
| `contracts/ReferenceVerdictRegistry.sol` | 동일(변경 없음) |
| `test-vectors/verdict-vectors-v3.1.json` | 51벡터(V39–V51 편입, 메타 2블록 추가) |
| `test-vectors/verify-vectors-v3.1.py` | 서명 복구·low-s·attestation 서명·커버리지 51개 |
| `tools/verify-v3.1-signatures.py` | low-s·음성 픽스처 분리 |
| `tools/merge-extra-vectors-v3.1.py` | 신규 — v3.0.0-draft 벡터 + `extra-vectors.json` → v3.1.0 벡터 |
| `tools/consistency-check-v3.1.py` | 신규(검증기·벡터·스펙·컨트랙트 정합성 검사) |
| `tools/Receipt-v3.t.sol` | test_19·test_20 추가(20 테스트) |
| `tools/foundry.toml`, `tools/solc-build-v3.1.py` | 동일 설정 / 경로 인자화 |
| `notes/binding-shape.md` | 동일(변경 없음) |
| `notes/negative-controls-design.md` | v3.1 검사 순서(서명 3단계)·V44–V51·N01/N02/N05–N09/N11 벡터화 표시 |
| `verification/*` | v3.1 실행 로그로 갱신 |
| `MANIFEST.sha256` | 재생성(자기 자신 제외) |

## 6. 검증 상태 — 실제로 실행한 것 (2027-01-01)

| 실행 | 결과 | 로그 |
|---|---|---|
| `python3 -I -S -B test-vectors/verify-vectors-v3.1.py` | `vectors: 51` · OK (51 다이제스트·receipt 서명 15개 복구/거부·구조·정책·attestation·finality·효력 verdict·커버리지) | `verification/verify-vectors-v3.1.log` |
| `python3 tools/verify-v3.1-signatures.py` | 다이제스트 51 독립 재계산 일치 · 양성 서명 receipt 7 + attestation 11 복구 OK(low-s) · 음성 4개(2+2) 기대대로 거부 | `verification/signature-crosscheck-v3.1.log` |
| `python3 tools/consistency-check-v3.1.py` | type string/hash·51벡터 순서·서명 벡터 목록·attestation 13개·9개 라벨 표·스펙 인용·출처 | `verification/consistency-check-v3.1.log` |
| Foundry 1.5.1, solc 0.8.24, `forge test --offline` | **20 passed; 0 failed; 0 skipped**, 경고 0 | `verification/forge-v3.1.log` |
| solc 0.8.24 컴파일 | `diagnostics: []`, runtime 9,011 B, sha256 `e4908b42…e46392bb8` (컨트랙트 무변경이라 v3와 동일) | `verification/solc-build-v3.1.json` |
| `sha256sum -c MANIFEST.sha256` | 전 항목 OK | `verification/manifest-check.log` |
| 민감정보/내부경로 스캔 | 0건 | `verification/sensitive-scan.log` |

## 7. 검증하지 않은 것 · 남은 일

- **직전 공개본 `v3.0.0-draft`와 파일 이름이 다르다**: 이 패키지의 파일은 `*-v3.1*` / `erc-xxxx-v3.1.0.md`이고, v3.0.0-draft 패키지는 태그 `v3.0.0-draft`에 그대로 남아 있다. V01–V38은 v3.0.0-draft와 동일하다.
- **ERC-1271 계약 서명자 경로**는 이 13개 입력으로 검증하지 않았다(BBV도 "Not covered"). 레지스트리의 ERC-1271 목 경로는 기존 `test_10`이 커버.
- **Solidity 컨트랙트 2개**는 X01–X13을 입력으로 실행하지 않았다. X04·X05에 해당하는 Foundry 테스트 2건만 추가했다.
- **attestation 검증은 컨트랙트가 아니라 소비자 측 오프체인 모델**(`verify-vectors-v3.1.py`)에서만 한다.
- **BBV 체커의 41개 규칙/41/41 감지**는 BBV의 측정 내용이며 이 폴더에서 다시 실행한 것은 아니다(직전 검증 라운드에서 BBV `output.txt`와 바이트 동일 재현).
