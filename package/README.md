# ERC-XXXX v3.1.0-draft 초안 패키지 — Verifiable Abstention and Evidence Binding (2027-01-01)

**상태: v3.1.0-draft 초안 패키지 (2027-01-01) — 공개 저장소 `minikwave/erc-xxxx` 릴리스 `v3.1.0-draft`.** 직전 공개본은 `v3.0.0-draft`(commit `5a521d4a99f38bd46f20d13e0b138cff66229c12`, 38벡터)이며, 이 `package/` 폴더가 v3.1.0-draft 패키지입니다.

- **작성 기준**: 2027-01-01 KST
- **기준본**: `minikwave/erc-xxxx` `v3.0.0-draft` 패키지 (19필드, 38벡터 V01–V38, type hash `0x8311fa47…1c5408ec`)
- **반영한 리뷰**: Ethereum Magicians `#30939` post #22 (`babyblueviper1`, 2027-01-01 17:32:48 KST) — 독립 conformance checker의 13번째 추가 입력 `extra-vectors.json` (`babyblueviper1/invinoveritas` commit `83d4972f77b7a69670546e581aea7efaaf2e963b`, SHA-256 `83c25b7246136dcbd50181ce5fff3ac3c799816bee9877cf2bfe7256a903ec2e`)
- 자세한 before→after: **`CHANGELOG-v3-to-v3.1.md`**

## 폴더 내용

| 경로 | 내용 |
|---|---|
| `erc-xxxx-v3.1.0.md` | v3.1.0 ERC 본문(영문). 19필드 `VerdictReceipt`, `IndependenceAttestation`, 정책 필드, Evidence rule·finality 절, **51벡터 Test Cases**, `InvalidSignature` REJECT 사유, `attestationCheck.reason` 9개 고정 표, 수정된 Registry interface/Security/Acknowledgements |
| `CHANGELOG-v3-to-v3.1.md` | v3.0.0-draft → v3.1.0-draft 변경 요약(한국어) + 검증 상태 + 미검증 항목 |
| `draft-proposed-addendum-scope.md` | v2의 Scope addendum 원문(2026-12-25) — `erc-xxxx-v3.1.0.md`의 "see the scope addendum" 참조용, 변경 없음 |
| `contracts/IVerifiableAbstention.sol` | v3 인터페이스·상수(변경 없음): 19필드 struct/typehash, `ObservationFinality` enum, `IndependenceAttestation` struct + typehash, reason 16, `InvalidSignature(address recovered, address expected)` |
| `contracts/ReferenceVerdictRegistry.sol` | v3 레퍼런스 레지스트리(변경 없음): `_recover`의 low-s 거부(`s > n/2` → `address(0)` → `InvalidSignature`)는 이미 존재 |
| `test-vectors/verdict-vectors-v3.1.json` | **51 벡터**(V01–V38 그대로 + **V39–V51** = BBV X01–X13). `conformanceVectors`(출처·범위·V↔X 매핑·rule), `signatureNegatives`(V42/V43/V44/V45) 메타 추가 |
| `test-vectors/verify-vectors-v3.1.py` | v3.1 검증기(순수 파이썬 keccak + **secp256k1 ECDSA 복구**, 표준 라이브러리만). receipt 서명·attestation 서명 **검증 + low-s 강제**, 51벡터 커버리지 |
| `tools/merge-extra-vectors-v3.1.py` | v3.0.0-draft 벡터 + BBV `extra-vectors.json` → v3.1.0 벡터 병합 스크립트(SHA-256·다이제스트·필드 순서 확인) |
| `tools/verify-v3.1-signatures.py` | 독립 재계산(eth_utils/eth_keys) + **low-s 강제** + 양성 서명 복구 + **음성 서명 픽스처 4개 분리 검사** |
| `tools/consistency-check-v3.1.py` | 검증기·벡터·스펙·컨트랙트의 type string/hash·벡터 순서·9개 라벨 표 정합성 검사 |
| `tools/Receipt-v3.t.sol`, `tools/foundry.toml` | Foundry 테스트(**20개** — test_19 X04 다른 키 `InvalidSignature`, test_20 X05 evaluator high-s `InvalidSignature`)와 설정 |
| `tools/solc-build-v3.1.py` | solc 0.8.24 컴파일·바이트코드 해시 기록 |
| `notes/negative-controls-design.md` | attestation 부정 통제 설계 메모 — v3.1 검사 순서(서명 3단계), V44–V51, 남은 후보 |
| `notes/binding-shape.md` | evidenceRuleHash·observationFinality 스키마 결정 메모(변경 없음) |
| `verification/` | 실제 실행 로그: `verify-vectors-v3.1.log`, `signature-crosscheck-v3.1.log`, `consistency-check-v3.1.log`, `forge-v3.1.log`, `solc-build-v3.1.json`, `manifest-check.log`, `sensitive-scan.log` |
| `MANIFEST.sha256` | 이 폴더 파일 SHA-256(자기 자신 제외) |

## v3.1 핵심 변경 (요약)

- **벡터 51개**: V39–V51 = BBV `X01–X13`. V39–V41 구조 음성(`evidenceRuleHash` 0 · `observationFinality` 0 · `observationFinality` 3 → `REJECT`/`InvalidBinding`), **V42·V43 receipt 서명 음성**(다른 키 서명 · evaluator 본인 서명의 high-s → `REJECT`/`InvalidSignature`), **V44·V45 attestation 서명 음성**(다른 키 · high-s → `HOLD`/`ATTESTATION_SIGNATURE_INVALID`), V46–V50 attestation 바인딩 필드 5개(→ `ATTESTATION_BINDING_MISMATCH`), V51 `now = attestedAt − 1`(→ `ATTESTATION_NOT_YET_VALID`).
- **`InvalidSignature`**: 소비자 결정 절차 step 2의 `REJECT` 사유(`DomainChainMismatch` / `BindingMismatch` / `InvalidSignature`). 조건: 길이 ≠ 65바이트, high-s(`s > n/2`), 복구 주소 ≠ `evaluator`, ERC-1271 응답 ≠ `0x1626ba7e`. **숫자 `reasonCode` 표(0–16)는 불변** — 소비자 라벨이며 숫자 reason code가 아님.
- **`attestationCheck.reason` 9개 고정 표(검사 순서)**: `ATTESTATION_MISSING`, `ATTESTATION_DIGEST_MISMATCH`, **`ATTESTATION_SIGNATURE_INVALID`**, `ATTESTER_NOT_TRUSTED`, `ATTESTER_IS_EVALUATOR`, `ATTESTATION_BINDING_MISMATCH`, `ATTESTATION_INVALID_WINDOW`, **`ATTESTATION_NOT_YET_VALID`**, `ATTESTATION_EXPIRED`. 실패는 모두 `HOLD` / `INDEPENDENCE_REQUIRED`(15).
- **Python 검증기**: receipt 서명 ECDSA 복구 + low-s 강제, `attestation_check()` 서명 복구 + low-s 강제. `verify-v3.1-signatures.py`도 low-s 강제 + 음성 서명 픽스처 분리.
- **범위**: 41개 규칙은 BBV 체커의 off-chain 규칙 스위치 기준(51개 입력에서 41/41); ERC-1271 계약 서명자 경로와 Solidity 컨트랙트 2개는 이 13개 입력의 범위 밖; 레지스트리는 receipt만 검증하고 attestation은 미검증.

## 로컬 검증 명령

```sh
# 패키지 폴더에서
python3 -I -S -B test-vectors/verify-vectors-v3.1.py     # 51 vectors -> OK
python3 tools/verify-v3.1-signatures.py                   # 독립 재계산 + 양성 서명 18개 복구 + 음성 4개 거부
python3 tools/consistency-check-v3.1.py                   # type string/hash·51벡터·9개 라벨 표 정합성
python3 tools/solc-build-v3.1.py /path/to/solc-0.8.24     # 컴파일 진단 0, runtime sha256
# Foundry (오프라인): tools/foundry.toml 설정대로 contracts/ + test/Receipt.t.sol(= tools/Receipt-v3.t.sol)을 두고
#   forge test --offline --use /path/to/solc-0.8.24 --force     # 20 tests
sha256sum -c MANIFEST.sha256                              # 전 항목 OK
```

## 실제로 검증한 것 (2027-01-01, 이 환경에서 실행)

| 실행 | 환경 | 결과 | 로그 |
|---|---|---|---|
| `verify-vectors-v3.1.py` | Python 3.12.16, 표준 라이브러리만 | `vectors: 51` · OK(51 다이제스트·receipt 서명 9개 복구/거부·구조 규칙·정책 필드·attestation 13개·evidence rule/finality·효력 verdict·커버리지) | `verification/verify-vectors-v3.1.log` |
| `verify-v3.1-signatures.py` | Python 3.12.16, eth-account 0.14.0, eth-utils 6.0.0, eth-keys 0.8.0 | 51 다이제스트 독립 재계산 일치; 양성 서명 receipt 7개(evaluator `0x7564…bDaC`)·attestation 11개 복구 OK(low-s); 음성 4개(V42·V43·V44·V45) 기대대로 거부 | `verification/signature-crosscheck-v3.1.log` |
| `consistency-check-v3.1.py` | Python 3.12.16 | 전 항목 OK (type hash, 51벡터 순서, 9개 `attestationCheck.reason` 표, 스펙 인용·출처) | `verification/consistency-check-v3.1.log` |
| Foundry 테스트 | Foundry 1.5.1, solc 0.8.24, offline | **20 passed; 0 failed; 0 skipped**, 경고 0 | `verification/forge-v3.1.log` |
| solc 컴파일 | solc 0.8.24+commit.e11b9ed9, optimizer 200, shanghai | `diagnostics: []`, runtime 9,011 B, sha256 `e4908b424001661172b4d1090db78efc50d3aab0f90d571c53dad67e46392bb8` (컨트랙트 무변경이라 v3와 동일) | `verification/solc-build-v3.1.json` |
| MANIFEST 확인 | `sha256sum -c` | 전 항목 OK | `verification/manifest-check.log` |
| 민감정보/내부경로 스캔 | 정규식 grep | 0건(내부 경로·개인정보·비밀키 없음; 합성 테스트 키만) | `verification/sensitive-scan.log` |

## 검증하지 않은 것 (명시)

- **직전 공개본 `v3.0.0-draft`와 파일 이름이 다르다**: 이 패키지의 파일은 `*-v3.1*` / `erc-xxxx-v3.1.0.md`이고, v3.0.0-draft 패키지는 태그 `v3.0.0-draft`에 그대로 남아 있다. V01–V38은 v3.0.0-draft와 동일하다.
- **ERC-1271 계약 서명자 경로**는 X01–X13으로 검증하지 않았다(BBV도 "Not covered"로 명시). 레지스트리의 ERC-1271 목 경로는 기존 `test_10`만 커버.
- **Solidity 컨트랙트 2개**에 13개 입력을 실행하지 않았다. X04·X05에 해당하는 Foundry 테스트 2건만 추가했다.
- **attestation 검증은 컨트랙트가 아니라 소비자 측 오프체인 모델**(`verify-vectors-v3.1.py`)에서만 시험된다. 레지스트리는 receipt만 검증하고 attestation은 검증하지 않는다.
- **BBV 체커의 41개 규칙/41/41 감지**는 BBV의 측정이다(직전 검증 라운드에서 BBV `output.txt`와 바이트 동일 재현 확인; 이 폴더에서 BBV 체커를 다시 실행하지는 않았다).
- **Node/ethers 독립 재계산 없음** — 이 환경에 Node가 없다. 대신 eth_utils/eth_keys로 독립 확인.
- **외부 감사·법률 검토 없음.** `ReferenceVerdictRegistry`는 감사되지 않은 최소 레퍼런스.
