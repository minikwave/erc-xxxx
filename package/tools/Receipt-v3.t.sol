// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.24;

import {IVerifiableAbstention as I, VERDICT_RECEIPT_TYPEHASH, INDEPENDENCE_ATTESTATION_TYPEHASH, VerdictReason} from "../contracts/IVerifiableAbstention.sol";
import {ReferenceVerdictRegistry as Registry} from "../contracts/ReferenceVerdictRegistry.sol";

// Local synthetic identities only. No account, fork, live chain or funding required.
interface Vm {
    struct Log {bytes32[] topics; bytes data; address emitter;}
    function addr(uint256 testKey) external returns(address);
    function sign(uint256 testKey,bytes32 digest) external returns(uint8,bytes32,bytes32);
    function warp(uint256 time) external;
    function recordLogs() external;
    function getRecordedLogs() external returns(Log[] memory);
}
contract ContractEvaluatorFixture {
    bytes32 private approved;
    function approve(bytes32 d) external { approved=d; }
    function isValidSignature(bytes32 d,bytes calldata marker) external view returns(bytes4){
        require(d==approved && keccak256(marker)==keccak256("fixture"));
        return 0x1626ba7e;
    }
}
contract ReceiptTest {
    Vm constant vm=Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    uint256 constant TEST_KEY=0x8183;
    uint256 constant OTHER_KEY=0x8184; // a second synthetic key: never the evaluator of `sample`
    uint256 constant SECP256K1_N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    Registry reg;
    address examiner;
    function setUp() public {
        vm.warp(100);
        examiner=vm.addr(TEST_KEY);
        reg=new Registry(true);
    }
    function sample(uint256 attempt,I.Verdict verdict) internal view returns(I.VerdictReceipt memory r){
        r.requestId=bytes32(uint256(90));
        r.attemptId=bytes32(attempt);
        r.targetContract=address(this);
        r.subjectId=bytes32(uint256(91));
        r.deliverableHash=bytes32(uint256(92));
        r.criteriaHash=bytes32(uint256(94));
        r.verdict=verdict;
        r.independence=I.Independence.INDEPENDENT;
        r.reasonCode=verdict==I.Verdict.PASS?1:verdict==I.Verdict.FAIL?2:verdict==I.Verdict.HOLD?12:verdict==I.Verdict.ABSTAIN?9:verdict==I.Verdict.UNKNOWN?4:7;
        r.observedAt=90;
        r.validUntil=140;
        r.evaluator=examiner;
        r.client=address(10);
        r.provider=address(11);
        if(verdict!=I.Verdict.UNKNOWN)r.evidenceRoot=bytes32(uint256(93));
        if(uint8(verdict)>2){r.escalationURI="urn:example:review";r.reviewDeadline=110;}
        r.evidenceRuleHash=keccak256(bytes("erc8183/deliverable-file-v1"));
        if(verdict==I.Verdict.PASS||verdict==I.Verdict.FAIL)r.observationFinality=I.ObservationFinality.FINAL;
    }
    function sig(bytes32 d) internal returns(bytes memory){
        (uint8 v,bytes32 r,bytes32 s)=vm.sign(TEST_KEY,d);
        return abi.encodePacked(r,s,v);
    }
    function put(I.VerdictReceipt memory r) internal returns(bytes32){
        bytes32 d=reg.verdictDigest(r);
        bytes memory signature=sig(d);
        require(reg.recordVerdict(r,signature)==d);
        return d;
    }
    function examine(I.VerdictReceipt memory r,bool allowed,I.Verdict eff,uint8 reason) internal view {
        (bool a,uint8 e,uint8 code)=reg.isActionable(r);
        require(a==allowed && e==uint8(eff) && code==reason,"unexpected classification");
    }
    function consume(I.VerdictReceipt memory r,bytes32 d) internal returns(bool) {
        return reg.consumeVerdict(r.requestId,r.attemptId,d);
    }
    function consumeError(I.VerdictReceipt memory r,bytes32 d,bytes4 expected) internal {
        try reg.consumeVerdict(r.requestId,r.attemptId,d) returns(bool){revert("expected error");}
        catch(bytes memory data){require(bytes4(data)==expected,"error class");}
    }
    function conflict(I.VerdictReceipt memory r,bytes32 original) internal returns(bytes32 d){
        d=reg.verdictDigest(r);
        bytes memory signature=sig(d);
        try reg.recordVerdict(r,signature) returns(bytes32){revert("expected conflict");}
        catch(bytes memory data){require(keccak256(data)==keccak256(abi.encodeWithSelector(I.AttemptConflict.selector,r.requestId,r.attemptId,original)));}
    }
    function test_01_fresh_PASS_and_exact_retry() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        vm.recordLogs();
        bytes32 d=put(a);
        examine(a,true,I.Verdict.PASS,1);
        require(consume(a,d));require(vm.getRecordedLogs().length==2);
        vm.recordLogs();require(put(a)==d);require(!consume(a,d));
        require(vm.getRecordedLogs().length==0);
    }
    function test_02_self_report_policy() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        a.client=examiner;a.independence=I.Independence.SELF_REPORTED;
        bytes32 d=put(a);examine(a,false,I.Verdict.PASS,15);
        consumeError(a,d,I.VerdictNotActionable.selector);
        reg=new Registry(false);d=put(a);examine(a,true,I.Verdict.PASS,1);require(consume(a,d));
    }
    function test_03_all_five_non_PASS_codes() public {
        for(uint8 v=2;v<=6;v++){
            I.VerdictReceipt memory r=sample(v,I.Verdict(v));
            if(v==4){r.validUntil=99;}
            bytes32 d=put(r);examine(r,false,I.Verdict(v),r.reasonCode);
            consumeError(r,d,I.VerdictNotActionable.selector);
        }
    }
    function test_04_observedAt_inclusive_and_validUntil_exclusive() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        a.observedAt=105;bytes32 d=put(a);
        vm.warp(104);examine(a,false,I.Verdict.UNKNOWN,6);
        vm.warp(105);examine(a,true,I.Verdict.PASS,1);
        vm.warp(139);examine(a,true,I.Verdict.PASS,1);
        vm.warp(140);examine(a,false,I.Verdict.STALE,7);
        consumeError(a,d,I.VerdictNotActionable.selector);
        (I.VerdictReceipt memory stored,,)=reg.getVerdict(a.requestId,a.attemptId);
        require(stored.verdict==I.Verdict.PASS);
    }
    function test_05_review_deadline_still_HOLD() public {
        I.VerdictReceipt memory b=sample(2,I.Verdict.HOLD);
        bytes32 d=put(b);vm.warp(110);examine(b,false,I.Verdict.HOLD,12);
        vm.warp(111);examine(b,false,I.Verdict.HOLD,12);
        consumeError(b,d,I.VerdictNotActionable.selector);
    }
    function test_06_V09_post_consumption_different_call_results() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        bytes32 d=put(a);require(consume(a,d));
        bytes32 other=conflict(sample(1,I.Verdict.FAIL),d);
        (,bytes32 kept,bool used)=reg.getVerdict(a.requestId,a.attemptId);
        require(kept==d && used);
        require(!consume(a,d));consumeError(a,other,I.DigestMismatch.selector);
    }
    function test_07_same_attempt_conflict_before_consumption_registry_only() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        bytes32 d=put(a);
        conflict(sample(1,I.Verdict.FAIL),d);
        (,bytes32 kept,bool used)=reg.getVerdict(a.requestId,a.attemptId);
        require(kept==d && !used);
        examine(a,true,I.Verdict.PASS,1);require(consume(a,d));
    }
    function test_08_later_HOLD_no_implicit_supersession_registry_only() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        bytes32 d=put(a);
        vm.warp(105);
        I.VerdictReceipt memory b=sample(2,I.Verdict.HOLD);b.observedAt=104;put(b);
        examine(b,false,I.Verdict.HOLD,12);
        examine(a,true,I.Verdict.PASS,1);
        require(consume(a,d));
    }
    function test_09_consumed_scope_two_recorded_attempts() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        I.VerdictReceipt memory b=sample(2,I.Verdict.PASS);
        bytes32 da=put(a);bytes32 db=put(b);require(consume(b,db));
        (,,bool ua)=reg.getVerdict(a.requestId,a.attemptId);
        (,,bool ub)=reg.getVerdict(b.requestId,b.attemptId);
        require(!ua && ub);
        consumeError(a,da,I.RequestAlreadyConsumed.selector);
    }
    function test_10_ERC1271_recognized_fixture() public {
        ContractEvaluatorFixture fixture=new ContractEvaluatorFixture();
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        a.evaluator=address(fixture);bytes32 d=reg.verdictDigest(a);fixture.approve(d);
        require(reg.recordVerdict(a,"fixture")==d);require(consume(a,d));
    }
    function atomicStep(bytes32 request,bytes32 attempt,bytes32 d,bool fail) external {
        require(msg.sender==address(this));
        require(reg.consumeVerdict(request,attempt,d));
        if(fail) revert("mock settlement did not complete");
    }
    function test_11_atomic_step_rollback_and_retry() public {
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);bytes32 d=put(a);
        try this.atomicStep(a.requestId,a.attemptId,d,true){revert("unexpected success");}
        catch Error(string memory reason){require(keccak256(bytes(reason))==keccak256("mock settlement did not complete"));}
        (,,bool used)=reg.getVerdict(a.requestId,a.attemptId);require(!used);
        this.atomicStep(a.requestId,a.attemptId,d,false);
        require(!consume(a,d));
    }

    function test_12_criteriaHash_required_for_PASS_FAIL_ABSTAIN() public {
        // PASS, FAIL and ABSTAIN need a non-zero criteriaHash (InvalidBinding);
        // UNKNOWN and HOLD may carry zero where no criteria are determinable.
        for(uint8 v=1;v<=2;v++){
            I.VerdictReceipt memory r=sample(v+10,I.Verdict(v));r.criteriaHash=bytes32(0);
            bytes32 d=reg.verdictDigest(r);bytes memory signature=sig(d);
            try reg.recordVerdict(r,signature) returns(bytes32){revert("expected InvalidBinding");}
            catch(bytes memory data){require(bytes4(data)==I.InvalidBinding.selector,"PASS/FAIL criteriaHash=0");}
        }
        {
            I.VerdictReceipt memory r=sample(21,I.Verdict.ABSTAIN);r.criteriaHash=bytes32(0);
            bytes32 d=reg.verdictDigest(r);bytes memory signature=sig(d);
            try reg.recordVerdict(r,signature) returns(bytes32){revert("expected InvalidBinding");}
            catch(bytes memory data){require(bytes4(data)==I.InvalidBinding.selector,"ABSTAIN criteriaHash=0");}
        }
        {
            I.VerdictReceipt memory u=sample(22,I.Verdict.UNKNOWN);u.criteriaHash=bytes32(0);
            bytes32 du=put(u);examine(u,false,I.Verdict.UNKNOWN,4);
            I.VerdictReceipt memory h=sample(23,I.Verdict.HOLD);h.criteriaHash=bytes32(0);
            put(h);examine(h,false,I.Verdict.HOLD,12);
            require(du!=bytes32(0));
        }
    }
    function test_13_INDEPENDENT_with_non_distinct_evaluator_rejected() public {
        // Negative independence vector: evaluator == client with INDEPENDENT is rejected.
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        a.evaluator=a.client;a.independence=I.Independence.INDEPENDENT;
        bytes32 d=reg.verdictDigest(a);bytes memory signature=sig(d);
        try reg.recordVerdict(a,signature) returns(bytes32){revert("expected InvalidIndependence");}
        catch(bytes memory data){require(bytes4(data)==I.InvalidIndependence.selector,"negative independence vector");}
        try reg.getVerdict(a.requestId,a.attemptId) returns(I.VerdictReceipt memory,bytes32,bool){revert("must not be stored");}
        catch(bytes memory data){require(bytes4(data)==I.VerdictNotFound.selector,"not stored");}
    }
    function test_14_SELF_REPORTED_with_distinct_addresses_valid_not_independent() public {
        // Distinct addresses + SELF_REPORTED is valid; it is never counted as independent.
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        a.independence=I.Independence.SELF_REPORTED;
        bytes32 d=put(a);
        examine(a,false,I.Verdict.PASS,15);                    // strict Registry(true)
        consumeError(a,d,I.VerdictNotActionable.selector);
        require(reg.isIndependent(a.evaluator,a.client,a.provider)); // address predicate is true
        reg=new Registry(false);
        d=put(a);examine(a,true,I.Verdict.PASS,1);require(consume(a,d));
    }
    function test_15_criteriaHash_is_signed_v2() public {
        // Same attempt, different criteriaHash: different digest -> AttemptConflict (the criteria is signed).
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        I.VerdictReceipt memory sameA=sample(1,I.Verdict.PASS);sameA.criteriaHash=bytes32(uint256(95));
        bytes32 d=put(a);
        conflict(sameA,d);
        // Two attempts bound to two criteria can both be recorded (V11).
        I.VerdictReceipt memory cA=sample(30,I.Verdict.PASS);cA.criteriaHash=bytes32(uint256(94));
        I.VerdictReceipt memory cB=sample(31,I.Verdict.FAIL);cB.criteriaHash=bytes32(uint256(95));
        require(reg.verdictDigest(cA)!=reg.verdictDigest(cB));
        put(cA);put(cB);
        (I.VerdictReceipt memory sa,,)=reg.getVerdict(cA.requestId,cA.attemptId);
        (I.VerdictReceipt memory sb,,)=reg.getVerdict(cB.requestId,cB.attemptId);
        require(sa.criteriaHash==bytes32(uint256(94)) && sb.criteriaHash==bytes32(uint256(95)));
    }
    function test_16_evidenceRule_and_finality_required_for_PASS_FAIL() public {
        // v3: PASS and FAIL name the evidence rule and the observation finality (InvalidBinding).
        for(uint8 v=1;v<=2;v++){
            I.VerdictReceipt memory r=sample(40+v,I.Verdict(v));r.evidenceRuleHash=bytes32(0);
            bytes32 d=reg.verdictDigest(r);bytes memory signature=sig(d);
            try reg.recordVerdict(r,signature) returns(bytes32){revert("expected InvalidBinding");}
            catch(bytes memory data){require(bytes4(data)==I.InvalidBinding.selector,"evidenceRuleHash=0");}
            I.VerdictReceipt memory s=sample(50+v,I.Verdict(v));s.observationFinality=I.ObservationFinality.UNSPECIFIED;
            d=reg.verdictDigest(s);signature=sig(d);
            try reg.recordVerdict(s,signature) returns(bytes32){revert("expected InvalidBinding");}
            catch(bytes memory data){require(bytes4(data)==I.InvalidBinding.selector,"finality UNSPECIFIED");}
        }
        // ABSTAIN with zero rule and UNSPECIFIED finality stays valid (only PASS and FAIL require them).
        I.VerdictReceipt memory a=sample(60,I.Verdict.ABSTAIN);a.evidenceRuleHash=bytes32(0);a.observationFinality=I.ObservationFinality.UNSPECIFIED;put(a);
    }
    function test_17_evidenceRuleHash_and_finality_are_signed_v3() public {
        // Same attempt, different evidenceRuleHash or different observationFinality -> different digest -> AttemptConflict.
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        I.VerdictReceipt memory otherRule=sample(1,I.Verdict.PASS);otherRule.evidenceRuleHash=keccak256(bytes("x402-settlement/amount-only-v1"));
        bytes32 d=put(a);
        require(reg.verdictDigest(otherRule)!=d);
        conflict(otherRule,d);
        I.VerdictReceipt memory otherFinality=sample(1,I.Verdict.PASS);otherFinality.observationFinality=I.ObservationFinality.REVERSIBLE;
        conflict(otherFinality,d);
    }
    function test_18_v3_constants() public pure {
        require(VerdictReason.OBSERVATION_NOT_FINAL==16);
        require(INDEPENDENCE_ATTESTATION_TYPEHASH==keccak256("IndependenceAttestation(bytes32 requestId,address targetContract,bytes32 subjectId,address evaluator,address client,address provider,address attester,uint64 attestedAt,uint64 validUntil)"));
        require(VERDICT_RECEIPT_TYPEHASH==keccak256("VerdictReceipt(bytes32 requestId,bytes32 attemptId,address targetContract,bytes32 subjectId,bytes32 deliverableHash,bytes32 criteriaHash,uint8 verdict,uint8 independence,uint8 reasonCode,uint64 observedAt,uint64 validUntil,address evaluator,address client,address provider,bytes32 evidenceRoot,string escalationURI,uint64 reviewDeadline,bytes32 evidenceRuleHash,uint8 observationFinality)"));
    }
    function test_19_signature_by_another_key_is_InvalidSignature_X04() public {
        // X04 (vector V42): a receipt signed by a key that is not its evaluator must revert
        // InvalidSignature(recovered, expected) and must not be stored.
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        bytes32 d=reg.verdictDigest(a);
        address other=vm.addr(OTHER_KEY);
        require(other!=examiner && other!=address(0));
        (uint8 v,bytes32 r,bytes32 s)=vm.sign(OTHER_KEY,d);
        require(ecrecover(d,v,r,s)==other,"other key must sign this digest");
        bytes memory otherSig=abi.encodePacked(r,s,v);
        try reg.recordVerdict(a,otherSig) returns(bytes32){revert("expected InvalidSignature");}
        catch(bytes memory data){
            require(keccak256(data)==keccak256(abi.encodeWithSelector(I.InvalidSignature.selector,other,examiner)),"InvalidSignature(recovered, expected)");
        }
        try reg.getVerdict(a.requestId,a.attemptId) returns(I.VerdictReceipt memory,bytes32,bool){revert("must not be stored");}
        catch(bytes memory data){require(bytes4(data)==I.VerdictNotFound.selector,"not stored");}
        // positive control: the evaluator's own low-s signature for the same receipt is accepted.
        require(put(a)==d);
        examine(a,true,I.Verdict.PASS,1);
    }
    function test_20_evaluator_high_s_signature_is_InvalidSignature_X05() public {
        // X05 (vector V43): the evaluator's own signature in its high-s form (s' = n - s, v flipped).
        // ecrecover of the high-s form returns the evaluator as well, so the low-s rule (s <= n/2)
        // is a separate check: _recover returns address(0) and recordVerdict reverts
        // InvalidSignature(address(0), evaluator).
        I.VerdictReceipt memory a=sample(1,I.Verdict.PASS);
        bytes32 d=reg.verdictDigest(a);
        (uint8 v,bytes32 r,bytes32 s)=vm.sign(TEST_KEY,d);
        bytes32 highS=bytes32(SECP256K1_N-uint256(s));
        uint8 flipped=v==27?28:27;
        require(uint256(highS)>SECP256K1_N/2,"not high-s");
        require(ecrecover(d,flipped,r,highS)==examiner,"high-s form recovers to the same evaluator");
        bytes memory highSig=abi.encodePacked(r,highS,flipped);
        try reg.recordVerdict(a,highSig) returns(bytes32){revert("expected InvalidSignature");}
        catch(bytes memory data){
            require(keccak256(data)==keccak256(abi.encodeWithSelector(I.InvalidSignature.selector,address(0),examiner)),"InvalidSignature(address(0), evaluator)");
        }
        try reg.getVerdict(a.requestId,a.attemptId) returns(I.VerdictReceipt memory,bytes32,bool){revert("must not be stored");}
        catch(bytes memory data){require(bytes4(data)==I.VerdictNotFound.selector,"not stored");}
        // positive control: the same receipt with the low-s signature is accepted.
        require(put(a)==d);
        examine(a,true,I.Verdict.PASS,1);
    }
}
