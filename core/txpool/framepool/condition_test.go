package framepool

// Tests of AdmitByCondition, our proposal for the sender's VERIFY frame. See simulate.go for the rule.
//
// The base is go-ethereum at 137e737c (hegota-devnet-1) with the pool rules of EIPs#13025 as patched by KBryan
// (post-quantum-agent-authority at 77cfd947). Every case runs twice: by the rules of the EIP, and by condition.

import (
	"fmt"
	"math/big"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

var (
	condSender    = common.HexToAddress("0xacc1")
	approver      = common.HexToAddress("0x5c01") // shared code that approves
	relay         = common.HexToAddress("0x5c02") // code under test that the sender enters
	sessionWallet = common.HexToAddress("0x5c03") // SessionWallet on LeanAccountBase, see condition_code_test.go
	defaultModel  = common.HexToAddress("0x8573") // where LeanAccountBase expects the default account of EIPs#12993
	redelegable   = common.HexToAddress("0x5c05") // an account with a delegation, which its owner can change
	vacant        = common.HexToAddress("0x5c06") // no code, until someone deploys there
	reader        = common.HexToAddress("0x5c07") // returns a word of its own storage
	wordA         = common.HexToAddress("0x5c0a") // returns the word 0xa
	wordB         = common.HexToAddress("0x5c0b") // returns the word 0xb
	gasProbe      = common.HexToAddress("0x5c0c") // tells whether wordA was warm, see gasProbeCode
	stranger      = common.HexToAddress("0x57a9") // another account, which can write its own rows in the Keystore
	libs          = []common.Address{common.HexToAddress("0x5c10"), common.HexToAddress("0x5c11")}
)

func init() {
	for _, a := range append([]common.Address{approver, relay, sessionWallet, defaultModel, wordA}, libs...) {
		blockEnvs = append(blockEnvs, blockEnv{name: "author is " + a.Hex(), author: a})
	}
	// All that others can do to what the two conditions let a VERIFY frame use.
	blockEnvs = append(blockEnvs, blockEnv{name: "others changed what they can", perturbed: func(s *state.StateDB, sender common.Address) {
		for _, a := range append([]common.Address{approver, relay, sessionWallet, defaultModel, reader}, libs...) {
			s.SetState(a, common.Hash{}, common.HexToHash("0x07"))
			s.SetState(a, common.HexToHash("0x07"), common.HexToHash("0x07"))
			s.AddBalance(a, uint256.NewInt(9), tracing.BalanceChangeUnspecified)
		}
		s.SetState(keystore, rowSlot(stranger, oddID), common.BytesToHash(oddAuth[:]))
		s.SetCode(vacant, returnsWord(0xb), tracing.CodeChangeUnspecified)
		s.SetCode(redelegable, types.AddressToEIP7702Delegation(wordB), tracing.CodeChangeUnspecified)
	}})
}

func returnsWord(w byte) []byte {
	return program.New().Push(w).Push(0).Op(vm.MSTORE).Push(32).Push(0).Op(vm.RETURN).Bytes()
}

// minimalProxy is the runtime code of EIP-1167. It forwards every call by DELEGATECALL, with GAS before it.
func minimalProxy(target common.Address) []byte {
	return slices.Concat(common.FromHex("363d3d373d3d3d363d73"), target[:], common.FromHex("5af43d82803e903d91602b57fd5bf3"))
}

// rowSlot is the slot of the Keystore's reference code that holds the authenticator and config of a key.
func rowSlot(account common.Address, id common.Hash) common.Hash {
	return crypto.Keccak256Hash(common.LeftPadBytes(account[:], 32), crypto.Keccak256(id[:], common.BigToHash(big.NewInt(2)).Bytes()))
}

// defaultAccountModel models the VERIFY path of the default account of EIPs#12993, which is code that a wallet can
// enter by DELEGATECALL. Like the default code of EIPs#13025 it asks the Keystore whether a full key of the account
// signed the transaction, with the data of the frame as auth, and approves. No client implements #12993: this is
// our code, not the precompile's.
func defaultAccountModel() []byte {
	p := program.New()
	p.Mstore(slices.Concat(selAuthTx, make([]byte, 28)), 0)     // selector
	p.Op(vm.ADDRESS).Push(4).Op(vm.MSTORE)                      // account
	p.Push(64).Push(36).Op(vm.MSTORE)                           // offset of auth
	p.Op(vm.CALLDATASIZE).Push(68).Op(vm.MSTORE)                // length of auth
	p.Op(vm.CALLDATASIZE).Push(0).Push(100).Op(vm.CALLDATACOPY) // auth
	// STATICCALL(gas, KEYSTORE, 0, 100 + length rounded up to words, 0, 64)
	p.Push(64).Push(0)
	p.Op(vm.CALLDATASIZE).Push(31).Op(vm.ADD).Push(31).Op(vm.NOT, vm.AND).Push(100).Op(vm.ADD)
	p.Push(0).Push(keystore).Op(vm.GAS, vm.STATICCALL)
	p.Op(vm.RETURNDATASIZE).Push(64).Op(vm.EQ, vm.AND)   // two words
	p.Push(0).Op(vm.MLOAD, vm.ISZERO, vm.ISZERO, vm.AND) // id is not zero
	p.Push(32).Op(vm.MLOAD, vm.ISZERO, vm.AND)           // config is zero: a full key
	return approveCode(wideContinueIf(p), selfPay)
}

// gasProbeCode is shared code that returns whether wordA was warm when it ran. Entered with gasProbeLimit it knows
// what gas it has: it enters wordA, which costs 2,500 more if cold, and then calls blake2f for one gas per round,
// which only fits if wordA was warm. No opcode that the rules forbid is needed, only a call that runs out of gas.
func gasProbeCode() []byte {
	p := program.New().DelegateCall(nil, wordA, 0, 0, 0, 0).Op(vm.POP)
	p.Push(gasProbeRounds).Push(224).Op(vm.SHL).Push(0).Op(vm.MSTORE) // rounds, the first four bytes of the input
	p.StaticCall(nil, 9, 0, 213, 0, 64)
	return p.Push(0).Op(vm.MSTORE).Push(32).Push(0).Op(vm.RETURN).Bytes()
}

const gasProbeLimit, gasProbeRounds = 12_000, 10_100

func setCode(s *state.StateDB, addr common.Address, code []byte) {
	s.SetCode(addr, code, tracing.CodeChangeUnspecified)
}

// conditionContracts is the state that these tests share. The sender holds the key oddID in the Keystore.
func conditionContracts(s *state.StateDB) {
	setCode(s, approver, approveCode(program.New(), selfPay))
	setCode(s, wordA, returnsWord(0xa))
	setCode(s, wordB, returnsWord(0xb))
	setCode(s, gasProbe, gasProbeCode())
	setCode(s, reader, program.New().Push(0).Op(vm.SLOAD).Push(0).Op(vm.MSTORE).Push(32).Push(0).Op(vm.RETURN).Bytes())
	setCode(s, redelegable, types.AddressToEIP7702Delegation(wordA))
	setCode(s, sessionWallet, common.FromHex(hexSessionWallet))
	setCode(s, defaultModel, defaultAccountModel())
	setCode(s, oddAuth, answering(program.New()))
	s.SetState(keystore, rowSlot(condSender, oddID), common.BytesToHash(oddAuth[:]))
	for slot := range 4 {
		s.SetState(condSender, common.BigToHash(big.NewInt(int64(slot))), common.BigToHash(big.NewInt(int64(slot+1))))
	}
}

func conditionOn(t *testing.T) {
	AdmitByCondition = true
	t.Cleanup(func() { AdmitByCondition = false })
}

func conditionPool(t *testing.T, code []byte, setup func(*state.StateDB)) (*FramePool, *testBlockChain) {
	pool, chain, _ := deployPool(t, condSender, func(s *state.StateDB) {
		conditionContracts(s)
		setCode(s, condSender, code)
		if setup != nil {
			setup(s)
		}
	})
	return pool, chain
}

type conditionCase struct {
	name    string
	code    []byte // of the sender
	setup   func(*state.StateDB)
	off, on error // what the pool answers by the rules of the EIP, and by condition; nil if it admits
	valid   bool  // a block may contain the transaction
}

func runConditionCases(t *testing.T, cases []conditionCase) {
	for _, tc := range cases {
		for _, mode := range []struct {
			name string
			on   bool
			want error
		}{{"EIP", false, tc.off}, {"by condition", true, tc.on}} {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				if mode.on {
					conditionOn(t)
				}
				pool, chain := conditionPool(t, tc.code, tc.setup)
				tx := signed(t, devChainID, condSender, 0, verifyFrame(selfPay))
				if mode.want == nil {
					admit(t, pool, chain, tx)
				} else {
					refuse(t, pool, chain, tx, mode.want, tc.valid)
				}
			})
		}
	}
}

// then approves after p, whatever p found.
func then(p *program.Program) []byte { return approveCode(p, selfPay) }

func relayIs(code []byte) func(*state.StateDB) {
	return func(s *state.StateDB) { setCode(s, relay, code) }
}

// The sender's code enters other code by DELEGATECALL.
func TestConditionSharedCode(t *testing.T) {
	gas := uint256.NewInt(20_000)
	no, failed := ErrTraceViolation, core.ErrFrameTxInvalidExecution
	halts := func() *program.Program { return program.New().StaticCall(uint256.NewInt(1), 2, 0, 0, 0, 0).Op(vm.POP) }
	reads := approveCode(continueIf(program.New().Push(7).Op(vm.SLOAD)), selfPay)
	enter := func(target any) []byte { return then(program.New().DelegateCall(gas, target, 0, 0, 0, 0).Op(vm.POP)) }
	runConditionCases(t, []conditionCase{
		{"minimal proxy to code that approves", minimalProxy(approver), nil, no, nil, true},
		{"DELEGATECALL with a fixed gas limit", continueIf(program.New().DelegateCall(gas, approver, 0, 0, 0, 0)).Bytes(), nil, no, nil, true},
		{"shared code reads the sender's storage", minimalProxy(relay), func(s *state.StateDB) {
			setCode(s, relay, reads)
			s.SetState(condSender, common.HexToHash("0x07"), common.HexToHash("0x01"))
		}, no, nil, true},
		{"the same, and the sender's storage does not hold the value", minimalProxy(relay), relayIs(reads), no, failed, false},
		{"two hops", minimalProxy(relay), relayIs(minimalProxy(approver)), no, nil, true},
		{"delegated sender whose wallet enters shared code", types.AddressToEIP7851Delegation(relay), relayIs(minimalProxy(approver)), no, nil, true},
		{"code of the Keystore, which then runs as the sender", enter(keystore), nil, no, nil, true},

		{"target without code", enter(vacant), nil, no, no, true},
		{"target with an EIP-7702 delegation", enter(redelegable), nil, no, no, true},
		{"target with an EIP-7851 delegation", enter(redelegable), func(s *state.StateDB) {
			setCode(s, redelegable, types.AddressToEIP7851Delegation(wordA))
		}, no, no, true},
		{"target is a precompile", enter(4), nil, no, no, true},
		{"target is the default account, which has no code", enter(params.DefaultAccountAddress), nil, no, no, true},
		{"CALLCODE", then(program.New().CallCode(gas, wordA, 0, 0, 0, 0, 0).Op(vm.POP)), nil, no, no, true},

		{"shared code reads the time", minimalProxy(relay), relayIs(then(program.New().Op(vm.TIMESTAMP, vm.POP))), no, no, true},
		{"shared code reads a balance", minimalProxy(relay), relayIs(then(program.New().Push(shared).Op(vm.BALANCE, vm.POP))), no, no, true},
		{"shared code reads the gas", minimalProxy(relay), relayIs(then(program.New().Op(vm.GAS, vm.POP))), no, no, true},
		{"shared code calls a contract", minimalProxy(relay), relayIs(then(program.New().StaticCall(gas, reader, 0, 0, 0, 0).Op(vm.POP))), no, no, true},
		{"shared code makes a CALL", minimalProxy(relay), relayIs(then(program.New().Call(gas, reader, 0, 0, 0, 0, 0).Op(vm.POP))), no, no, true},
		{"shared code enters code that can change", minimalProxy(relay), relayIs(enter(redelegable)), no, no, true},

		{"the sender's code handles a call that halts, no shared code", then(halts()), nil, nil, nil, true},
		{"shared code handles a call that halts", minimalProxy(relay), relayIs(then(halts())), no, no, true},
		{"a call halts before the shared code is entered", continueIf(halts().DelegateCall(gas, approver, 0, 0, 0, 0)).Bytes(), nil, no, no, true},
	})
}

func selector(signature string) []byte { return crypto.Keccak256([]byte(signature))[:4] }

// keystoreCall calls the Keystore with the input, in which the account is the caller if own is set.
func keystoreCall(op vm.OpCode, in []byte, own bool) *program.Program {
	p := program.New().Mstore(in, 0)
	if own {
		p.Op(vm.ADDRESS).Push(4).Op(vm.MSTORE)
	}
	if op == vm.CALL {
		return p.Call(nil, keystore, 0, 0, len(in), 0, 64).Op(vm.POP)
	}
	return p.StaticCall(nil, keystore, 0, len(in), 0, 64).Op(vm.POP)
}

// fullKey approves if the answer of ask is the key oddID with a zero config.
func fullKey(p *program.Program) []byte {
	p.Op(vm.RETURNDATASIZE).Push(64).Op(vm.EQ, vm.AND)
	p.Push(0).Op(vm.MLOAD).Push(oddID[:]).Op(vm.EQ, vm.AND).Push(32).Op(vm.MLOAD, vm.ISZERO, vm.AND)
	return approveCode(wideContinueIf(p), selfPay)
}

// The sender's code asks the Keystore, as the default code does.
func TestConditionKeystoreCall(t *testing.T) {
	gas := uint256.NewInt(5_000)
	no, failed := ErrTraceViolation, core.ErrFrameTxInvalidExecution
	odd := oddAuth[:]
	asks := fullKey(ask(program.New(), odd))
	authenticator := func(p *program.Program) func(*state.StateDB) {
		return func(s *state.StateDB) { setCode(s, oddAuth, answering(p)) }
	}
	runConditionCases(t, []conditionCase{
		{"asks whether a full key signed", asks, nil, no, nil, true},
		{"asks twice", fullKey(ask(ask(program.New(), odd).Op(vm.POP), odd)), nil, no, nil, true},
		{"asks, and the account has no such key", asks, func(s *state.StateDB) {
			s.SetState(keystore, rowSlot(condSender, oddID), common.Hash{})
		}, no, failed, false},
		{"authenticator calls a contract", asks, authenticator(program.New().StaticCall(gas, pureHelper, 0, 0, 0, 0).Op(vm.POP)), no, nil, true},

		{"asks about another account", then(keystoreCall(vm.STATICCALL, askInput(odd), false)), nil, no, no, true},
		{"asks through CALL", then(keystoreCall(vm.CALL, askInput(odd), true)), nil, no, no, true},
		{"input of 35 bytes", then(keystoreCall(vm.STATICCALL, askInput(odd)[:35], true)), nil, no, no, true},
		{"signerCount", then(keystoreCall(vm.STATICCALL, slices.Concat(selector("signerCount(address)"), make([]byte, 32)), true)), nil, no, no, true},
		{"authenticate, which is for a hash", then(keystoreCall(vm.STATICCALL, slices.Concat(selector("authenticate(address,bytes32,bytes)"), make([]byte, 128)), true)), nil, no, no, true},
		{"altered Keystore", asks, func(s *state.StateDB) { setCode(s, keystore, append(common.FromHex(hexKeystore), 0)) }, no, no, true},

		{"authenticator reads its storage", asks, authenticator(program.New().Push(0).Op(vm.SLOAD, vm.POP)), no, no, true},
		{"authenticator reads the time", asks, authenticator(program.New().Op(vm.TIMESTAMP, vm.POP)), no, no, true},
		{"authenticator handles a call that halts", asks, authenticator(program.New().StaticCall(uint256.NewInt(1), 2, 0, 0, 0, 0).Op(vm.POP)), no, no, true},
		{"authenticator is a delegated account", then(ask(program.New(), odd).Op(vm.POP)), func(s *state.StateDB) {
			setCode(s, oddAuth, types.AddressToEIP7702Delegation(pureHelper))
		}, no, no, true},
		{"the sender's code handles a call that halts after it asked", then(ask(program.New(), odd).Op(vm.POP).StaticCall(uint256.NewInt(1), 2, 0, 0, 0, 0).Op(vm.POP)), nil, no, no, true},
	})
}

// keyedTx is the transaction of an account whose key is in the Keystore: a proof frame and the VERIFY frame.
type keyedTx struct {
	id       common.Hash
	auth     []byte
	proofGas uint64
	build    func(verify uint64) *types.Transaction
}

func secpKeyedTx(t *testing.T) keyedTx {
	owner := poolAddress(t, 1)
	id, auth := idAndAuth(params.Secp256k1VerifierAddress, secpClaimKey(t, 1))
	return keyedTx{id, auth, secp256k1ProofGas, func(verify uint64) *types.Transaction {
		v := verifyFrame(selfPay)
		v.Data, v.GasLimits.Execution = auth, verify
		return signed(t, devChainID, condSender, 0, secp256k1ProofFrame(owner), v)
	}}
}

func leanKeyedTx(t *testing.T) keyedTx {
	sk := leanKey(t)
	pk := sk.PublicKey()
	id, auth := idAndAuth(params.LeanSphincsVerifierAddress, pk[:])
	return keyedTx{id, auth, params.WarmAccountAccessAmsterdam + leanGas(t), func(verify uint64) *types.Transaction {
		v := verifyFrame(selfPay)
		v.Data, v.GasLimits.Execution = auth, verify
		return leanSigned(t, sk, devChainID, condSender, 0, v)
	}}
}

func (k keyedTx) row(s *state.StateDB) {
	s.SetState(keystore, rowSlot(condSender, k.id), common.BytesToHash(k.auth[:20]))
}

var extendedCode = types.AddressToEIP7851Delegation(sessionWallet)

// An account that moved from the default code to a wallet on LeanAccountBase (kassandraoftroy/lean-account#27).
// In its VERIFY frame the wallet's code enters the default account by DELEGATECALL, and that code asks the Keystore.
func TestConditionLeanAccountBase(t *testing.T) {
	for _, key := range []struct {
		name string
		tx   func(*testing.T) keyedTx
	}{{"secp256k1", secpKeyedTx}, {"leanSPHINCS", leanKeyedTx}} {
		t.Run(key.name, func(t *testing.T) {
			k := key.tx(t)
			measure := func(code []byte) (used, limit uint64) {
				_, chain := conditionPool(t, code, k.row)
				res, err := execute(t, chain, k.build(60_000), blockEnv{})
				if err != nil {
					t.Fatal(err)
				}
				used = res.receipts[1].GasUsed
				fits := func(v uint64) bool { _, err := execute(t, chain, k.build(v), blockEnv{}); return err == nil }
				return used, used + uint64(sort.Search(int(60_000-used), func(i int) bool { return fits(used + uint64(i)) }))
			}
			keyedUsed, keyedLimit := measure(keyedCode)
			used, limit := measure(extendedCode)
			t.Logf("proof frame %d", k.proofGas)
			t.Logf("keyed account on the default code: VERIFY uses %d, needs a limit of %d: %d of %d for the prefix", keyedUsed, keyedLimit, k.proofGas+keyedLimit, MaxVerifyGas)
			t.Logf("account on SessionWallet:          VERIFY uses %d, needs a limit of %d: %d of %d for the prefix", used, limit, k.proofGas+limit, MaxVerifyGas)
			if k.proofGas+limit > MaxVerifyGas {
				t.Errorf("the prefix does not fit")
			}

			pool, chain := conditionPool(t, keyedCode, k.row)
			admit(t, pool, chain, k.build(keyedLimit))
			pool, chain = conditionPool(t, extendedCode, k.row)
			refuse(t, pool, chain, k.build(limit), ErrTraceViolation, true)

			conditionOn(t)
			pool, chain = conditionPool(t, extendedCode, k.row)
			admit(t, pool, chain, k.build(limit))
			pool, chain = conditionPool(t, extendedCode, k.row)
			refuse(t, pool, chain, k.build(limit-1), core.ErrFrameTxInvalidExecution, false)
			pool, chain = conditionPool(t, extendedCode, nil) // the key is not in the Keystore
			refuse(t, pool, chain, k.build(limit), core.ErrFrameTxInvalidExecution, false)
		})
	}
}

// A pending transaction of that account stays valid until the sender's own state changes.
func TestConditionRevalidation(t *testing.T) {
	conditionOn(t)
	k := secpKeyedTx(t)
	for _, tc := range []struct {
		name   string
		change func(*state.StateDB)
		live   bool
	}{
		{"others write to the accounts of the shared code and to their own rows", func(s *state.StateDB) {
			for _, a := range []common.Address{sessionWallet, defaultModel, secpAuth} {
				s.SetState(a, common.Hash{}, common.HexToHash("0x07"))
				s.AddBalance(a, uint256.NewInt(9), tracing.BalanceChangeUnspecified)
			}
			s.SetState(keystore, rowSlot(stranger, k.id), common.BytesToHash(k.auth[:20]))
		}, true},
		{"someone deploys code and someone changes a delegation", func(s *state.StateDB) {
			setCode(s, vacant, returnsWord(0xb))
			setCode(s, redelegable, types.AddressToEIP7702Delegation(wordB))
		}, true},
		{"the sender removes its key", func(s *state.StateDB) { s.SetState(keystore, rowSlot(condSender, k.id), common.Hash{}) }, false},
		{"the sender moves to a wallet that does not approve", func(s *state.StateDB) {
			setCode(s, condSender, types.AddressToEIP7851Delegation(wordA))
		}, false},
		{"a reorg takes the shared code off the chain", func(s *state.StateDB) { setCode(s, defaultModel, nil) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, chain := conditionPool(t, extendedCode, k.row)
			tx := k.build(40_000)
			admit(t, pool, chain, tx)
			old := chain.CurrentBlock()
			pool.Reset(old, chain.extend(old, old.Time+1, tc.change))
			assertLive(t, pool, tx, tc.live)
			assertFramePoolConsistent(t, pool)
		})
	}
}

// Access to shared code is cheaper in the block of a proposer whose fee recipient is that code. No opcode shows the
// difference, but a call that runs out of gas and is handled does. This is why a frame that enters shared code may
// not contain such a call.
func TestConditionBeneficiaryObservable(t *testing.T) {
	// ecPairing with no input costs 45,000 and gets 63/64 of what is left. Approve only if it runs out of gas.
	fails := program.New().StaticCall(uint256.NewInt(1_000_000), 8, 0, 0, 0, 0).Op(vm.ISZERO)
	setup := relayIs(approveCode(continueIf(fails), selfPay))
	_, chain := conditionPool(t, minimalProxy(relay), setup)
	for limit := uint64(46_000); limit < 90_000; limit += 250 {
		v := verifyFrame(selfPay)
		v.GasLimits.Execution = limit
		tx := signed(t, devChainID, condSender, 0, v)
		_, cold := execute(t, chain, tx, blockEnv{})
		_, warm := execute(t, chain, tx, blockEnv{author: relay})
		if cold != nil || warm == nil {
			continue
		}
		conditionOn(t)
		pool, _ := conditionPool(t, minimalProxy(relay), setup)
		err := pool.Add([]*types.Transaction{tx}, true)[0]
		if err == nil || !strings.Contains(err.Error(), "exceptional halt") {
			t.Fatalf("got %v, want a refusal for the halt", err)
		}
		t.Logf("VERIFY limit %d: valid in a block, invalid in the block of the proposer whose fee recipient is the shared code; refused: %v", limit, err)
		return
	}
	t.Fatal("no limit found")
}

// The same in a deploy frame before the VERIFY frame: the initcode handles a call that runs out of gas unless the
// factory is the fee recipient, and deploys only then a proxy, which enters shared code without any halt. This is
// why the rule on halts covers the deploy frame too.
func TestConditionDeployHaltObservable(t *testing.T) {
	fails := program.New().StaticCall(uint256.NewInt(1_000_000), 8, 0, 0, 0, 0).Op(vm.ISZERO)
	initcode := continueIf(fails).ReturnData(minimalProxy(wallet)).Bytes()
	for limit := uint64(46_000); limit <= 85_000; limit += 500 {
		sender, tx := contractTx(t, initcode, limit)
		_, chain, _ := deployPool(t, sender, nil)
		_, cold := execute(t, chain, tx, blockEnv{})
		_, warm := execute(t, chain, tx, blockEnv{author: factoryAddr})
		if cold != nil || warm == nil {
			continue
		}
		conditionOn(t)
		pool, _, _ := deployPool(t, sender, nil)
		defer pool.Close()
		err := pool.Add([]*types.Transaction{tx}, true)[0]
		if err == nil || !strings.Contains(err.Error(), "exceptional halt") {
			t.Fatalf("got %v, want a refusal for the halt", err)
		}
		t.Logf("deploy limit %d: valid in a block, invalid in the block of the proposer whose fee recipient is the factory; refused: %v", limit, err)
		return
	}
	t.Fatal("no limit found")
}

// conditionObservations leave one word on the stack. Those after the first conditionAllowed depend on something
// that the sender does not control, or on what the two conditions exclude.
var conditionObservations = []struct {
	tag  string
	emit func(p *program.Program, r *rand.Rand, lower []common.Address)
}{
	{"", func(p *program.Program, r *rand.Rand, _ []common.Address) { p.Push(r.Intn(4)).Op(vm.SLOAD) }},
	{"", func(p *program.Program, r *rand.Rand, _ []common.Address) {
		p.Op([]vm.OpCode{vm.CALLER, vm.ORIGIN, vm.CODESIZE, vm.CHAINID, vm.CALLDATASIZE, vm.ADDRESS, vm.CALLVALUE}[r.Intn(7)])
	}},
	{"", func(p *program.Program, r *rand.Rand, _ []common.Address) {
		p.StaticCall(nil, 2+2*r.Intn(2), 0, r.Intn(64), 32, 32)
	}},
	{"shared code", func(p *program.Program, r *rand.Rand, lower []common.Address) {
		if len(lower) == 0 {
			p.Push(r.Intn(4)).Op(vm.SLOAD)
			return
		}
		var gas *uint256.Int
		if r.Intn(2) == 0 {
			gas = uint256.NewInt(uint64(5_000 + r.Intn(30_000)))
		}
		p.DelegateCall(gas, lower[r.Intn(len(lower))], 0, 32, 32, 32)
	}},
	{"Keystore", func(p *program.Program, r *rand.Rand, _ []common.Address) { emitAsk(p, nil) }},
	{"gas left", func(p *program.Program, r *rand.Rand, _ []common.Address) { p.StaticCall(nil, 8, 0, 0, 32, 32) }},
	{"gas left", func(p *program.Program, r *rand.Rand, _ []common.Address) {
		p.StaticCall(uint256.NewInt(uint64(r.Intn(200))), 2, 0, 32, 32, 32)
	}},
	{"cost of an access", func(p *program.Program, r *rand.Rand, _ []common.Address) {
		p.DelegateCall(uint256.NewInt(gasProbeLimit), gasProbe, 0, 0, 32, 32)
	}},

	{"block", func(p *program.Program, r *rand.Rand, _ []common.Address) {
		p.Op([]vm.OpCode{vm.TIMESTAMP, vm.NUMBER, vm.COINBASE, vm.PREVRANDAO, vm.BASEFEE, vm.GASLIMIT, vm.GAS, vm.SELFBALANCE}[r.Intn(8)])
	}},
	{"accounts of others", func(p *program.Program, r *rand.Rand, _ []common.Address) {
		p.Push(shared).Op([]vm.OpCode{vm.BALANCE, vm.EXTCODESIZE, vm.EXTCODEHASH}[r.Intn(3)])
	}},
	{"code that can change", func(p *program.Program, r *rand.Rand, _ []common.Address) {
		p.DelegateCall(nil, []common.Address{redelegable, vacant}[r.Intn(2)], 0, 32, 32, 32)
	}},
	{"row of another account", func(p *program.Program, r *rand.Rand, _ []common.Address) { emitAsk(p, &stranger) }},
	{"storage of others", func(p *program.Program, r *rand.Rand, _ []common.Address) { p.StaticCall(nil, reader, 0, 0, 32, 32) }},
}

const conditionAllowed = 8

// emitAsk asks the Keystore whether the key oddID of the account signed, and leaves the id that it answers at 32.
func emitAsk(p *program.Program, about *common.Address) {
	in := askInput(oddAuth[:])
	p.Mstore(in, 128)
	if about == nil {
		p.Op(vm.ADDRESS)
	} else {
		p.Push(*about)
	}
	p.Push(132).Op(vm.MSTORE)
	p.StaticCall(nil, keystore, 128, len(in), 32, 32)
}

// randomObserver folds some observations into the word at 0 and returns the tags of what it used.
func randomObserver(p *program.Program, r *rand.Rand, lower []common.Address) map[string]bool {
	tags := map[string]bool{}
	for range 1 + r.Intn(4) {
		n := len(conditionObservations)
		if r.Intn(3) != 0 {
			n = conditionAllowed
		}
		o := conditionObservations[r.Intn(n)]
		o.emit(p, r, lower)
		if o.tag != "" {
			tags[o.tag] = true
		}
		// fold: mem[0] = keccak(mem[0:64] || word)
		p.Push(64).Op(vm.MSTORE).Push(96).Push(0).Op(vm.KECCAK256).Push(0).Op(vm.MSTORE)
	}
	return tags
}

// Random wallets with random shared code fold all that they observe into one word and approve if it is odd. If the
// pool admits the transaction, it must be valid in every block, whoever proposes it and whatever others did.
func TestConditionRandomWallets(t *testing.T) {
	var admitted, byEIP, refused, leaky, forHalt, leakyForHalt int
	refusedWith, leakyWith := map[string]int{}, map[string]int{}
	for seed := range int64(3000) {
		r := rand.New(rand.NewSource(seed))
		// Shared code: lib 0 enters nothing, lib 1 may enter lib 0, the wallet may enter both.
		code := make([][]byte, len(libs))
		tags := make([]map[string]bool, len(libs))
		for i := range libs {
			p := program.New().Push(0).Op(vm.CALLDATALOAD).Push(0).Op(vm.MSTORE)
			tags[i] = randomObserver(p, r, libs[:i])
			code[i] = p.Push(32).Push(0).Op(vm.RETURN).Bytes()
		}
		p := program.New()
		all := randomObserver(p, r, libs)
		if all["shared code"] { // an upper bound of what ran: the tags of all shared code
			for i := range libs {
				for tag := range tags[i] {
					all[tag] = true
				}
			}
		}
		wallet := approveCode(wideContinueIf(p.Push(0).Op(vm.MLOAD).Push(1).Op(vm.AND)), selfPay)
		setup := func(s *state.StateDB) {
			for i := range libs {
				setCode(s, libs[i], code[i])
			}
		}
		v := verifyFrame(selfPay)
		v.GasLimits.Execution = 30_000 + uint64(r.Intn(70_000))
		tx := signed(t, devChainID, condSender, 0, v)

		pool, chain := conditionPool(t, wallet, setup)
		if pool.Add([]*types.Transaction{tx}, true)[0] == nil {
			byEIP++
		}
		pool.Close()
		AdmitByCondition = true
		pool, _ = conditionPool(t, wallet, setup)
		err := pool.Add([]*types.Transaction{tx}, true)[0]
		pool.Close()
		AdmitByCondition = false

		valid := make([]bool, len(blockEnvs))
		for i, env := range blockEnvs {
			_, e := execute(t, chain, tx, env)
			valid[i] = e == nil
		}
		differs := slices.Contains(valid, !valid[0])
		switch {
		case err == nil && (differs || !valid[0]):
			t.Errorf("seed %d: admitted, but validity depends on the block (%v); wallet %x, shared code %x", seed, valid, wallet, code)
		case err == nil:
			admitted++
		default:
			refused++
			if differs {
				leaky++
			}
			// The rule on halts is checked last: it is the reason only if nothing else is.
			if strings.Contains(err.Error(), "exceptional halt in a prefix") {
				forHalt++
				if differs {
					leakyForHalt++
				}
			}
			for tag := range all {
				refusedWith[tag]++
				if differs {
					leakyWith[tag]++
				}
			}
		}
	}
	t.Logf("%d admitted by the rules of the EIP, %d by condition; %d refused, of which %d are valid in some blocks only", byEIP, admitted, refused, leaky)
	for _, tag := range []string{"block", "accounts of others", "storage of others", "code that can change", "row of another account", "gas left", "cost of an access"} {
		t.Logf("  refused wallets that observe %q: %d, of which valid in some blocks only: %d", tag, refusedWith[tag], leakyWith[tag])
	}
	t.Logf("  refused for a handled halt and nothing else: %d, of which valid in some blocks only: %d", forHalt, leakyForHalt)
	if admitted < 300 || admitted <= byEIP || leaky < 100 || leakyWith["code that can change"] == 0 || leakyWith["row of another account"] == 0 || leakyForHalt == 0 {
		t.Error(fmt.Sprintf("the generator is too weak: %d admitted, %d leaky", admitted, leaky))
	}
}
