// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package framepool

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

// ErrTraceViolation marks validation prefixes forbidden by public mempool policy.
var ErrTraceViolation = errors.New("frame validation trace violation")

// frameParamGasUsed is the FRAMEPARAM selector of a frame's execution gas usage.
const frameParamGasUsed = 0x0a

// KeystoreCode is the canonical code of EIP-8571, still to be fixed. The tests set it.
var KeystoreCode []byte

// RefuseHalts is our proposal, not in the EIP: refuse every call that halts exceptionally in the VERIFY or the
// deploy frame, also if its caller handles the failure.
var RefuseHalts bool

// AdmitByCondition is our proposal, not in the EIP. In the sender's VERIFY frame it admits two things that the EIP
// admits for named code only, on the conditions that the EIP gives as its reasons for that code:
//
//   - a DELEGATECALL to an existing, non-delegated contract. The EIP admits such a contract as the delegate of the
//     sender: its code cannot change. Called by DELEGATECALL it runs as the sender, on the sender's storage, and
//     under every rule of the frame.
//   - a STATICCALL of authenticateTransaction(tx.sender, auth) to the Keystore. EIPs#13025 admits this call from the
//     default code: it reads rows that only the sender writes, and the rules of that call apply to it unchanged.
//
// If the VERIFY frame uses either, no call in it and no call in a deploy frame before it may halt exceptionally, also
// if its caller handles the failure: such a call tells how much gas an access cost, and so who proposes the block.
var AdmitByCondition bool

var (
	selAddSigner = crypto.Keccak256([]byte("addSigner(bytes32,bytes12,address)"))[:4]
	selAuthTx    = crypto.Keccak256([]byte("authenticateTransaction(address,bytes)"))[:4]
)

// simulate is the common pool execution path for admission and revalidation.
func (p *FramePool) simulate(head *types.Header, statedb *state.StateDB, tx *types.Transaction, prefix Prefix) error {
	p.simulations.Add(1)
	return simulate(p.chain.Config(), head, statedb, tx, prefix)
}

// simulate runs a classified prefix with verified proofs. The full transaction
// is needed for introspection and escrow. Discard statedb even on success:
// APPROVE increments the sender's nonce and charges its fee budget.
func simulate(config *params.ChainConfig, head *types.Header, statedb *state.StateDB, tx *types.Transaction, prefix Prefix) error {
	msg, err := core.TransactionToMessage(tx, types.MakeSigner(config, head.Number, head.Time), head.BaseFee)
	if err != nil {
		return err
	}
	if prefix.ExpiryFrame >= 0 && !bytes.Equal(statedb.GetCode(params.FrameTxExpiryVerifier), params.FrameTxExpiryVerifierCode) {
		return fmt.Errorf("%w: non-canonical expiry verifier", ErrTraceViolation)
	}
	if prefix.DeployFrame >= 0 {
		if tx.Nonce() != 0 || statedb.GetCodeSize(msg.From) != 0 {
			return fmt.Errorf("%w: deploy frame for an existing sender", ErrTraceViolation)
		}
		if !bytes.Equal(statedb.GetCode(params.DeterministicFactoryAddress), params.DeterministicFactoryCode) {
			return fmt.Errorf("%w: non-canonical factory", ErrTraceViolation)
		}
	}
	// Only head number/time and merge status affect fork selection. Other block
	// reads are banned, but safe values let execution finish after a violation.
	ctx := vm.BlockContext{
		CanTransfer: core.CanTransfer, Transfer: core.Transfer,
		GetHash:     func(uint64) common.Hash { return common.Hash{} },
		Coinbase:    msg.From, // always warm, so no account is warm for being the beneficiary (EIPs#13025)
		BlockNumber: new(big.Int).Set(head.Number), Time: head.Time,
		Difficulty: new(big.Int), BaseFee: new(big.Int), BlobBaseFee: new(big.Int),
		GasLimit: head.GasLimit, CostPerStateByte: params.CostPerStateByte,
	}
	if head.BaseFee != nil {
		ctx.BaseFee.Set(head.BaseFee)
	}
	if head.Difficulty != nil {
		ctx.Difficulty.Set(head.Difficulty)
	}
	if ctx.Difficulty.Sign() == 0 {
		ctx.Random = &head.MixDigest
	}
	var evm *vm.EVM
	var violation error
	forbid := func(format string, args ...any) {
		if violation == nil {
			violation = fmt.Errorf("%w: "+format, append([]any{ErrTraceViolation}, args...)...)
		}
	}
	// open counts the calls that are running from the call to KEYSTORE inwards.
	var open int
	var initcodeCalled, deployHalted bool
	// AdmitByCondition: asked is set between the sender's STATICCALL to the Keystore and the entry of that call.
	// entered says that the VERIFY frame used shared code or asked the Keystore, verifyHalted that a call in it halted.
	var asked, entered, verifyHalted bool
	asksSender := append(bytes.Clone(selAuthTx), common.LeftPadBytes(msg.From[:], 32)...)
	// immutable reports whether addr holds code that cannot change: a contract that exists and is not delegated.
	immutable := func(addr common.Address) bool {
		code := statedb.GetCode(addr)
		if len(code) == 0 || evm.IsPrecompile(addr) {
			return false
		}
		_, delegated := types.ParseDelegation(code)
		return !delegated
	}
	hooks := &tracing.Hooks{
		OnEnter: func(depth int, typ byte, from, to common.Address, input []byte, gas uint64, value *big.Int) {
			current := evm.TxContext.FrameContext.CurrentFrame
			if open > 0 {
				open++
				return
			}
			// Code of the Keystore that runs by DELEGATECALL runs as its caller, like any other shared code.
			if to != vm.KeystoreAddress || vm.OpCode(typ) == vm.DELEGATECALL || vm.OpCode(typ) == vm.CALLCODE || (current != prefix.End && current != prefix.DeployFrame) {
				return
			}
			open = 1
			if len(KeystoreCode) == 0 || !bytes.Equal(statedb.GetCode(vm.KeystoreAddress), KeystoreCode) {
				forbid("non-canonical Keystore")
			}
			if current == prefix.End {
				// Made by the default code, or by the sender's code if the opcode hook let it pass.
				if asked && (vm.OpCode(typ) != vm.STATICCALL || !bytes.HasPrefix(input, asksSender)) {
					forbid("call to the Keystore")
				}
				asked = false
				return
			}
			initcodeCalled = true
			adds := vm.OpCode(typ) == vm.CALL && value.Sign() == 0 && bytes.HasPrefix(input, selAddSigner)
			asks := vm.OpCode(typ) == vm.STATICCALL && bytes.HasPrefix(input, append(bytes.Clone(selAuthTx), common.LeftPadBytes(msg.From[:], 32)...))
			if !adds && !asks {
				forbid("call to the Keystore")
			}
		},
		OnExit: func(depth int, output []byte, gasUsed uint64, err error, reverted bool) {
			if err != nil && !errors.Is(err, vm.ErrExecutionReverted) {
				if current := evm.TxContext.FrameContext.CurrentFrame; current == prefix.DeployFrame {
					deployHalted = true
				} else if current == prefix.End && (open > 0 || RefuseHalts) {
					forbid("exceptional halt in the VERIFY frame")
				} else if current == prefix.End {
					verifyHalted = true
				}
			}
			if open > 0 {
				open--
			}
		},
		OnOpcode: func(pc uint64, raw byte, gas, cost uint64, scope tracing.OpContext, data []byte, depth int, opcodeErr error) {
			// The only other code in the prefix is the canonical expiry
			// verifier and the canonical factory (depth 1 of the deploy
			// frame), both checked above.
			current := evm.TxContext.FrameContext.CurrentFrame
			initcode := current == prefix.DeployFrame && depth > 1
			if violation != nil || (current != prefix.End && !initcode) {
				return
			}
			op := vm.OpCode(raw)
			// Code outside of a call to the Keystore runs as the sender.
			own, stack := open == 0, scope.StackData()
			asked = false
			byCondition := AdmitByCondition && own && current == prefix.End
			if byCondition && scope.Address() != msg.From {
				forbid("code that does not run as the sender")
				return
			}
			target := func() common.Address {
				if len(stack) < 2 {
					return common.Address{}
				}
				return common.Address(stack[len(stack)-2].Bytes20())
			}
			switch {
			case initcode && own && (op == vm.SSTORE || op == vm.SETSELFDELEGATE),
				initcode && own && (op == vm.CALL || op == vm.STATICCALL) && target() == vm.KeystoreAddress, // see OnEnter
				initcode && !own && op == vm.SSTORE && scope.Address() == vm.KeystoreAddress:
				return
			case !own && op == vm.SLOAD && scope.Address() != vm.KeystoreAddress:
				forbid("storage outside of the sender")
			case !own && op == vm.STATICCALL && target() != vm.KeystoreAddress:
				if code := statedb.GetCode(target()); len(code) != 0 && !evm.IsPrecompile(target()) {
					if _, delegated := types.ParseDelegation(code); !delegated {
						return
					}
				}
			case initcode && own && op == vm.GAS:
				if code := scope.ContractCode(); pc+1 < uint64(len(code)) && vm.OpCode(code[pc+1]) == vm.CALL {
					return // The CALL itself is checked next.
				}
			case byCondition && op == vm.DELEGATECALL:
				if immutable(target()) {
					entered = true
					return
				}
			case byCondition && op == vm.STATICCALL && target() == vm.KeystoreAddress:
				asked, entered = true, true
				return // OnEnter checks what is asked.
			case byCondition && op == vm.GAS:
				if code := scope.ContractCode(); pc+1 < uint64(len(code)) && vm.OpCode(code[pc+1]) == vm.DELEGATECALL {
					return // The DELEGATECALL itself is checked next.
				}
			}
			switch op {
			case vm.GASPRICE, vm.BLOCKHASH, vm.COINBASE, vm.TIMESTAMP, vm.NUMBER, vm.PREVRANDAO, vm.GASLIMIT, vm.BASEFEE, vm.BLOBBASEFEE, vm.SLOTNUM,
				vm.BALANCE, vm.SELFBALANCE, vm.EXTCODESIZE, vm.EXTCODECOPY, vm.EXTCODEHASH, vm.CALL, vm.CALLCODE, vm.DELEGATECALL,
				vm.CREATE, vm.CREATE2, vm.SSTORE, vm.SELFDESTRUCT, vm.SETSELFDELEGATE, vm.INVALID:
				violation = fmt.Errorf("%w: banned opcode %s", ErrTraceViolation, op)
			case vm.STATICCALL:
				stack := scope.StackData()
				if len(stack) >= 2 && !evm.IsPurePrecompile(common.Address(stack[len(stack)-2].Bytes20())) {
					violation = fmt.Errorf("%w: STATICCALL outside pure precompiles", ErrTraceViolation)
				}
			case vm.GAS:
				code := scope.ContractCode()
				if pc+1 >= uint64(len(code)) || vm.OpCode(code[pc+1]) != vm.STATICCALL {
					violation = fmt.Errorf("%w: GAS not followed by STATICCALL", ErrTraceViolation)
				}
			case vm.FRAMEPARAM:
				stack := scope.StackData()
				if len(stack) >= 2 && stack[len(stack)-2].IsUint64() && stack[len(stack)-2].Uint64() == frameParamGasUsed {
					violation = fmt.Errorf("%w: frame gas usage read", ErrTraceViolation)
				}
			}
		},
	}
	evm = vm.NewEVM(ctx, statedb, config, vm.Config{Tracer: hooks})
	err = core.ApplyFramePrefix(evm, msg, prefix.End)
	if (initcodeCalled || RefuseHalts) && deployHalted {
		forbid("exceptional halt in the deploy frame")
	}
	if entered && (verifyHalted || deployHalted) {
		forbid("exceptional halt in a prefix whose VERIFY frame enters shared code or asks the Keystore")
	}
	if violation != nil {
		return violation
	}
	return err
}
