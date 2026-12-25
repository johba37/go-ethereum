package framepool

// Tests of the deploy frame that EIPs#13028 admits to the public mempool.

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"math/rand"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/core/vm/program"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/leansphincs"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

const (
	slotState   = uint64(params.StorageCreationSize * params.CostPerStateByte)
	selfPay     = types.ApproveExecutionAndPayment
	anyDeployer = 9 // pool key of a third party
)

var (
	factoryAddr = params.DeterministicFactoryAddress
	shared      = common.HexToAddress("0x5a5a") // a contract that is not the sender's
	wallet      = common.HexToAddress("0x3a11") // deployed code that approves everything
	keyedCode   = types.AddressToEIP7851Delegation(params.DefaultAccountAddress)
)

// account is the keyed account under test. keystore_test.go replaces it with that of EIPs#13025, if present.
var account = struct {
	initcode       func(verifier common.Address, key []byte) []byte
	auth           func(verifier common.Address, key []byte) []byte // data of its VERIFY frame
	alloc          func() types.GenesisAlloc                        // contracts it needs
	copied         bool                                             // someone else can send the initcode first
	neutral        bool                                             // the rules have the node simulate without a warm beneficiary
	deploy, verify uint64                                           // execution limits that are enough
}{keyedInitcode, func(common.Address, []byte) []byte { return nil }, func() types.GenesisAlloc { return nil }, true, false, 45_000, 5_000}

func factoryAddress(salt common.Hash, initcode []byte) common.Address {
	return crypto.CreateAddress2(factoryAddr, salt, crypto.Keccak256(initcode))
}

func deployFrame(initcode []byte, execution, state uint64) types.Frame {
	return types.Frame{Mode: types.ModeDefault, Target: &factoryAddr, Value: new(uint256.Int), GasLimits: types.Limits{Execution: execution, State: state}, Data: append(make([]byte, 32), initcode...)}
}

func bodyFrame(to common.Address, value uint64) types.Frame {
	return types.Frame{Mode: types.ModeSender, Target: &to, Value: uint256.NewInt(value), GasLimits: types.Limits{Execution: 30_000, State: 250_000}}
}

// keyedInitcode is the initcode that EIP-8141 describes at ab15ef23: the key slots, then the delegation.
func keyedInitcode(verifier common.Address, key []byte) []byte {
	words := make([]byte, 96)
	copy(words, verifier[:])
	words[20] = byte(len(key))
	copy(words[21:], key)
	p := program.New()
	for i := 0; i*32 < 21+len(key); i++ {
		slot := new(uint256.Int).AddUint64(new(uint256.Int).SetBytes(params.DefaultAccountKeySlot[:]), uint64(i)).Bytes32()
		p.Push(words[32*i : 32*i+32]).Push(slot[:]).Op(vm.SSTORE)
	}
	return p.Push(params.DefaultAccountAddress[:]).Op(vm.SETSELFDELEGATE).Bytes()
}

func secpClaimKey(t testing.TB, id int) []byte {
	return common.LeftPadBytes(poolAddress(t, id).Bytes(), 32)
}

// verifyKey is the VERIFY frame of a keyed account.
func verifyKey(verifier common.Address, key []byte) types.Frame {
	f := verifyFrame(selfPay)
	f.GasLimits.Execution, f.Data = account.verify, account.auth(verifier, key)
	return f
}

// signed signs every secp256k1 proof frame with the pool key of that address.
func signed(t testing.TB, chainID *big.Int, sender common.Address, nonce uint64, frames ...types.Frame) *types.Transaction {
	t.Helper()
	inner := &types.FrameTx{ChainID: uint256.MustFromBig(chainID), Sender: sender, Nonce: nonce, Frames: slices.Clone(frames), Fees: types.Fees{MaxPriorityFeePerGas: uint256.NewInt(1e9)}}
	maxGas, err := types.FrameTxMaxGas(inner.Frames, sender)
	if err != nil {
		t.Fatal(err)
	}
	inner.Fees.MaxFee = new(uint256.Int).Mul(uint256.NewInt(5e9), uint256.NewInt(maxGas))
	hash := types.NewBogotaSigner(chainID).Hash(types.NewTx(inner))
	for i := range inner.Frames {
		f := &inner.Frames[i]
		if f.Mode != types.ModeProof || *f.Target != params.Secp256k1VerifierAddress {
			continue
		}
		f.Data = slices.Clone(f.Data)
		for id := 1; id <= 32; id++ {
			if bytes.Contains(f.Data[:66], poolAddress(t, id).Bytes()) {
				signProofFrame(t, f, hash, poolKey(t, id))
			}
		}
	}
	return types.NewTx(inner)
}

var devChainID = params.AllDevChainProtocolChanges.ChainID

// standard is the first transaction of a secp256k1 keyed account of key 1.
func standard(t testing.TB) (common.Address, []types.Frame) {
	verifier, key := params.Secp256k1VerifierAddress, secpClaimKey(t, 1)
	code := account.initcode(verifier, key)
	return factoryAddress(common.Hash{}, code), []types.Frame{
		secp256k1ProofFrame(poolAddress(t, 1)), deployFrame(code, account.deploy, 300_000), verifyKey(verifier, key), bodyFrame(common.HexToAddress("0xcafe"), 1)}
}

func deployPool(t *testing.T, sender common.Address, change func(*state.StateDB)) (*FramePool, *testBlockChain, txpool.Reserver) {
	return setupFramePool(t, 10, func(s *state.StateDB) {
		s.SetCode(factoryAddr, params.DeterministicFactoryCode, tracing.CodeChangeUnspecified)
		s.SetNonce(factoryAddr, 1, tracing.NonceChangeUnspecified)
		s.SetCode(shared, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
		s.SetCode(wallet, approveCode(program.New(), selfPay), tracing.CodeChangeUnspecified)
		s.SetBalance(sender, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
		for addr, a := range account.alloc() {
			s.SetCode(addr, a.Code, tracing.CodeChangeUnspecified)
			s.SetNonce(addr, 1, tracing.NonceChangeUnspecified)
		}
		if change != nil {
			change(s)
		}
	})
}

type blockEnv struct {
	name      string
	author    common.Address
	change    func(*types.Header)
	perturbed func(*state.StateDB, common.Address)
}

// blockEnvs differ in everything that a transaction's sender does not control.
var blockEnvs = []blockEnv{
	{name: "plain"},
	{name: "author is the sender"}, // set in execute
	{name: "author is the factory", author: factoryAddr},
	{name: "author is the shared contract", author: shared},
	{name: "author is the delegate", author: wallet},
	{name: "author is the expiry verifier", author: params.FrameTxExpiryVerifier},
	{name: "later block", change: func(h *types.Header) {
		h.Number = big.NewInt(77)
		h.Time += 1200
		h.MixDigest = common.HexToHash("0x99")
		h.BaseFee = big.NewInt(1e6)
		h.GasLimit = 45_000_000
		*h.SlotNumber = 9
	}},
	{name: "others changed the state", perturbed: func(s *state.StateDB, sender common.Address) {
		s.AddBalance(sender, uint256.NewInt(5), tracing.BalanceChangeUnspecified)
		s.SetBalance(shared, uint256.NewInt(123), tracing.BalanceChangeUnspecified)
		s.SetCode(shared, []byte{1, 2, 3}, tracing.CodeChangeUnspecified)
		s.SetState(shared, common.Hash{}, common.HexToHash("0x07"))
	}},
}

type execution struct {
	receipts []types.FrameReceipt
	state    *state.StateDB
}

// execute runs the whole transaction as a block would.
func execute(t testing.TB, chain *testBlockChain, tx *types.Transaction, env blockEnv) (*execution, error) {
	t.Helper()
	head := types.CopyHeader(chain.CurrentBlock())
	sender := *tx.FrameSender()
	head.SlotNumber = new(uint64)
	if env.change != nil {
		env.change(head)
	}
	if env.name == "author is the sender" {
		env.author = sender
	}
	statedb, err := chain.StateAt(head.Root, head.Number, head.Time)
	if err != nil {
		t.Fatal(err)
	}
	if env.perturbed != nil {
		env.perturbed(statedb, sender)
	}
	msg, err := core.TransactionToMessage(tx, types.MakeSigner(chain.config, head.Number, head.Time), head.BaseFee)
	if err != nil {
		t.Fatal(err)
	}
	ctx := core.NewEVMBlockContext(head, nil, &env.author)
	ctx.BlobBaseFee = new(big.Int).Set(head.Number)
	res, err := core.ApplyMessage(vm.NewEVM(ctx, statedb, chain.config, vm.Config{}), msg, nil)
	if err != nil {
		return nil, err
	}
	if res.FramePayer == nil || *res.FramePayer != sender {
		return nil, errors.New("the sender did not pay")
	}
	return &execution{res.FrameReceipts, statedb}, nil
}

// admit adds the transaction and checks that every block may contain it.
func admit(t *testing.T, pool *FramePool, chain *testBlockChain, tx *types.Transaction) {
	t.Helper()
	addPoolTx(t, pool, tx, nil)
	prefix, err := ClassifyPrefix(tx.Frames(), *tx.FrameSender())
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range blockEnvs {
		res, err := execute(t, chain, tx, env)
		if err != nil {
			t.Errorf("admitted, but invalid in a block (%s): %v", env.name, err)
			continue
		}
		for i, r := range res.receipts[:prefix.End+1] {
			if r.Status != 1 {
				t.Errorf("admitted, but prefix frame %d fails (%s)", i, env.name)
			}
		}
	}
}

// refuse checks that the pool refuses the transaction for this reason. valid says whether a block may still contain it.
func refuse(t *testing.T, pool *FramePool, chain *testBlockChain, tx *types.Transaction, want error, valid bool) {
	t.Helper()
	err := pool.Add([]*types.Transaction{tx}, true)[0]
	// A prefix that fails is refused for that, or for a rule that it broke before.
	failed := want == core.ErrFrameTxInvalidExecution && errors.Is(err, ErrTraceViolation)
	if !errors.Is(err, want) && !failed {
		t.Errorf("pool: got %v, want %v", err, want)
	}
	assertLive(t, pool, tx, false)
	if _, err := execute(t, chain, tx, blockEnv{}); (err == nil) != valid {
		t.Errorf("block: got %v, want valid = %v", err, valid)
	}
}

func TestDeployStructure(t *testing.T) {
	sender, base := standard(t)
	other := common.HexToAddress("0x7777")
	insert := func(fs []types.Frame, at int, f types.Frame) []types.Frame {
		return slices.Insert(slices.Clone(fs), at, f)
	}
	edit := func(i int, f func(*types.Frame)) func([]types.Frame) []types.Frame {
		return func(fs []types.Frame) []types.Frame {
			fs = slices.Clone(fs)
			fs[i].Data = slices.Clone(fs[i].Data)
			f(&fs[i])
			return fs
		}
	}
	sponsor := verifyFrame(types.ApprovePayment)
	sponsor.Target = &wallet
	exec := verifyFrame(types.ApproveExecution)
	explicit := base[2]
	explicit.Target = &sender
	for _, tc := range []struct {
		name   string
		change func([]types.Frame) []types.Frame
		want   error
		valid  bool // in a block
	}{
		{"as in the EIP", slices.Clone[[]types.Frame], nil, true},
		{"explicit VERIFY target", func(fs []types.Frame) []types.Frame { fs = slices.Clone(fs); fs[2] = explicit; return fs }, nil, true},
		{"with expiry", func(fs []types.Frame) []types.Frame { return insert(fs, 1, expiryFrame(5000)) }, nil, true},
		{"expired", func(fs []types.Frame) []types.Frame { return insert(fs, 1, expiryFrame(99)) }, core.ErrFrameTxInvalidExecution, false},
		{"expiry after deploy", func(fs []types.Frame) []types.Frame { return insert(fs, 2, expiryFrame(5000)) }, ErrInvalidPrefix, true},
		{"deploy before proof", func(fs []types.Frame) []types.Frame { return []types.Frame{fs[1], fs[0], fs[2], fs[3]} }, types.ErrFrameTxInvalidFormat, false},
		{"two deploy frames", func(fs []types.Frame) []types.Frame { return insert(fs, 1, fs[1]) }, ErrInvalidPrefix, true},
		{"deploy frame has a flag", edit(1, func(f *types.Frame) { f.Flags = types.AtomicBatchFlag }), ErrInvalidPrefix, false},
		{"other salt", edit(1, func(f *types.Frame) { f.Data[31] = 1 }), ErrInvalidPrefix, false},
		{"other initcode", edit(1, func(f *types.Frame) { f.Data = append(f.Data, 0) }), ErrInvalidPrefix, false},
		{"no salt", edit(1, func(f *types.Frame) { f.Data = f.Data[:31] }), ErrInvalidPrefix, false},
		{"empty data", edit(1, func(f *types.Frame) { f.Data = nil }), ErrInvalidPrefix, false},
		{"other target", edit(1, func(f *types.Frame) { f.Target = &other }), ErrInvalidPrefix, false},
		{"null target", edit(1, func(f *types.Frame) { f.Target = nil }), ErrInvalidPrefix, false},
		{"sponsor pays", func(fs []types.Frame) []types.Frame { return []types.Frame{fs[0], fs[1], exec, sponsor, fs[3]} }, ErrInvalidPrefix, false},
		{"later VERIFY", func(fs []types.Frame) []types.Frame { return append(slices.Clone(fs), expiryFrame(5000)) }, ErrInvalidPrefix, true},
		{"DEFAULT frame in the body", func(fs []types.Frame) []types.Frame {
			return append(slices.Clone(fs), types.Frame{Mode: types.ModeDefault, Target: &shared, Value: new(uint256.Int), GasLimits: types.Limits{Execution: 5_000}})
		}, nil, true},
		{"deploy frame runs out of state gas", edit(1, func(f *types.Frame) { f.GasLimits.State = 2 * slotState }), core.ErrFrameTxInvalidExecution, false},
		{"proof of another key", func(fs []types.Frame) []types.Frame {
			fs = slices.Clone(fs)
			fs[0] = secp256k1ProofFrame(poolAddress(t, 2))
			return fs
		}, core.ErrFrameTxInvalidExecution, false},
		{"no proof", func(fs []types.Frame) []types.Frame { return fs[1:] }, core.ErrFrameTxInvalidExecution, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, chain, _ := deployPool(t, sender, nil)
			frames := tc.change(base)
			if tc.name == "deploy before proof" {
				if err := pool.Add([]*types.Transaction{signed(t, devChainID, sender, 0, frames...)}, true)[0]; !errors.Is(err, tc.want) {
					t.Error(err)
				}
				return
			}
			if tc.name == "deploy frame has a flag" {
				// Constraints allow the flag only on SENDER frames, so the transaction is malformed.
				if err := pool.Add([]*types.Transaction{signed(t, devChainID, sender, 0, frames...)}, true)[0]; err == nil {
					t.Error("admitted")
				}
				if _, err := ClassifyPrefix(frames, sender); !errors.Is(err, ErrInvalidPrefix) {
					t.Error(err)
				}
				return
			}
			tx := signed(t, devChainID, sender, 0, frames...)
			if tc.want == nil {
				admit(t, pool, chain, tx)
			} else {
				refuse(t, pool, chain, tx, tc.want, tc.valid)
			}
		})
	}
}

func TestDeployStatePreconditions(t *testing.T) {
	sender, frames := standard(t)
	for _, tc := range []struct {
		name   string
		change func(*state.StateDB)
		nonce  uint64
		want   error
		valid  bool
	}{
		{"new", nil, 0, nil, true},
		{"nonce 1 for a new sender", nil, 1, core.ErrNonceTooHigh, false},
		{"sender has nonce 1", func(s *state.StateDB) { s.SetNonce(sender, 1, tracing.NonceChangeUnspecified) }, 0, core.ErrNonceTooLow, false},
		{"sender and transaction have nonce 1", func(s *state.StateDB) { s.SetNonce(sender, 1, tracing.NonceChangeUnspecified) }, 1, ErrTraceViolation, false},
		{"sender has code", func(s *state.StateDB) { s.SetCode(sender, keyedCode, tracing.CodeChangeUnspecified) }, 0, ErrTraceViolation, false},
		{"no factory", func(s *state.StateDB) { s.SetCode(factoryAddr, nil, tracing.CodeChangeUnspecified) }, 0, ErrTraceViolation, false},
		{"altered factory that still works", func(s *state.StateDB) {
			s.SetCode(factoryAddr, append(slices.Clone(params.DeterministicFactoryCode), 0), tracing.CodeChangeUnspecified)
		}, 0, ErrTraceViolation, true},
		{"sender cannot pay", func(s *state.StateDB) {
			s.SetBalance(sender, uint256.NewInt(1e9), tracing.BalanceChangeUnspecified)
		}, 0, core.ErrInsufficientFunds, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, chain, _ := deployPool(t, sender, tc.change)
			tx := signed(t, devChainID, sender, tc.nonce, frames...)
			if tc.want == nil {
				admit(t, pool, chain, tx)
			} else {
				refuse(t, pool, chain, tx, tc.want, tc.valid)
			}
		})
	}
}

// returning ends initcode by installing a contract that approves everything.
func returning(p *program.Program) []byte {
	return p.ReturnData(approveCode(program.New(), selfPay)).Bytes()
}

// shortVerify leaves more of the limit to the deploy frame.
func shortVerify() types.Frame {
	f := verifyFrame(selfPay)
	f.GasLimits.Execution = 5_000
	return f
}

// contractTx has an expiry frame first, so that initcode can look at an earlier frame.
func contractTx(t testing.TB, initcode []byte, execution uint64) (common.Address, *types.Transaction) {
	sender := factoryAddress(common.Hash{}, initcode)
	return sender, signed(t, devChainID, sender, 0, expiryFrame(5000), deployFrame(initcode, execution, 500_000), shortVerify())
}

func TestDeployInitcodeRules(t *testing.T) {
	gas := uint256.NewInt(5_000)
	pop := func(ops ...vm.OpCode) *program.Program { return program.New().Op(ops...).Op(vm.POP) }
	child := program.New().Op(vm.STOP).Bytes()
	for _, tc := range []struct {
		name string
		p    *program.Program
		ok   bool
	}{
		{"nothing", program.New(), true},
		{"SSTORE and SLOAD", program.New().Sstore(1, 2).Push(1).Op(vm.SLOAD, vm.POP), true},
		{"TSTORE", program.New().Tstore(1, 2), true},
		{"LOG0", program.New().Push(0).Push(0).Op(vm.LOG0), true},
		{"identity", program.New().StaticCall(gas, 4, 0, 0, 0, 0).Op(vm.POP), true},
		{"GAS before STATICCALL", program.New().StaticCall(nil, 4, 0, 0, 0, 0).Op(vm.POP), true},
		{"CHAINID", pop(vm.CHAINID), true},
		{"ORIGIN and CALLER", pop(vm.ORIGIN, vm.POP, vm.CALLER), true},
		{"GAS", pop(vm.GAS), false},
		{"TIMESTAMP", pop(vm.TIMESTAMP), false}, {"NUMBER", pop(vm.NUMBER), false}, {"COINBASE", pop(vm.COINBASE), false},
		{"PREVRANDAO", pop(vm.PREVRANDAO), false}, {"GASLIMIT", pop(vm.GASLIMIT), false}, {"BASEFEE", pop(vm.BASEFEE), false},
		{"BLOBBASEFEE", pop(vm.BLOBBASEFEE), false}, {"SLOTNUM", pop(vm.SLOTNUM), false}, {"GASPRICE", pop(vm.GASPRICE), false},
		{"BLOCKHASH", pop(vm.PUSH0, vm.BLOCKHASH), false}, {"BALANCE", pop(vm.PUSH0, vm.BALANCE), false}, {"SELFBALANCE", pop(vm.SELFBALANCE), false},
		{"EXTCODESIZE", pop(vm.ADDRESS, vm.EXTCODESIZE), false}, {"EXTCODEHASH", pop(vm.ADDRESS, vm.EXTCODEHASH), false},
		{"EXTCODECOPY", program.New().ExtcodeCopy(factoryAddr, 0, 0, 32), false},
		{"gas used by a frame", program.New().Push(frameParamGasUsed).Push(0).Op(vm.FRAMEPARAM, vm.POP), false},
		{"STATICCALL to a contract", program.New().StaticCall(gas, shared, 0, 0, 0, 0).Op(vm.POP), false},
		{"STATICCALL to itself", program.New().Push(0).Push(0).Push(0).Push(0).Op(vm.ADDRESS).Push(0).Op(vm.STATICCALL, vm.POP), false},
		{"CALL to a contract", program.New().Call(gas, shared, 0, 0, 0, 0, 0).Op(vm.POP), false},
		{"CALL with value", program.New().Call(gas, shared, 1, 0, 0, 0, 0).Op(vm.POP), false},
		{"CALL to a precompile", program.New().Call(gas, 4, 0, 0, 0, 0, 0).Op(vm.POP), false},
		{"CALLCODE", program.New().CallCode(gas, shared, 0, 0, 0, 0, 0).Op(vm.POP), false},
		{"DELEGATECALL", program.New().DelegateCall(gas, shared, 0, 0, 0, 0).Op(vm.POP), false},
		{"CREATE", program.New().Mstore(child, 0).Push(1).Push(0).Push(0).Op(vm.CREATE, vm.POP), false},
		{"CREATE2", program.New().Create2(child, 1).Op(vm.POP), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, tx := contractTx(t, returning(tc.p), 55_000)
			pool, chain, _ := deployPool(t, sender, nil)
			if tc.ok {
				admit(t, pool, chain, tx)
			} else {
				// Block validity is not affected: the ban is a rule of the mempool alone.
				refuse(t, pool, chain, tx, ErrTraceViolation, true)
			}
		})
	}
	t.Run("SELFDESTRUCT", func(t *testing.T) {
		sender, tx := contractTx(t, program.New().Selfdestruct(shared).Bytes(), 55_000)
		pool, chain, _ := deployPool(t, sender, nil)
		refuse(t, pool, chain, tx, ErrTraceViolation, false)
	})
	t.Run("REVERT", func(t *testing.T) {
		sender, tx := contractTx(t, program.New().Op(vm.PUSH0, vm.PUSH0, vm.REVERT).Bytes(), 55_000)
		pool, chain, _ := deployPool(t, sender, nil)
		refuse(t, pool, chain, tx, core.ErrFrameTxInvalidExecution, false)
	})
	t.Run("VERIFY frame of the new contract keeps its own rules", func(t *testing.T) {
		code := program.New().ReturnData(approveCode(program.New().Sstore(1, 2), selfPay)).Bytes()
		sender, tx := contractTx(t, code, 55_000)
		pool, chain, _ := deployPool(t, sender, nil)
		refuse(t, pool, chain, tx, ErrTraceViolation, false)
	})
	for _, tc := range []struct {
		name string
		to   common.Address
		want error
	}{{"delegation to a deployed wallet", wallet, nil}, {"delegation to an account without code", common.HexToAddress("0xdead01"), core.ErrFrameTxInvalidExecution}} {
		t.Run(tc.name, func(t *testing.T) {
			sender, tx := contractTx(t, program.New().Push(tc.to[:]).Op(vm.SETSELFDELEGATE).Bytes(), 55_000)
			pool, chain, _ := deployPool(t, sender, nil)
			if tc.want == nil {
				admit(t, pool, chain, tx)
			} else {
				refuse(t, pool, chain, tx, tc.want, false)
			}
		})
	}
}

func TestDeployLimits(t *testing.T) {
	sender, base := standard(t)
	with := func(execution, state uint64) *types.Transaction {
		fs := slices.Clone(base)
		rest := fs[0].GasLimits.Execution + fs[2].GasLimits.Execution
		fs[1].GasLimits = types.Limits{Execution: execution - rest, State: state}
		return signed(t, devChainID, sender, 0, fs...)
	}
	for _, tc := range []struct {
		execution, state uint64
		want             error
	}{
		{MaxVerifyGas, MaxVerifyStateGas, nil}, {MaxVerifyGas + 1, MaxVerifyStateGas, ErrPrefixGasLimit}, {MaxVerifyGas, MaxVerifyStateGas + 1, ErrPrefixGasLimit},
	} {
		t.Run(fmt.Sprintf("%d,%d", tc.execution, tc.state), func(t *testing.T) {
			pool, chain, _ := deployPool(t, sender, nil)
			if tx := with(tc.execution, tc.state); tc.want == nil {
				admit(t, pool, chain, tx)
			} else {
				refuse(t, pool, chain, tx, tc.want, true)
			}
		})
	}
}

func leanKey(t testing.TB) *leansphincs.PrivateKey {
	var seed [leansphincs.SeedSize]byte
	seed[31] = 0x42
	sk, err := leansphincs.GenerateKey(seed[:], leansphincs.Standard)
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// leanSigned signs frame 0 with the key.
func leanSigned(t testing.TB, sk *leansphincs.PrivateKey, chainID *big.Int, sender common.Address, nonce uint64, frames ...types.Frame) *types.Transaction {
	pk := sk.PublicKey()
	verifier := params.LeanSphincsVerifierAddress
	claim := slices.Concat([]byte{40, 40}, pk[:], make([]byte, 40))
	proof := types.Frame{Mode: types.ModeProof, Target: &verifier, Value: new(uint256.Int), GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + leanGas(t)}, Data: slices.Concat(claim, make([]byte, leansphincs.SignatureSize))}
	all := append([]types.Frame{proof}, frames...)
	inner := &types.FrameTx{ChainID: uint256.MustFromBig(chainID), Sender: sender, Nonce: nonce, Frames: all, Fees: types.Fees{MaxPriorityFeePerGas: uint256.NewInt(1e9)}}
	maxGas, err := types.FrameTxMaxGas(all, sender)
	if err != nil {
		t.Fatal(err)
	}
	inner.Fees.MaxFee = new(uint256.Int).Mul(uint256.NewInt(5e9), uint256.NewInt(maxGas))
	hash := types.NewTx(inner).FrameSigHash40()
	sig, err := sk.Sign(hash[:])
	if err != nil {
		t.Fatal(err)
	}
	inner.Frames[0].Data = slices.Concat(claim, sig[:])
	return types.NewTx(inner)
}

func leanGas(t testing.TB) uint64 {
	config := *params.AllDevChainProtocolChanges
	v, ok := vm.LookupProtocolVerifier(config.Rules(big.NewInt(1), true, 100), params.LeanSphincsVerifierAddress)
	if !ok {
		t.Fatal("no leanSPHINCS verifier")
	}
	return v.Gas
}

// The first transaction of a leanSPHINCS account, with the smallest limits that work.
func TestDeployLeanSphincsGas(t *testing.T) {
	sk := leanKey(t)
	pk := sk.PublicKey()
	code := account.initcode(params.LeanSphincsVerifierAddress, pk[:])
	sender := factoryAddress(common.Hash{}, code)
	build := func(deploy, deployState, verify uint64) *types.Transaction {
		v := verifyKey(params.LeanSphincsVerifierAddress, pk[:])
		v.GasLimits.Execution = verify
		return leanSigned(t, sk, devChainID, sender, 0, deployFrame(code, deploy, deployState), v)
	}
	pool, chain, _ := deployPool(t, sender, nil)
	res, err := execute(t, chain, build(70_000, 300_000, 40_000), blockEnv{})
	if err != nil {
		t.Fatal(err)
	}
	// A frame can need a larger limit than it uses, because a call leaves 1/64 behind.
	fits := func(d, s, v uint64) bool {
		r, err := execute(t, chain, build(d, s, v), blockEnv{})
		return err == nil && r.receipts[1].Status == 1
	}
	smallest := func(from, to uint64, ok func(uint64) bool) uint64 {
		return from + uint64(sort.Search(int(to-from), func(i int) bool { return ok(from + uint64(i)) }))
	}
	s := res.receipts[1].StateGasUsed
	d := smallest(res.receipts[1].GasUsed, 70_000, func(d uint64) bool { return fits(d, s, 40_000) })
	v := smallest(res.receipts[2].GasUsed, 40_000, func(v uint64) bool { return fits(d, s, v) })
	proof := res.receipts[0].GasUsed
	t.Logf("proof %d; deploy uses %d, needs a limit of %d; VERIFY uses %d, needs %d: %d of %d execution gas; %d of %d state gas", proof, res.receipts[1].GasUsed, d, res.receipts[2].GasUsed, v, proof+d+v, MaxVerifyGas, s, MaxVerifyStateGas)
	admit(t, pool, chain, build(d, s, v))
	for _, short := range [][3]uint64{{d - 1, s, v}, {d, s - 1, v}, {d, s, v - 1}} {
		p, c, _ := deployPool(t, sender, nil)
		refuse(t, p, c, build(short[0], short[1], short[2]), core.ErrFrameTxInvalidExecution, false)
	}
}

// PqaaLeanAccount, our account with code of its own, does not fit the state limit.
func TestDeployPqaaLeanAccount(t *testing.T) {
	blob, err := os.ReadFile("testdata/PqaaLeanAccountWide.hex")
	if err != nil {
		t.Fatal(err)
	}
	sk := leanKey(t)
	pk := sk.PublicKey()
	arg := func(verifier common.Address, key []byte) []byte {
		return slices.Concat(common.LeftPadBytes(verifier[:], 32), common.BigToHash(big.NewInt(int64(len(key)))).Bytes(), common.RightPadBytes(key, 64))
	}
	recovery := slices.Clone(pk[:])
	recovery[0] ^= 1
	code := slices.Concat(common.FromHex(strings.TrimSpace(string(blob))), arg(params.LeanSphincsVerifierAddress, pk[:]), arg(params.LeanSphincsVerifierAddress, recovery))
	sender := factoryAddress(common.Hash{}, code)
	pool, chain, _ := deployPool(t, sender, nil)
	statedb, _ := chain.StateAt(chain.CurrentBlock().Root, common.Big1, 100)
	author := common.Address{}
	evm := vm.NewEVM(core.NewEVMBlockContext(chain.CurrentBlock(), nil, &author), statedb, chain.config, vm.Config{})
	_, left, err := evm.Call(author, factoryAddr, append(make([]byte, 32), code...), vm.NewFrameGasBudget(200_000, 2_000_000), new(uint256.Int))
	if err != nil {
		t.Fatal(err)
	}
	size, need := len(statedb.GetCode(sender)), 2_000_000-left.StateGas
	t.Logf("%d bytes of code, %d state gas, limit %d", size, need, MaxVerifyStateGas)
	if need <= MaxVerifyStateGas {
		t.Fatal("expected more than the limit")
	}
	refuse(t, pool, chain, leanSigned(t, sk, devChainID, sender, 0, deployFrame(code, 40_000, need), verifyFrame(selfPay)), ErrPrefixGasLimit, false)
	refuse(t, pool, chain, leanSigned(t, sk, devChainID, sender, 0, deployFrame(code, 40_000, MaxVerifyStateGas), verifyFrame(selfPay)), ErrPrefixGasLimit, false)
}

func TestDeployRevalidation(t *testing.T) {
	sender, frames := standard(t)
	for _, tc := range []struct {
		name   string
		change func(*state.StateDB)
		live   bool
	}{
		{"unrelated", func(s *state.StateDB) { s.SetState(shared, common.Hash{}, common.HexToHash("0x01")) }, true},
		{"sender receives funds", func(s *state.StateDB) { s.AddBalance(sender, uint256.NewInt(1), tracing.BalanceChangeUnspecified) }, true},
		{"account created by someone else", func(s *state.StateDB) {
			s.SetNonce(sender, 1, tracing.NonceChangeUnspecified)
			s.SetCode(sender, keyedCode, tracing.CodeChangeUnspecified)
		}, false},
		{"factory code changed", func(s *state.StateDB) {
			s.SetCode(factoryAddr, append(slices.Clone(params.DeterministicFactoryCode), 0), tracing.CodeChangeUnspecified)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, chain, other := deployPool(t, sender, nil)
			tx := signed(t, devChainID, sender, 0, frames...)
			admit(t, pool, chain, tx)
			old := chain.CurrentBlock()
			pool.Reset(old, chain.extend(old, old.Time+1, tc.change))
			assertLive(t, pool, tx, tc.live)
			if !tc.live {
				assertReleased(t, other, sender)
			}
			assertFramePoolConsistent(t, pool)
		})
	}
}

// The deploy frame pays for access to the factory, which is free of the cold charge if the factory is the
// beneficiary. No opcode shows the difference, but a call that runs out of gas and is handled does.
func TestDeployBeneficiaryObservable(t *testing.T) {
	// ecPairing with no input costs 45,000. It gets 63/64 of what is left. Revert if it succeeds.
	p := program.New().StaticCall(uint256.NewInt(1_000_000), 8, 0, 0, 0, 0).Op(vm.ISZERO)
	code := continueIf(p).Push(wallet[:]).Op(vm.SETSELFDELEGATE).Bytes()
	var found uint64
	for limit := uint64(46_000); limit <= 85_000 && found == 0; limit += 500 {
		sender, tx := contractTx(t, code, limit)
		_, chain, _ := deployPool(t, sender, nil)
		_, cold := execute(t, chain, tx, blockEnvs[0])
		_, warm := execute(t, chain, tx, blockEnvs[2])
		if cold == nil && warm != nil {
			found = limit
		}
	}
	if found == 0 {
		t.Fatal("no limit found")
	}
	sender, tx := contractTx(t, code, found)
	_, chain, _ := deployPool(t, sender, nil)
	if _, err := execute(t, chain, tx, blockEnvs[2]); err == nil {
		t.Fatal("valid with the factory as beneficiary")
	}
	observable(t, "deploy", sender, tx, nil)
}

// observable checks that the pool admits the transaction by the rules of the EIP and refuses it with RefuseHalts.
func observable(t *testing.T, name string, sender common.Address, tx *types.Transaction, change func(*state.StateDB)) {
	t.Helper()
	pool, _, _ := deployPool(t, sender, change)
	addPoolTx(t, pool, tx, nil)
	RefuseHalts = true
	defer func() { RefuseHalts = false }()
	strict, _, _ := deployPool(t, sender, change)
	addPoolTx(t, strict, tx, ErrTraceViolation)
	t.Logf("%s frame, limit %d: admitted by the EIP's rules, invalid for one beneficiary; refused if no call may halt", name, tx.Frames()[1].GasLimits.Execution)
}

// The same in the VERIFY frame, which pays for access to the contract that the sender delegates to. No deploy frame.
func TestVerifyBeneficiaryObservable(t *testing.T) {
	sender, delegate := common.HexToAddress("0xacc9"), common.HexToAddress("0xde1e6a7e")
	p := program.New().StaticCall(uint256.NewInt(1_000_000), 8, 0, 0, 0, 0).Op(vm.ISZERO)
	change := func(s *state.StateDB) {
		s.SetCode(sender, types.AddressToEIP7702Delegation(delegate), tracing.CodeChangeUnspecified)
		s.SetCode(delegate, approveCode(continueIf(p), selfPay), tracing.CodeChangeUnspecified)
	}
	_, chain, _ := deployPool(t, sender, change)
	for limit := uint64(46_000); limit < 90_000; limit += 250 {
		v := verifyFrame(selfPay)
		v.GasLimits.Execution = limit
		tx := signed(t, devChainID, sender, 0, expiryFrame(5000), v)
		_, cold := execute(t, chain, tx, blockEnv{})
		_, warm := execute(t, chain, tx, blockEnv{author: delegate})
		if cold == nil && warm != nil {
			observable(t, "VERIFY", sender, tx, change)
			return
		}
	}
	t.Fatal("no limit found")
}

// geth simulates with the beneficiary of the head. If that is the factory, the pool sees a cheaper deploy frame.
func TestDeployHeadBeneficiary(t *testing.T) {
	sender, frames := standard(t)
	for _, author := range []common.Address{{}, factoryAddr} {
		pool, chain, _ := deployPool(t, sender, nil)
		old := chain.CurrentBlock()
		next := chain.extend(old, old.Time+1, nil)
		next.Coinbase = author
		pool.Reset(old, next)
		var smallest uint64 // of the limits that the pool admits
		for limit := account.deploy - 15_000; limit <= account.deploy && smallest == 0; limit += 100 {
			fs := slices.Clone(frames)
			fs[1].GasLimits.Execution = limit
			tx := signed(t, devChainID, sender, 0, fs...)
			if pool.Add([]*types.Transaction{tx}, true)[0] == nil {
				smallest = limit
				_, err := execute(t, chain, tx, blockEnv{})
				if (err == nil) != (account.neutral || author != factoryAddr) {
					t.Errorf("head beneficiary %v, limit %d: %v in a block of another beneficiary", author, limit, err)
				}
				t.Logf("head beneficiary %v: smallest limit admitted %d; in a block of another beneficiary: %v", author, limit, err)
			}
		}
	}
}

// observation snippets leave one word on the stack.
var observations = []struct {
	banned bool
	emit   func(*program.Program, *rand.Rand)
}{
	{false, func(p *program.Program, r *rand.Rand) { p.Push(r.Intn(4)).Op(vm.SLOAD) }},
	{false, func(p *program.Program, r *rand.Rand) { p.Sstore(r.Intn(3), r.Intn(9)).Op(vm.MSIZE) }},
	{false, func(p *program.Program, r *rand.Rand) { p.Tstore(1, r.Intn(9)).Push(1).Op(vm.TLOAD) }},
	{false, func(p *program.Program, r *rand.Rand) { p.StaticCall(nil, 2+2*r.Intn(2), 0, r.Intn(64), 32, 32) }},
	{false, func(p *program.Program, r *rand.Rand) {
		p.StaticCall(uint256.NewInt(uint64(r.Intn(200))), 2, 0, 32, 32, 32)
	}},
	{false, func(p *program.Program, r *rand.Rand) { p.StaticCall(nil, 8, 0, 0, 32, 32) }},
	{false, func(p *program.Program, r *rand.Rand) {
		p.Op([]vm.OpCode{vm.CALLER, vm.ORIGIN, vm.CODESIZE, vm.CHAINID, vm.CALLVALUE, vm.ADDRESS}[r.Intn(6)])
	}},
	{false, func(p *program.Program, r *rand.Rand) { p.Push(r.Intn(8)).Push(r.Intn(2)).Op(vm.FRAMEPARAM) }},
	{true, func(p *program.Program, r *rand.Rand) {
		p.Op([]vm.OpCode{vm.TIMESTAMP, vm.NUMBER, vm.COINBASE, vm.PREVRANDAO, vm.BASEFEE, vm.SELFBALANCE, vm.GASLIMIT, vm.GAS}[r.Intn(8)])
	}},
	{true, func(p *program.Program, r *rand.Rand) {
		p.Push(shared).Op([]vm.OpCode{vm.BALANCE, vm.EXTCODESIZE, vm.EXTCODEHASH}[r.Intn(3)])
	}},
	{true, func(p *program.Program, r *rand.Rand) { p.Push(frameParamGasUsed).Push(0).Op(vm.FRAMEPARAM) }},
}

// Random initcode folds everything it observes into one word and stores it. If the pool admits the transaction, the
// word must be the same in every block.
// The generator does not reach the narrow case of TestDeployBeneficiaryObservable.
func TestDeployRandomInitcode(t *testing.T) {
	digestSlot := common.HexToHash("0xd16e")
	var admitted, refused, leaky int
	for seed := range int64(4000) {
		r := rand.New(rand.NewSource(seed))
		p := program.New()
		for range 1 + r.Intn(5) {
			n := len(observations)
			if r.Intn(3) != 0 {
				n = 8 // mostly allowed ones
			}
			observations[r.Intn(n)].emit(p, r)
			// fold: mem[0] = keccak(mem[0:32] || word)
			p.Push(32).Op(vm.MSTORE).Push(64).Push(0).Op(vm.KECCAK256).Push(0).Op(vm.MSTORE)
		}
		p.Push(0).Op(vm.MLOAD).Push(digestSlot[:]).Op(vm.SSTORE)
		code := p.Push(wallet[:]).Op(vm.SETSELFDELEGATE).Bytes()
		sender, tx := contractTx(t, code, 40_000+uint64(r.Intn(20_000)))
		pool, chain, _ := deployPool(t, sender, nil)
		err := pool.Add([]*types.Transaction{tx}, true)[0]
		var first common.Hash
		differs := false
		for i, env := range blockEnvs {
			var got common.Hash
			if res, err := execute(t, chain, tx, env); err == nil {
				got = res.state.GetState(sender, digestSlot)
			}
			if i == 0 {
				first = got
			} else if got != first {
				differs = true
			}
		}
		pool.Close()
		switch {
		case err != nil:
			refused++
			if differs {
				leaky++
			}
		case differs || first == (common.Hash{}):
			t.Errorf("seed %d: admitted, but the result depends on the block; initcode %x", seed, code)
		default:
			admitted++
		}
	}
	t.Logf("%d admitted, %d refused (%d of them do depend on the block)", admitted, refused, leaky)
	if admitted < 500 || leaky < 100 {
		t.Error("the generator is too weak")
	}
}

// A real chain: the account pays for its own creation, is imported by a second node, reorged out and mined again.
func TestDeployLifecycle(t *testing.T) {
	config := *params.AllDevChainProtocolChanges
	config.AmsterdamTime = new(uint64)
	sk := leanKey(t)
	pk := sk.PublicKey()
	code := account.initcode(params.LeanSphincsVerifierAddress, pk[:])
	sender, cafe := factoryAddress(common.Hash{}, code), common.HexToAddress("0xcafe")
	alloc := core.SystemContractAllocs()
	maps.Copy(alloc, account.alloc())
	alloc[sender] = types.Account{Balance: big.NewInt(1e18)}
	alloc[poolAddress(t, anyDeployer)] = types.Account{Balance: big.NewInt(1e18)}
	genesis := &core.Genesis{Config: &config, GasLimit: 30_000_000, Alloc: alloc, Difficulty: new(big.Int), BaseFee: big.NewInt(1e9)}
	engine := beacon.New(ethash.NewFaker())
	open := func() (*core.BlockChain, *FramePool, *txpool.TxPool) {
		chain, err := core.NewBlockChain(rawdb.NewMemoryDatabase(), genesis, engine, &core.BlockChainConfig{ArchiveMode: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(chain.Stop)
		frames := New(Config{GlobalSlots: 10, PriceBump: 10}, chain, nil)
		pool, err := txpool.New(1, chain, []txpool.SubPool{frames})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Close() })
		return chain, frames, pool
	}
	// blocks extends genesis; every node computes the same blocks.
	blocks := func(seconds int64, txs ...*types.Transaction) []*types.Block {
		_, bs, _ := core.GenerateChainWithGenesis(genesis, engine, len(txs), func(i int, b *core.BlockGen) {
			b.SetParentBeaconRoot(common.Hash{})
			b.OffsetTime(seconds)
			if txs[i] != nil {
				b.AddTx(txs[i])
			}
		})
		return bs
	}
	insert := func(chain *core.BlockChain, pool *txpool.TxPool, bs []*types.Block) {
		t.Helper()
		if n, err := chain.InsertChain(bs); err != nil {
			t.Fatalf("block %d: %v", n, err)
		}
		if err := pool.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	add := func(pool *txpool.TxPool, tx *types.Transaction, want error) {
		t.Helper()
		if err := pool.Add([]*types.Transaction{tx}, true)[0]; !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	body := bodyFrame(cafe, 12345)
	first := leanSigned(t, sk, config.ChainID, sender, 0, deployFrame(code, account.deploy, 231_030), verifyKey(params.LeanSphincsVerifierAddress, pk[:]), body)
	second := leanSigned(t, sk, config.ChainID, sender, 2, verifyKey(params.LeanSphincsVerifierAddress, pk[:]), body)

	chain, frames, pool := open()
	add(pool, second, core.ErrNonceTooHigh)
	add(pool, first, nil)
	pending, _ := pool.Pending(txpool.PendingFilter{BaseFee: uint256.NewInt(1e9)})
	if txs := pending[sender]; len(txs) != 1 || txs[0].Hash != first.Hash() {
		t.Fatal("not offered to the block builder")
	}
	insert(chain, pool, blocks(0, first))
	assertLive(t, frames, first, false)
	st, _ := chain.State()
	if !bytes.Equal(st.GetCode(sender), keyedCode) || st.GetNonce(sender) != 2 || st.GetBalance(cafe).Uint64() != 12345 {
		t.Fatalf("code %x, nonce %d", st.GetCode(sender), st.GetNonce(sender))
	}
	receipt := chain.GetReceiptsByHash(chain.CurrentBlock().Hash())[0]
	for i, f := range receipt.FrameReceipts {
		if f.Status != 1 {
			t.Fatalf("frame %d failed", i)
		}
	}
	add(pool, first, core.ErrNonceTooLow) // replay
	add(pool, second, nil)                // the account now sends like any other

	// A longer chain without the transaction takes the creation back.
	insert(chain, pool, blocks(5, nil, nil))
	st, _ = chain.State()
	if len(st.GetCode(sender)) != 0 {
		t.Fatal("no reorg")
	}
	assertLive(t, frames, first, true)
	assertLive(t, frames, second, false)
	t.Log("mined, imported and executed; reorged out and pending again")

	// Someone else sends the same salt and initcode first.
	front := types.MustSignNewTx(poolKey(t, anyDeployer), types.LatestSigner(&config), &types.DynamicFeeTx{ChainID: config.ChainID, To: &factoryAddr, Gas: 1_000_000, GasFeeCap: big.NewInt(3e9), GasTipCap: big.NewInt(1e9), Data: append(make([]byte, 32), code...)})
	chain2, frames2, pool2 := open()
	add(pool2, first, nil)
	insert(chain2, pool2, blocks(0, front))
	if !account.copied {
		assertLive(t, frames2, first, true)
		insert(chain2, pool2, blocks(0, front, first)[1:])
		if st, _ = chain2.State(); !bytes.Equal(st.GetCode(sender), keyedCode) || st.GetBalance(cafe).Uint64() != 12345 {
			t.Fatal("not mined after the attempt")
		}
		t.Log("front-run: the attempt creates nothing; the transaction stays pending and is mined")
		return
	}
	assertLive(t, frames2, first, false)
	add(pool2, first, core.ErrNonceTooLow)
	resent := leanSigned(t, sk, config.ChainID, sender, 1, verifyKey(params.LeanSphincsVerifierAddress, pk[:]), body)
	add(pool2, resent, nil)
	insert(chain2, pool2, blocks(0, front, resent)[1:])
	st, _ = chain2.State()
	if st.GetBalance(cafe).Uint64() != 12345 {
		t.Fatal("resent transaction not executed")
	}
	t.Log("front-run: evicted, then sent again without the deploy frame and mined")
}
