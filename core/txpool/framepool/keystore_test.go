package framepool

// Tests of the calls to the Keystore that EIPs#13025, head e4859302, admits in the validation prefix.

import (
	"bytes"
	"math/big"
	"math/rand"
	"slices"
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
	keystore    = vm.KeystoreAddress
	secpAuth    = common.HexToAddress("0xA117")
	leanAuth    = common.HexToAddress("0xA118")
	multiAuth   = common.HexToAddress("0xA119")
	oddAuth     = common.HexToAddress("0xA11A") // code under test
	claimReader = common.HexToAddress("0xC1A1")
	pureHelper  = common.HexToAddress("0x4e19") // returns 32 bytes, reads nothing
	oddID       = common.HexToHash("0x1d")
)

func contracts() types.GenesisAlloc {
	a := types.GenesisAlloc{pureHelper: {Code: common.FromHex("60205ff3")}}
	for addr, code := range map[common.Address]string{keystore: hexKeystore, secpAuth: hexSecpAuthenticator, leanAuth: hexLeanSphincsAuthenticator, multiAuth: hexMultisigAuthenticator, claimReader: hexClaimReader} {
		a[addr] = types.Account{Code: common.FromHex(code), Balance: new(big.Int), Nonce: 1}
	}
	a[pureHelper] = types.Account{Code: a[pureHelper].Code, Balance: new(big.Int), Nonce: 1}
	return a
}

func init() {
	KeystoreCode = common.FromHex(hexKeystore)
	account.initcode, account.alloc = birthInitcode, contracts
	account.auth = func(verifier common.Address, key []byte) []byte { _, auth := idAndAuth(verifier, key); return auth }
	account.copied, account.neutral, account.deploy, account.verify = false, true, 57_000, 18_000
	for _, a := range []common.Address{keystore, secpAuth, leanAuth, oddAuth, claimReader, pureHelper} {
		blockEnvs = append(blockEnvs, blockEnv{name: "author is " + a.Hex(), author: a})
	}
}

func idAndAuth(verifier common.Address, key []byte) (common.Hash, []byte) {
	if verifier == params.LeanSphincsVerifierAddress {
		return crypto.Keccak256Hash(key), slices.Concat(leanAuth[:], key)
	}
	owner := key[12:]
	return crypto.Keccak256Hash(owner), slices.Concat(secpAuth[:], owner)
}

func addSignerInput(id common.Hash, config byte, authenticator common.Address) []byte {
	c := common.Hash{config}
	return slices.Concat(selAddSigner, id[:], c[:], common.LeftPadBytes(authenticator[:], 32))
}

// askInput is authenticateTransaction(account, auth); the account word is filled in by the initcode.
func askInput(auth []byte) []byte {
	pad := make([]byte, (32-len(auth)%32)%32)
	return slices.Concat(selAuthTx, make([]byte, 32), common.BigToHash(big.NewInt(64)).Bytes(), common.BigToHash(big.NewInt(int64(len(auth)))).Bytes(), auth, pad)
}

func add(p *program.Program, id common.Hash, authenticator common.Address) *program.Program {
	in := addSignerInput(id, 0, authenticator)
	return wideContinueIf(p.Mstore(in, 0).Call(nil, keystore, 0, 0, len(in), 0, 0))
}

// ask leaves the success flag on the stack and the answer at offset 0.
func ask(p *program.Program, auth []byte) *program.Program {
	in := askInput(auth)
	p.Mstore(in, 0).Op(vm.ADDRESS).Push(4).Op(vm.MSTORE)
	return p.StaticCall(nil, keystore, 0, len(in), 0, 64)
}

// birthInitcode is the initcode that #13025 describes.
func birthInitcode(verifier common.Address, key []byte) []byte {
	id, auth := idAndAuth(verifier, key)
	return birth(id, auth)
}

func birth(id common.Hash, auth []byte) []byte {
	p := add(program.New(), id, common.Address(auth[:20]))
	ask(p, auth).Op(vm.RETURNDATASIZE).Push(64).Op(vm.EQ, vm.AND)
	p.Push(0).Op(vm.MLOAD).Push(id[:]).Op(vm.EQ, vm.AND).Push(32).Op(vm.MLOAD, vm.ISZERO, vm.AND)
	return wideContinueIf(p).Push(params.DefaultAccountAddress[:]).Op(vm.SETSELFDELEGATE).Bytes()
}

// wideContinueIf is continueIf for longer programs.
func wideContinueIf(p *program.Program) *program.Program {
	to := p.Size() + 7
	return p.Append([]byte{byte(vm.PUSH2), byte(to >> 8), byte(to)}).Op(vm.JUMPI, vm.PUSH0, vm.PUSH0, vm.REVERT, vm.JUMPDEST)
}

// keystoreTx deploys an account that then delegates to the wallet, so that only the initcode is under test.
func keystoreTx(t testing.TB, p *program.Program, limit uint64) (common.Address, *types.Transaction) {
	return contractTx(t, p.Push(wallet[:]).Op(vm.SETSELFDELEGATE).Bytes(), limit)
}

func withCode(addr common.Address, code []byte) func(*state.StateDB) {
	return func(s *state.StateDB) { s.SetCode(addr, code, tracing.CodeChangeUnspecified) }
}

func TestKeystoreInitcodeCalls(t *testing.T) {
	call := func(op vm.OpCode, value uint64, in []byte, account bool) *program.Program {
		p := program.New().Mstore(in, 0)
		if account {
			p.Op(vm.ADDRESS).Push(4).Op(vm.MSTORE)
		}
		if op == vm.CALL {
			return p.Call(nil, keystore, value, 0, len(in), 0, 64).Op(vm.POP)
		}
		return p.StaticCall(nil, keystore, 0, len(in), 0, 64).Op(vm.POP)
	}
	id2 := common.HexToHash("0x22")
	odd := slices.Concat(oddAuth[:], []byte{1})
	sel := func(s string) []byte { return crypto.Keccak256([]byte(s))[:4] }
	halts := program.New().StaticCall(uint256.NewInt(1), 2, 0, 0, 0, 0).Op(vm.POP)
	for _, tc := range []struct {
		name  string
		p     *program.Program
		want  error
		valid bool
	}{
		{"addSigner", add(program.New(), oddID, oddAuth), nil, true},
		{"addSigner twice", add(add(program.New(), oddID, oddAuth), id2, oddAuth), nil, true},
		{"addSigner of id 0 reverts, handled", call(vm.CALL, 0, addSignerInput(common.Hash{}, 0, oddAuth), false), nil, true},
		{"addSigner of the same id reverts, handled", add(program.New(), oddID, oddAuth).Append(call(vm.CALL, 0, addSignerInput(oddID, 0, oddAuth), false).Bytes()), nil, true},
		{"ask before add", ask(program.New(), odd).Op(vm.POP), nil, true},
		{"ask twice, then add", add(ask(ask(program.New(), odd).Op(vm.POP), odd).Op(vm.POP), oddID, oddAuth), nil, true},
		{"input of exactly 36 bytes", call(vm.STATICCALL, 0, askInput(odd)[:36], true), nil, true},
		{"input of 35 bytes", call(vm.STATICCALL, 0, askInput(odd)[:35], true), ErrTraceViolation, true},
		{"ask about another account", call(vm.STATICCALL, 0, askInput(odd), false), ErrTraceViolation, true},
		{"ask through CALL", call(vm.CALL, 0, askInput(odd), true), ErrTraceViolation, true},
		{"add through STATICCALL", call(vm.STATICCALL, 0, addSignerInput(oddID, 0, oddAuth), false), ErrTraceViolation, true},
		{"add with value", call(vm.CALL, 1, addSignerInput(oddID, 0, oddAuth), false), ErrTraceViolation, true},
		{"removeSigner", call(vm.CALL, 0, slices.Concat(sel("removeSigner(bytes32)"), oddID[:]), false), ErrTraceViolation, true},
		{"signerCount", call(vm.STATICCALL, 0, slices.Concat(sel("signerCount(address)"), make([]byte, 32)), true), ErrTraceViolation, true},
		{"authenticate", call(vm.STATICCALL, 0, slices.Concat(sel("authenticate(address,bytes32,bytes)"), make([]byte, 128)), true), ErrTraceViolation, true},
		{"no input", program.New().Call(nil, keystore, 0, 0, 0, 0, 0).Op(vm.POP), ErrTraceViolation, true},
		{"handled halt, no Keystore", program.New().Append(halts.Bytes()), nil, true},
		{"handled halt, then Keystore", add(program.New().Append(halts.Bytes()), oddID, oddAuth), ErrTraceViolation, true},
		{"Keystore, then handled halt", add(program.New(), oddID, oddAuth).Append(halts.Bytes()), ErrTraceViolation, true},
		{"DELEGATECALL", program.New().DelegateCall(nil, keystore, 0, 0, 0, 0).Op(vm.POP), ErrTraceViolation, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender, tx := keystoreTx(t, tc.p, 80_000)
			pool, chain, _ := deployPool(t, sender, withCode(oddAuth, common.FromHex("601d5f5260205ff3")))
			if tc.want == nil {
				admit(t, pool, chain, tx)
			} else {
				refuse(t, pool, chain, tx, tc.want, tc.valid)
			}
		})
	}
	t.Run("non-canonical Keystore", func(t *testing.T) {
		sender, frames := standard(t)
		pool, chain, _ := deployPool(t, sender, withCode(keystore, append(common.FromHex(hexKeystore), 0)))
		refuse(t, pool, chain, signed(t, devChainID, sender, 0, frames...), ErrTraceViolation, true)
	})
	t.Run("Keystore code changes while pending", func(t *testing.T) {
		sender, frames := standard(t)
		pool, chain, _ := deployPool(t, sender, nil)
		tx := signed(t, devChainID, sender, 0, frames...)
		admit(t, pool, chain, tx)
		old := chain.CurrentBlock()
		pool.Reset(old, chain.extend(old, old.Time+1, withCode(keystore, append(common.FromHex(hexKeystore), 0))))
		assertLive(t, pool, tx, false)
	})
}

// answering makes an authenticator that runs p and then answers id.
func answering(p *program.Program) []byte {
	return p.Push(oddID[:]).Push(0).Op(vm.MSTORE).Push(32).Push(0).Op(vm.RETURN).Bytes()
}

// The same authenticators run in the call that initcode makes and in the one that the default code makes.
func TestKeystoreAuthenticatorRules(t *testing.T) {
	gas := uint256.NewInt(5_000)
	delegated, delegated7851 := common.HexToAddress("0xde1e"), common.HexToAddress("0xde1f")
	for _, tc := range []struct {
		name string
		p    *program.Program
		ok   bool

		altered bool // Keystore, for the default code
	}{
		{"nothing", program.New(), true, false},
		{"altered Keystore", program.New(), false, true},
		{"STATICCALL to a contract", program.New().StaticCall(gas, pureHelper, 0, 0, 0, 0).Op(vm.POP), true, false},
		{"GAS before STATICCALL", program.New().StaticCall(nil, pureHelper, 0, 0, 0, 0).Op(vm.POP), true, false},
		{"identity", program.New().StaticCall(gas, 4, 0, 0, 0, 0).Op(vm.POP), true, false},
		{"called contract reverts, handled", program.New().StaticCall(gas, claimReader, 0, 0, 0, 0).Op(vm.POP), true, false},
		{"called contract halts, handled", program.New().StaticCall(uint256.NewInt(3), pureHelper, 0, 0, 0, 0).Op(vm.POP), false, false},
		{"precompile halts, handled", program.New().StaticCall(uint256.NewInt(1), 2, 0, 0, 0, 0).Op(vm.POP), false, false},
		{"own storage", program.New().Push(0).Op(vm.SLOAD, vm.POP), false, false},
		{"GAS", program.New().Op(vm.GAS, vm.POP), false, false},
		{"TIMESTAMP", program.New().Op(vm.TIMESTAMP, vm.POP), false, false},
		{"COINBASE", program.New().Op(vm.COINBASE, vm.POP), false, false},
		{"SELFBALANCE", program.New().Op(vm.SELFBALANCE, vm.POP), false, false},
		{"EXTCODESIZE", program.New().Push(pureHelper).Op(vm.EXTCODESIZE, vm.POP), false, false},
		{"CALL", program.New().Call(gas, pureHelper, 0, 0, 0, 0, 0).Op(vm.POP), false, false},
		{"DELEGATECALL", program.New().DelegateCall(gas, pureHelper, 0, 0, 0, 0).Op(vm.POP), false, false},
		{"back into KEYSTORE", program.New().StaticCall(gas, keystore, 0, 0, 0, 0).Op(vm.POP), false, false},
		{"account without code", program.New().StaticCall(gas, common.HexToAddress("0xdead01"), 0, 0, 0, 0).Op(vm.POP), false, false},
		{"delegated account", program.New().StaticCall(gas, delegated, 0, 0, 0, 0).Op(vm.POP), false, false},
		{"account with an EIP-7851 delegation", program.New().StaticCall(gas, delegated7851, 0, 0, 0, 0).Op(vm.POP), false, false},
		{"ecRecover, which reads state", program.New().StaticCall(gas, 1, 0, 0, 0, 0).Op(vm.POP), false, false},
	} {
		setup := func(s *state.StateDB) {
			s.SetCode(oddAuth, answering(program.New().Append(tc.p.Bytes())), tracing.CodeChangeUnspecified)
			s.SetCode(delegated7851, types.AddressToEIP7851Delegation(pureHelper), tracing.CodeChangeUnspecified)
			s.SetCode(delegated, types.AddressToEIP7702Delegation(pureHelper), tracing.CodeChangeUnspecified)
		}
		check := func(t *testing.T, pool *FramePool, chain *testBlockChain, tx *types.Transaction) {
			if tc.ok {
				admit(t, pool, chain, tx)
			} else {
				refuse(t, pool, chain, tx, ErrTraceViolation, true)
			}
		}
		t.Run(tc.name+"/initcode", func(t *testing.T) {
			if tc.altered {
				t.Skip("in TestKeystoreInitcodeCalls")
			}
			p := ask(add(program.New(), oddID, oddAuth), oddAuth[:]).Push(0).Op(vm.MLOAD).Push(oddID[:]).Op(vm.EQ, vm.AND)
			sender, tx := keystoreTx(t, wideContinueIf(p), 80_000)
			pool, chain, _ := deployPool(t, sender, setup)
			check(t, pool, chain, tx)
		})
		t.Run(tc.name+"/default code", func(t *testing.T) {
			sender := common.HexToAddress("0xacc7")
			pool, chain, _ := deployPool(t, sender, func(s *state.StateDB) {
				setup(s)
				if tc.altered {
					s.SetCode(keystore, append(common.FromHex(hexKeystore), 0), tracing.CodeChangeUnspecified)
				}
				s.SetCode(sender, keyedCode, tracing.CodeChangeUnspecified)
				s.SetState(keystore, crypto.Keccak256Hash(common.LeftPadBytes(sender[:], 32), crypto.Keccak256(oddID[:], common.BigToHash(big.NewInt(2)).Bytes())), common.BytesToHash(oddAuth[:]))
			})
			v := verifyFrame(selfPay)
			v.Data = oddAuth[:]
			check(t, pool, chain, signed(t, devChainID, sender, 0, v))
		})
	}
	t.Run("contract account asks the Keystore itself", func(t *testing.T) {
		sender := common.HexToAddress("0xacc8")
		pool, chain, _ := deployPool(t, sender, withCode(sender, approveCode(ask(program.New(), oddAuth[:]).Op(vm.POP), selfPay)))
		refuse(t, pool, chain, signed(t, devChainID, sender, 0, verifyFrame(selfPay)), ErrTraceViolation, true)
	})
}

// Only a transaction that the key signed creates the account.
func TestKeystoreFrontRun(t *testing.T) {
	sender, frames := standard(t)
	deploy := func(chain *testBlockChain, tx *types.Transaction, frame int) (bool, error) {
		statedb, _ := chain.StateAt(chain.CurrentBlock().Root, common.Big1, 100)
		msg, err := core.TransactionToMessage(tx, types.LatestSigner(chain.config), chain.CurrentBlock().BaseFee)
		if err != nil {
			t.Fatal(err)
		}
		author := common.Address{}
		_, err = core.ApplyMessage(vm.NewEVM(core.NewEVMBlockContext(chain.CurrentBlock(), nil, &author), statedb, chain.config, vm.Config{}), msg, nil)
		return len(statedb.GetCode(sender)) != 0, err
	}
	own := signed(t, devChainID, sender, 0, frames...)
	_, chain, _ := deployPool(t, sender, nil)
	if made, err := deploy(chain, own, 1); !made || err != nil {
		t.Fatal("the owner cannot create the account", err)
	}
	data := frames[1].Data
	plain := types.MustSignNewTx(poolKey(t, anyDeployer), types.LatestSigner(chain.config), &types.DynamicFeeTx{ChainID: devChainID, To: &factoryAddr, Gas: 2_000_000, GasFeeCap: big.NewInt(100), Data: data})
	if made, err := deploy(chain, plain, 0); made || err != nil {
		t.Errorf("ordinary transaction: created %v, %v", made, err)
	}
	// A stranger's frame transaction, with its own valid proof, and with the owner's proof copied from the pool.
	stranger := poolAddress(t, anyDeployer)
	creation := types.Frame{Mode: types.ModeSender, Target: &factoryAddr, Value: new(uint256.Int), GasLimits: types.Limits{Execution: 200_000, State: 1_000_000}, Data: data}
	if made, err := deploy(chain, signed(t, devChainID, stranger, 0, secp256k1ProofFrame(stranger), verifyFrame(selfPay), creation), 2); made || err != nil {
		t.Errorf("stranger: created %v, %v", made, err)
	}
	tx := signed(t, devChainID, stranger, 0, secp256k1ProofFrame(stranger), secp256k1ProofFrame(poolAddress(t, 1)), verifyFrame(selfPay), creation)
	if made, err := deploy(chain, tx, 3); !made || err != nil {
		t.Errorf("control, with the owner's signature: created %v, %v", made, err)
	}
	stolen := slices.Clone(tx.Frames())
	stolen[1] = own.Frames()[0]
	inner := &types.FrameTx{ChainID: uint256.MustFromBig(devChainID), Sender: stranger, Frames: stolen, Fees: types.Fees{MaxFee: tx.FrameMaxFee(), MaxPriorityFeePerGas: uint256.MustFromBig(tx.GasTipCap())}}
	signProofFrame(t, &inner.Frames[0], types.NewBogotaSigner(devChainID).Hash(types.NewTx(inner)), poolKey(t, anyDeployer))
	if made, err := deploy(chain, types.NewTx(inner), 3); made || err == nil {
		t.Errorf("copied proof: created %v, %v", made, err)
	}
}

// An account whose first row is a group of keys, with the example of EIP-8571.
func TestKeystoreMultisig(t *testing.T) {
	word := func(n int) []byte { return common.BigToHash(big.NewInt(int64(n))).Bytes() }
	type member struct{ id, owner []byte }
	var ms []member
	for id := 1; id <= 2; id++ {
		o := poolAddress(t, id).Bytes()
		ms = append(ms, member{crypto.Keccak256(o), o})
	}
	slices.SortFunc(ms, func(a, b member) int { return bytes.Compare(a.id, b.id) })
	members := slices.Concat(word(2), common.LeftPadBytes(secpAuth[:], 32), ms[0].id, common.LeftPadBytes(secpAuth[:], 32), ms[1].id)
	datas := slices.Concat(word(2), word(64), word(128), word(20), common.RightPadBytes(ms[0].owner, 32), word(20), common.RightPadBytes(ms[1].owner, 32))
	auth := slices.Concat(multiAuth[:], word(2), word(96), word(96+len(members)), members, datas)
	id := crypto.Keccak256Hash(word(2), word(64), members)
	code := birth(id, auth)
	sender := factoryAddress(common.Hash{}, code)
	v := verifyFrame(selfPay)
	v.Data = auth
	build := func(deploy, verify uint64, ids ...int) *types.Transaction {
		var fs []types.Frame
		for _, i := range ids {
			fs = append(fs, secp256k1ProofFrame(poolAddress(t, i)))
		}
		v.GasLimits.Execution = verify
		return signed(t, devChainID, sender, 0, append(fs, deployFrame(code, deploy, 300_000), v)...)
	}
	pool, chain, _ := deployPool(t, sender, nil)
	res, err := execute(t, chain, build(150_000, 100_000, 1, 2), blockEnv{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("2 of 2 secp256k1: deploy uses %d, VERIFY %d, proofs %d", res.receipts[2].GasUsed, res.receipts[3].GasUsed, 2*secp256k1ProofGas)
	admit(t, pool, chain, build(72_000, 100_000-72_000-2*secp256k1ProofGas, 1, 2))
	p2, c2, _ := deployPool(t, sender, nil)
	refuse(t, p2, c2, build(72_000, 100_000-72_000-2*secp256k1ProofGas, 1), core.ErrFrameTxInvalidExecution, false)
}

var authObservations = []struct {
	banned bool
	emit   func(*program.Program, *rand.Rand)
}{
	{false, func(p *program.Program, r *rand.Rand) { p.StaticCall(nil, pureHelper, 0, 32, 32, 32) }},
	{false, func(p *program.Program, r *rand.Rand) {
		p.StaticCall(uint256.NewInt(uint64(r.Intn(40))), pureHelper, 0, 32, 32, 32)
	}},
	{false, func(p *program.Program, r *rand.Rand) { p.StaticCall(nil, 2, 0, r.Intn(64), 32, 32) }},
	{false, func(p *program.Program, r *rand.Rand) {
		p.StaticCall(uint256.NewInt(uint64(r.Intn(120))), 2, 0, 32, 32, 32)
	}},
	{false, func(p *program.Program, r *rand.Rand) {
		p.StaticCall(uint256.NewInt(2000), claimReader, 0, r.Intn(64), 32, 32)
	}},
	{false, func(p *program.Program, r *rand.Rand) {
		p.StaticCall(uint256.NewInt(uint64(2000+r.Intn(2500))), callsHelper, 0, 32, 32, 32)
	}},
	{false, func(p *program.Program, r *rand.Rand) {
		p.Op([]vm.OpCode{vm.CALLER, vm.ORIGIN, vm.CODESIZE, vm.CHAINID, vm.CALLDATASIZE}[r.Intn(5)])
	}},
	{true, func(p *program.Program, r *rand.Rand) {
		p.Op([]vm.OpCode{vm.TIMESTAMP, vm.NUMBER, vm.COINBASE, vm.PREVRANDAO, vm.BASEFEE, vm.GASLIMIT, vm.GAS}[r.Intn(7)])
	}},
	{true, func(p *program.Program, r *rand.Rand) {
		p.Push(shared).Op([]vm.OpCode{vm.BALANCE, vm.EXTCODESIZE}[r.Intn(2)])
	}},
}

// callsHelper calls pureHelper, which costs 3,000 or 100 depending on who proposes the block and on what ran before.
var callsHelper = common.HexToAddress("0x4e1a")

// Random authenticators answer with a bit of all that they observe, and the initcode stores the answer. If the pool
// admits the transaction, the answer must be the same in every block.
func TestKeystoreRandomAuthenticators(t *testing.T) {
	digestSlot := common.HexToHash("0xd16e")
	var admitted, refused, leaky int
	for seed := range int64(4000) {
		r := rand.New(rand.NewSource(seed))
		a := program.New()
		for range 1 + r.Intn(4) {
			n := len(authObservations)
			if r.Intn(3) != 0 {
				n = 7
			}
			authObservations[r.Intn(n)].emit(a, r)
			a.Push(64).Op(vm.MSTORE).Push(96).Push(0).Op(vm.KECCAK256).Push(0).Op(vm.MSTORE)
		}
		// The answer is oddID or zero, by the last bit of the digest.
		a.Push(0).Op(vm.MLOAD).Push(1).Op(vm.AND).Push(oddID[:]).Op(vm.MUL).Push(0).Op(vm.MSTORE).Push(32).Push(0).Op(vm.RETURN)
		p := ask(add(program.New(), oddID, oddAuth), oddAuth[:]).Push(0).Op(vm.MLOAD, vm.ADD).Push(5).Op(vm.ADD).Push(digestSlot[:]).Op(vm.SSTORE)
		sender, tx := keystoreTx(t, p, 80_000)
		pool, chain, _ := deployPool(t, sender, func(s *state.StateDB) {
			s.SetCode(oddAuth, a.Bytes(), tracing.CodeChangeUnspecified)
			s.SetCode(callsHelper, program.New().StaticCall(nil, pureHelper, 0, 0, 0, 0).Push(0).Op(vm.MSTORE).Push(32).Push(0).Op(vm.RETURN).Bytes(), tracing.CodeChangeUnspecified)
		})
		err := pool.Add([]*types.Transaction{tx}, true)[0]
		pool.Close()
		var first common.Hash
		differs := false
		for i, env := range blockEnvs {
			var got common.Hash
			if res, err := execute(t, chain, tx, env); err == nil {
				got = res.state.GetState(sender, digestSlot)
			}
			if i == 0 {
				first = got
			}
			differs = differs || got != first
		}
		switch {
		case err != nil:
			refused++
			if differs {
				leaky++
			}
		case differs || first == (common.Hash{}):
			t.Errorf("seed %d: admitted, but the result depends on the block; authenticator %x", seed, a.Bytes())
		default:
			admitted++
		}
	}
	t.Logf("%d admitted, %d refused (%d of them do depend on the block)", admitted, refused, leaky)
	if admitted < 500 || leaky < 100 {
		t.Error("the generator is too weak")
	}
}
