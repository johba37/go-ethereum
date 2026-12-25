package core

import (
	"bytes"
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/beacon"
	"github.com/ethereum/go-ethereum/consensus/ethash"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

var (
	authr    = common.HexToAddress("0xA117")
	bound    = common.HexToAddress("0x70B1") // ecRecover-only token, chain ID in its domain
	unbound  = common.HexToAddress("0x70B2") // ecRecover-only token, no chain ID in its domain
	relay    = common.HexToAddress("0x4e1a")
	newKey   = crypto.ToECDSAUnsafe(crypto.Keccak256([]byte("new key")))
	badKey   = crypto.ToECDSAUnsafe(crypto.Keccak256([]byte("stranger")))
	relayKey = crypto.ToECDSAUnsafe(crypto.Keccak256([]byte("relayer")))
	relayer  = crypto.PubkeyToAddress(relayKey.PublicKey)
	acct     = senderAddr                    // senderKey is its old ECDSA key
	born     = common.HexToAddress("0xB0B0") // default account with newKey in the Keystore, never had an ECDSA key
	selfish  = common.HexToAddress("0xC0DE") // contract: VOUCH(calldata word 0, 1)
	static   = common.HexToAddress("0x57A7") // contract: forwards its calldata to acct in a STATICCALL, returns success
	one      = word32(1)
)

func word32(n int64) []byte                     { return common.BigToHash(big.NewInt(n)).Bytes() }
func sel(s string) []byte                       { return crypto.Keccak256([]byte(s))[:4] }
func cat(b ...[]byte) []byte                    { return bytes.Join(b, nil) }
func addrOf(k *ecdsa.PrivateKey) common.Address { return crypto.PubkeyToAddress(k.PublicKey) }
func aw(a common.Address) []byte                { return common.LeftPadBytes(a[:], 32) }
func dyn(b []byte) []byte                       { return cat(word32(int64(len(b))), b, make([]byte, (32-len(b)%32)%32)) }

func sign(k *ecdsa.PrivateKey, h []byte) []byte {
	s, err := crypto.Sign(h, k)
	if err != nil {
		panic(err)
	}
	s[64] += 27
	return s
}

// auth: a signature over msg, carried in the call data.
func authFor(k *ecdsa.PrivateKey, msg []byte) []byte {
	return cat(authr[:], addrOf(k).Bytes(), sign(k, msg))
}

// wrap is the message that #13025 has the key sign for isValidSignature(hash).
func wrap(hash []byte) []byte { return crypto.Keccak256([]byte{0x19, 0}, acct[:], hash) }

func tokenDigest(owner, token common.Address, chain, amount, nonce int64) []byte {
	c := chain
	if token == unbound {
		c = 0
	}
	dom := crypto.Keccak256(word32(96), word32(c), aw(token), word32(5), common.RightPadBytes([]byte("token"), 32))
	st := crypto.Keccak256(word32(160), aw(owner), aw(relay), word32(amount), word32(nonce), word32(6), common.RightPadBytes([]byte("Permit"), 32))
	return crypto.Keccak256([]byte{0x19, 1}, dom, st)
}

type permit struct {
	key, call []byte // the hash, which is the vouch key, and the permit() call with a vouch input
}

func permitCall(owner common.Address, v int64, r, s []byte) []byte {
	return cat(sel("permit(address,address,uint256,uint8,bytes32,bytes32)"), aw(owner), aw(relay), word32(1), word32(v), r, s)
}

// newPermit needs no signature of the owner: the vouch is the only authorization.
func newPermit(token common.Address, chain, nonce int64) permit {
	return permitOf(acct, token, chain, nonce)
}

func permitOf(owner, token common.Address, chain, nonce int64) permit {
	return permit{key: tokenDigest(owner, token, chain, 1, nonce), call: permitCall(owner, 27, word32(0), aw(owner))}
}

func vouchCall(key, value, auth []byte) []byte {
	return cat(sel("vouch(bytes32,bytes32,bytes)"), key, value, word32(96), dyn(auth))
}
func erc1271(hash, auth []byte) []byte {
	return cat(sel("isValidSignature(bytes32,bytes)"), hash, word32(64), dyn(auth))
}
func pull(token common.Address) call { return pullFrom(acct, token) }
func pullFrom(owner, token common.Address) call {
	return call{token, cat(sel("transferFrom(address,address,uint256)"), aw(owner), aw(relayer), word32(1))}
}

type call struct {
	to   common.Address
	data []byte
}

func relayData(calls ...call) []byte {
	tos, offs, body := word32(int64(len(calls))), word32(int64(len(calls))), []byte{}
	for _, c := range calls {
		tos = append(tos, aw(c.to)...)
		offs = append(offs, word32(int64(32*len(calls)+len(body)))...)
		body = append(body, dyn(c.data)...)
	}
	return cat(sel("go(address[],bytes[])"), word32(64), word32(int64(64+len(tos))), tos, offs, body)
}

type did struct {
	ok  bool
	ret []byte
}

func (d did) magic() bool {
	return d.ok && len(d.ret) == 32 && bytes.Equal(d.ret[:4], []byte{0x16, 0x26, 0xba, 0x7e})
}

// frameTx signs the transaction with each key in signers, in a proof frame each; the first is the sender's.
func frameTx(chain int64, nonce uint64, sender common.Address, signers []*ecdsa.PrivateKey, frames ...types.Frame) *types.Transaction {
	var all []types.Frame
	for _, k := range signers {
		all = append(all, proof(k, common.Hash{}, make([]byte, 65)))
	}
	tx := &types.FrameTx{ChainID: uint256.NewInt(uint64(chain)), Sender: sender, Nonce: nonce, Frames: append(all, frames...)}
	max, err := types.FrameTxMaxGas(tx.Frames, sender)
	if err != nil {
		panic(err)
	}
	tx.Fees = types.Fees{MaxFee: new(uint256.Int).Mul(uint256.NewInt(1e10), uint256.NewInt(max)), MaxPriorityFeePerGas: uint256.NewInt(2)}
	h := types.NewBogotaSigner(big.NewInt(chain)).Hash(types.NewTx(tx))
	for i, k := range signers {
		s, _ := crypto.Sign(h[:], k)
		d := tx.Frames[i].Data
		d[len(d)-65] = s[64]
		copy(d[len(d)-64:], s[:64])
	}
	return types.NewTx(tx)
}

func proof(k *ecdsa.PrivateKey, msg common.Hash, sig []byte) types.Frame {
	return types.Frame{Mode: types.ModeProof, Target: &params.Secp256k1VerifierAddress, Value: new(uint256.Int),
		GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + params.Secp256k1VerifierGas},
		Data:      append(types.Secp256k1Claim(addrOf(k), msg), sig...)}
}

// msgProof proves k's signature over a message that is not the transaction.
func msgProof(k *ecdsa.PrivateKey, msg []byte) types.Frame {
	s, _ := crypto.Sign(msg, k)
	return proof(k, common.BytesToHash(msg), cat(s[64:], s[:64]))
}
func verifyAuth(auth []byte) types.Frame {
	f := frameTestVerify()
	f.GasLimits.Execution, f.Data = 100_000, auth
	return f
}
func send(to *common.Address, flags uint64, data []byte) types.Frame {
	return types.Frame{Mode: types.ModeSender, Flags: flags, Target: to, Value: new(uint256.Int), GasLimits: types.Limits{Execution: 400_000, State: 1_000_000}, Data: data}
}

// migrate: the account registers newKey and moves to the default account of #13025, in one frame transaction.
func migrate(chain int64) *types.Transaction {
	auth := cat(authr[:], addrOf(newKey).Bytes())
	return frameTx(chain, 0, acct, []*ecdsa.PrivateKey{senderKey, newKey}, verifyAuth(nil),
		send(&vm.KeystoreAddress, types.AtomicBatchFlag, cat(sel("addSigner(bytes32,bytes12,address)"), crypto.Keccak256(addrOf(newKey).Bytes()), word32(0), aw(authr))),
		send(nil, 0, cat([]byte{0}, params.DefaultAccountAddress[:], auth)))
}

func relayTx(chain int64, nonce uint64, calls ...call) *types.Transaction {
	return types.MustSignNewTx(relayKey, types.NewBogotaSigner(big.NewInt(chain)), &types.DynamicFeeTx{
		ChainID: big.NewInt(chain), Nonce: nonce, Gas: 5_000_000, GasFeeCap: big.NewInt(1e10), GasTipCap: big.NewInt(2), To: &relay, Data: relayData(calls...)})
}

type outcome struct {
	calls    [][]did
	receipts []*types.Receipt
	balance  int64 // units the relayer pulled, both tokens
	wei      int64 // sent by a Safe to payee
	code     []byte
}

// run mines migrate plus one block per transaction, then imports the blocks into a second node.
func run(t *testing.T, rule vm.VouchRule, chainID int64, txs ...*types.Transaction) outcome {
	t.Helper()
	vm.RelayedVouch = rule
	defer func() { vm.RelayedVouch = vm.VouchAbsent }()
	cfg := *bogotaConfig()
	cfg.ChainID = big.NewInt(chainID)
	alloc := SystemContractAllocs()
	eth := new(big.Int).Mul(big.NewInt(10), big.NewInt(params.Ether))
	alloc[acct], alloc[relayer] = types.Account{Balance: eth}, types.Account{Balance: eth}
	alloc[authr] = types.Account{Code: common.FromHex(hexSecpAuthenticator), Nonce: 1}
	alloc[common.HexToAddress("0xC1A1")] = types.Account{Code: common.FromHex(hexClaimReader), Nonce: 1}
	alloc[relay] = types.Account{Code: common.FromHex(hexRelay), Nonce: 1}
	id := crypto.Keccak256(addrOf(newKey).Bytes())
	alloc[vm.KeystoreAddress] = types.Account{Code: common.FromHex(hexKeystore), Nonce: 1, Storage: map[common.Hash]common.Hash{
		crypto.Keccak256Hash(aw(born), word32(0)):                       common.BytesToHash(cat(make([]byte, 15), []byte{1}, make([]byte, 15), []byte{1})),
		crypto.Keccak256Hash(aw(born), crypto.Keccak256(id, word32(2))): common.BytesToHash(aw(authr)),
	}}
	alloc[born] = types.Account{Code: types.AddressToEIP7851Delegation(params.DefaultAccountAddress), Nonce: 1}
	alloc[selfish] = types.Account{Code: common.FromHex("60015f35a500"), Nonce: 1}
	alloc[static] = types.Account{Code: cat(common.FromHex("365f5f375f5f365f73"), acct[:], common.FromHex("62030d40fa5f5260205ff3")), Nonce: 1}
	alloc[safeOld] = types.Account{Code: common.FromHex(safe111), Nonce: 1, Balance: eth}
	alloc[safeNew] = types.Account{Code: common.FromHex(safe130), Nonce: 1, Balance: eth}
	for tok, b := range map[common.Address]int64{bound: 1, unbound: 0} {
		st := map[common.Hash]common.Hash{}
		for _, o := range []common.Address{acct, born, selfish} {
			st[crypto.Keccak256Hash(aw(o), word32(0))] = common.BytesToHash(word32(100))
		}
		if b == 1 {
			st[common.BytesToHash(word32(3))] = common.BytesToHash(one)
		}
		alloc[tok] = types.Account{Code: common.FromHex(hexToken), Nonce: 1, Storage: st}
	}
	engine := beacon.New(ethash.NewFaker())
	gspec := &Genesis{Config: &cfg, Alloc: alloc, GasLimit: 60_000_000}
	all := append([]*types.Transaction{migrate(chainID)}, txs...)
	_, blocks, _ := GenerateChainWithGenesis(gspec, engine, len(all), func(i int, b *BlockGen) {
		b.SetParentBeaconRoot(common.Hash{})
		b.AddTx(all[i])
	})
	chain, err := NewBlockChain(rawdb.NewMemoryDatabase(), gspec, engine, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer chain.Stop()
	if n, err := chain.InsertChain(blocks); err != nil {
		t.Fatalf("import of block %d: %v", n, err)
	}
	var out outcome
	for i, b := range blocks {
		r := chain.GetReceiptsByHash(b.Hash())[0]
		out.receipts = append(out.receipts, r)
		if i == 0 && r.Status != 1 {
			t.Fatalf("migration failed: %+v", r.FrameReceipts)
		}
		var ds []did
		for _, l := range r.Logs {
			if l.Address == relay {
				n := new(big.Int).SetBytes(l.Data[96:128]).Int64()
				ds = append(ds, did{l.Data[63] == 1, l.Data[128 : 128+n]})
			}
		}
		out.calls = append(out.calls, ds)
	}
	st, _ := chain.State()
	for _, tok := range []common.Address{bound, unbound} {
		out.balance += st.GetState(tok, crypto.Keccak256Hash(aw(relayer), word32(0))).Big().Int64()
	}
	out.code = st.GetCode(acct)
	out.wei = st.GetBalance(payee).ToBig().Int64()
	return out
}

func expect(t *testing.T, what string, got, want any) {
	t.Helper()
	if got != want {
		t.Errorf("FAIL %-86s got %v, want %v", what, got, want)
	} else {
		t.Logf("ok   %-86s %v", what, got)
	}
}

var ruleNames = map[vm.VouchRule]string{vm.VouchReuse: "reuse", vm.VouchTypedReuse: "typed digest through full_key_signed_hash", vm.VouchTyped: "typed digest, as #12993", vm.VouchData: "selector key value, as #13025 since 29d7f8c0"}

// vouchMsg is the message the key signs, and rawHash the ERC-1271 hash that comes closest to it.
func vouchMsg(rule vm.VouchRule, chain int64, key, value []byte) (msg, rawHash []byte) {
	switch rule {
	case vm.VouchReuse:
		h := crypto.Keccak256(key, value)
		return wrap(h), h
	case vm.VouchTypedReuse:
		h := vm.VouchDigest(big.NewInt(chain), acct, key, value)
		return wrap(h), h
	case vm.VouchData:
		data := cat(sel("vouch(bytes32,bytes32,bytes)"), key, value)
		return vm.SignedDataMessage(acct, data), crypto.Keccak256(data)
	default:
		h := vm.VouchDigest(big.NewInt(chain), acct, key, value)
		return h, h
	}
}

func Test13025AsWritten(t *testing.T) {
	p := newPermit(bound, 1, 0)
	auth := authFor(newKey, wrap(crypto.Keccak256(p.key, one)))
	h := crypto.Keccak256([]byte("order"))
	good, bad := authFor(newKey, wrap(h)), authFor(badKey, wrap(h))
	full := cat(authr[:], addrOf(newKey).Bytes())
	other := common.HexToAddress("0xdead01")
	setABI := cat(sel("setDelegate(address)"), aw(other))
	own := func(n uint64, f ...types.Frame) *types.Transaction {
		return frameTx(1, n, acct, []*ecdsa.PrivateKey{newKey}, append([]types.Frame{verifyAuth(full)}, f...)...)
	}
	o := run(t, vm.VouchAbsent, 1,
		relayTx(1, 0, call{acct, vouchCall(p.key, one, auth)}, call{bound, p.call}, pull(bound), call{acct, erc1271(h, good)}, call{acct, erc1271(h, bad)}, call{acct, erc1271(crypto.Keccak256(h), good)}),
		own(1, send(nil, 0, setABI)),
		own(2, send(nil, 0, cat([]byte{2}, p.key, one)), send(&relay, 0, relayData(call{bound, p.call}))),
		own(3, send(nil, 0, cat([]byte{1}, p.key, one)), send(&relay, 0, relayData(call{bound, p.call}, pull(bound)))))
	c := o.calls[1]
	expect(t, "ERC-1271: signature of the registered key is valid", c[3].magic(), true)
	expect(t, "ERC-1271: signature of a stranger is valid", c[4].magic(), false)
	expect(t, "ERC-1271: signature over another hash is valid", c[5].magic(), false)
	expect(t, "relayer calls vouch(bytes32,bytes32,bytes): call reports success", c[0].ok, true)
	expect(t, "  bytes returned", len(c[0].ret), 0)
	expect(t, "  permit after it succeeds", c[1].ok, false)
	expect(t, "own SENDER frame calls setDelegate(address): frame status", o.receipts[2].FrameReceipts[2].Status, uint64(1))
	expect(t, "  account is still on the default code", bytes.Equal(o.code, types.AddressToEIP7851Delegation(params.DefaultAccountAddress)), true)
	expect(t, "own SENDER frame with the old selector (0x02): frame status", o.receipts[3].FrameReceipts[2].Status, uint64(1))
	expect(t, "  later permit succeeds", o.calls[3][0].ok, false)
	expect(t, "own SENDER frame vouches (0x01): later permit succeeds", o.calls[4][0].ok, true)
	expect(t, "  units pulled in total", o.balance, int64(1))
}

func TestRelayedVouch(t *testing.T) {
	for _, rule := range []vm.VouchRule{vm.VouchReuse, vm.VouchTypedReuse, vm.VouchTyped, vm.VouchData} {
		t.Run(ruleNames[rule], func(t *testing.T) {
			reused := rule == vm.VouchReuse || rule == vm.VouchTypedReuse
			noChainID := rule == vm.VouchReuse || rule == vm.VouchData
			p := newPermit(bound, 1, 0)
			msg, raw := vouchMsg(rule, 1, p.key, one)

			o := run(t, rule, 1, relayTx(1, 0, call{acct, vouchCall(p.key, one, authFor(badKey, msg))}, call{bound, p.call}, call{acct, vouchCall(p.key, word32(2), authFor(newKey, msg))}, call{bound, p.call},
				call{acct, vouchCall(p.key, one, authFor(newKey, msg))}, call{bound, p.call}, pull(bound)),
				relayTx(1, 1, call{acct, vouchCall(p.key, one, authFor(newKey, msg))}, call{bound, p.call}))
			c := o.calls[1]
			expect(t, "control: vouch signed by a stranger", c[0].ok, false)
			expect(t, "control: vouch with a changed value", c[2].ok, false)
			expect(t, "control: permit without a vouch", c[1].ok || c[3].ok, false)
			expect(t, "honest vouch by a relayer; permit; transferFrom", c[4].ok && c[5].ok && c[6].ok, true)
			expect(t, "same vouch again in a later transaction", o.calls[2][0].ok, true)
			expect(t, "  same permit again (nonce used)", o.calls[2][1].ok, false)

			fr := frameTx(1, 0, relayer, []*ecdsa.PrivateKey{relayKey}, msgProof(newKey, msg), verifyAuth(nil),
				send(&acct, 0, vouchCall(p.key, one, cat(authr[:], addrOf(newKey).Bytes()))), send(&relay, 0, relayData(call{bound, p.call}, pull(bound))))
			o = run(t, rule, 1, fr)
			expect(t, "frame transaction of a relayer, signature in a PROOF frame: unit pulled", o.balance, int64(1))

			// The user signed ERC-1271 for one opaque 32-byte hash. Nobody signed a vouch.
			lure := authFor(newKey, wrap(raw))
			o = run(t, rule, 1, relayTx(1, 0, call{acct, erc1271(raw, lure)}, call{acct, vouchCall(p.key, one, lure)}, call{bound, p.call}, pull(bound)))
			c = o.calls[1]
			expect(t, "opaque hash: signature is valid for ERC-1271", c[0].magic(), true)
			expect(t, "opaque hash: the same signature vouches", c[1].ok, reused)
			expect(t, "opaque hash: attacker pulls the token", o.balance == 1, reused)

			// The wallet builds the hash itself: personal_sign over key || value, and EIP-712 of another type with both as fields.
			ps := crypto.Keccak256([]byte("\x19Ethereum Signed Message:\n64"), p.key, one)
			td := crypto.Keccak256([]byte{0x19, 1}, crypto.Keccak256([]byte("a dapp")), crypto.Keccak256(crypto.Keccak256([]byte("Order(bytes32 a,bytes32 b)")), p.key, one))
			o = run(t, rule, 1, relayTx(1, 0, call{acct, erc1271(ps, authFor(newKey, wrap(ps)))}, call{acct, vouchCall(p.key, one, authFor(newKey, wrap(ps)))},
				call{acct, erc1271(td, authFor(newKey, wrap(td)))}, call{acct, vouchCall(p.key, one, authFor(newKey, wrap(td)))}))
			c = o.calls[1]
			expect(t, "personal_sign and other EIP-712 data: valid for ERC-1271", c[0].magic() && c[2].magic(), true)
			expect(t, "personal_sign and other EIP-712 data: vouches", c[1].ok || c[3].ok, false)

			// Another chain, where the account has the same key. The vouch and permit were made for chain 1.
			for _, tok := range []common.Address{bound, unbound} {
				p := newPermit(tok, 1, 0)
				m, _ := vouchMsg(rule, 1, p.key, one)
				o := run(t, rule, 2, relayTx(2, 0, call{acct, vouchCall(p.key, one, authFor(newKey, m))}, call{tok, p.call}, pull(tok)))
				name := map[common.Address]string{bound: "token with chain ID", unbound: "token without chain ID"}[tok]
				expect(t, "chain 2, "+name+": vouch from chain 1 accepted", o.calls[1][0].ok, noChainID)
				expect(t, "chain 2, "+name+": token pulled", o.balance == 1, noChainID && tok == unbound)
			}
		})
	}
}

// TestVouchData holds the checks that only make sense for the format of #13025 since head 29d7f8c0.
func TestVouchData(t *testing.T) {
	// "Test Cases" of the EIP.
	va, vh := common.HexToAddress("0x1111111111111111111111111111111111111111"), bytes.Repeat([]byte{0x22}, 32)
	expect(t, "EIP vector: message of isValidSignature", common.BytesToHash(vm.SignedDataMessage(va, vh)).Hex(), "0x111d85cde0e6bdb77002ef12f7d26b6b47d2ecda7e567b0b4fac35496f5a865a")
	expect(t, "EIP vector: message of vouch", common.BytesToHash(vm.SignedDataMessage(va, cat(sel("vouch(bytes32,bytes32,bytes)"), vh, one))).Hex(), "0x3409c48b43e0aed72395ec522c78f70ea25fb02a0964a905fd1a4bdff822456e")

	p := newPermit(bound, 1, 0)
	msg, raw := vouchMsg(vm.VouchData, 1, p.key, one)
	data := cat(sel("vouch(bytes32,bytes32,bytes)"), p.key, one)

	// Every hash an attacker might have the user sign for ERC-1271 in the hope of getting a vouch.
	lures := map[string][]byte{"keccak(selector||key||value)": raw, "the vouch message itself": msg, "the permit hash, which is the key": p.key, "keccak(key||value)": crypto.Keccak256(p.key, one),
		"digest of #12993": vm.VouchDigest(big.NewInt(1), acct, p.key, one)}
	for name, h := range lures {
		lure := authFor(newKey, wrap(h))
		o := run(t, vm.VouchData, 1, relayTx(1, 0, call{acct, erc1271(h, lure)}, call{acct, vouchCall(p.key, one, lure)}, call{bound, p.call}, pull(bound)))
		expect(t, "ERC-1271 signature over "+name+": valid", o.calls[1][0].magic(), true)
		expect(t, "  vouches, or token pulled", o.calls[1][1].ok || o.balance != 0, false)
		// The other way round: a vouch signature as an ERC-1271 signature.
		o = run(t, vm.VouchData, 1, relayTx(1, 0, call{acct, erc1271(h, authFor(newKey, msg))}))
		expect(t, "  vouch signature valid for ERC-1271 over it", o.calls[1][0].magic(), false)
	}

	// The key signed the same vouch for another account that it also controls.
	elsewhere := vm.SignedDataMessage(common.HexToAddress("0xdead02"), data)
	good := authFor(newKey, msg)
	o := run(t, vm.VouchData, 1,
		relayTx(1, 0, call{acct, vouchCall(p.key, one, authFor(newKey, elsewhere))}, call{bound, p.call}),
		relayTx(1, 1, call{acct, vouchCall(p.key, one, good)}, call{acct, vouchCall(p.key, word32(0), good)}, call{bound, p.call}))
	expect(t, "vouch signed for another account of the key", o.calls[1][0].ok || o.calls[1][1].ok, false)
	expect(t, "relayer clears a vouch with the signature that made it", o.calls[2][1].ok, false)
	expect(t, "  the vouch still holds", o.calls[2][2].ok, true)
	clear, _ := vouchMsg(vm.VouchData, 1, p.key, word32(0))
	o = run(t, vm.VouchData, 1, relayTx(1, 0, call{acct, vouchCall(p.key, one, good)}, call{acct, vouchCall(p.key, word32(0), authFor(newKey, clear))}, call{bound, p.call}))
	expect(t, "clear with its own signature", o.calls[1][1].ok, true)
	expect(t, "  permit after it succeeds", o.calls[1][2].ok, false)
}

// TestVouchInput holds the checks for ecRecover's vouch input (EIPs#13032).
func TestVouchInput(t *testing.T) {
	p := newPermit(bound, 1, 0)
	msg, _ := vouchMsg(vm.VouchData, 1, p.key, one)
	vouch := call{acct, vouchCall(p.key, one, authFor(newKey, msg))}

	// A real signature of the old ECDSA key, with a vouch for the hash and for the old key format.
	s := sign(senderKey, p.key)
	real := permitCall(acct, int64(s[64]), s[:32], s[32:64])
	oldKey := crypto.Keccak256(p.key, word32(int64(s[64])), s[:64])
	oldMsg, _ := vouchMsg(vm.VouchData, 1, oldKey, one)
	oldVouch := call{acct, vouchCall(oldKey, one, authFor(newKey, oldMsg))}
	o := run(t, vm.VouchData, 1,
		relayTx(1, 0, call{bound, real}),
		relayTx(1, 1, vouch, call{bound, real}),
		relayTx(1, 2, oldVouch, call{bound, real}, call{bound, p.call}))
	expect(t, "real ECDSA signature, no vouch: permit", o.calls[1][0].ok, false)
	expect(t, "real ECDSA signature, hash vouched for: vouch accepted", o.calls[2][0].ok, true)
	expect(t, "  permit with the signature", o.calls[2][1].ok, false)
	expect(t, "vouch for keccak(hash,v,r,s), the old key: vouch accepted", o.calls[3][0].ok, true)
	expect(t, "  permit with the signature or the vouch input", o.calls[3][1].ok || o.calls[3][2].ok, false)

	// Inputs next to the vouch input, called on ecRecover directly while the vouch is set.
	pre := common.BytesToAddress([]byte{1})
	high := aw(acct)
	high[11] = 1
	in := func(v int64, r, s []byte) call { return call{pre, cat(p.key, word32(v), r, s)} }
	o = run(t, vm.VouchData, 1, relayTx(1, 0, vouch, in(27, word32(0), aw(acct)), in(28, word32(0), aw(acct)), in(0, word32(0), aw(acct)), in(27+256, word32(0), aw(acct)),
		in(27, one, aw(acct)), in(27, word32(0), high), in(27, word32(0), word32(0)), in(27, word32(0), aw(relayer)),
		call{pre, cat(crypto.Keccak256(p.key), word32(27), word32(0), aw(acct))}, call{pre, cat(p.key, word32(27), word32(0), aw(acct), []byte{1, 2, 3})}))
	c := o.calls[1]
	expect(t, "ecRecover(hash, 27, 0, account) returns the account", bytes.Equal(c[1].ret, aw(acct)), true)
	for i, name := range []string{"v = 28", "v = 0", "v = 283", "r = 1", "s >= 2**160", "s = 0", "an account that did not vouch", "another hash"} {
		expect(t, "  "+name+": returns the account", bytes.Equal(c[2+i].ret, aw(acct)), false)
	}
	expect(t, "  bytes after the first 128 are ignored", bytes.Equal(c[10].ret, aw(acct)), true)

	// The default code: a static vouch call.
	data := vouch.data
	o = run(t, vm.VouchData, 1, relayTx(1, 0, call{static, data}, call{bound, p.call}, vouch, call{bound, p.call}))
	c = o.calls[1]
	expect(t, "vouch in a static call: succeeds", c[0].ok && bytes.Equal(c[0].ret, one), false)
	expect(t, "  permit after it succeeds", c[1].ok, false)
	expect(t, "  the same vouch in a normal call, then the permit", c[2].ok && c[3].ok, true)

	// An account that never had an ECDSA key, and a contract that runs VOUCH itself.
	b := permitOf(born, bound, 1, 0)
	bm := vm.SignedDataMessage(born, cat(sel("vouch(bytes32,bytes32,bytes)"), b.key, one))
	x := permitOf(selfish, bound, 1, 0)
	o = run(t, vm.VouchData, 1,
		relayTx(1, 0, call{born, vouchCall(b.key, one, authFor(badKey, bm))}, call{bound, b.call}, call{born, vouchCall(b.key, one, authFor(newKey, bm))}, call{bound, b.call}, pullFrom(born, bound)),
		relayTx(1, 1, call{bound, x.call}, call{selfish, x.key}, call{bound, x.call}, pullFrom(selfish, bound)))
	c = o.calls[1]
	expect(t, "account without an ECDSA key, vouch signed by a stranger; permit", c[0].ok || c[1].ok, false)
	expect(t, "account without an ECDSA key: vouch; permit; transferFrom", c[2].ok && c[3].ok && c[4].ok, true)
	c = o.calls[2]
	expect(t, "contract: permit before it vouches", c[0].ok, false)
	expect(t, "contract that runs VOUCH: permit; transferFrom", c[1].ok && c[2].ok && c[3].ok, true)

	// Chain 2 with a vouch from chain 1, for the account that never had an ECDSA key. Everything used here was public on chain 1.
	for _, tok := range []common.Address{bound, unbound} {
		q := permitOf(born, tok, 1, 0)
		m := vm.SignedDataMessage(born, cat(sel("vouch(bytes32,bytes32,bytes)"), q.key, one))
		o := run(t, vm.VouchData, 2, relayTx(2, 0, call{born, vouchCall(q.key, one, authFor(newKey, m))}, call{tok, q.call}, pullFrom(born, tok)))
		name := map[common.Address]string{bound: "token with chain ID", unbound: "token without chain ID"}[tok]
		expect(t, "account without an ECDSA key, chain 2, "+name+": vouch accepted", o.calls[1][0].ok, true)
		expect(t, "  token pulled", o.balance == 1, tok == unbound)
	}
}

var (
	safeOld = common.HexToAddress("0x5AFE0111") // Safe v1.1.1: no chain ID in the signed hash
	safeNew = common.HexToAddress("0x5AFE0130") // Safe v1.3.0: chain ID in the signed hash
	payee   = common.HexToAddress("0xFEE1")
)

func safeSetup(safe, owner common.Address) call {
	return call{safe, cat(sel("setup(address[],uint256,address,bytes,address,address,uint256,address)"),
		word32(256), word32(1), word32(0), word32(320), word32(0), word32(0), word32(0), word32(0), word32(1), aw(owner), word32(0))}
}

// safeHash is the hash that the Safe passes to ecRecover for a payment of 1 wei to payee, with nonce 0.
func safeHash(safe common.Address, chain int64) []byte {
	dom := crypto.Keccak256(common.FromHex("035aff83d86937d35b32e04f0ddc6ff469290eef2f1b692d8a815c89404d4749"), aw(safe))
	if safe == safeNew {
		dom = crypto.Keccak256(common.FromHex("47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218"), word32(chain), aw(safe))
	}
	z := word32(0)
	return crypto.Keccak256([]byte{0x19, 1}, dom, crypto.Keccak256(common.FromHex("bb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"),
		aw(payee), one, crypto.Keccak256(), z, z, z, z, z, z, z))
}

func safeExec(safe common.Address, sig []byte) call {
	z := word32(0)
	return call{safe, cat(sel("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)"),
		aw(payee), one, word32(320), z, z, z, z, z, z, word32(352), z, dyn(sig))}
}

// TestVouchSafe runs the deployed code of two Safe versions. The owner is a keyed account that never had an ECDSA key.
// Everything sent on chain 2 is the same as what was sent on chain 1.
func TestVouchSafe(t *testing.T) {
	input := cat(word32(0), aw(born), []byte{27}) // r, s, v: the vouch input
	names := map[common.Address]string{safeOld: "Safe v1.1.1", safeNew: "Safe v1.3.0"}
	for _, rule := range []vm.VouchRule{vm.VouchData, vm.VouchTyped} {
		t.Run(ruleNames[rule], func(t *testing.T) {
			for _, safe := range []common.Address{safeOld, safeNew} {
				h := safeHash(safe, 1)
				msg := vm.SignedDataMessage(born, cat(sel("vouch(bytes32,bytes32,bytes)"), h, one))
				if rule == vm.VouchTyped {
					msg = vm.VouchDigest(big.NewInt(1), born, h, one)
				}
				vouch := call{born, vouchCall(h, one, authFor(newKey, msg))}
				z := word32(0)
				ask := call{safe, cat(sel("getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)"),
					aw(payee), one, word32(320), z, z, z, z, z, z, z, z)}
				for chain := int64(1); chain <= 2; chain++ {
					o := run(t, rule, chain, relayTx(chain, 0, safeSetup(safe, born), ask, safeExec(safe, input), vouch, safeExec(safe, input)))
					c := o.calls[1]
					on := fmt.Sprintf("%s, chain %d: ", names[safe], chain)
					chainFree := safe == safeOld
					expect(t, on+"set up with the account as owner", c[0].ok, true)
					expect(t, on+"signs the hash that the owner vouched for", bytes.Equal(c[1].ret, h), chain == 1 || chainFree)
					expect(t, on+"payment without a vouch", c[2].ok, false)
					expect(t, on+"vouch from chain 1 accepted", c[3].ok, chain == 1 || rule == vm.VouchData)
					expect(t, on+"payment made", c[4].ok && o.wei == 1, chain == 1 || (chainFree && rule == vm.VouchData))
				}
			}
		})
	}
	// Today's behaviour, for comparison: an owner that is an EOA and signs with ECDSA.
	for _, safe := range []common.Address{safeOld, safeNew} {
		s := sign(relayKey, safeHash(safe, 1))
		o := run(t, vm.VouchData, 2, relayTx(2, 0, safeSetup(safe, relayer), safeExec(safe, s)))
		expect(t, names[safe]+", chain 2: ECDSA signature of an EOA owner from chain 1 accepted", o.calls[1][1].ok && o.wei == 1, safe == safeOld)
	}
}
