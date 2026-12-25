package vm

// Experiment only: EIPs#13025 (head 85b6c4a1), calls to the default account and its Keystore authorization,
// plus switchable readings of a relayed vouch(bytes32,bytes32,bytes), which that head leaves out.
// VouchData is the one that #13025 has adopted since head 29d7f8c0. ecRecover follows EIPs#13032 (contracts.go), so
// the key of a vouch is the hash, as #13025 has it since head e4859302.

import (
	"bytes"
	"encoding/binary"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"
)

type VouchRule int

const (
	VouchAbsent     VouchRule = iota // #13025 at head 85b6c4a1
	VouchReuse                       // full_key_signed_hash(keccak256(key || value))
	VouchTypedReuse                  // full_key_signed_hash(vouch_digest), digest of #12993
	VouchTyped                       // Keystore.authenticate(vouch_digest) directly, as #12993
	VouchData                        // full_key_signed_data(selector || key || value), #13025 since 29d7f8c0
)

var (
	RelayedVouch    = VouchAbsent
	KeystoreAddress = common.HexToAddress("0x8571")
	keyedCode       = types.AddressToEIP7851Delegation(params.DefaultAccountAddress)
	selAuth         = crypto.Keccak256([]byte("authenticate(address,bytes32,bytes)"))[:4]
	selAuthTx       = crypto.Keccak256([]byte("authenticateTransaction(address,bytes)"))[:4]
	selCount        = crypto.Keccak256([]byte("signerCount(address)"))[:4]
	selVouch        = crypto.Keccak256([]byte("vouch(bytes32,bytes32,bytes)"))[:4]
)

func (evm *EVM) isKeyed(addr common.Address) bool {
	return evm.chainRules.IsBogota && bytes.Equal(evm.StateDB.GetCode(addr), keyedCode)
}

func word(n int) []byte { return common.BigToHash(big.NewInt(int64(n))).Bytes() }

func padded(b []byte) []byte {
	return append(append([]byte{}, b...), make([]byte, (32-len(b)%32)%32)...)
}

// keystoreCall is keystore_call. The error is an exceptional halt of the caller.
func (evm *EVM) keystoreCall(account common.Address, input []byte, gas *GasBudget) (bool, []byte, error) {
	cost := 100 + 3*uint64((len(input)+31)/32)
	if evm.StateDB.AddressInAccessList(KeystoreAddress) {
		cost += params.WarmAccountAccessAmsterdam
	} else {
		cost += params.ColdAccountAccessAmsterdam
	}
	if !gas.ChargeExecutionOnly(cost) {
		return false, nil, ErrOutOfGas
	}
	evm.StateDB.AddAddressToAccessList(KeystoreAddress)
	child := gas.Forward(gas.ExecutionGas - gas.ExecutionGas/64)
	evm.depth++
	ret, left, err := evm.StaticCall(account, KeystoreAddress, input, child)
	evm.depth--
	gas.Absorb(left, nil)
	return err == nil, ret, nil
}

func (evm *EVM) keystoreAccepts(account common.Address, input []byte, gas *GasBudget) (bool, error) {
	ok, out, err := evm.keystoreCall(account, input, gas)
	zero := make([]byte, 32)
	return ok && len(out) == 64 && !bytes.Equal(out[:32], zero) && bytes.Equal(out[32:], zero), err
}

func (evm *EVM) FullKeySignedTransaction(account common.Address, auth []byte, gas *GasBudget) (bool, error) {
	in := bytes.Join([][]byte{selAuthTx, common.LeftPadBytes(account[:], 32), word(64), word(len(auth)), padded(auth)}, nil)
	return evm.keystoreAccepts(account, in, gas)
}

func (evm *EVM) authenticate(account common.Address, msg, auth []byte, gas *GasBudget) (bool, error) {
	in := bytes.Join([][]byte{selAuth, common.LeftPadBytes(account[:], 32), msg, word(96), word(len(auth)), padded(auth)}, nil)
	return evm.keystoreAccepts(account, in, gas)
}

func (evm *EVM) fullKeySignedHash(account common.Address, hash, auth []byte, gas *GasBudget) (bool, error) {
	return evm.authenticate(account, SignedDataMessage(account, hash), auth, gas)
}

// SignedDataMessage is the message of full_key_signed_data.
func SignedDataMessage(account common.Address, data []byte) []byte {
	return crypto.Keccak256([]byte{0x19, 0x00}, account[:], data)
}

func (evm *EVM) OnlyKey(account common.Address, gas *GasBudget) (bool, error) {
	ok, out, err := evm.keystoreCall(account, append(append([]byte{}, selCount...), common.LeftPadBytes(account[:], 32)...), gas)
	return ok && bytes.Equal(out, append(word(1), word(1)...)), err
}

// VouchDigest is vouch_digest of #12993.
func VouchDigest(chainID *big.Int, account common.Address, key, value []byte) []byte {
	domain := crypto.Keccak256(
		crypto.Keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
		crypto.Keccak256([]byte("LeanAccount")), crypto.Keccak256([]byte("1")),
		common.BigToHash(chainID).Bytes(), common.LeftPadBytes(account[:], 32))
	return crypto.Keccak256([]byte{0x19, 0x01}, domain, crypto.Keccak256(crypto.Keccak256([]byte("Vouch(bytes32 key,bytes32 value)")), key, value))
}

// authArg reads a trailing `bytes` argument whose offset word is at `at`, with the leniency of is_valid_signature.
func authArg(data []byte, at int) ([]byte, bool) {
	if len(data) < at+64 || !bytes.Equal(data[at:at+32], word(at-4+32)) {
		return nil, false
	}
	n := new(big.Int).SetBytes(data[at+32 : at+64])
	if !n.IsUint64() || n.Uint64() > uint64(len(data)-at-64) {
		return nil, false
	}
	return data[at+64 : at+64+int(n.Uint64())], true
}

// DefaultAccountCall is "Calls to the default code". Value was transferred by the caller of this function.
func (evm *EVM) DefaultAccountCall(account common.Address, data []byte, gas *GasBudget, static bool) ([]byte, error) {
	if len(data) < 4 {
		return nil, nil
	}
	switch binary.BigEndian.Uint32(data) {
	case 0x150b7a02, 0xf23a6e61, 0xbc197c81:
		return common.RightPadBytes(data[:4], 32), nil
	case 0x1626ba7e:
		valid := false
		if auth, ok := authArg(data, 36); ok {
			var err error
			if valid, err = evm.fullKeySignedHash(account, data[4:36], auth, gas); err != nil {
				return nil, err
			}
		}
		if !valid {
			return common.RightPadBytes([]byte{0xff, 0xff, 0xff, 0xff}, 32), nil
		}
		return common.RightPadBytes(data[:4], 32), nil
	}
	if RelayedVouch != VouchAbsent && bytes.Equal(data[:4], selVouch) {
		if static {
			return nil, ErrWriteProtection
		}
		auth, ok := authArg(data, 68)
		if !ok {
			return nil, ErrExecutionReverted
		}
		key, value := data[4:36], data[36:68]
		var err error
		switch RelayedVouch {
		case VouchReuse:
			ok, err = evm.fullKeySignedHash(account, crypto.Keccak256(key, value), auth, gas)
		case VouchTypedReuse:
			ok, err = evm.fullKeySignedHash(account, VouchDigest(evm.chainConfig.ChainID, account, key, value), auth, gas)
		case VouchTyped:
			ok, err = evm.authenticate(account, VouchDigest(evm.chainConfig.ChainID, account, key, value), auth, gas)
		case VouchData:
			ok, err = evm.authenticate(account, SignedDataMessage(account, data[:68]), auth, gas)
		}
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, ErrExecutionReverted
		}
		if !gas.ChargeExecutionOnly(params.VouchGas) {
			return nil, ErrOutOfGas
		}
		evm.StateDB.SetVouchState(account, common.Hash(key), common.Hash(value))
	}
	return nil, nil
}
