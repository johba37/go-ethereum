# Admitting wallets with code to the public mempool by condition

A test of one change to the public mempool rules of the frame transaction draft (EIP-8141), in go-ethereum's frame pool.

The draft admits two things in the sender's `VERIFY` frame for named code only, and gives a reason for each:

| Admitted today | For whom | The draft's reason |
|---|---|---|
| Code of another contract runs as the sender | the delegate of an EIP-7702 or EIP-7851 delegation | it is "an existing, non-delegated contract" |
| A call to the Keystore | the default code, and initcode in a deploy frame ([EIPs#13025](https://github.com/ethereum/EIPs/pull/13025)) | the Keystore "changes these slots only in a call from the account"; the authenticator "can read no state, its code does not change" |

A wallet with its own code gets neither. EIPs#13025 says "The exception does not extend to a wallet that calls the Keystore from its own code", and the draft excludes "proxies that use `DELEGATECALL`". So an account that moves from the default code to a wallet built on `LeanAccountBase` ([kassandraoftroy/lean-account#27](https://github.com/kassandraoftroy/lean-account/pull/27)) leaves the public mempool for every transaction: its `VERIFY` frame enters the default account by `DELEGATECALL`, and that code asks the Keystore.

The change admits both on the condition alone, whoever's code it is.

## The rule

In the sender's `VERIFY` frame, code that runs as the sender may also:

- make a `DELEGATECALL` to an account that is not a precompile and whose code is not empty and not a delegation indicator. The rules of the frame apply to the code that then runs.
- make the `STATICCALL` to `KEYSTORE` that EIPs#13025 already allows to initcode: an input of at least 36 bytes that starts with the selector of `authenticateTransaction(address,bytes)`, followed by `tx.sender`. The rules of EIPs#13025 for the call to the Keystore apply to it.
- execute `GAS` immediately before either call.

If the frame makes either call, the node rejects the transaction if any call in the frame, or in a deploy frame before it, halts exceptionally, also if its caller handles the failure. A call that runs out of gas shows what an access cost, and access to shared code is cheaper in the block of a proposer whose fee recipient is that code.

In go-ethereum this is under 60 changed lines in `core/txpool/framepool/simulate.go`, behind the variable `AdmitByCondition`.

## Run it

```sh
git clone --depth 1 --branch frame-pool-admit-by-condition https://github.com/johba37/go-ethereum
cd go-ethereum
go test ./core/txpool/framepool -count=1 -v -run '^TestCondition'      # needs Go 1.25 or later
```

This branch is go-ethereum at `137e737c` (branch `hegota-devnet-1`) plus three commits. The first is the base: the pool rules of EIPs#13025 as patched by KBryan ([post-quantum-agent-authority](https://github.com/KBryan/post-quantum-agent-authority/tree/77cfd947e9d78e7e07913c770fda41d038882808/frame/geth) at `77cfd947`), unchanged. The second is the change, with its tests in `condition_test.go`. The third extends the rule on halts to the deploy frame. `testdata/condition-results.log` is our output. This is an experiment, not a client implementation.

`testdata/session-wallet/build.sh` rebuilds the wallet under test from the unchanged `LeanAccountBase.sol` of lean-account#27 with that repository's compiler settings. Its runtime code, 725 bytes, is the constant in `condition_code_test.go`.

## Results

**A wallet on `LeanAccountBase`.** The account holds one key in the Keystore and has moved from the default code to `SessionWallet`, a wallet with one extension.

| | By the draft's rules | By condition |
|---|---|---|
| Transaction of the account | refused: `DELEGATECALL` | admitted |

| `VERIFY` frame, execution gas | secp256k1 key | leanSPHINCS key |
|---|---|---|
| Keyed account on the default code | 14,259 | 14,469 |
| Account on `SessionWallet` | 20,541 | 20,751 |
| Whole prefix of that account, smallest limits (limit 100,000) | 23,902 | 44,618 |

The default account that the wallet enters is our model of the `VERIFY` path of [EIPs#12993](https://github.com/ethereum/EIPs/pull/12993), 108 bytes of code at the address that `LeanAccountBase` expects. No client implements #12993.

**Other shapes.** 37 cases, each run by the draft's rules and by condition. Admitted by condition: an EIP-1167 minimal proxy, a proxy behind a proxy, a delegated sender whose wallet enters shared code, shared code that reads the sender's storage, a wallet that asks the Keystore whether a full key signed. Refused by condition: a target without code, a target with an EIP-7702 or EIP-7851 delegation, a precompile, `CALLCODE`; shared code that reads the time, a balance or the gas, or calls a contract; a wallet that asks the Keystore about another account, or calls any other function of it; an authenticator that reads storage; any handled halt in a frame that uses either call.

**A pending transaction** of the wallet stays in the pool when others write to the accounts of the shared code, add their own rows to the Keystore, deploy code or change a delegation. It leaves the pool when the sender removes its key or changes its wallet.

**Random wallets.** 3,000 wallets with random shared code fold what they observe into one word and approve if it is odd. Each is then executed in 22 block environments that differ in the proposer, the block and what others did to the state.

| | Count |
|---|---|
| Admitted by the draft's rules | 497 |
| Admitted by condition | 655 |
| Admitted, but valid in some blocks only | 0 |
| Refused | 2,345 |
| Refused, and valid in some blocks only | 794 |

Of the refused wallets that enter code that can change, 113 are valid in some blocks only; of those that ask about another account's row, 131. 780 wallets are refused for a handled halt and nothing else, and 245 of them are valid in some blocks only.

**The tests catch a weaker rule.** With the condition on the target removed, 27 random wallets and 6 cases fail. With `tx.sender` not required in the input, 40 random wallets and 2 cases fail. With the rule on halts removed, 131 random wallets, 3 cases and the two tests below fail. With the rule on halts limited to the `VERIFY` frame, the second test below fails.

**The fee recipient.** One transaction, found by search: its `VERIFY` frame enters shared code and approves only if a later call runs out of gas. It is valid in a block, and invalid in the block of the proposer whose fee recipient is the shared code. The rule on halts refuses it.

A second transaction does the same one frame earlier. Its deploy frame handles a call that runs out of gas unless the factory is the fee recipient, and deploys a proxy only then. Its `VERIFY` frame enters shared code and has no halt. A review of the first version of the rule found it, and the rule now covers the deploy frame.

## Limits

- Tested in one client's pool, with our own patch. Agreement between clients, gossip and load are not tested.
- The pool revalidates every pending transaction on each new head, so the tests say nothing about a pool that tracks dependencies.
- The Keystore's address and code are not fixed yet. We use `0x8571` and KBryan's build of the reference code.
- A reorg that removes the deployment of shared code invalidates every pending transaction that enters it. The draft has the same exposure for a shared delegate.
- A wallet's code decides when its account changes its rows. If it lets a third party trigger that, the third party pays one call per account, as for the wallet's own storage.
- The rule on halts refuses more than it must: also a handled halt that cannot depend on the proposer, such as a precompile that rejects its input.
- A transaction that makes neither call stays under the draft's rules. They admit a handled halt in the `VERIFY` frame of a delegated sender, and in a deploy frame that does not call the Keystore, and such a transaction can depend on the proposer (`TestVerifyBeneficiaryObservable` and `TestDeployBeneficiaryObservable` in the base).
- go-ethereum's `TestFrameKeyedAccountRevalidation` fails with EIPs#13025, before and after this change.
