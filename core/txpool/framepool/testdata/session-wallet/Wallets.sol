// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanAccountBase} from "./LeanAccountBase.sol";

/// A wallet on LeanAccountBase with one extension, as lean-account#27 describes it. Used in the pool tests of
/// go-ethereum only for its runtime code.
contract SessionWallet is LeanAccountBase {
    address private constant SESSIONS = address(0x5e55);

    function _extensionFor(bytes4 selector) internal pure override returns (address) {
        return selector == bytes4(keccak256("redeemDelegations(bytes[],bytes32[],bytes[])")) ? SESSIONS : address(0);
    }
}
