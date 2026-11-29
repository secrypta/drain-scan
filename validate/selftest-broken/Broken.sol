// SPDX-License-Identifier: MIT
// Deliberately does not compile (unresolvable import): the action must report exit 2, never "clean".
pragma solidity ^0.8.20;
import "@missing/Missing.sol";
contract Broken {}
