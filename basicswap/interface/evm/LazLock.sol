// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// The token side of a LazSwap swap (docs/usdt.md).
///
/// A lock holds tokens for one swap. Whoever shows the secret number `y` behind the lock's
/// `secret` sends them to `to`; after `time` anyone may send them back to `owner`. Showing
/// `y` here is what publishing the claim is on a Bitcoin-style chain: it is the same `y`
/// that opens the other side's adaptor signature.
///
/// A deposit holds a seller's tokens while its listing is on the board. The listing's key
/// turns it into a lock, or sends it back, by signature, so the page that holds that key
/// needs no gas: anyone may deliver the signature.
///
/// Nobody owns this contract. It cannot be paused, changed or emptied, and every payment
/// goes to an address fixed when the tokens came in.
///
/// It is for tokens the site has vetted (USDT, USDC): ones whose balances change only by
/// transfers, by exactly the amount asked. It measures its own balance around every transfer
/// instead of believing a token's answer, so a token that answers wrongly cannot make it pay
/// twice; a token whose balances move by themselves can still leave it short.
contract LazLock {
    struct Deposit {
        address token;
        uint256 amount;
        address owner; // gets the tokens back
        address key; // the listing's key
        bytes32 salt;
    }

    struct Terms {
        address token;
        uint256 amount;
        address owner; // gets the tokens back after `time`
        address to; // gets `amount - fee` when y is shown
        uint256 fee;
        address feeTo; // gets `fee` then
        address secret; // the address of the point y·G
        address decliner; // a key that may send the tokens back early; zero for nobody
        uint64 time; // Unix time; the way back opens after it
        bytes32 salt;
    }

    uint8 public constant NONE = 0;
    uint8 public constant HELD = 1;
    uint8 public constant DONE = 2;

    /// A deposit's or a lock's state, by its id. An id is never used twice.
    mapping(bytes32 => uint8) public state;
    /// The `y` a lock was claimed with.
    mapping(bytes32 => uint256) public shown;
    /// Tokens a payment could not deliver, by token and receiver: `collect` sends them.
    mapping(address => mapping(address => uint256)) public owed;

    event Deposited(bytes32 indexed id, address token, uint256 amount, address owner, address key, bytes32 salt);
    event Cancelled(bytes32 indexed id);
    event Opened(bytes32 indexed deposit, bytes32 indexed lock);
    event Locked(bytes32 indexed id, Terms terms);
    event Claimed(bytes32 indexed id, uint256 y);
    event Refunded(bytes32 indexed id);
    event Declined(bytes32 indexed id);
    event Owed(address indexed token, address indexed to, uint256 amount);

    // secp256k1: the group's order and its generator's x. The generator's y is even.
    uint256 private constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    uint256 private constant GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    bytes32 private constant DOMAIN_TYPE =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant DEPOSIT_TYPE =
        keccak256("Deposit(address token,uint256 amount,address owner,address key,bytes32 salt)");
    bytes32 private constant TERMS_TYPE = keccak256(
        "Terms(address token,uint256 amount,address owner,address to,uint256 fee,address feeTo,address secret,address decliner,uint64 time,bytes32 salt)"
    );
    bytes32 private constant OPEN_TYPE = keccak256("Open(bytes32 deposit,bytes32 lock)");
    bytes32 private constant CANCEL_TYPE = keccak256("Cancel(bytes32 deposit)");
    bytes32 private constant DECLINE_TYPE = keccak256("Decline(bytes32 lock)");

    uint256 private entered = 1;

    modifier once() {
        require(entered == 1, "re-entered");
        entered = 2;
        _;
        entered = 1;
    }

    function depositId(Deposit calldata d) public pure returns (bytes32) {
        return keccak256(abi.encode(DEPOSIT_TYPE, d.token, d.amount, d.owner, d.key, d.salt));
    }

    function lockId(Terms calldata t) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                TERMS_TYPE, t.token, t.amount, t.owner, t.to, t.fee, t.feeTo, t.secret, t.decliner, t.time, t.salt
            )
        );
    }

    /// What a key signs, for this contract on this chain only.
    function digest(bytes32 structHash) public view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPE, keccak256("LazLock"), keccak256("1"), block.chainid, address(this)));
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function openDigest(bytes32 deposit_, bytes32 lock_) public view returns (bytes32) {
        return digest(keccak256(abi.encode(OPEN_TYPE, deposit_, lock_)));
    }

    function cancelDigest(bytes32 deposit_) public view returns (bytes32) {
        return digest(keccak256(abi.encode(CANCEL_TYPE, deposit_)));
    }

    function declineDigest(bytes32 lock_) public view returns (bytes32) {
        return digest(keccak256(abi.encode(DECLINE_TYPE, lock_)));
    }

    // ---- deposits ----

    /// Takes `d.amount` of the caller's tokens for a listing.
    function deposit(Deposit calldata d) external once {
        require(d.amount != 0 && _payable(d.token, d.owner) && d.key != address(0), "bad deposit");
        bytes32 id = depositId(d);
        require(state[id] == NONE, "used");
        state[id] = HELD;
        emit Deposited(id, d.token, d.amount, d.owner, d.key, d.salt);
        _pull(d.token, msg.sender, d.amount);
    }

    /// Sends a deposit back to its owner: on the listing key's signature, or the owner's call.
    function cancel(Deposit calldata d, bytes calldata sig) external once {
        bytes32 id = depositId(d);
        require(state[id] == HELD, "not held");
        require(msg.sender == d.owner || _signer(cancelDigest(id), sig) == d.key, "not allowed");
        state[id] = DONE;
        emit Cancelled(id);
        _pay(d.token, d.owner, d.amount);
    }

    /// Turns a whole deposit into the lock `t`, on the listing key's signature.
    function open(Deposit calldata d, Terms calldata t, bytes calldata sig) external once {
        bytes32 from = depositId(d);
        require(state[from] == HELD, "not held");
        require(t.token == d.token && t.amount == d.amount && t.owner == d.owner, "not the deposit");
        bytes32 id = _hold(t);
        require(_signer(openDigest(from, id), sig) == d.key, "not allowed");
        state[from] = DONE;
        emit Opened(from, id);
    }

    // ---- locks ----

    /// Locks `t.amount` of the caller's tokens.
    function lock(Terms calldata t) external once {
        _hold(t);
        _pull(t.token, msg.sender, t.amount);
    }

    /// Shows `y` and pays the lock out. Anyone may call; the tokens go where the lock says.
    function claim(Terms calldata t, uint256 y) external once {
        bytes32 id = lockId(t);
        require(state[id] == HELD, "not held");
        require(_pointAddress(y) == t.secret, "not the secret");
        state[id] = DONE;
        shown[id] = y;
        emit Claimed(id, y);
        _pay(t.token, t.feeTo, t.fee);
        _pay(t.token, t.to, t.amount - t.fee);
    }

    /// Sends an unclaimed lock back to its owner once its time has passed. Anyone may call.
    function refund(Terms calldata t) external once {
        bytes32 id = lockId(t);
        require(state[id] == HELD, "not held");
        require(block.timestamp > t.time, "too early");
        state[id] = DONE;
        emit Refunded(id);
        _pay(t.token, t.owner, t.amount);
    }

    /// Sends an unclaimed lock back to its owner at once, on the decliner's signature.
    function decline(Terms calldata t, bytes calldata sig) external once {
        bytes32 id = lockId(t);
        require(state[id] == HELD, "not held");
        require(t.decliner != address(0) && _signer(declineDigest(id), sig) == t.decliner, "not allowed");
        state[id] = DONE;
        emit Declined(id);
        _pay(t.token, t.owner, t.amount);
    }

    /// Sends `to` the tokens an earlier payment could not deliver. Anyone may call.
    function collect(address token, address to) external once {
        uint256 amount = owed[token][to];
        require(amount != 0, "nothing owed");
        owed[token][to] = 0;
        require(_send(token, to, amount), "not sent");
    }

    // ---- inside ----

    function _hold(Terms calldata t) private returns (bytes32 id) {
        require(
            t.amount != 0 && t.fee <= t.amount && _payable(t.token, t.owner) && _payable(t.token, t.to) && t.secret != address(0)
                && (t.fee == 0 || _payable(t.token, t.feeTo)),
            "bad terms"
        );
        // No lock is made once its own time has passed: a signed `Open` that was kept back
        // cannot make one after the seller has stopped waiting for it.
        require(block.timestamp <= t.time, "late");
        id = lockId(t);
        require(state[id] == NONE, "used");
        state[id] = HELD;
        emit Locked(id, t);
    }

    /// The address of y·G, or zero when `y` is no secret key. `ecrecover(h, v, r, s)` gives
    /// the address of (s·R − h·G)/r for the point R with x = r: with R = G, h = 0 and
    /// s = y·r that is y·G.
    function _pointAddress(uint256 y) private pure returns (address) {
        if (y == 0 || y >= N) return address(0);
        return ecrecover(bytes32(0), 27, bytes32(GX), bytes32(mulmod(y, GX, N)));
    }

    /// Not nobody, not this contract (a payment to itself would move nothing) and not the
    /// token (coins sent to the token's own address stay there for good).
    function _payable(address token, address who) private view returns (bool) {
        return who != address(0) && who != address(this) && who != token;
    }

    function _signer(bytes32 hash, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        return ecrecover(hash, uint8(sig[64]), bytes32(sig[0:32]), bytes32(sig[32:64]));
    }

    /// Takes exactly `amount` from `from`, or reverts: a token that keeps a cut is refused.
    function _pull(address token, address from, uint256 amount) private {
        require(token.code.length != 0, "no token");
        uint256 before = _balance(token);
        (bool ok,) = token.call(abi.encodeWithSelector(0x23b872dd, from, address(this), amount));
        require(ok, "not paid");
        require(_balance(token) - before == amount, "short");
    }

    /// Pays, or records the debt when the token will not deliver (a blocked receiver, say),
    /// so that a claim, once made, stays made.
    function _pay(address token, address to, uint256 amount) private {
        if (amount == 0) return;
        if (!_send(token, to, amount)) {
            owed[token][to] += amount;
            emit Owed(token, to, amount);
        }
    }

    /// Whether `amount` left. The token's answer is not asked: tokens answer true, nothing
    /// (USDT on Ethereum) or false, and this contract's own balance is what counts. A token
    /// that takes any other amount stops the call.
    function _send(address token, address to, uint256 amount) private returns (bool) {
        uint256 before = _balance(token);
        (bool ok,) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        ok;
        uint256 left = _balance(token);
        if (left == before) return false;
        require(left < before && before - left == amount, "odd token");
        return true;
    }

    function _balance(address token) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeWithSelector(0x70a08231, address(this)));
        require(ok && ret.length == 32, "no balance");
        return abi.decode(ret, (uint256));
    }
}
