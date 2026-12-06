// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

contract EscrowLedger {
    enum State { NONE, LOCKED, RELEASED, REFUNDED }

    struct SplitRecipient {
        address account;
        uint16 bps;
    }

    struct Escrow {
        address payer;
        address arbiter;
        uint256 amount;
        State state;
    }

    uint8 public constant MAX_RECIPIENTS = 10;
    uint16 public constant TOTAL_BPS = 10_000;

    IERC20 public immutable token;

    mapping(string => Escrow) public escrows;
    mapping(string => SplitRecipient[]) private escrowSplits;

    event EscrowLocked(
        string escrowId,
        address indexed payer,
        uint256 amount,
        uint256 recipientCount
    );
    event SplitPaid(
        string escrowId,
        address indexed recipient,
        uint16 bps,
        uint256 paidAmount
    );
    event EscrowReleased(string escrowId, uint256 totalAmount);
    event EscrowRefunded(string escrowId, address indexed payer, uint256 amount);

    constructor(address tokenAddress) {
        require(tokenAddress != address(0), "Invalid token address");
        token = IERC20(tokenAddress);
    }

    function lockEscrow(
        string calldata escrowId,
        address arbiter,
        uint256 amount,
        SplitRecipient[] calldata splits
    ) external {
        require(escrows[escrowId].state == State.NONE, "Escrow already exists");
        require(amount > 0, "Amount must be positive");
        require(splits.length > 0 && splits.length <= MAX_RECIPIENTS, "Invalid split count");

        uint256 bpsSum = 0;
        for (uint256 i = 0; i < splits.length; i++) {
            require(splits[i].account != address(0), "Invalid recipient address");
            require(splits[i].bps > 0, "Split bps must be positive");
            bpsSum += splits[i].bps;
            escrowSplits[escrowId].push(splits[i]);
        }
        require(bpsSum == TOTAL_BPS, "Splits must sum to 10000 bps");

        escrows[escrowId] = Escrow(msg.sender, arbiter, amount, State.LOCKED);

        require(token.transferFrom(msg.sender, address(this), amount), "Token lock failed");

        emit EscrowLocked(escrowId, msg.sender, amount, splits.length);
    }

    function releaseEscrow(string calldata escrowId) external {
        Escrow storage item = escrows[escrowId];
        require(item.state == State.LOCKED, "Not locked");
        require(msg.sender == item.payer || msg.sender == item.arbiter, "Unauthorized");

        item.state = State.RELEASED;

        SplitRecipient[] storage splits = escrowSplits[escrowId];
        uint256 count = splits.length;
        uint256 remaining = item.amount;

        for (uint256 i = 0; i < count; i++) {
            uint256 payout;
            if (i == count - 1) {
                payout = remaining;
            } else {
                payout = (item.amount * uint256(splits[i].bps)) / TOTAL_BPS;
                remaining -= payout;
            }

            if (payout > 0) {
                require(token.transfer(splits[i].account, payout), "Split transfer failed");
            }

            emit SplitPaid(escrowId, splits[i].account, splits[i].bps, payout);
        }

        emit EscrowReleased(escrowId, item.amount);
    }

    function refundEscrow(string calldata escrowId) external {
        Escrow storage item = escrows[escrowId];
        require(item.state == State.LOCKED, "Not locked");
        require(msg.sender == item.arbiter || msg.sender == item.payer, "Unauthorized");

        item.state = State.REFUNDED;

        require(token.transfer(item.payer, item.amount), "Token refund failed");

        emit EscrowRefunded(escrowId, item.payer, item.amount);
    }

    function getEscrow(string calldata escrowId)
        external
        view
        returns (Escrow memory escrow, SplitRecipient[] memory splits)
    {
        return (escrows[escrowId], escrowSplits[escrowId]);
    }
}
