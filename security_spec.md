# Security Specification: Lost & Found Custody Ledger (No-Auth Mode)

## 1. Data Invariants
1. **Initial & Terminal State Machine**: Newly created items in `/lostItems/{itemId}` must start strictly with `status == "보관중"`. Once `status == "반환 완료"`, the document is in a terminal state and cannot be reverted or modified further.
2. **Strict Schema & Bounds**: Only `itemName` (1..100 chars), `category` (1..50 chars), `foundLocation` (1..120 chars), `status` (`"보관중"` or `"반환 완료"`), `createdAt` (`request.time`), and `updatedAt` (`request.time`) are permitted.
3. **Action-Based Updates**: Updates may only perform the `MarkReturned` action, altering solely `['status', 'updatedAt']` while transitioning from `'보관중'` to `'반환 완료'`.
4. **Path ID & Timestamp Integrity**: Document IDs must match `^[a-zA-Z0-9_\-]+$` (max 128 chars), and timestamps must equal `request.time`.

## 2. Attack Payloads Verified
1. **State Shortcutting on Create**: Create `/lostItems/item_1` with `status: "반환 완료"`. -> Must fail (`PERMISSION_DENIED`).
2. **Ghost Field Injection (Shadow Write)**: Create `/lostItems/item_1` including extra field `isAdmin: true`. -> Must fail (`PERMISSION_DENIED`).
3. **Client-Spoofed Timestamp**: Create `/lostItems/item_1` with `createdAt: Timestamp(2020-01-01)`. -> Must fail (`PERMISSION_DENIED`).
4. **Resource Poisoning (Oversized String)**: Create `/lostItems/item_1` with `itemName` length > 100 chars. -> Must fail (`PERMISSION_DENIED`).
5. **Path ID Poisoning**: Create `/lostItems/bad$id!chars` -> Must fail (`PERMISSION_DENIED`).
6. **Immutable Field Mutation**: Update `item_1` trying to alter `itemName` or `createdAt`. -> Must fail (`PERMISSION_DENIED`).
7. **Terminal State Violation**: Update `item_1` whose `existing().status == "반환 완료"` back to `"보관중"`. -> Must fail (`PERMISSION_DENIED`).
