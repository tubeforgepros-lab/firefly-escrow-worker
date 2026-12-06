import json
import os
from pathlib import Path
import httpx
from solcx import compile_standard, install_solc

FIREFLY_API = os.environ.get("FIREFLY_API", "http://localhost:5000/api/v1/namespaces/default")
WEBHOOK_URL = os.environ.get("WEBHOOK_URL", "http://docker.internal")
WEBHOOK_SECRET = os.environ["FIREFLY_WEBHOOK_SECRET"]
POOL_NAME = os.environ.get("TOKEN_POOL_NAME", "usd-settlement")
SOL_FILE = Path("EscrowLedger.sol")
CONFIG_OUT = Path("escrow_config.json")

def compile_contract(sol_path: Path) -> tuple[str, list]:
    install_solc("0.8.20")
    source = sol_path.read_text()
    compiled = compile_standard(
        {
            "language": "Solidity",
            "sources": {sol_path.name: {"content": source}},
            "settings": {
                "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}}
            },
        },
        solc_version="0.8.20",
    )
    contract_data = compiled["contracts"][sol_path.name]["EscrowLedger"]
    return "0x" + contract_data["evm"]["bytecode"]["object"], contract_data["abi"]

def get_or_create_pool(client: httpx.Client) -> str:
    resp = client.get(f"{FIREFLY_API}/tokens/pools/{POOL_NAME}")
    if resp.status_code == 404:
        resp = client.post(
            f"{FIREFLY_API}/tokens/pools?confirm=true",
            json={"name": POOL_NAME, "type": "fungible", "symbol": "USDS"},
        )
    resp.raise_for_status()
    pool = resp.json()
    token_addr = pool.get("info", {}).get("address") or pool.get("locator")
    if not token_addr or not token_addr.startswith("0x"):
        raise RuntimeError(f"Could not extract ERC-20 address from pool: {pool}")
    return token_addr

def main():
    bytecode, abi = compile_contract(SOL_FILE)

    with httpx.Client(timeout=30.0) as client:
        token_address = get_or_create_pool(client)
        print(f"Token pool '{POOL_NAME}' ERC-20 address: {token_address}")

        deploy_resp = client.post(
            f"{FIREFLY_API}/contracts/deploy?confirm=true",
            json={"contract": bytecode, "definition": abi, "input": [token_address]},
        )
        deploy_resp.raise_for_status()
        escrow_address = deploy_resp.json()["output"]["contractLocation"]["address"]
        print(f"Deployed EscrowLedger at: {escrow_address}")

        gen_resp = client.post(
            f"{FIREFLY_API}/contracts/interfaces/generate",
            json={"name": "EscrowLedger", "version": "2.0.0", "input": {"abi": abi}},
        )
        gen_resp.raise_for_status()

        ffi_resp = client.post(
            f"{FIREFLY_API}/contracts/interfaces?confirm=true",
            json=gen_resp.json(),
        )
        if ffi_resp.status_code == 409:
            ffi_resp = client.get(f"{FIREFLY_API}/contracts/interfaces/EscrowLedger/2.0.0")
        ffi_resp.raise_for_status()
        ffi_id = ffi_resp.json()["id"]

        api_resp = client.post(
            f"{FIREFLY_API}/apis?confirm=true",
            json={
                "name": "escrow",
                "interface": {"id": ffi_id},
                "location": {"address": escrow_address},
            },
        )
        if api_resp.status_code not in (200, 201, 409):
            api_resp.raise_for_status()

        approval_resp = client.post(
            f"{FIREFLY_API}/tokens/approvals?confirm=true",
            json={"pool": POOL_NAME, "operator": escrow_address, "approved": True},
        )
        approval_resp.raise_for_status()

        for event_name in ("EscrowLocked", "SplitPaid", "EscrowReleased", "EscrowRefunded"):
            listener_resp = client.post(
                f"{FIREFLY_API}/contracts/listeners",
                json={
                    "interface": {"id": ffi_id},
                    "location": {"address": escrow_address},
                    "eventPath": event_name,
                    "topic": "escrow-lifecycle",
                },
            )
            if listener_resp.status_code not in (200, 201, 409):
                listener_resp.raise_for_status()

        sub_resp = client.post(
            f"{FIREFLY_API}/subscriptions",
            json={
                "name": "python-escrow-reconciler",
                "transport": "webhooks",
                "filter": {
                    "events": "blockchain_event_received",
                    "topic": "escrow-lifecycle",
                },
                "options": {
                    "url": WEBHOOK_URL,
                    "withData": True,
                    "headers": {"X-Webhook-Secret": WEBHOOK_SECRET},
                },
            },
        )
        if sub_resp.status_code not in (200, 201, 409):
            sub_resp.raise_for_status()

    CONFIG_OUT.write_text(
        json.dumps(
            {
                "token_address": token_address,
                "escrow_address": escrow_address,
                "ffi_id": ffi_id,
            },
            indent=2,
        )
    )
    print(f"Bootstrap complete. Saved {CONFIG_OUT}")

if __name__ == "__main__":
    main()
