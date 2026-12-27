#!/usr/bin/env python3
"""Describe or, after execution approval, run one bounded loopback Engine probe."""

import argparse
import base64
from copy import deepcopy
import hashlib
import hmac
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import socket
import subprocess
import time


V5 = "engine_newPayloadV5"
FCU = "engine_forkchoiceUpdatedV4"
HOST = "127.0.0.1"
ENGINE_PORT = 18551
RETH_PEER_PORT = 18548


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def commands(client, binary, run, genesis, prefix, chain_id):
    database, jwt = run / "database", run / "jwt.hex"
    auth = [
        "--authrpc.addr", HOST, "--authrpc.port", str(ENGINE_PORT),
        "--authrpc.jwtsecret", str(jwt), "--ipcdisable",
    ]
    if client == "geth":
        return (
            [str(binary), "--datadir", str(database), "init", str(genesis)],
            [str(binary), "--datadir", str(database), "import", str(prefix)],
            [str(binary), "--config", str(run / "geth.toml"), "--datadir", str(database),
             "--networkid", str(chain_id), "--syncmode", "full", "--nat", "none",
             "--discovery.dns", "", "--authrpc.vhosts", HOST, *auth],
        )
    base = ["--datadir", str(database), "--chain", str(genesis)]
    return (
        [str(binary), "init", *base],
        [str(binary), "import", *base, "--fail-on-invalid-block", str(prefix)],
        [str(binary), "node", *base, *auth, "--disable-discovery", "--addr", HOST,
         "--port", str(RETH_PEER_PORT), "--max-outbound-peers", "0", "--max-inbound-peers", "0",
         "--no-persist-peers", "--disable-tx-gossip", "--nat", "none"],
    )


def jwt_token(secret):
    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=")
    header = encode(b'{"alg":"HS256","typ":"JWT"}')
    claims = encode(json.dumps({"iat": int(time.time())}).encode())
    data = b".".join((header, claims))
    signature = encode(hmac.digest(secret, data, "sha256"))
    return b".".join((data, signature)).decode()


class Engine:
    def __init__(self, client, secret, log):
        self.client = client
        self.port = ENGINE_PORT
        self.secret = secret
        self.log = log
        self.number = 0
        self.deadline = time.monotonic() + 120

    def request(self, method, params):
        self.number += 1
        message = {"jsonrpc": "2.0", "id": self.number, "method": method, "params": params}
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("Engine experiment reached its RPC time budget")
        connection = HTTPConnection(HOST, self.port, timeout=min(12, remaining))
        try:
            connection.request("POST", "/", json.dumps(message), {
                "Authorization": "Bearer " + jwt_token(self.secret), "Content-Type": "application/json",
            })
            http = connection.getresponse()
            if http.status != 200:
                raise RuntimeError(f"{method}: unexpected HTTP status {http.status}")
            response = json.loads(http.read())
        finally:
            connection.close()
        if response.get("jsonrpc") != "2.0" or response.get("id") != self.number:
            raise RuntimeError(f"{method}: JSON-RPC identity mismatch")
        self.log.write(json.dumps({"request": message, "response": response}) + "\n")
        self.log.flush()
        return response

    def result(self, method, params):
        response = self.request(method, params)
        if "error" in response:
            raise RuntimeError(f"{method}: {response['error']}")
        return response["result"]


def status_is_valid(result, block_hash, label):
    if result.get("status") != "VALID" or result.get("latestValidHash") != block_hash:
        raise RuntimeError(f"{label}: expected VALID for {block_hash}, received {result}")


def require_head(engine, expected):
    actual = engine.result("eth_getBlockByNumber", ["latest", False])
    if actual is None or any(actual.get(name) != value for name, value in expected.items()):
        raise RuntimeError(f"canonical header differs: expected {expected}, got {actual}")


def select_head(engine, block_hash, checkpoint):
    response = engine.result(FCU, [{
        "headBlockHash": block_hash, "safeBlockHash": checkpoint, "finalizedBlockHash": checkpoint,
    }, None, None])
    status_is_valid(response["payloadStatus"], block_hash, FCU)
    if response.get("payloadId") is not None:
        raise RuntimeError("head-only forkchoice unexpectedly started payload building")


def check_block(engine, case):
    payload = case["wire"][0]
    fields = ("blockHash", "parentHash", "stateRoot", "receiptsRoot", "gasUsed")
    expected = {name: payload[name] for name in fields}
    expected["hash"] = expected.pop("blockHash")
    require_head(engine, expected)
    receipts = engine.result("eth_getBlockReceipts", [payload["blockHash"]])
    if receipts is None or len(receipts) != len(case["receipts"]):
        raise RuntimeError("receipt count differs")
    for actual, witness, tx in zip(receipts, case["receipts"], case["transaction_hashes"], strict=True):
        view = {
            "status": actual["status"],
            "cumulativeGasUsed": actual["cumulativeGasUsed"],
            "logs": [
                {key: log[key] for key in ("address", "topics", "data")}
                for log in actual["logs"]
            ],
        }
        if view != witness or actual["transactionHash"] != tx or actual["blockHash"] != payload["blockHash"]:
            raise RuntimeError(f"receipt differs for {tx}")


def reject_mutations(engine, case, cutoff):
    wrong_requests = deepcopy(case["wire"])
    batch = bytearray.fromhex(wrong_requests[3][0][2:])
    batch[-1] ^= 1
    wrong_requests[3][0] = "0x" + batch.hex()
    wrong_beacon_parent = deepcopy(case["wire"])
    value = bytearray.fromhex(wrong_beacon_parent[2][2:])
    value[-1] ^= 1
    wrong_beacon_parent[2] = "0x" + value.hex()
    wrong_bal = deepcopy(case["wire"])
    wrong_bal[0]["blockAccessList"] = "0xc0"
    for label, payload in (
        ("changed request", wrong_requests), ("changed beacon parent", wrong_beacon_parent), ("changed BAL", wrong_bal),
    ):
        result = engine.result(V5, payload)
        if result.get("status") not in {"INVALID", "INVALID_BLOCK_HASH"}:
            raise RuntimeError(f"{label}: expected rejection, received {result}")
        require_head(engine, {"hash": cutoff})


def reject_retired(engine, fixture):
    prefix = fixture["cases"]["prefix"]["verified"]["block_hash"]
    for kind, wire in fixture["retired_cutoff_controls"].items():
        response = engine.request(V5, wire)
        error = response.get("error", {})
        # Geth puts the guard reason in message. Reth attaches it as error data.
        detail = error.get("message", "") if engine.client == "geth" else json.dumps(error.get("data"))
        if error.get("code") != -32602 or "retired execution request type" not in detail:
            raise RuntimeError(f"{kind}: did not reach the {engine.client} retired-request guard: {response}")
        require_head(engine, {"hash": prefix})


def run_sealed(engine, fixture):
    cases = fixture["cases"]
    cutoff = cases["cutoff"]["verified"]["block_hash"]
    reject_retired(engine, fixture)
    for case_id in fixture["aligned_order"][1:]:
        case = cases[case_id]
        block_hash = case["verified"]["block_hash"]
        if case_id == "next":
            reject_mutations(engine, case, cutoff)
        status_is_valid(engine.result(V5, case["wire"]), block_hash, case_id)
        select_head(engine, block_hash, cutoff)
        check_block(engine, case)

    # Admit the other signed child of cutoff under the same Engine instance.
    original = cases["original-next"]
    sibling = original["verified"]["block_hash"]
    status_is_valid(engine.result(V5, original["wire"]), sibling, "competing original sibling")
    select_head(engine, sibling, cutoff)
    check_block(engine, original)
    reset = cases["cap-reset"]
    select_head(engine, reset["verified"]["block_hash"], cutoff)
    check_block(engine, reset)


def run_wrong_seal(engine, fixture):
    prefix, cutoff = (fixture["cases"][name] for name in ("prefix", "cutoff"))
    prefix_hash = prefix["verified"]["block_hash"]
    unknown = engine.result(V5, fixture["cases"]["cap-reset"]["wire"])
    if unknown.get("status") not in {"SYNCING", "ACCEPTED"}:
        raise RuntimeError(f"unknown parent was not deferred: {unknown}")
    require_head(engine, {"hash": prefix_hash})
    rejected = engine.result(V5, cutoff["wire"])
    if rejected.get("status") != "INVALID" or "migration parent" not in (rejected.get("validationError") or "").lower():
        raise RuntimeError(f"expected cutoff rejection at migration parent validation, received {rejected}")
    require_head(engine, {"hash": prefix_hash})


def check_listeners(node, client, run):
    allowed = {f"{HOST}:{ENGINE_PORT}"}
    if client == "reth":
        allowed.add(f"{HOST}:{RETH_PEER_PORT}")
    result = subprocess.run(
        ["/usr/sbin/lsof", "-nP", "-a", "-p", str(node.pid), "-i"],
        capture_output=True, text=True, timeout=5,
    )
    if result.returncode == 1 and not result.stdout and not result.stderr:
        return False
    result.check_returncode()
    (run / "listeners.txt").write_text(result.stdout)
    rows = [row.split() for row in result.stdout.splitlines()[1:]]
    listeners = set()
    for row in rows:
        if len(row) < 10 or row[-1] != "(LISTEN)" or row[-2] not in allowed:
            raise RuntimeError(f"unexpected client socket: {' '.join(row)}")
        listeners.add(row[-2])
    return f"{HOST}:{ENGINE_PORT}" in listeners


def ready(engine, node, run):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if node.poll() is not None:
            raise RuntimeError(f"client exited before Engine readiness ({node.returncode})")
        if check_listeners(node, engine.client, run):
            try:
                supported = engine.result("engine_exchangeCapabilities", [[V5, FCU]])
            except ConnectionRefusedError:
                pass
            else:
                if not {V5, FCU}.issubset(supported):
                    raise RuntimeError(f"required Engine methods missing from {supported}")
                return
        time.sleep(0.2)
    raise RuntimeError("Engine readiness timed out")


def verify_closed(client, run):
    ports = [ENGINE_PORT, RETH_PEER_PORT] if client == "reth" else [ENGINE_PORT]
    for port in ports:
        result = subprocess.run(
            ["/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"],
            capture_output=True, text=True, timeout=5,
        )
        if result.returncode != 1 or result.stdout or result.stderr:
            raise RuntimeError(f"listener closure could not be verified at port {port}")
    (run / "listener-closure.txt").write_text("No listeners remain on the approved ports.\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", choices=("geth", "reth"))
    parser.add_argument("profile", choices=("sealed", "wrong_seal"))
    parser.add_argument("binary", type=Path)
    parser.add_argument("binary_sha256")
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("sample_sha256")
    parser.add_argument("run_directory", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--describe", action="store_true")
    mode.add_argument("--execute", action="store_true", help="start the client only after execution approval")
    args = parser.parse_args()
    binary = args.binary.resolve()
    sample = args.fixtures / "engine-sample.json"
    if sha(binary) != args.binary_sha256 or sha(sample) != args.sample_sha256:
        raise ValueError("client binary or fixture digest differs")
    fixture = json.loads(sample.read_text())
    run = args.run_directory.resolve()
    genesis = (args.fixtures / {
        "sealed": "sealed-genesis.json", "wrong_seal": "wrong-seal-genesis.json",
    }[args.profile]).resolve()
    if sha(genesis) != fixture["genesis_sha256"][args.profile]:
        raise ValueError("genesis digest differs")
    prefix = (args.fixtures / "prefix.rlp").resolve()
    if sha(prefix) != fixture["prefix_rlp_sha256"]:
        raise ValueError("prefix RLP digest differs")
    initialize, seed, start = commands(args.client, binary, run, genesis, prefix, fixture["chain_id"])
    if args.describe:
        print(json.dumps({"init": initialize, "import_prefix": seed, "start": start,
                          "engine": f"http://{HOST}:{ENGINE_PORT}"}, indent=2))
        return
    if time.time() < max(int(case["wire"][0]["timestamp"], 16) for case in fixture["cases"].values()):
        raise ValueError("local clock precedes the latest signed fixture block")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((HOST, ENGINE_PORT))
    if args.client == "reth":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((HOST, RETH_PEER_PORT))
    run.mkdir(mode=0o700)
    secret = secrets.token_bytes(32)
    jwt = run / "jwt.hex"
    jwt.touch(mode=0o600)
    jwt.write_text(secret.hex() + "\n")
    if args.client == "geth":
        (run / "geth.toml").write_text(
            '[Node.P2P]\nListenAddr = ""\nNoDial = true\nMaxPeers = 0\nNoDiscovery = true\n'
            'DiscoveryV4 = false\nDiscoveryV5 = false\nBootstrapNodes = []\n'
            'BootstrapNodesV5 = []\nStaticNodes = []\nTrustedNodes = []\n'
        )
    environment = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(run), "TMPDIR": str(run)}
    with (run / "init.log").open("w") as log:
        subprocess.run(initialize, cwd=run, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
    with (run / "import.log").open("w") as log:
        subprocess.run(seed, cwd=run, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=60, check=True)
    with (run / "client.log").open("w") as log, (run / "engine.jsonl").open("w") as wire:
        node = subprocess.Popen(start, cwd=run, env=environment, stdout=log, stderr=subprocess.STDOUT)
        try:
            engine = Engine(args.client, secret, wire)
            ready(engine, node, run)
            if int(engine.result("eth_chainId", []), 16) != fixture["chain_id"]:
                raise RuntimeError("Engine endpoint chain ID differs")
            genesis_block = engine.result("eth_getBlockByNumber", ["0x0", False])
            if genesis_block is None or genesis_block.get("hash") != fixture["genesis_hash"]:
                raise RuntimeError("Engine endpoint genesis differs")
            check_block(engine, fixture["cases"]["prefix"])
            (run_sealed if args.profile == "sealed" else run_wrong_seal)(engine, fixture)
        finally:
            if node.poll() is None:
                node.terminate()
                try:
                    node.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    node.kill()
                    node.wait(timeout=10)
            verify_closed(args.client, run)


if __name__ == "__main__":
    main()
