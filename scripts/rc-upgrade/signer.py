import asyncio
import hashlib
import json
from urllib.parse import urlencode, urlsplit

from nostr_sdk import (
    EventBuilder, Keys, Kind, Nip44Version, PublicKey, Tag, UnsignedEvent,
    nip44_decrypt, nip44_encrypt,
)
from websockets.asyncio.client import connect


class Signer:
    def __init__(self, relay):
        endpoint = urlsplit(relay)
        if endpoint.scheme != "ws" or endpoint.hostname != "127.0.0.1" or not endpoint.port:
            raise ValueError("test signer requires the run-owned loopback relay")
        self._relay = relay
        self._remote = Keys.generate()
        self._user = Keys.generate()
        self._client = None
        self._recipient = None
        self._blocked_welcome = None
        self._refusing = False
        self.refusal = asyncio.Event()
        self.resumed = asyncio.Event()
        self.uri = f"bunker://{self._remote.public_key().to_hex()}?" + urlencode({"relay": relay})

    async def __aenter__(self):
        async with asyncio.timeout(5):
            self._socket = await connect(self._relay, proxy=None)
            try:
                await self._socket.send(json.dumps([
                    "REQ", "signer", {"kinds": [24133], "#p": [self._remote.public_key().to_hex()]},
                ]))
                while json.loads(await self._socket.recv()) != ["EOSE", "signer"]:
                    pass
            except BaseException:
                await self._socket.close()
                raise
        self._task = asyncio.create_task(self._serve())
        return self

    async def __aexit__(self, *_exc):
        self._task.cancel()
        try:
            (result,) = await asyncio.gather(self._task, return_exceptions=True)
            if isinstance(result, Exception):
                raise RuntimeError("test signer request failed")
        finally:
            await self._socket.close()

    def refuse_welcome(self, recipient):
        self._recipient = recipient
        self._refusing = True

    def release(self):
        self._refusing = False

    def _welcome_fingerprint(self, method, params):
        if (method != "nip44_encrypt" or self._recipient is None
                or PublicKey.parse(params[0]).to_hex() != self._recipient):
            return None
        rumor = json.loads(params[1])
        if rumor.get("kind") != 444:
            return None
        # The recovered rumor gets a new timestamp and event ID. Compare what was sealed.
        payload = [rumor["pubkey"], rumor["tags"], rumor["content"]]
        return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode()).digest()

    async def _serve(self):
        seen = set()
        async for frame in self._socket:
            message = json.loads(frame)
            if len(message) != 3 or message[:2] != ["EVENT", "signer"]:
                continue
            event = message[2]
            if event["id"] in seen:
                continue
            seen.add(event["id"])
            sender = PublicKey.parse(event["pubkey"])
            request = json.loads(nip44_decrypt(self._remote.secret_key(), sender, event["content"]))
            method = request["method"]
            params = request["params"]
            response = {"id": request["id"]}
            if method == "connect" and self._client is None:
                self._client = sender.to_hex()
            if sender.to_hex() != self._client:
                response["error"] = "unexpected pairing key"
            else:
                fingerprint = self._welcome_fingerprint(method, params)
                if fingerprint is not None and self._refusing:
                    self._blocked_welcome = self._blocked_welcome or fingerprint
                    response["error"] = "user rejected"
                    self.refusal.set()
                else:
                    response["result"] = self._answer(method, params)
                    if fingerprint is not None and fingerprint == self._blocked_welcome:
                        self.resumed.set()
            content = nip44_encrypt(self._remote.secret_key(), sender, json.dumps(response), Nip44Version.V2)
            reply = EventBuilder(Kind(24133), content).tags([Tag.public_key(sender)]).sign_with_keys(self._remote)
            await self._socket.send(json.dumps(["EVENT", json.loads(reply.as_json())]))

    def _answer(self, method, params):
        match method:
            case "connect" | "logout":
                return "ack"
            case "ping":
                return "pong"
            case "get_public_key":
                return self._user.public_key().to_hex()
            case "switch_relays":
                return json.dumps([self._relay])
            case "sign_event":
                unsigned = json.loads(params[0])
                unsigned.setdefault("pubkey", self._user.public_key().to_hex())
                return UnsignedEvent.from_json(json.dumps(unsigned)).sign_with_keys(self._user).as_json()
            case "nip44_encrypt":
                return nip44_encrypt(self._user.secret_key(), PublicKey.parse(params[0]), params[1], Nip44Version.V2)
            case "nip44_decrypt":
                return nip44_decrypt(self._user.secret_key(), PublicKey.parse(params[0]), params[1])
            case _:
                raise RuntimeError("test signer received an unsupported request")
