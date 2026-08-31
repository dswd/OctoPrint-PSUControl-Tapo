import json, time, uuid, logging
import os, os.path
from base64 import b64encode, b64decode
import requests
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.Hash import SHA256, SHA1
from Crypto.Random import get_random_bytes
import hashlib

log = logging.getLogger(__name__)

# Matches python-kasa's transport default. The plugs are slow to answer while they are
# busy switching, and anything shorter turns a working device into a read timeout.
DEFAULT_TIMEOUT = 5

# Wait between the first attempt and the single retry in Device.request().
RETRY_DELAY = 0.5

# Payload keys that carry credentials and must never reach the log.
_SENSITIVE_KEYS = ("username", "password", "key", "token", "request", "response")


class TapoError(Exception):
    """Base class for every error raised by this module."""


class TapoAuthError(TapoError):
    """The device did not accept the configured credentials."""


class ThirdPartyBlockedError(TapoError):
    """The device refuses local API access and answers 403.

    Firmware 1.4.x turns the "Third-Party Compatibility" switch in the Tapo app off
    again after an update. While it is off the device answers 403 to /app/handshake1
    and no client-side change can work around it.
    """


class LegacyProtocolUnsupportedError(TapoError):
    """The device no longer speaks the legacy AES passthrough protocol.

    Firmware 1.4.x answers error_code 1003 to the old handshake and only speaks KLAP.
    """


def _redact(payload):
    """Return a copy of payload with credential-bearing values replaced, for logging."""
    if not isinstance(payload, dict):
        return payload
    return {
        k: "<redacted>" if k in _SENSITIVE_KEYS else _redact(v)
        for k, v in payload.items()
    }


def sha1(data: bytes) -> bytes:
    return SHA1.new(data).digest()

def sha256(data: bytes) -> bytes:
    return SHA256.new(data).digest()

class NewProtocol:
    """KLAP, the protocol current Tapo firmware speaks.

    Equivalent to python-kasa's KlapTransportV2.
    """

    def __init__(self, address: str, username: str, password: str,
                 timeout: float = DEFAULT_TIMEOUT, **kwargs):
        self.session = requests.Session() # single session, stores cookie
        self.address = address
        self.username = username
        self.password = password
        self.timeout = timeout
        self.key = None
        self.iv = None
        self.seq = None
        self.sig = None

    def calc_auth_hash(self, username: str, password: str) -> bytes:
        return sha256(sha1(username.encode()) + sha1(password.encode()))

    def _request_raw(self, path: str, data: bytes, params: dict = None):
        url = f"http://{self.address}/app/{path}"
        resp = self.session.post(url, data=data, timeout=self.timeout, params=params)
        if resp.status_code == 403:
            raise ThirdPartyBlockedError(
                f"{self.address} answered 403 to /app/{path}"
            )
        resp.raise_for_status()
        data = resp.content
        return data

    def _request(self, method: str, params: dict = None):
        if not self.key:
            self._initialize()
        payload = {
            "method": method
        }
        if params:
            payload["params"] = params
        log.debug(f"Request: {_redact(payload)}")
        # Encrypt payload and execute call
        encrypted = self._encrypt(json.dumps(payload).encode("UTF-8"))
        result = self._request_raw("request", encrypted, params={"seq": self.seq})
        # Unwrap and decrypt result
        data = json.loads(self._decrypt(result).decode("UTF-8"))
        # Check error code and get result
        if data["error_code"] != 0:
            log.error(f"Error: {data}")
            self.key = None
            raise TapoError(f"Error code: {data['error_code']}")
        result = data.get("result")
        log.debug(f"Response: {result}")
        return result

    def _encrypt(self, data: bytes):
        self.seq += 1
        seq = self.seq.to_bytes(4, "big", signed=True)
        # Add PKCS#7 padding
        pad_l = 16 - (len(data) % 16) 
        data = data + bytes([pad_l] * pad_l)
        # Encrypt data with key
        crypto = AES.new(self.key, AES.MODE_CBC, self.iv + seq)
        ciphertext = crypto.encrypt(data)
        # Signature
        sig = sha256(self.sig + seq + ciphertext)
        return sig + ciphertext

    def _decrypt(self, data: bytes):
        # Decrypt data with key
        seq = self.seq.to_bytes(4, "big", signed=True)
        crypto = AES.new(self.key, AES.MODE_CBC, self.iv + seq)
        data = crypto.decrypt(data[32:])

        # Remove PKCS#7 padding
        data = data[:-data[-1]] 
        return data

    def _initialize(self):
        # Start every handshake from an empty cookie jar so a stale TP_SESSIONID can
        # never leak into the new session. The device also hands out a TIMEOUT cookie
        # on handshake1 that it does not want back (see python-kasa's KlapTransport).
        self.session.cookies.clear()
        local_seed = get_random_bytes(16)
        response = self._request_raw("handshake1", local_seed)
        self.session.cookies.pop("TIMEOUT", None)
        remote_seed, server_hash = response[0:16], response[16:]
        auth_hash = None
        for creds in [(self.username, self.password), ("", ""), ("kasa@tp-link.net", "kasaSetup")]:
            ah = self.calc_auth_hash(*creds)
            local_seed_auth_hash = sha256(local_seed + remote_seed + ah)
            if local_seed_auth_hash == server_hash:
                auth_hash = ah
                log.debug(f"Authenticated with {creds[0]}")
                break
        if not auth_hash:
            raise TapoAuthError(f"{self.address} rejected the configured credentials")
        self._request_raw("handshake2", sha256(remote_seed + local_seed + auth_hash))
        self.key = sha256(b"lsk" + local_seed + remote_seed + auth_hash)[:16]
        ivseq = sha256(b"iv" + local_seed + remote_seed + auth_hash)
        self.iv = ivseq[:12]
        self.seq = int.from_bytes(ivseq[-4:], "big", signed=True)
        self.sig = sha256(b"ldk" + local_seed + remote_seed + auth_hash)[:28]
        log.debug(f"Initialized")


class OldProtocol:
    """The AES passthrough protocol used before KLAP.

    Firmware 1.4.x and later no longer support it and answer error_code 1003.
    """

    def __init__(self, address: str, username: str, password: str,
                 keypair_file: str = '/tmp/tapo.key', timeout: float = DEFAULT_TIMEOUT,
                 **kwargs):
        self.session = requests.Session() # single session, stores cookie
        self.terminal_uuid = str(uuid.uuid4())
        self.address = address
        self.username = username
        self.password = password
        self.keypair_file = keypair_file
        self.timeout = timeout
        self._create_keypair()
        self.key = None
        self.iv = None
        self.token = None

    def _create_keypair(self):
        if self.keypair_file and os.path.exists(self.keypair_file):
            with open(self.keypair_file, 'r') as f:
                self.keypair = RSA.importKey(f.read())
        else:
            # The protocol mandates a 1024 bit key, the device rejects anything else.
            self.keypair = RSA.generate(1024)
            if self.keypair_file:
                # This key authenticates us to the plug, keep it owner-readable only.
                fd = os.open(self.keypair_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(self.keypair.exportKey("PEM"))


    def _request_raw(self, method: str, params: dict = None):
        # Construct url, add token if we have one
        url = f"http://{self.address}/app"
        if self.token:
            url += f"?token={self.token}"

        # Construct payload, add params if given
        payload = {
            "method": method,
            "requestTimeMils": int(round(time.time() * 1000)),
            "terminalUUID": self.terminal_uuid
        }
        if params:
            payload["params"] = params
        log.debug(f"Request raw: {_redact(payload)}")

        # Execute call
        resp = self.session.post(url, json=payload, timeout=self.timeout)
        resp.raise_for_status()
        data = resp.json()

        # Check error code and get result
        if data["error_code"] != 0:
            self.key = None
            if data["error_code"] == 1003:
                raise LegacyProtocolUnsupportedError(
                    f"{self.address} answered error_code 1003, it only speaks KLAP"
                )
            log.error(f"Error: {data}")
            raise TapoError(f"Error code: {data['error_code']}")
        result = data.get("result")

        log.debug(f"Response raw: {result}")
        return result


    def _request(self, method: str, params: dict = None):
        if not self.key:
            self._initialize()

        # Construct payload, add params if given
        payload = {
            "method": method,
            "requestTimeMils": int(round(time.time() * 1000)),
            "terminalUUID": self.terminal_uuid
        }
        if params:
            payload["params"] = params
        log.debug(f"Request: {_redact(payload)}")

        # Encrypt payload and execute call
        encrypted = self._encrypt(json.dumps(payload))

        result = self._request_raw("securePassthrough", {"request": encrypted})

        # Unwrap and decrypt result
        data = json.loads(self._decrypt(result["response"]))
        if data["error_code"] != 0:
            log.error(f"Error: {data}")
            self.key = None
            raise TapoError(f"Error code: {data['error_code']}")
        result = data.get("result")

        log.debug(f"Response: {result}")
        return result


    def _encrypt(self, data: str):
        data = data.encode("UTF-8")

        # Add PKCS#7 padding
        pad_l = 16 - (len(data) % 16) 
        data = data + bytes([pad_l] * pad_l)

        # Encrypt data with key
        crypto = AES.new(self.key, AES.MODE_CBC, self.iv)
        data = crypto.encrypt(data)

        # Base64 encode
        data = b64encode(data).decode("UTF-8")
        return data


    def _decrypt(self, data: str):
        # Base64 decode data
        data = b64decode(data.encode("UTF-8"))

        # Decrypt data with key
        crypto = AES.new(self.key, AES.MODE_CBC, self.iv)
        data = crypto.decrypt(data)

        # Remove PKCS#7 padding
        data = data[:-data[-1]] 
        return data.decode("UTF-8")


    def _initialize(self):
        # Unset key and token
        self.key = None
        self.token = None

        # Send public key and receive encrypted symmetric key
        public_key = self.keypair.publickey().exportKey("PEM").decode("UTF-8")
        public_key = public_key.replace("RSA PUBLIC KEY", "PUBLIC KEY")
        result = self._request_raw("handshake", {
            "key": public_key
        })
        encrypted = b64decode(result["key"].encode("UTF-8"))
        
        # Decrypt symmetric key
        cipher = PKCS1_v1_5.new(self.keypair)
        decrypted = cipher.decrypt(encrypted, None)
        self.key, self.iv = decrypted[:16], decrypted[16:]

        # Base64 encode password and hashed username
        digest = hashlib.sha1(self.username.encode("UTF-8")).hexdigest()
        username = b64encode(digest.encode("UTF-8")).decode("UTF-8")
        password = b64encode(self.password.encode("UTF-8")).decode("UTF-8")

        # Send login info and receive session token
        result = self._request("login_device", {
            "username": username,
            "password": password
        })
        self.token = result["token"]


class Device:
    def __init__(self, address: str, username: str, password: str, **kwargs):
        self.address = address
        self.username = username
        self.password = password
        self.kwargs = kwargs
        self.protocol = None
        # Protocol classes this device has permanently refused. Re-probing OldProtocol
        # costs an RSA keygen plus a round trip on every reconnect and the answer never
        # changes, so remember it once.
        self._unsupported = set()

    @staticmethod
    def _best_error(errors):
        """Pick the error that explains the failure best, not merely the last one."""
        for cls in (ThirdPartyBlockedError, TapoAuthError):
            for error in errors:
                if isinstance(error, cls):
                    return error
        if errors:
            return errors[0]
        return TapoError("Failed to initialize protocol")

    def _initialize(self):
        errors = []
        for protocol_class in [NewProtocol, OldProtocol]:
            if protocol_class in self._unsupported:
                continue
            try:
                protocol = protocol_class(self.address, self.username, self.password, **self.kwargs)
                protocol._initialize()
                self.protocol = protocol
                return
            except LegacyProtocolUnsupportedError as e:
                self._unsupported.add(protocol_class)
                errors.append(e)
            except Exception as e:
                log.debug(f"Failed to initialize protocol {protocol_class.__name__}: {e}")
                errors.append(e)
        raise self._best_error(errors)

    def request(self, method: str, params: dict = None):
        try:
            return self._request_once(method, params)
        except TapoAuthError:
            # Wrong credentials will stay wrong, retrying only doubles the log noise.
            raise
        except (TapoError, requests.RequestException) as e:
            # A stale session, a dropped connection or a 403 mid-session are all
            # recoverable. Drop everything and redo the handshake once before giving up,
            # so a single blip cannot fail a print job's power-on.
            log.debug(f"Request {method} failed ({e}), retrying with a fresh session")
            self.protocol = None
            time.sleep(RETRY_DELAY)
            return self._request_once(method, params)

    def _request_once(self, method: str, params: dict = None):
        if not self.protocol:
            self._initialize()
        return self.protocol._request(method, params)

    def _get_device_info(self):
        return self.request("get_device_info")

    def _set_device_info(self, params: dict):
        return self.request("set_device_info", params)        

    def get_type(self) -> str:
        return self._get_device_info()["model"]

    def get_model(self) -> str:
        return self._get_device_info()["type"]


class Switchable(Device):
    def get_status(self) -> bool:
        return self._get_device_info()["device_on"]

    def get_on_time(self) -> int:
        return self._get_device_info()["on_time"]

    def set_status(self, status: bool):
        return self._set_device_info({"device_on": status})

    def turn_on(self):
        return self.set_status(True)

    def turn_off(self):
        return self.set_status(False)

    def toggle(self):
        return self.set_status(not self.get_status())


class Metering(Device):
    def get_energy_usage(self) -> dict:
        return self.request("get_energy_usage")


class Dimmable(Device):
    # Set brightness level (0-100)
    def set_brightness(self, brightness: int):
        return self._set_device_info({"brightness": brightness})

class ColorTemp(Device):
    # Set color temperature in Kelvin
    def set_color_temp(self, color_temp: int):
        return self._set_device_info({"color_temp": color_temp})

class ColorRGB(Device):
    def set_color_rgb(self, hue, saturation):
        return self._set_device_info({"color_temp": 0, "hue": hue, "saturation": saturation})



class P100(Switchable): pass
class P110(Switchable, Metering): pass
class L520(Switchable, Dimmable): pass
class L510(Switchable, Dimmable, ColorTemp): pass
class L530(Switchable, Dimmable, ColorTemp, ColorRGB): pass
class L900(Switchable, Dimmable, ColorTemp, ColorRGB): pass
class L920(Switchable, Dimmable, ColorTemp, ColorRGB): pass
