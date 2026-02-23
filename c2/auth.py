"""
AETOS C2 — Authentication Module
──────────────────────────────────
Handles both agent authentication (HMAC challenge-response)
and operator authentication (username/password + JWT).
"""

import hashlib
import hmac
import secrets
import time
from datetime import datetime, timezone, timedelta
from typing import Optional, Tuple

import jwt
import bcrypt

import config
from models import Agent, Operator, AgentStatus


# ─── Agent Authentication (HMAC Challenge-Response) ─────────────────────────────

class AgentAuthenticator:
    """
    Implements HMAC-SHA256 challenge-response authentication for agents.
    
    Flow:
      1. Agent sends registration request with agent_id
      2. C2 generates a random nonce and stores it
      3. C2 sends the nonce to the agent as a challenge
      4. Agent computes HMAC-SHA256(nonce, PSK) and sends it back
      5. C2 verifies the HMAC — if correct, agent is authenticated
    """

    def __init__(self, psk: str = None):
        self._psk = (psk or config.AGENT_PSK).encode('utf-8')

    def generate_challenge(self) -> str:
        """Generate a cryptographic nonce for the challenge."""
        nonce = secrets.token_bytes(config.CHALLENGE_NONCE_SIZE)
        return nonce.hex()

    def verify_response(self, challenge_hex: str, response_hex: str) -> bool:
        """
        Verify the agent's HMAC response to our challenge.
        
        Args:
            challenge_hex: The original challenge nonce (hex string)
            response_hex:  The agent's HMAC-SHA256 response (hex string)
        
        Returns:
            True if the response is valid
        """
        try:
            challenge_bytes = bytes.fromhex(challenge_hex)
            response_bytes = bytes.fromhex(response_hex)
        except ValueError:
            return False

        # Compute expected HMAC
        expected = hmac.new(
            self._psk,
            challenge_bytes,
            hashlib.sha256
        ).digest()

        # Constant-time comparison to prevent timing attacks
        return hmac.compare_digest(expected, response_bytes)

    def compute_response(self, challenge_hex: str) -> str:
        """
        Compute the HMAC response for a given challenge.
        Useful for testing and agent simulation.
        """
        challenge_bytes = bytes.fromhex(challenge_hex)
        response = hmac.new(
            self._psk,
            challenge_bytes,
            hashlib.sha256
        ).digest()
        return response.hex()


# ─── Session Key Management ────────────────────────────────────────────────────

class SessionManager:
    """
    Manages ECDH session keys between C2 and agents.
    """

    def __init__(self):
        # In-memory session store: agent_id -> session data
        self._sessions: dict = {}

    def store_session(self, agent_id: str, encryption_key: bytes, mac_key: bytes):
        """Store session keys for an authenticated agent."""
        self._sessions[agent_id] = {
            'encryption_key': encryption_key,
            'mac_key': mac_key,
            'created_at': time.time(),
            'last_used': time.time(),
        }

    def get_session(self, agent_id: str) -> Optional[dict]:
        """Retrieve session keys for an agent."""
        session = self._sessions.get(agent_id)
        if session:
            session['last_used'] = time.time()
        return session

    def destroy_session(self, agent_id: str):
        """Securely destroy session keys for an agent."""
        session = self._sessions.pop(agent_id, None)
        if session:
            # Overwrite key material in memory
            if 'encryption_key' in session:
                key = bytearray(session['encryption_key'])
                for i in range(len(key)):
                    key[i] = 0
            if 'mac_key' in session:
                key = bytearray(session['mac_key'])
                for i in range(len(key)):
                    key[i] = 0

    def cleanup_expired(self, max_age_seconds: int = 3600):
        """Remove sessions older than max_age_seconds."""
        now = time.time()
        expired = [
            aid for aid, sess in self._sessions.items()
            if now - sess['last_used'] > max_age_seconds
        ]
        for aid in expired:
            self.destroy_session(aid)

    @property
    def active_count(self) -> int:
        return len(self._sessions)


# ─── ECDH Key Exchange (Server Side) ───────────────────────────────────────────

def generate_server_ecdh_keypair() -> Tuple[bytes, bytes]:
    """
    Generate an ECDH key pair for the C2 server side.
    Returns (public_key_bytes, private_key_bytes).
    """
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat, NoEncryption
    )

    private_key = ec.generate_private_key(ec.SECP256R1())

    # Export public key in uncompressed point format
    pub_bytes = private_key.public_key().public_bytes(
        Encoding.X962,
        PublicFormat.UncompressedPoint
    )

    # Export private key as raw bytes
    priv_numbers = private_key.private_numbers()
    priv_bytes = priv_numbers.private_value.to_bytes(32, 'big')

    return pub_bytes, priv_bytes


def compute_shared_secret(our_private_key_bytes: bytes, peer_public_key_bytes: bytes) -> bytes:
    """
    Compute the ECDH shared secret.
    """
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization

    # Reconstruct our private key
    private_value = int.from_bytes(our_private_key_bytes, 'big')
    private_key = ec.derive_private_key(private_value, ec.SECP256R1())

    # Reconstruct peer's public key from uncompressed point format
    peer_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        peer_public_key_bytes
    )

    # Perform ECDH
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    return shared_secret


def derive_session_keys(shared_secret: bytes, info_context: str = "") -> Tuple[bytes, bytes]:
    """
    Derive encryption and MAC keys from the shared secret using HKDF-SHA256.
    Returns (encryption_key, mac_key).
    """
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes

    info = config.HKDF_INFO
    if info_context:
        info += ":" + info_context

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=64,  # 32 bytes encryption + 32 bytes MAC
        salt=config.HKDF_SALT.encode(),
        info=info.encode(),
    )

    derived = hkdf.derive(shared_secret)
    encryption_key = derived[:32]
    mac_key = derived[32:]

    return encryption_key, mac_key


# ─── AES-256-GCM Encryption ────────────────────────────────────────────────────

def aes_gcm_encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt using AES-256-GCM.
    Output format: [12-byte IV][ciphertext][16-byte tag]
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import os

    iv = os.urandom(config.AES_IV_SIZE)
    aesgcm = AESGCM(key)
    ciphertext_and_tag = aesgcm.encrypt(iv, plaintext, None)

    return iv + ciphertext_and_tag


def aes_gcm_decrypt(data: bytes, key: bytes) -> Optional[bytes]:
    """
    Decrypt AES-256-GCM.
    Input format: [12-byte IV][ciphertext][16-byte tag]
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    if len(data) < config.AES_IV_SIZE + config.AES_TAG_SIZE:
        return None

    iv = data[:config.AES_IV_SIZE]
    ciphertext_and_tag = data[config.AES_IV_SIZE:]

    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(iv, ciphertext_and_tag, None)
        return plaintext
    except Exception:
        return None


# ─── Operator Authentication (Password + JWT) ──────────────────────────────────

class OperatorAuthenticator:
    """Handles operator login and JWT token management."""

    @staticmethod
    def hash_password(password: str) -> str:
        """Hash a password using bcrypt."""
        salt = bcrypt.gensalt(rounds=12)
        return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

    @staticmethod
    def verify_password(password: str, password_hash: str) -> bool:
        """Verify a password against its bcrypt hash."""
        return bcrypt.checkpw(
            password.encode('utf-8'),
            password_hash.encode('utf-8')
        )

    @staticmethod
    def create_token(username: str, role: str = "operator") -> str:
        """Create a JWT token for an authenticated operator."""
        payload = {
            'sub': username,
            'role': role,
            'iat': datetime.now(timezone.utc),
            'exp': datetime.now(timezone.utc) + timedelta(hours=config.JWT_EXPIRY_HOURS),
            'jti': secrets.token_hex(16),
        }
        return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)

    @staticmethod
    def verify_token(token: str) -> Optional[dict]:
        """Verify a JWT token and return its payload."""
        try:
            payload = jwt.decode(
                token,
                config.JWT_SECRET,
                algorithms=[config.JWT_ALGORITHM]
            )
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

    @staticmethod
    def extract_token_from_header(authorization: str) -> Optional[str]:
        """Extract Bearer token from Authorization header."""
        if authorization and authorization.startswith("Bearer "):
            return authorization[7:]
        return None
