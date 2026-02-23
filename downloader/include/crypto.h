/*
 * AETOS Downloader — Cryptographic Module Header
 * ─────────────────────────────────────────────────
 * ECDH key exchange, AES-256-GCM encryption/decryption,
 * HKDF key derivation, and secure memory wiping.
 */

#ifndef AETOS_CRYPTO_H
#define AETOS_CRYPTO_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>


namespace aetos {
namespace crypto {

// ─── Key Exchange
// ──────────────────────────────────────────────────────────────

struct DHKeyPair {
  std::vector<uint8_t> public_key; // Agent's DH public key (to send to C2)
  std::vector<uint8_t>
      private_key; // Agent's DH private key (never leaves memory)
  bool valid;

  DHKeyPair() : valid(false) {}
};

struct SessionKeys {
  std::vector<uint8_t> encryption_key; // AES-256 key (32 bytes)
  std::vector<uint8_t> mac_key;        // HMAC key for authentication (32 bytes)
  bool valid;

  SessionKeys() : valid(false) {}

  // Securely wipe keys from memory
  void destroy();
};

// Generate an ECDH key pair using the NIST P-256 curve.
// Returns a DHKeyPair with the public and private components.
DHKeyPair generate_ecdh_keypair();

// Compute the shared secret from our private key and the peer's public key.
// Returns the raw shared secret bytes.
std::vector<uint8_t>
compute_shared_secret(const DHKeyPair &our_keypair,
                      const std::vector<uint8_t> &peer_public_key);

// Derive session encryption and MAC keys from the shared secret using
// HKDF-SHA256. info_context allows binding the derived keys to this specific
// session.
SessionKeys derive_session_keys(const std::vector<uint8_t> &shared_secret,
                                const std::string &info_context = "");

// ─── Symmetric Encryption
// ──────────────────────────────────────────────────────

// Decrypt a payload using AES-256-GCM.
// Input format: [12-byte IV][ciphertext][16-byte tag]
// Returns the decrypted plaintext, or empty vector on authentication failure.
std::vector<uint8_t>
aes_gcm_decrypt(const std::vector<uint8_t> &ciphertext_with_iv_tag,
                const std::vector<uint8_t> &key);

// Encrypt a payload using AES-256-GCM.
// Output format: [12-byte IV][ciphertext][16-byte tag]
// IV is randomly generated for each encryption.
std::vector<uint8_t> aes_gcm_encrypt(const std::vector<uint8_t> &plaintext,
                                     const std::vector<uint8_t> &key);

// ─── HMAC
// ──────────────────────────────────────────────────────────────────────

// Compute HMAC-SHA256 over the given data using the provided key.
std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t> &data,
                                 const std::vector<uint8_t> &key);

// Compute HMAC-SHA256 over string data using a string key.
std::vector<uint8_t> hmac_sha256(const std::string &data,
                                 const std::string &key);

// ─── Hashing
// ──────────────────────────────────────────────────────────────────

// Compute SHA-256 hash of the given data.
std::vector<uint8_t> sha256(const std::vector<uint8_t> &data);
std::vector<uint8_t> sha256(const std::string &data);

// ─── Secure Memory
// ────────────────────────────────────────────────────────────

// Overwrite a memory region with random data, then zeros.
// Uses volatile writes to prevent compiler optimization.
void secure_wipe(void *data, size_t length);

// Overwrite a std::vector's contents and then clear it.
template <typename T> void secure_wipe_vector(std::vector<T> &vec) {
  if (!vec.empty()) {
    secure_wipe(vec.data(), vec.size() * sizeof(T));
    vec.clear();
    vec.shrink_to_fit();
  }
}

// Overwrite a std::string's contents and then clear it.
void secure_wipe_string(std::string &str);

// ─── Utility
// ──────────────────────────────────────────────────────────────────

// Convert binary data to hex string.
std::string to_hex(const std::vector<uint8_t> &data);

// Convert hex string to binary data.
std::vector<uint8_t> from_hex(const std::string &hex);

// Generate cryptographically secure random bytes.
std::vector<uint8_t> random_bytes(size_t count);

} // namespace crypto
} // namespace aetos

#endif // AETOS_CRYPTO_H
