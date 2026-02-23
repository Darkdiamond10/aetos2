/*
 * AETOS Downloader — Cryptographic Module Implementation
 * ────────────────────────────────────────────────────────
 * ECDH key exchange (NIST P-256), AES-256-GCM authenticated encryption,
 * HKDF-SHA256 key derivation, HMAC-SHA256, and secure memory operations.
 *
 * All cryptographic operations use OpenSSL 3.x EVP interface.
 */

#include "crypto.h"
#include "config.h"

#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/sha.h>


#include <cstring>
#include <iomanip>
#include <sstream>
#include <stdexcept>


namespace aetos {
namespace crypto {

// ─── Secure Memory
// ────────────────────────────────────────────────────────────

void secure_wipe(void *data, size_t length) {
  if (!data || length == 0)
    return;

  // First pass: random data to prevent cold-boot attacks
  RAND_bytes(static_cast<unsigned char *>(data), static_cast<int>(length));

  // Second pass: zeros via volatile to prevent compiler optimization
  volatile unsigned char *vp = static_cast<volatile unsigned char *>(data);
  for (size_t i = 0; i < length; i++) {
    vp[i] = 0;
  }

  // Memory barrier to ensure the writes are not optimized away
  asm volatile("" ::: "memory");
}

void secure_wipe_string(std::string &str) {
  if (!str.empty()) {
    // Overwrite the string's internal buffer
    volatile char *vp = const_cast<volatile char *>(str.data());
    for (size_t i = 0; i < str.size(); i++) {
      vp[i] = 0;
    }
    str.clear();
    str.shrink_to_fit();
  }
}

void SessionKeys::destroy() {
  secure_wipe_vector(encryption_key);
  secure_wipe_vector(mac_key);
  valid = false;
}

// ─── Random Bytes
// ──────────────────────────────────────────────────────────────

std::vector<uint8_t> random_bytes(size_t count) {
  std::vector<uint8_t> buf(count);
  if (RAND_bytes(buf.data(), static_cast<int>(count)) != 1) {
    // Fallback: read from /dev/urandom
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
      if (fread(buf.data(), 1, count, f) != count) {
        // Fallback or error handling
      }
      fclose(f);
    }
  }
  return buf;
}

// ─── ECDH Key Exchange
// ─────────────────────────────────────────────────────────

DHKeyPair generate_ecdh_keypair() {
  DHKeyPair result;

  // Generate an EC key pair on the P-256 (prime256v1) curve
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (!pctx)
    return result;

  if (EVP_PKEY_keygen_init(pctx) <= 0) {
    EVP_PKEY_CTX_free(pctx);
    return result;
  }

  if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0) {
    EVP_PKEY_CTX_free(pctx);
    return result;
  }

  EVP_PKEY *pkey = nullptr;
  if (EVP_PKEY_keygen(pctx, &pkey) <= 0) {
    EVP_PKEY_CTX_free(pctx);
    return result;
  }
  EVP_PKEY_CTX_free(pctx);

  // Extract public key in uncompressed point format
  size_t pub_len = 0;
  if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0,
                                      &pub_len) == 1) {
    result.public_key.resize(pub_len);
    EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                    result.public_key.data(), pub_len,
                                    &pub_len);
  }

  // Extract private key as big number bytes
  BIGNUM *priv_bn = nullptr;
  if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv_bn) == 1) {
    int priv_len = BN_num_bytes(priv_bn);
    result.private_key.resize(priv_len);
    BN_bn2bin(priv_bn, result.private_key.data());
    BN_clear_free(priv_bn);
  }

  EVP_PKEY_free(pkey);
  result.valid = true;
  return result;
}

std::vector<uint8_t>
compute_shared_secret(const DHKeyPair &our_keypair,
                      const std::vector<uint8_t> &peer_public_key) {
  std::vector<uint8_t> shared_secret;

  // Reconstruct our private key as EVP_PKEY
  // Build parameter set for our key
  OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
  if (!bld)
    return shared_secret;

  OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1",
                                  0);
  OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                   our_keypair.public_key.data(),
                                   our_keypair.public_key.size());

  BIGNUM *priv_bn =
      BN_bin2bn(our_keypair.private_key.data(),
                static_cast<int>(our_keypair.private_key.size()), nullptr);
  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv_bn);

  OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
  OSSL_PARAM_BLD_free(bld);

  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY_fromdata_init(ctx);
  EVP_PKEY *our_pkey = nullptr;
  EVP_PKEY_fromdata(ctx, &our_pkey, EVP_PKEY_KEYPAIR, params);
  EVP_PKEY_CTX_free(ctx);
  OSSL_PARAM_free(params);
  BN_clear_free(priv_bn);

  if (!our_pkey)
    return shared_secret;

  // Reconstruct peer's public key as EVP_PKEY
  OSSL_PARAM_BLD *bld2 = OSSL_PARAM_BLD_new();
  OSSL_PARAM_BLD_push_utf8_string(bld2, OSSL_PKEY_PARAM_GROUP_NAME,
                                  "prime256v1", 0);
  OSSL_PARAM_BLD_push_octet_string(bld2, OSSL_PKEY_PARAM_PUB_KEY,
                                   peer_public_key.data(),
                                   peer_public_key.size());
  OSSL_PARAM *params2 = OSSL_PARAM_BLD_to_param(bld2);
  OSSL_PARAM_BLD_free(bld2);

  EVP_PKEY_CTX *ctx2 = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
  EVP_PKEY_fromdata_init(ctx2);
  EVP_PKEY *peer_pkey = nullptr;
  EVP_PKEY_fromdata(ctx2, &peer_pkey, EVP_PKEY_PUBLIC_KEY, params2);
  EVP_PKEY_CTX_free(ctx2);
  OSSL_PARAM_free(params2);

  if (!peer_pkey) {
    EVP_PKEY_free(our_pkey);
    return shared_secret;
  }

  // Perform ECDH key derivation
  EVP_PKEY_CTX *derive_ctx = EVP_PKEY_CTX_new(our_pkey, nullptr);
  if (derive_ctx && EVP_PKEY_derive_init(derive_ctx) > 0 &&
      EVP_PKEY_derive_set_peer(derive_ctx, peer_pkey) > 0) {

    size_t secret_len = 0;
    EVP_PKEY_derive(derive_ctx, nullptr, &secret_len);
    shared_secret.resize(secret_len);
    EVP_PKEY_derive(derive_ctx, shared_secret.data(), &secret_len);
    shared_secret.resize(secret_len);
  }

  EVP_PKEY_CTX_free(derive_ctx);
  EVP_PKEY_free(our_pkey);
  EVP_PKEY_free(peer_pkey);

  return shared_secret;
}

// ─── HKDF Key Derivation
// ──────────────────────────────────────────────────────

SessionKeys derive_session_keys(const std::vector<uint8_t> &shared_secret,
                                const std::string &info_context) {
  SessionKeys keys;
  if (shared_secret.empty())
    return keys;

  // Derive 64 bytes: 32 for encryption key + 32 for MAC key
  const size_t derived_len = 64;
  std::vector<uint8_t> derived(derived_len);

  // Use HKDF-SHA256
  EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
  if (!kdf)
    return keys;

  EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
  EVP_KDF_free(kdf);
  if (!kctx)
    return keys;

  // Build info string: configured info + optional context
  std::string info = std::string(config::HKDF_INFO);
  if (!info_context.empty()) {
    info += ":" + info_context;
  }

  // Salt from config
  std::string salt_str(config::HKDF_SALT);

  OSSL_PARAM hkdf_params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                       const_cast<char *>("SHA256"), 0),
      OSSL_PARAM_construct_octet_string(
          OSSL_KDF_PARAM_KEY, const_cast<uint8_t *>(shared_secret.data()),
          shared_secret.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                        const_cast<char *>(salt_str.data()),
                                        salt_str.size()),
      OSSL_PARAM_construct_octet_string(
          OSSL_KDF_PARAM_INFO, const_cast<char *>(info.data()), info.size()),
      OSSL_PARAM_construct_end()};

  if (EVP_KDF_derive(kctx, derived.data(), derived_len, hkdf_params) > 0) {
    keys.encryption_key.assign(derived.begin(), derived.begin() + 32);
    keys.mac_key.assign(derived.begin() + 32, derived.end());
    keys.valid = true;
  }

  EVP_KDF_CTX_free(kctx);
  secure_wipe(derived.data(), derived.size());
  return keys;
}

// ─── AES-256-GCM
// ──────────────────────────────────────────────────────────────

std::vector<uint8_t>
aes_gcm_decrypt(const std::vector<uint8_t> &ciphertext_with_iv_tag,
                const std::vector<uint8_t> &key) {
  std::vector<uint8_t> plaintext;

  // Validate minimum size: IV (12) + at least 1 byte ciphertext + Tag (16)
  const size_t min_size =
      config::AES_GCM_IV_SIZE + 1 + config::AES_GCM_TAG_SIZE;
  if (ciphertext_with_iv_tag.size() < min_size ||
      key.size() != config::AES_KEY_SIZE) {
    return plaintext;
  }

  // Extract components
  const uint8_t *iv = ciphertext_with_iv_tag.data();
  const size_t ct_len = ciphertext_with_iv_tag.size() -
                        config::AES_GCM_IV_SIZE - config::AES_GCM_TAG_SIZE;
  const uint8_t *ciphertext = iv + config::AES_GCM_IV_SIZE;
  const uint8_t *tag = ciphertext + ct_len;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return plaintext;

  plaintext.resize(ct_len);
  int outlen = 0;

  bool success = true;

  // Initialize decryption
  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) !=
      1)
    success = false;

  // Set IV length
  if (success && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                     config::AES_GCM_IV_SIZE, nullptr) != 1)
    success = false;

  // Set key and IV
  if (success && EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv) != 1)
    success = false;

  // Decrypt
  if (success && EVP_DecryptUpdate(ctx, plaintext.data(), &outlen, ciphertext,
                                   static_cast<int>(ct_len)) != 1)
    success = false;

  // Set expected tag value before finalization
  if (success &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, config::AES_GCM_TAG_SIZE,
                          const_cast<uint8_t *>(tag)) != 1)
    success = false;

  // Finalize and verify authentication tag
  int final_len = 0;
  if (success &&
      EVP_DecryptFinal_ex(ctx, plaintext.data() + outlen, &final_len) != 1) {
    // Authentication failed — ciphertext has been tampered with
    secure_wipe(plaintext.data(), plaintext.size());
    plaintext.clear();
    success = false;
  }

  if (success) {
    plaintext.resize(outlen + final_len);
  }

  EVP_CIPHER_CTX_free(ctx);
  return plaintext;
}

std::vector<uint8_t> aes_gcm_encrypt(const std::vector<uint8_t> &plaintext,
                                     const std::vector<uint8_t> &key) {
  std::vector<uint8_t> output;
  if (key.size() != config::AES_KEY_SIZE)
    return output;

  // Generate random IV
  auto iv = random_bytes(config::AES_GCM_IV_SIZE);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return output;

  // Allocate output: IV + ciphertext + tag
  output.resize(config::AES_GCM_IV_SIZE + plaintext.size() +
                config::AES_GCM_TAG_SIZE);

  // Copy IV to output
  memcpy(output.data(), iv.data(), config::AES_GCM_IV_SIZE);

  int outlen = 0;
  bool success = true;

  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) !=
      1)
    success = false;

  if (success && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                     config::AES_GCM_IV_SIZE, nullptr) != 1)
    success = false;

  if (success &&
      EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1)
    success = false;

  if (success && EVP_EncryptUpdate(ctx, output.data() + config::AES_GCM_IV_SIZE,
                                   &outlen, plaintext.data(),
                                   static_cast<int>(plaintext.size())) != 1)
    success = false;

  int final_len = 0;
  if (success &&
      EVP_EncryptFinal_ex(ctx, output.data() + config::AES_GCM_IV_SIZE + outlen,
                          &final_len) != 1)
    success = false;

  // Get authentication tag
  if (success &&
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, config::AES_GCM_TAG_SIZE,
                          output.data() + config::AES_GCM_IV_SIZE + outlen +
                              final_len) != 1)
    success = false;

  if (!success) {
    secure_wipe(output.data(), output.size());
    output.clear();
  } else {
    output.resize(config::AES_GCM_IV_SIZE + outlen + final_len +
                  config::AES_GCM_TAG_SIZE);
  }

  EVP_CIPHER_CTX_free(ctx);
  return output;
}

// ─── HMAC-SHA256
// ──────────────────────────────────────────────────────────────

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t> &data,
                                 const std::vector<uint8_t> &key) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digest_len = 0;

  HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(),
       data.size(), digest, &digest_len);

  return std::vector<uint8_t>(digest, digest + digest_len);
}

std::vector<uint8_t> hmac_sha256(const std::string &data,
                                 const std::string &key) {
  std::vector<uint8_t> data_vec(data.begin(), data.end());
  std::vector<uint8_t> key_vec(key.begin(), key.end());
  return hmac_sha256(data_vec, key_vec);
}

// ─── SHA-256
// ──────────────────────────────────────────────────────────────────

std::vector<uint8_t> sha256(const std::vector<uint8_t> &data) {
  std::vector<uint8_t> hash(SHA256_DIGEST_LENGTH);
  SHA256(data.data(), data.size(), hash.data());
  return hash;
}

std::vector<uint8_t> sha256(const std::string &data) {
  std::vector<uint8_t> hash(SHA256_DIGEST_LENGTH);
  SHA256(reinterpret_cast<const unsigned char *>(data.data()), data.size(),
         hash.data());
  return hash;
}

// ─── Hex Conversion
// ────────────────────────────────────────────────────────────

std::string to_hex(const std::vector<uint8_t> &data) {
  std::ostringstream ss;
  ss << std::hex << std::setfill('0');
  for (uint8_t byte : data) {
    ss << std::setw(2) << static_cast<int>(byte);
  }
  return ss.str();
}

std::vector<uint8_t> from_hex(const std::string &hex) {
  std::vector<uint8_t> bytes;
  bytes.reserve(hex.size() / 2);
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    uint8_t byte =
        static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16));
    bytes.push_back(byte);
  }
  return bytes;
}

} // namespace crypto
} // namespace aetos
