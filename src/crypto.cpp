module;
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <sodium.h>

module crypto;
import std.socks;
import socks.common;

namespace crypto {

namespace {
std::string normalize_method(std::string method) {
    std::transform(method.begin(), method.end(), method.begin(),
                   [](unsigned char ch) {
                       return static_cast<char>(::tolower(ch));
                   });
    return method;
}

// Supported encryption methods mapping
const std::unordered_map<std::string, MethodInfo> supported_methods = {
    // OpenSSL stream encryption
    {"aes-128-cfb", {16, 16, "openssl_stream"}},
    {"aes-192-cfb", {24, 16, "openssl_stream"}},
    {"aes-256-cfb", {32, 16, "openssl_stream"}},
    {"aes-128-ofb", {16, 16, "openssl_stream"}},
    {"aes-192-ofb", {24, 16, "openssl_stream"}},
    {"aes-256-ofb", {32, 16, "openssl_stream"}},
    {"aes-128-ctr", {16, 16, "openssl_stream"}},
    {"aes-192-ctr", {24, 16, "openssl_stream"}},
    {"aes-256-ctr", {32, 16, "openssl_stream"}},
    {"rc4", {16, 0, "openssl_stream"}},

    // OpenSSL AEAD - matches shadowsocks configuration (AEAD iv_len = salt_len
    // = key_len)
    {"aes-128-gcm", {16, 16, "openssl_aead"}},
    {"aes-192-gcm", {24, 24, "openssl_aead"}},
    {"aes-256-gcm", {32, 32, "openssl_aead"}},

    // libsodium stream encryption
    {"salsa20", {32, 8, "sodium_stream"}},
    {"chacha20", {32, 8, "sodium_stream"}},
    {"chacha20-ietf", {32, 12, "sodium_stream"}},
    {"xchacha20", {32, 24, "sodium_stream"}},

    // libsodium AEAD
    {"chacha20-poly1305", {32, 32, "sodium_aead"}},
    {"chacha20-ietf-poly1305", {32, 32, "sodium_aead"}},
    {"xchacha20-ietf-poly1305", {32, 32, "sodium_aead"}},
};

socks::data random_string(size_t length) {
    socks::data result;
    result.reserve(length);
    result.resize(length);
    if (RAND_bytes(result.data(), length) != 1) {
        throw std::runtime_error("Failed to generate random bytes");
    }
    return result;
}

std::pair<socks::data, socks::data>
evp_bytes_to_key(const std::string &password, size_t key_len, size_t iv_len) {

    static std::unordered_map<std::string, std::pair<socks::data, socks::data>>
        cache;

    std::string cache_key =
        password + "-" + std::to_string(key_len) + "-" + std::to_string(iv_len);
    auto it = cache.find(cache_key);
    if (it != cache.end()) {
        return it->second;
    }

    std::vector<socks::data> m;
    m.reserve(4);
    socks::data password_bytes;
    password_bytes.reserve(password.size());
    password_bytes.assign(password.begin(), password.end());

    while (true) {
#if defined(__clang__)
// OpenSSL depreactes MD5_Init and related APIs after 3.0, but we'd like to keep
// them to make sure these codes are compatible with older OpenSSL.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
        MD5_CTX ctx;
        MD5_Init(&ctx);

        if (m.empty()) {
            MD5_Update(&ctx, password_bytes.data(), password_bytes.size());
        } else {
            MD5_Update(&ctx, m.back().data(), m.back().size());
            MD5_Update(&ctx, password_bytes.data(), password_bytes.size());
        }

        socks::data digest(MD5_DIGEST_LENGTH);
        MD5_Final(digest.data(), &ctx);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

        m.push_back(digest);

        size_t total_len = 0;
        for (const auto &d : m) {
            total_len += d.size();
        }

        if (total_len >= key_len + iv_len) {
            break;
        }
    }

    socks::data ms;
    for (const auto &d : m) {
        ms.insert(ms.end(), d.begin(), d.end());
    }

    socks::data key(ms.begin(), ms.begin() + key_len);
    socks::data iv(ms.begin() + key_len, ms.begin() + key_len + iv_len);

    auto result = std::make_pair(key, iv);
    cache[cache_key] = result;
    return result;
}

socks::data hkdf_extract_sha1(socks::data_view salt,
                              socks::data_view input_key_material) {
    socks::data result(SHA_DIGEST_LENGTH);

    socks::data_view actual_salt = salt;
    socks::data actual_salt_storage;
    if (actual_salt.empty()) {
        actual_salt_storage.resize(SHA_DIGEST_LENGTH, 0);
        actual_salt = actual_salt_storage;
    }

    unsigned int len;
    HMAC(EVP_sha1(), actual_salt.data(), actual_salt.size(),
         input_key_material.data(), input_key_material.size(), result.data(),
         &len);

    return result;
}

socks::data hkdf_expand_sha1(socks::data_view pseudo_random_key,
                             const std::string &info, size_t length) {
    socks::data result;
    result.reserve(length);
    socks::data output_block;
    output_block.reserve(SHA_DIGEST_LENGTH);

    size_t hash_len = SHA_DIGEST_LENGTH;
    size_t blocks_needed =
        (length + hash_len - 1) / hash_len; // ceil(length / hash_len)

    for (size_t counter = 0; counter < blocks_needed; ++counter) {
        // Prepare input: output_block + info + counter+1
        socks::data input;
        input.reserve(output_block.size() + info.size() + 1);
        input.insert(input.end(), output_block.begin(), output_block.end());
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(static_cast<uint8_t>(counter + 1));

        // Calculate HMAC
        output_block.resize(hash_len);
        unsigned int len;
        HMAC(EVP_sha1(), pseudo_random_key.data(), pseudo_random_key.size(),
             input.data(), input.size(), output_block.data(), &len);

        result.insert(result.end(), output_block.begin(), output_block.end());
    }

    result.resize(length);
    return result;
}

socks::data hkdf_sha1_impl(socks::data_view key, socks::data_view salt,
                           const std::string &info, size_t length) {
    auto prk = hkdf_extract_sha1(salt, key);
    return hkdf_expand_sha1(prk, info, length);
}

class AeadCryptoBase : public CryptoBase {
  protected:
    socks::data salt_;
    socks::data nonce_;
    socks::data subkey_;
    size_t nonce_len_;
    size_t tag_len_;

    struct ChunkInfo {
        int mlen = 0;
        socks::data data;
    } chunk_;

  public:
    AeadCryptoBase(const std::string &cipher_name, socks::data_view key,
                   socks::data_view iv, CipherOp op);

    virtual ~AeadCryptoBase() = default;

    // AEAD specific methods
    virtual socks::data aead_encrypt(socks::data_view data) = 0;
    virtual socks::data aead_decrypt(socks::data_view data) = 0;

    // Chunked encryption/decryption
    socks::data encrypt_chunk(socks::data_view data);
    std::pair<socks::data, socks::data> decrypt_chunk(socks::data_view data);

    socks::data encrypt(socks::data_view data) override;
    socks::data decrypt(socks::data_view data) override;
    socks::data encrypt_once(socks::data_view data) override;
    socks::data decrypt_once(socks::data_view data) override;

  protected:
    void nonce_increment();
    virtual void cipher_ctx_init();

  private:
    std::pair<int, socks::data> decrypt_chunk_size(socks::data_view data);
    std::pair<socks::data, socks::data>
    decrypt_chunk_payload(int plen, socks::data_view data);
};

class OpenSSLStreamCrypto : public CryptoBase {
  private:
    EVP_CIPHER_CTX *ctx_;
    const EVP_CIPHER *cipher_;
    socks::data key_;
    socks::data iv_;
    CipherOp op_;

  public:
    OpenSSLStreamCrypto(const std::string &cipher_name, socks::data_view key,
                        socks::data_view iv, CipherOp op);
    ~OpenSSLStreamCrypto() override;

    socks::data encrypt(socks::data_view data) override;
    socks::data decrypt(socks::data_view data) override;
    socks::data encrypt_once(socks::data_view data) override;
    socks::data decrypt_once(socks::data_view data) override;
    void clean() override;

  private:
    socks::data update(socks::data_view data);
};

class OpenSSLAeadCrypto : public AeadCryptoBase {
  private:
    EVP_CIPHER_CTX *ctx_;
    const EVP_CIPHER *cipher_;
    CipherOp op_;

  public:
    OpenSSLAeadCrypto(const std::string &cipher_name, socks::data_view key,
                      socks::data_view iv, CipherOp op);
    ~OpenSSLAeadCrypto() override;

    socks::data aead_encrypt(socks::data_view data) override;
    socks::data aead_decrypt(socks::data_view data) override;
    void clean() override;

  private:
    void cipher_ctx_init() override;
    void set_tag(socks::data_view tag);
    socks::data get_tag();
    socks::data final();
    socks::data update(socks::data_view data);
};

class SodiumStreamCrypto : public CryptoBase {
  private:
    socks::data key_;
    socks::data iv_;
    std::string cipher_name_;
    uint64_t counter_;

  public:
    SodiumStreamCrypto(const std::string &cipher_name, socks::data_view key,
                       socks::data_view iv, CipherOp op);
    ~SodiumStreamCrypto() override = default;

    socks::data encrypt(socks::data_view data) override;
    socks::data decrypt(socks::data_view data) override;
    socks::data encrypt_once(socks::data_view data) override;
    socks::data decrypt_once(socks::data_view data) override;
    void clean() override {}

  private:
    socks::data update(socks::data_view data);
};

class SodiumAeadCrypto : public AeadCryptoBase {
  private:
    std::string cipher_name_;

  public:
    SodiumAeadCrypto(const std::string &cipher_name, socks::data_view key,
                     socks::data_view iv, CipherOp op);
    ~SodiumAeadCrypto() override = default;

    socks::data aead_encrypt(socks::data_view data) override;
    socks::data aead_decrypt(socks::data_view data) override;
    void clean() override {}

  private:
    void cipher_ctx_init() override;
};

AeadCryptoBase::AeadCryptoBase(const std::string &cipher_name,
                               socks::data_view key, socks::data_view iv,
                               CipherOp op)
    : salt_(iv.begin(), iv.end()) {

    if (cipher_name == "aes-128-gcm" || cipher_name == "aes-192-gcm" ||
        cipher_name == "aes-256-gcm") {
        nonce_len_ = 12;
        tag_len_ = 16;
    } else if (cipher_name == "chacha20-poly1305" ||
               cipher_name == "chacha20-ietf-poly1305") {
        nonce_len_ = 12;
        tag_len_ = 16;
    } else if (cipher_name == "xchacha20-ietf-poly1305") {
        nonce_len_ = 24;
        tag_len_ = 16;
    } else {
        throw std::runtime_error("Unsupported AEAD cipher: " + cipher_name);
    }

    nonce_.assign(nonce_len_, 0);

    subkey_ = hkdf_sha1_impl(key, iv, "ss-subkey", key.size());
}

void AeadCryptoBase::nonce_increment() {
    uint64_t carry = 1;
    for (size_t i = 0; i < nonce_len_; ++i) {
        carry += nonce_[i];
        nonce_[i] = static_cast<uint8_t>(carry & 0xFF);
        carry >>= 8;
    }
}

void AeadCryptoBase::cipher_ctx_init() { nonce_increment(); }

socks::data AeadCryptoBase::encrypt_chunk(socks::data_view data) {
    size_t plen = data.size();
    if (plen > 0x3FFF) {
        throw std::runtime_error("Chunk size too large");
    }

    // Encrypt length
    socks::data len_data(2);
    int masked_plen = plen & 0x3FFF;
    len_data[0] = (masked_plen >> 8) & 0xFF;
    len_data[1] = masked_plen & 0xFF;

    auto encrypted_len = aead_encrypt(len_data);
    if (encrypted_len.size() != 2 + tag_len_) {
        throw std::runtime_error("Size length invalid");
    }

    // Encrypt data
    auto encrypted_data = aead_encrypt(data);
    if (encrypted_data.size() != plen + tag_len_) {
        throw std::runtime_error("Data length invalid");
    }

    socks::data result;
    result.insert(result.end(), encrypted_len.begin(), encrypted_len.end());
    result.insert(result.end(), encrypted_data.begin(), encrypted_data.end());
    return result;
}

socks::data AeadCryptoBase::encrypt(socks::data_view data) {
    size_t plen = data.size();
    if (plen <= 0x3FFF) {
        return encrypt_chunk(data);
    }

    socks::data result;
    size_t offset = 0;
    while (plen > 0) {
        size_t chunk_size = std::min(plen, static_cast<size_t>(0x3FFF));
        auto chunk = data.subspan(offset, chunk_size);
        auto encrypted_chunk = encrypt_chunk(chunk);
        result.insert(result.end(), encrypted_chunk.begin(),
                      encrypted_chunk.end());
        offset += chunk_size;
        plen -= chunk_size;
    }

    return result;
}

std::pair<int, socks::data>
AeadCryptoBase::decrypt_chunk_size(socks::data_view data) {
    if (chunk_.mlen > 0) {
        return {chunk_.mlen, socks::data(data.begin(), data.end())};
    }

    socks::data combined_data = chunk_.data;
    combined_data.insert(combined_data.end(), data.begin(), data.end());
    chunk_.data.clear();

    size_t hlen = 2 + tag_len_;
    if (hlen > combined_data.size()) {
        chunk_.data = combined_data;
        return {0, {}};
    }

    auto len_data = socks::data_view(combined_data).subspan(0, hlen);
    auto decrypted_len = aead_decrypt(len_data);

    if (decrypted_len.size() != 2) {
        throw std::runtime_error("Invalid message length");
    }

    int plen = (decrypted_len[0] << 8) | decrypted_len[1];
    if ((plen & 0x3FFF) != plen || plen <= 0) {
        throw std::runtime_error("Invalid message length");
    }

    socks::data remaining(combined_data.begin() + hlen, combined_data.end());
    return {plen, remaining};
}

std::pair<socks::data, socks::data>
AeadCryptoBase::decrypt_chunk_payload(int plen, socks::data_view data) {

    socks::data combined_data = chunk_.data;
    combined_data.insert(combined_data.end(), data.begin(), data.end());

    if (combined_data.size() < plen + tag_len_) {
        chunk_.mlen = plen;
        chunk_.data = combined_data;
        return {{}, {}};
    }

    chunk_.mlen = 0;
    chunk_.data.clear();

    auto payload_data =
        socks::data_view(combined_data).subspan(0, plen + tag_len_);
    auto plaintext = aead_decrypt(payload_data);

    if (plaintext.size() != plen) {
        throw std::runtime_error("Plaintext length invalid");
    }

    socks::data remaining(combined_data.begin() + plen + tag_len_,
                          combined_data.end());
    return {plaintext, remaining};
}

std::pair<socks::data, socks::data>
AeadCryptoBase::decrypt_chunk(socks::data_view data) {
    auto [plen, remaining] = decrypt_chunk_size(data);
    if (plen <= 0) {
        return {};
    }
    return decrypt_chunk_payload(plen, remaining);
}

socks::data AeadCryptoBase::decrypt(socks::data_view data) {
    socks::data result;

    auto [pnext, remaining] = decrypt_chunk(data);
    result.insert(result.end(), pnext.begin(), pnext.end());
    while (!remaining.empty()) {
        std::tie(pnext, remaining) = decrypt_chunk(remaining);
        result.insert(result.end(), pnext.begin(), pnext.end());
    }
    return result;
}

socks::data AeadCryptoBase::encrypt_once(socks::data_view data) {
    return aead_encrypt(data);
}

socks::data AeadCryptoBase::decrypt_once(socks::data_view data) {
    return aead_decrypt(data);
}

OpenSSLStreamCrypto::OpenSSLStreamCrypto(const std::string &cipher_name,
                                         socks::data_view key,
                                         socks::data_view iv, CipherOp op)
    : key_(key.begin(), key.end()), iv_(iv.begin(), iv.end()), op_(op) {

    ctx_ = EVP_CIPHER_CTX_new();
    if (!ctx_) {
        throw std::runtime_error("Failed to create cipher context");
    }

    cipher_ = EVP_get_cipherbyname(cipher_name.c_str());
    if (!cipher_) {
        EVP_CIPHER_CTX_free(ctx_);
        throw std::runtime_error("Cipher not found: " + cipher_name);
    }

    if (EVP_CipherInit_ex(ctx_, cipher_, nullptr, key_.data(), iv_.data(),
                          static_cast<int>(op_)) != 1) {
        EVP_CIPHER_CTX_free(ctx_);
        throw std::runtime_error("Failed to initialize cipher");
    }
}

OpenSSLStreamCrypto::~OpenSSLStreamCrypto() { clean(); }

socks::data OpenSSLStreamCrypto::update(socks::data_view data) {
    socks::data result(data.size() + EVP_CIPHER_block_size(cipher_));
    int outlen;

    if (EVP_CipherUpdate(ctx_, result.data(), &outlen, data.data(),
                         data.size()) != 1) {
        throw std::runtime_error("Cipher update failed");
    }

    result.resize(outlen);
    return result;
}

socks::data OpenSSLStreamCrypto::encrypt(socks::data_view data) {
    return update(data);
}

socks::data OpenSSLStreamCrypto::decrypt(socks::data_view data) {
    return update(data);
}

socks::data OpenSSLStreamCrypto::encrypt_once(socks::data_view data) {
    return update(data);
}

socks::data OpenSSLStreamCrypto::decrypt_once(socks::data_view data) {
    return update(data);
}

void OpenSSLStreamCrypto::clean() {
    if (ctx_) {
        EVP_CIPHER_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}
} // namespace

Cryptor::Cryptor(const std::string &password, const std::string &method)
    : password_(password), method_(normalize_method(method)), iv_sent_(false) {

    method_info_ = get_method_info(method_);
    if (method_info_.key_len == 0 && method_info_.iv_len == 0) {
        throw std::runtime_error("Method not supported: " + method);
    }

    cipher_iv_ = random_string(method_info_.iv_len);
    cipher_ = get_cipher(password, method_, CipherOp::ENCRYPT, cipher_iv_);
}

MethodInfo Cryptor::get_method_info(const std::string &method) {
    auto it = supported_methods.find(normalize_method(method));
    if (it != supported_methods.end()) {
        return it->second;
    }
    return {0, 0, ""};
}

std::unique_ptr<CryptoBase> Cryptor::get_cipher(const std::string &password,
                                                const std::string &method,
                                                CipherOp op,
                                                socks::data_view iv) {
    auto [key, _] =
        evp_bytes_to_key(password, method_info_.key_len, method_info_.iv_len);
    key_ = key;

    if (iv.size() != method_info_.iv_len) {
        throw std::runtime_error("IV length invalid");
    }

    if (method_info_.crypto_type == "openssl_stream") {
        return std::make_unique<OpenSSLStreamCrypto>(method, key, iv, op);
    } else if (method_info_.crypto_type == "openssl_aead") {
        return std::make_unique<OpenSSLAeadCrypto>(method, key, iv, op);
    } else if (method_info_.crypto_type == "sodium_stream") {
        return std::make_unique<SodiumStreamCrypto>(method, key, iv, op);
    } else if (method_info_.crypto_type == "sodium_aead") {
        return std::make_unique<SodiumAeadCrypto>(method, key, iv, op);
    } else {
        throw std::runtime_error("Unsupported crypto type: " +
                                 method_info_.crypto_type);
    }
}

socks::data Cryptor::encrypt(socks::data_view data) {
    if (data.empty()) {
        return socks::data(data.begin(), data.end());
    }

    if (iv_sent_) {
        return cipher_->encrypt(data);
    } else {
        iv_sent_ = true;
        socks::data result = cipher_iv_;
        auto encrypted = cipher_->encrypt(data);
        result.insert(result.end(), encrypted.begin(), encrypted.end());
        return result;
    }
}

socks::data Cryptor::decrypt(socks::data_view data) {
    if (data.empty()) {
        return socks::data(data.begin(), data.end());
    }

    if (!decipher_) {
        pending_decipher_data_.insert(pending_decipher_data_.end(), data.begin(),
                                      data.end());
        if (pending_decipher_data_.size() < method_info_.iv_len) {
            return {};
        }

        decipher_iv_ = socks::data(
            pending_decipher_data_.begin(),
            pending_decipher_data_.begin() + method_info_.iv_len);

        decipher_ =
            get_cipher(password_, method_, CipherOp::DECRYPT, decipher_iv_);

        socks::data remaining(
            pending_decipher_data_.begin() + method_info_.iv_len,
            pending_decipher_data_.end());
        pending_decipher_data_.clear();

        if (remaining.empty())
            return {};

        return decipher_->decrypt(remaining);
    }

    return decipher_->decrypt(data);
}

OpenSSLAeadCrypto::OpenSSLAeadCrypto(const std::string &cipher_name,
                                     socks::data_view key, socks::data_view iv,
                                     CipherOp op)
    : AeadCryptoBase(cipher_name, key, iv, op), op_(op) {

    ctx_ = EVP_CIPHER_CTX_new();
    if (!ctx_) {
        throw std::runtime_error("Failed to create cipher context");
    }

    cipher_ = EVP_get_cipherbyname(cipher_name.c_str());
    if (!cipher_) {
        EVP_CIPHER_CTX_free(ctx_);
        throw std::runtime_error("Cipher not found: " + cipher_name);
    }

    if (EVP_CipherInit_ex(ctx_, cipher_, nullptr, subkey_.data(), nullptr,
                          static_cast<int>(op_)) != 1) {
        EVP_CIPHER_CTX_free(ctx_);
        throw std::runtime_error("Failed to initialize cipher");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_AEAD_SET_IVLEN, nonce_len_,
                            nullptr) != 1) {
        EVP_CIPHER_CTX_free(ctx_);
        throw std::runtime_error("Failed to set IV length");
    }

    cipher_ctx_init();
}

OpenSSLAeadCrypto::~OpenSSLAeadCrypto() { clean(); }

void OpenSSLAeadCrypto::cipher_ctx_init() {
    if (EVP_CipherInit_ex(ctx_, nullptr, nullptr, nullptr, nonce_.data(), -1) !=
        1) {
        throw std::runtime_error("Failed to reinitialize cipher");
    }
    nonce_increment();
}

void OpenSSLAeadCrypto::set_tag(socks::data_view tag) {
    if (EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_AEAD_SET_TAG, tag_len_,
                            const_cast<uint8_t *>(tag.data())) != 1) {
        throw std::runtime_error("Failed to set tag");
    }
}

socks::data OpenSSLAeadCrypto::get_tag() {
    socks::data tag(tag_len_);
    if (EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_AEAD_GET_TAG, tag_len_,
                            tag.data()) != 1) {
        throw std::runtime_error("Failed to get tag");
    }
    return tag;
}

socks::data OpenSSLAeadCrypto::final() {
    socks::data result(EVP_CIPHER_block_size(cipher_));
    int outlen;

    if (EVP_CipherFinal_ex(ctx_, result.data(), &outlen) != 1) {
        throw std::runtime_error("Cipher final failed");
    }

    result.resize(outlen);
    return result;
}

socks::data OpenSSLAeadCrypto::update(socks::data_view data) {
    socks::data result(data.size() + EVP_CIPHER_block_size(cipher_));
    int outlen;

    if (EVP_CipherUpdate(ctx_, result.data(), &outlen, data.data(),
                         data.size()) != 1) {
        throw std::runtime_error("Cipher update failed");
    }

    result.resize(outlen);
    return result;
}

socks::data OpenSSLAeadCrypto::aead_encrypt(socks::data_view data) {
    auto ciphertext = update(data);
    auto final_data = final();
    auto tag = get_tag();

    ciphertext.insert(ciphertext.end(), final_data.begin(), final_data.end());
    ciphertext.insert(ciphertext.end(), tag.begin(), tag.end());

    cipher_ctx_init();
    return ciphertext;
}

socks::data OpenSSLAeadCrypto::aead_decrypt(socks::data_view data) {
    if (data.size() < tag_len_) {
        throw std::runtime_error("Data too short");
    }

    set_tag(data.last(tag_len_));
    auto ciphertext = data.first(data.size() - tag_len_);

    auto plaintext = update(ciphertext);
    auto final_data = final();

    plaintext.insert(plaintext.end(), final_data.begin(), final_data.end());

    cipher_ctx_init();
    return plaintext;
}

void OpenSSLAeadCrypto::clean() {
    if (ctx_) {
        EVP_CIPHER_CTX_free(ctx_);
        ctx_ = nullptr;
    }
}

SodiumStreamCrypto::SodiumStreamCrypto(const std::string &cipher_name,
                                       socks::data_view key,
                                       socks::data_view iv, CipherOp op)
    : key_(key.begin(), key.end()), iv_(iv.begin(), iv.end()),
      cipher_name_(cipher_name), counter_(0) {

    if (key_.size() != 32) {
        throw std::runtime_error("Invalid key size for sodium cipher");
    }
}

socks::data SodiumStreamCrypto::update(socks::data_view data) {
    if (data.empty()) {
        return {};
    }

    // libsodium's *_xor_ic APIs start at a block boundary. Preserve the byte
    // offset within the current 64-byte block across multiple calls by
    // prepending zero bytes and discarding their encrypted output.
    constexpr size_t BLOCK_SIZE = 64;
    const size_t padding = counter_ % BLOCK_SIZE;

    socks::data padded_data(padding + data.size(), 0);
    std::copy(data.begin(), data.end(), padded_data.begin() + padding);
    socks::data padded_result(padded_data.size());

    int ret = 0;

    if (cipher_name_ == "salsa20") {
        ret = crypto_stream_salsa20_xor_ic(
            padded_result.data(), padded_data.data(), padded_data.size(),
            iv_.data(), counter_ / BLOCK_SIZE, key_.data());
    } else if (cipher_name_ == "chacha20") {
        ret = crypto_stream_chacha20_xor_ic(
            padded_result.data(), padded_data.data(), padded_data.size(),
            iv_.data(), counter_ / BLOCK_SIZE, key_.data());
    } else if (cipher_name_ == "chacha20-ietf") {
        ret = crypto_stream_chacha20_ietf_xor_ic(
            padded_result.data(), padded_data.data(), padded_data.size(),
            iv_.data(), counter_ / BLOCK_SIZE, key_.data());
    } else if (cipher_name_ == "xchacha20") {
        ret = crypto_stream_xchacha20_xor_ic(
            padded_result.data(), padded_data.data(), padded_data.size(),
            iv_.data(), counter_ / BLOCK_SIZE, key_.data());
    } else {
        throw std::runtime_error("Unsupported sodium cipher: " + cipher_name_);
    }

    if (ret != 0) {
        throw std::runtime_error("Sodium stream encryption failed");
    }

    counter_ += data.size();
    return socks::data(padded_result.begin() + padding, padded_result.end());
}

socks::data SodiumStreamCrypto::encrypt(socks::data_view data) {
    return update(data);
}

socks::data SodiumStreamCrypto::decrypt(socks::data_view data) {
    return update(data);
}

socks::data SodiumStreamCrypto::encrypt_once(socks::data_view data) {
    return update(data);
}

socks::data SodiumStreamCrypto::decrypt_once(socks::data_view data) {
    return update(data);
}

SodiumAeadCrypto::SodiumAeadCrypto(const std::string &cipher_name,
                                   socks::data_view key, socks::data_view iv,
                                   CipherOp op)
    : AeadCryptoBase(cipher_name, key, iv, op), cipher_name_(cipher_name) {

    if (key.size() != 32) {
        throw std::runtime_error("Invalid key size for sodium AEAD cipher");
    }
}

void SodiumAeadCrypto::cipher_ctx_init() { AeadCryptoBase::nonce_increment(); }

socks::data SodiumAeadCrypto::aead_encrypt(socks::data_view data) {
    socks::data result(data.size() + tag_len_);
    unsigned long long ciphertext_len;

    int ret = 0;
    if (cipher_name_ == "chacha20-poly1305") {
        ret = crypto_aead_chacha20poly1305_encrypt(
            result.data(), &ciphertext_len, data.data(), data.size(), nullptr,
            0, nullptr, nonce_.data(), subkey_.data());
    } else if (cipher_name_ == "chacha20-ietf-poly1305") {
        ret = crypto_aead_chacha20poly1305_ietf_encrypt(
            result.data(), &ciphertext_len, data.data(), data.size(), nullptr,
            0, nullptr, nonce_.data(), subkey_.data());
    } else if (cipher_name_ == "xchacha20-ietf-poly1305") {
        ret = crypto_aead_xchacha20poly1305_ietf_encrypt(
            result.data(), &ciphertext_len, data.data(), data.size(), nullptr,
            0, nullptr, nonce_.data(), subkey_.data());
    } else {
        throw std::runtime_error("Unsupported sodium AEAD cipher: " +
                                 cipher_name_);
    }

    if (ret != 0) {
        throw std::runtime_error("Sodium AEAD encryption failed");
    }

    if (ciphertext_len != data.size() + tag_len_) {
        throw std::runtime_error("Invalid ciphertext length");
    }

    cipher_ctx_init();
    return result;
}

socks::data SodiumAeadCrypto::aead_decrypt(socks::data_view data) {
    if (data.size() < tag_len_) {
        throw std::runtime_error("Data too short");
    }

    socks::data result(data.size() - tag_len_);
    unsigned long long plaintext_len;

    int ret = 0;
    if (cipher_name_ == "chacha20-poly1305") {
        ret = crypto_aead_chacha20poly1305_decrypt(
            result.data(), &plaintext_len, nullptr, data.data(), data.size(),
            nullptr, 0, nonce_.data(), subkey_.data());
    } else if (cipher_name_ == "chacha20-ietf-poly1305") {
        ret = crypto_aead_chacha20poly1305_ietf_decrypt(
            result.data(), &plaintext_len, nullptr, data.data(), data.size(),
            nullptr, 0, nonce_.data(), subkey_.data());
    } else if (cipher_name_ == "xchacha20-ietf-poly1305") {
        ret = crypto_aead_xchacha20poly1305_ietf_decrypt(
            result.data(), &plaintext_len, nullptr, data.data(), data.size(),
            nullptr, 0, nonce_.data(), subkey_.data());
    } else {
        throw std::runtime_error("Unsupported sodium AEAD cipher: " +
                                 cipher_name_);
    }

    if (ret != 0) {
        throw std::runtime_error("Sodium AEAD decryption failed");
    }

    if (plaintext_len != data.size() - tag_len_) {
        throw std::runtime_error("Invalid plaintext length");
    }

    cipher_ctx_init();
    return result;
}

void init_crypto() {
    OpenSSL_add_all_ciphers();
    if (sodium_init() < 0) {
        throw std::runtime_error("Failed to initialize libsodium");
    }
}

void cleanup_crypto() {}

socks::data encrypt_all(const std::string &password, const std::string &method,
                        socks::data_view data) {
    const auto normalized_method = normalize_method(method);
    auto it = supported_methods.find(normalized_method);
    if (it == supported_methods.end()) {
        throw std::runtime_error("Method not supported: " + method);
    }
    MethodInfo method_info = it->second;

    // UDP packets are encrypted independently and must use a fresh IV/salt to
    // avoid reusing the same stream or nonce for every datagram.
    auto iv = random_string(method_info.iv_len);

    Cryptor cryptor(password, normalized_method);
    auto cipher = cryptor.get_cipher(password, normalized_method,
                                     CipherOp::ENCRYPT, iv);

    socks::data result = iv;

    auto encrypted_data = cipher->encrypt_once(data);

    result.insert(result.end(), encrypted_data.begin(), encrypted_data.end());

    return result;
}

socks::data decrypt_all(const std::string &password, const std::string &method,
                        socks::data_view data) {

    const auto normalized_method = normalize_method(method);
    auto it = supported_methods.find(normalized_method);
    if (it == supported_methods.end()) {
        throw std::runtime_error("Method not supported: " + method);
    }
    MethodInfo method_info = it->second;

    if (data.size() < method_info.iv_len) {
        throw std::runtime_error("Data too short to extract IV");
    }

    auto iv = data.first(method_info.iv_len);

    auto encrypted_data = data.subspan(method_info.iv_len);

    Cryptor cryptor(password, normalized_method);
    auto decipher = cryptor.get_cipher(password, normalized_method,
                                       CipherOp::DECRYPT, iv);

    return decipher->decrypt_once(encrypted_data);
}

} // namespace crypto
