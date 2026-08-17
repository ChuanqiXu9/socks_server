module;

#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rand.h>
#include <sodium.h>

export module crypto;
import std.socks;
import socks.common;

namespace crypto {

enum class CipherOp { ENCRYPT = 1, DECRYPT = 0 };

struct MethodInfo {
    size_t key_len;
    size_t iv_len;
    std::string crypto_type;
};

class CryptoBase {
  public:
    virtual ~CryptoBase() = default;
    virtual socks::data encrypt(socks::data_view data) = 0;
    virtual socks::data decrypt(socks::data_view data) = 0;
    virtual socks::data encrypt_once(socks::data_view data) = 0;
    virtual socks::data decrypt_once(socks::data_view data) = 0;
    virtual void clean() = 0;
};

export socks::data encrypt_all(const std::string &password,
                               const std::string &method,
                               socks::data_view data);
export socks::data decrypt_all(const std::string &password,
                               const std::string &method,
                               socks::data_view data);

export class Cryptor {
  private:
    std::string password_;
    std::string method_;
    socks::data key_;
    socks::data cipher_iv_;
    bool iv_sent_;
    std::unique_ptr<CryptoBase> cipher_;
    std::unique_ptr<CryptoBase> decipher_;
    socks::data decipher_iv_;
    socks::data pending_decipher_data_;
    MethodInfo method_info_;

  public:
    Cryptor(const std::string &password, const std::string &method);
    ~Cryptor() = default;

    socks::data encrypt(socks::data_view data);
    socks::data decrypt(socks::data_view data);

    size_t iv_len() const { return cipher_iv_.size(); }

    std::unique_ptr<CryptoBase> get_cipher(const std::string &password,
                                           const std::string &method,
                                           CipherOp op, socks::data_view iv);

  private:
    static MethodInfo get_method_info(const std::string &method);

    friend socks::data encrypt_all(const std::string &password,
                                   const std::string &method,
                                   socks::data_view data);
    friend socks::data decrypt_all(const std::string &password,
                                   const std::string &method,
                                   socks::data_view data);
};

export void init_crypto();
export void cleanup_crypto();

} // namespace crypto
