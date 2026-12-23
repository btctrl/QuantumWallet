#ifdef _WIN32
#define _WIN32_WINNT 0x0A00
#endif
#include "httplib.h"
#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <algorithm>
#include <windows.h>
#include <shellapi.h>
#include <oqs/oqs.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

std::vector<std::string> BIP39_WORDS;
std::vector<uint8_t> DETERMINISTIC_STREAM;
size_t STREAM_OFFSET = 0;

bool loadBip39Wordlist(const std::string& filename) {
    std::ifstream file(filename);
    if (!file) return false;
    std::string word;
    while (std::getline(file, word)) {
        if (!word.empty() && word.back() == '\r') word.pop_back();
        if (!word.empty()) BIP39_WORDS.push_back(word);
    }
    return BIP39_WORDS.size() == 2048;
}

std::string generate24Words() {
    uint8_t entropy[32];
    RAND_bytes(entropy, 32);

    uint8_t hash[32];
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, entropy, 32);
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx, hash, &len);
    EVP_MD_CTX_free(ctx);

    std::vector<bool> bits(264);
    for (int i = 0; i < 32; ++i)
        for (int b = 0; b < 8; ++b)
            bits[i * 8 + b] = (entropy[i] >> (7 - b)) & 1;
    for (int b = 0; b < 8; ++b)
        bits[256 + b] = (hash[0] >> (7 - b)) & 1;

    std::string phrase;
    for (int w = 0; w < 24; ++w) {
        int idx = 0;
        for (int b = 0; b < 11; ++b) idx = (idx << 1) | (bits[w * 11 + b] ? 1 : 0);
        phrase += BIP39_WORDS[idx] + (w < 23 ? " " : "");
    }
    OPENSSL_cleanse(entropy, 32);
    return phrase;
}

bool validate24Words(const std::string& phrase) {
    std::stringstream ss(phrase);
    std::string w;
    std::vector<int> indices;
    while (ss >> w) {
        auto it = std::find(BIP39_WORDS.begin(), BIP39_WORDS.end(), w);
        if (it == BIP39_WORDS.end()) return false;
        indices.push_back(std::distance(BIP39_WORDS.begin(), it));
    }
    if (indices.size() != 24) return false;

    std::vector<bool> bits(264);
    for (int i = 0; i < 24; ++i)
        for (int b = 0; b < 11; ++b)
            bits[i * 11 + b] = (indices[i] >> (10 - b)) & 1;

    uint8_t entropy[32] = {0};
    for (int i = 0; i < 32; ++i)
        for (int b = 0; b < 8; ++b)
            if (bits[i * 8 + b]) entropy[i] |= (1 << (7 - b));

    uint8_t checksum = 0;
    for (int b = 0; b < 8; ++b)
        if (bits[256 + b]) checksum |= (1 << (7 - b));

    uint8_t hash[32];
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, entropy, 32);
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx, hash, &len);
    EVP_MD_CTX_free(ctx);

    return hash[0] == checksum;
}

void deterministicRngCallback(uint8_t* random_array, size_t bytes_to_read) {
    for (size_t i = 0; i < bytes_to_read; ++i) {
        random_array[i] = DETERMINISTIC_STREAM[STREAM_OFFSET % DETERMINISTIC_STREAM.size()];
        STREAM_OFFSET++;
    }
}

void deriveQuantumKeypairFromMnemonic(const std::string& mnemonic, uint32_t accountIndex,
                                      std::vector<uint8_t>& pubKey, std::vector<uint8_t>& secKey) {
    std::string derivationPath = mnemonic + "|m/44'/9999'/" + std::to_string(accountIndex) + "'";

    DETERMINISTIC_STREAM.resize(4096);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), nullptr);
    EVP_DigestUpdate(ctx, derivationPath.data(), derivationPath.size());
    EVP_DigestFinalXOF(ctx, DETERMINISTIC_STREAM.data(), DETERMINISTIC_STREAM.size());
    EVP_MD_CTX_free(ctx);

    STREAM_OFFSET = 0;
    OQS_randombytes_custom_algorithm(&deterministicRngCallback);

    OQS_SIG* sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
    pubKey.resize(sig->length_public_key);
    secKey.resize(sig->length_secret_key);
    OQS_SIG_keypair(sig, pubKey.data(), secKey.data());
    OQS_SIG_free(sig);

    OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);
    OPENSSL_cleanse(DETERMINISTIC_STREAM.data(), DETERMINISTIC_STREAM.size());
}
std::string toHex(const uint8_t* data, size_t len) {
    std::stringstream ss;
    for (size_t i = 0; i < len; ++i)
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    return ss.str();
}

std::vector<uint8_t> fromHex(const std::string& hex) {
    std::vector<uint8_t> bytes;
    if (hex.length() % 2 != 0) return bytes;
    for (size_t i = 0; i < hex.length(); i += 2) {
        uint8_t b = static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16));
        bytes.push_back(b);
    }
    return bytes;
}

std::string escapeJson(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else out += c;
    }
    return out;
}

std::string getJsonValue(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\":";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return "";
    pos += search.length();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '"')) pos++;
    size_t end = json.find_first_of("\",}", pos);
    return (end == std::string::npos) ? "" : json.substr(pos, end - pos);
}

std::string generateAddress(const std::vector<uint8_t>& publicKey) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr);
    EVP_DigestUpdate(ctx, publicKey.data(), publicKey.size());
    uint8_t hash[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_DigestFinal_ex(ctx, hash, &len);
    EVP_MD_CTX_free(ctx);
    return "QX" + toHex(hash, 20);
}

bool saveEncryptedVault(const std::string& filename, const std::string& password,
                        const std::string& mnemonic, uint32_t accountCount,
                        const std::vector<std::string>& importedKeyPairs = {}) {
    uint8_t salt[16], iv[12], tag[16], aesKey[32];
    RAND_bytes(salt, sizeof(salt));
    RAND_bytes(iv, sizeof(iv));

    PKCS5_PBKDF2_HMAC(password.c_str(), password.size(), salt, sizeof(salt), 100000, EVP_sha256(), 32, aesKey);

    std::string plainVault = "QV2|" + std::to_string(accountCount) + "|" + mnemonic + "|";
    for (size_t i = 0; i < importedKeyPairs.size(); ++i) {
        plainVault += importedKeyPairs[i] + (i + 1 < importedKeyPairs.size() ? ";" : "");
    }

    std::vector<uint8_t> ciphertext(plainVault.size());
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, aesKey, iv);

    int len = 0, totalLen = 0;
    EVP_EncryptUpdate(ctx, ciphertext.data(), &len, (uint8_t*)plainVault.data(), plainVault.size());
    totalLen = len;
    EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len);
    totalLen += len;
    ciphertext.resize(totalLen);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(aesKey, sizeof(aesKey));

    std::ofstream out(filename, std::ios::binary);
    if (!out) return false;
    out.write((char*)salt, 16);
    out.write((char*)iv, 12);
    out.write((char*)tag, 16);
    uint32_t cipLen = ciphertext.size();
    out.write((char*)&cipLen, 4);
    out.write((char*)ciphertext.data(), cipLen);
    return true;
}

bool loadEncryptedVault(const std::string& filename, const std::string& password,
                        std::string& mnemonicOut, uint32_t& accountCountOut,
                        std::vector<std::string>& importedOut) {
    std::ifstream in(filename, std::ios::binary);
    if (!in) return false;

    uint8_t salt[16], iv[12], tag[16], aesKey[32];
    in.read((char*)salt, 16);
    in.read((char*)iv, 12);
    in.read((char*)tag, 16);

    uint32_t cipLen = 0;
    in.read((char*)&cipLen, 4);
    std::vector<uint8_t> ciphertext(cipLen);
    in.read((char*)ciphertext.data(), cipLen);

    PKCS5_PBKDF2_HMAC(password.c_str(), password.size(), salt, sizeof(salt), 100000, EVP_sha256(), 32, aesKey);

    std::vector<uint8_t> plain(cipLen);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, aesKey, iv);

    int len = 0, totalLen = 0;
    EVP_DecryptUpdate(ctx, plain.data(), &len, ciphertext.data(), cipLen);
    totalLen = len;
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);

    int ret = EVP_DecryptFinal_ex(ctx, plain.data() + len, &len);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(aesKey, sizeof(aesKey));

    if (ret <= 0) return false;

    std::string vaultStr((char*)plain.data(), totalLen + len);
    importedOut.clear();

    if (vaultStr.rfind("QV2|", 0) == 0) {
        size_t p1 = 4;
        size_t p2 = vaultStr.find('|', p1);
        size_t p3 = vaultStr.find('|', p2 + 1);
        accountCountOut = std::stoul(vaultStr.substr(p1, p2 - p1));
        mnemonicOut = vaultStr.substr(p2 + 1, p3 - (p2 + 1));
        std::string impPart = vaultStr.substr(p3 + 1);
        if (!impPart.empty()) {
            std::stringstream ss(impPart);
            std::string item;
            while (std::getline(ss, item, ';')) {
                if (!item.empty()) importedOut.push_back(item);
            }
        }
        return true;
    }

    size_t sep = vaultStr.find('|');
    if (sep == std::string::npos) return false;
    accountCountOut = std::stoul(vaultStr.substr(0, sep));
    mnemonicOut = vaultStr.substr(sep + 1);
    return true;
}
struct Account {
    uint32_t index;
    std::string name;
    std::string address;
    std::vector<uint8_t> publicKey;
    std::vector<uint8_t> secretKey;
    double balance = 1250.00;
    uint64_t nonce = 1;
    bool isImported = false;
    std::vector<std::string> txHistoryJson;
};

struct WalletState {
    bool isUnlocked = false;
    std::string masterMnemonic;
    std::string sessionPassword;
    size_t activeAccount = 0;
    std::vector<Account> accounts;
    std::string rpcHost = "127.0.0.1";
    int rpcPort = 19947;
} wallet;

const std::string KEYSTORE_FILE = "keystore.dat";

bool keystoreExists() {
    std::ifstream f(KEYSTORE_FILE);
    return f.good();
}

const std::string CONTACTS_FILE = "contacts.json";
const std::string ACC_NAMES_FILE = "account_names.json";

std::string loadRawFile(const std::string& path, const std::string& fallback = "{}") {
    std::ifstream in(path);
    if (!in) return fallback;
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void saveRawFile(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::trunc);
    if (out) out << content;
}

void applySavedAccountNames() {
    std::string raw = loadRawFile(ACC_NAMES_FILE, "{}");
    for (auto& acc : wallet.accounts) {
        std::string custom = getJsonValue(raw, acc.address);
        if (!custom.empty()) acc.name = custom;
    }
}
const std::string RPC_CONFIG_FILE = "rpc_config.json";

void saveRpcConfigToDisk() {
    std::ofstream out(RPC_CONFIG_FILE, std::ios::trunc);
    if (!out) return;
    out << "{\"host\":\"" << escapeJson(wallet.rpcHost) << "\",\"port\":" << wallet.rpcPort << "}";
}

void loadRpcConfigFromDisk() {
    std::ifstream in(RPC_CONFIG_FILE);
    if (!in) return;
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    size_t hPos = content.find("\"host\":\"");
    if (hPos != std::string::npos) {
        hPos += 8;
        size_t hEnd = content.find('"', hPos);
        if (hEnd != std::string::npos) wallet.rpcHost = content.substr(hPos, hEnd - hPos);
    }
    size_t pPos = content.find("\"port\":");
    if (pPos != std::string::npos) {
        pPos += 7;
        size_t pEnd = content.find_first_of(",}", pPos);
        if (pEnd != std::string::npos) wallet.rpcPort = std::stoi(content.substr(pPos, pEnd - pPos));
    }
}

void persistCurrentVault() {
    uint32_t hdCount = 0;
    std::vector<std::string> imported;
    for (const auto& acc : wallet.accounts) {
        if (!acc.isImported) {
            hdCount++;
        } else {
            imported.push_back(toHex(acc.secretKey.data(), acc.secretKey.size()) + ":" +
                               toHex(acc.publicKey.data(), acc.publicKey.size()));
        }
    }
    saveEncryptedVault(KEYSTORE_FILE, wallet.sessionPassword, wallet.masterMnemonic, hdCount, imported);
}

void buildAccountsFromVault(const std::string& mnemonic, uint32_t hdCount, const std::vector<std::string>& importedPairs = {}) {
    wallet.accounts.clear();
    for (uint32_t i = 0; i < hdCount; ++i) {
        Account acc;
        acc.index = i;
        acc.name = "Account #" + std::to_string(i + 1);
        acc.balance = (i == 0) ? 1250.00 : 0.00;
        deriveQuantumKeypairFromMnemonic(mnemonic, i, acc.publicKey, acc.secretKey);
        acc.address = generateAddress(acc.publicKey);
        wallet.accounts.push_back(std::move(acc));
    }
    for (const auto& pair : importedPairs) {
        size_t sep = pair.find(':');
        if (sep == std::string::npos) continue;
        Account acc;
        acc.index = wallet.accounts.size();
        acc.name = "Importiert #" + std::to_string(acc.index + 1);
        acc.secretKey = fromHex(pair.substr(0, sep));
        acc.publicKey = fromHex(pair.substr(sep + 1));
        acc.address = generateAddress(acc.publicKey);
        acc.balance = 0.00;
        acc.isImported = true;
        wallet.accounts.push_back(std::move(acc));
    }
    applySavedAccountNames();
    wallet.activeAccount = 0;
}

int main() {
    if (!loadBip39Wordlist("bip39.txt")) {
        std::cerr << "FEHLER: bip39.txt nicht gefunden!\n";
        return 1;
    }

    OQS_init();
    loadRpcConfigFromDisk();

    httplib::Server svr;
    svr.set_mount_point("/", "./web");

    svr.Get("/api/status", [](const httplib::Request&, httplib::Response& res) {
        std::stringstream ss;
        ss << "{\"hasKeystore\":" << (keystoreExists() ? "true" : "false")
           << ",\"unlocked\":" << (wallet.isUnlocked ? "true" : "false");

        if (wallet.isUnlocked && !wallet.accounts.empty()) {
            const Account& cur = wallet.accounts[wallet.activeAccount];
            ss << ",\"activeIndex\":" << wallet.activeAccount
               << ",\"address\":\"" << cur.address << "\""
               << ",\"balance\":" << std::fixed << std::setprecision(2) << cur.balance
               << ",\"nonce\":" << cur.nonce
               << ",\"accounts\":[";
            for (size_t i = 0; i < wallet.accounts.size(); ++i) {
                ss << "{\"index\":" << i << ",\"name\":\"" << wallet.accounts[i].name
                   << "\",\"address\":\"" << wallet.accounts[i].address << "\"}"
                   << (i + 1 < wallet.accounts.size() ? "," : "");
            }
            ss << "],\"history\":[";
            for (size_t i = 0; i < cur.txHistoryJson.size(); ++i) {
                ss << cur.txHistoryJson[i] << (i + 1 < cur.txHistoryJson.size() ? "," : "");
            }
            ss << "]";
        }
        ss << "}";
        res.set_content(ss.str(), "application/json");
    });

    svr.Post("/api/create", [](const httplib::Request& req, httplib::Response& res) {
        std::string pass = getJsonValue(req.body, "password");
        if (pass.length() < 6) {
            res.status = 400;
            res.set_content("{\"error\":\"Passwort muss mindestens 6 Zeichen haben.\"}", "application/json");
            return;
        }
        wallet.masterMnemonic = generate24Words();
        wallet.sessionPassword = pass;
        buildAccountsFromVault(wallet.masterMnemonic, 1);
        persistCurrentVault();
        wallet.isUnlocked = true;

        res.set_content("{\"ok\":true,\"mnemonic\":\"" + wallet.masterMnemonic + "\"}", "application/json");
    });

    svr.Post("/api/recover", [](const httplib::Request& req, httplib::Response& res) {
        std::string mnemonic = getJsonValue(req.body, "mnemonic");
        std::string pass = getJsonValue(req.body, "password");
        std::string countStr = getJsonValue(req.body, "count");
        uint32_t count = countStr.empty() ? 1 : std::stoul(countStr);
        if (count < 1) count = 1;
        if (count > 20) count = 20;

        if (!validate24Words(mnemonic)) {
            res.status = 400;
            res.set_content("{\"error\":\"Ungueltige 24-Wort Seed-Phrase.\"}", "application/json");
            return;
        }
        if (pass.length() < 6) {
            res.status = 400;
            res.set_content("{\"error\":\"Passwort muss mindestens 6 Zeichen haben.\"}", "application/json");
            return;
        }
        wallet.masterMnemonic = mnemonic;
        wallet.sessionPassword = pass;
        buildAccountsFromVault(mnemonic, count);
        persistCurrentVault();
        wallet.isUnlocked = true;
        res.set_content("{\"ok\":true}", "application/json");
    });

    svr.Post("/api/unlock", [](const httplib::Request& req, httplib::Response& res) {
        std::string pass = getJsonValue(req.body, "password");
        uint32_t count = 1;
        std::vector<std::string> imported;
        if (loadEncryptedVault(KEYSTORE_FILE, pass, wallet.masterMnemonic, count, imported)) {
            wallet.sessionPassword = pass;
            buildAccountsFromVault(wallet.masterMnemonic, count, imported);
            persistCurrentVault(); // Migriert alte Tresore automatisch auf QV2
            wallet.isUnlocked = true;
            res.set_content("{\"ok\":true}", "application/json");
        } else {
            res.status = 401;
            res.set_content("{\"error\":\"Falsches Passwort!\"}", "application/json");
        }
    });

    svr.Post("/api/add_account", [](const httplib::Request&, httplib::Response& res) {
        if (!wallet.isUnlocked) { res.status = 403; return; }
        uint32_t hdIdx = 0;
        for (const auto& a : wallet.accounts) if (!a.isImported) hdIdx++;

        Account acc;
        acc.index = wallet.accounts.size();
        acc.name = "Account #" + std::to_string(hdIdx + 1);
        acc.balance = 0.00;
        deriveQuantumKeypairFromMnemonic(wallet.masterMnemonic, hdIdx, acc.publicKey, acc.secretKey);
        acc.address = generateAddress(acc.publicKey);
        wallet.accounts.push_back(std::move(acc));
        wallet.activeAccount = wallet.accounts.size() - 1;

        persistCurrentVault();
        res.set_content("{\"ok\":true}", "application/json");
    });

    svr.Post("/api/switch_account", [](const httplib::Request& req, httplib::Response& res) {
        if (!wallet.isUnlocked) { res.status = 403; return; }
        std::string idxStr = getJsonValue(req.body, "index");
        size_t idx = idxStr.empty() ? 0 : std::stoul(idxStr);
        if (idx < wallet.accounts.size()) {
            wallet.activeAccount = idx;
            res.set_content("{\"ok\":true}", "application/json");
        } else {
            res.status = 400;
        }
    });
    svr.Post("/api/export_account_key", [](const httplib::Request& req, httplib::Response& res) {
        if (!wallet.isUnlocked) { res.status = 403; return; }
        std::string pass = getJsonValue(req.body, "password");
        if (pass != wallet.sessionPassword) {
            res.status = 401;
            res.set_content("{\"error\":\"Falsches Passwort!\"}", "application/json");
            return;
        }
        const Account& cur = wallet.accounts[wallet.activeAccount];
        std::string exportPayload = toHex(cur.secretKey.data(), cur.secretKey.size()) + ":" +
                                    toHex(cur.publicKey.data(), cur.publicKey.size());
        res.set_content("{\"ok\":true,\"accountKey\":\"" + exportPayload + "\",\"address\":\"" + cur.address + "\"}", "application/json");
    });

    svr.Post("/api/import_account_key", [](const httplib::Request& req, httplib::Response& res) {
        if (!wallet.isUnlocked) { res.status = 403; return; }
        std::string keyStr = getJsonValue(req.body, "accountKey");
        size_t sep = keyStr.find(':');
        if (sep == std::string::npos) {
            res.status = 400;
            res.set_content("{\"error\":\"Ungueltiges Account-Key-Format.\"}", "application/json");
            return;
        }

        std::vector<uint8_t> sec = fromHex(keyStr.substr(0, sep));
        std::vector<uint8_t> pub = fromHex(keyStr.substr(sep + 1));

        OQS_SIG* sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
        bool validLen = (sec.size() == sig->length_secret_key && pub.size() == sig->length_public_key);
        OQS_SIG_free(sig);

        if (!validLen) {
            res.status = 400;
            res.set_content("{\"error\":\"Schluessellaenge passt nicht zu ML-DSA-65.\"}", "application/json");
            return;
        }

        Account acc;
        acc.index = wallet.accounts.size();
        acc.name = "Importiert #" + std::to_string(acc.index + 1);
        acc.publicKey = std::move(pub);
        acc.secretKey = std::move(sec);
        acc.address = generateAddress(acc.publicKey);
        acc.balance = 0.00;
        acc.isImported = true;

        wallet.accounts.push_back(std::move(acc));
        wallet.activeAccount = wallet.accounts.size() - 1;
        persistCurrentVault();
        res.set_content("{\"ok\":true}", "application/json");
    });

        svr.Post("/api/sign", [](const httplib::Request& req, httplib::Response& res) {
        if (!wallet.isUnlocked) { res.status = 403; return; }
        Account& cur = wallet.accounts[wallet.activeAccount];
        std::string to = getJsonValue(req.body, "to");
        std::string amountStr = getJsonValue(req.body, "amount");
        double amount = amountStr.empty() ? 0.0 : std::stod(amountStr);

        if (to.size() != 42 || to.substr(0, 2) != "QX" || amount <= 0) {
            res.status = 400;
            res.set_content("{\"error\":\"Invalid QX address or amount.\"}", "application/json");
            return;
        }

        httplib::Client rpcClient(wallet.rpcHost, wallet.rpcPort);
        rpcClient.set_connection_timeout(3);

        auto balRes = rpcClient.Get("/rpc/balance?address=" + cur.address);
        if (!balRes || balRes->status != 200) {
            res.status = 503;
            res.set_content("{\"error\":\"QuantumNode (" + escapeJson(wallet.rpcHost) + ") is offline!\"}", "application/json");
            return;
        }

        std::string chainBalStr = getJsonValue(balRes->body, "balanceQXC");
        std::string chainNonceStr = getJsonValue(balRes->body, "nonce");
        double chainBal = chainBalStr.empty() ? 0.0 : std::stod(chainBalStr);
        uint64_t chainNonce = chainNonceStr.empty() ? cur.nonce : std::stoull(chainNonceStr);

        if ((amount + 0.001) > chainBal) {
            res.status = 400;
            res.set_content("{\"error\":\"Insufficient balance (Amount + 0.001 QXC fee).\"}", "application/json");
            return;
        }

        std::time_t now = std::time(nullptr);
        std::string rawTx = "FROM:" + cur.address + "|TO:" + to + "|AMT:" + amountStr + "|FEE:0.001|NONCE:" + std::to_string(chainNonce) + "|TS:" + std::to_string(now);

        OQS_SIG* sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
        std::vector<uint8_t> signature(sig->length_signature);
        size_t sigLen = 0;
        OQS_SIG_sign(sig, signature.data(), &sigLen, (uint8_t*)rawTx.data(), rawTx.size(), cur.secretKey.data());
        signature.resize(sigLen);
        OQS_SIG_free(sig);

        std::string sigHex = toHex(signature.data(), signature.size());
        std::string pubHex = toHex(cur.publicKey.data(), cur.publicKey.size());

        std::string rpcPayload = "{\"senderPublicKey\":\"" + pubHex +
                                 "\",\"raw\":\"" + escapeJson(rawTx) +
                                 "\",\"signature\":\"" + sigHex +
                                 "\",\"to\":\"" + escapeJson(to) +
                                 "\",\"amount\":\"" + escapeJson(amountStr) + "\"}";

        auto sendRes = rpcClient.Post("/rpc/send_tx", rpcPayload, "application/json");
        if (!sendRes || sendRes->status != 200) {
            std::string errMsg = sendRes ? getJsonValue(sendRes->body, "error") : "RPC broadcast failed";
            res.status = 400;
            res.set_content("{\"error\":\"" + escapeJson(errMsg) + "\"}", "application/json");
            return;
        }

        cur.nonce = chainNonce + 1;
        std::string txRecord = "{\"to\":\"" + escapeJson(to) + "\",\"amount\":\"" + escapeJson(amountStr) +
                               "\",\"sigPreview\":\"" + sigHex.substr(0, 28) + "...\",\"signature\":\"" + sigHex +
                               "\",\"sigBytes\":" + std::to_string(sigLen) + ",\"raw\":\"" + escapeJson(rawTx) + "\"}";
        cur.txHistoryJson.insert(cur.txHistoryJson.begin(), txRecord);

        res.set_content("{\"ok\":true}", "application/json");
    });



    svr.Get("/api/export_tx", [](const httplib::Request& req, httplib::Response& res) {
        if (!wallet.isUnlocked) { res.status = 403; return; }
        const Account& cur = wallet.accounts[wallet.activeAccount];
        int idx = req.has_param("idx") ? std::stoi(req.get_param_value("idx")) : 0;
        if (idx < 0 || idx >= (int)cur.txHistoryJson.size()) { res.status = 404; return; }
        std::string pubHex = toHex(cur.publicKey.data(), cur.publicKey.size());
        std::string fullPacket = "{\"algorithm\":\"ML-DSA-65\",\"senderPublicKey\":\"" + pubHex +
                                 "\",\"txData\":" + cur.txHistoryJson[idx] + "}";
        res.set_content(fullPacket, "application/json");
    });

        svr.Get("/api/chain_info", [](const httplib::Request&, httplib::Response& res) {
        if (!wallet.isUnlocked || wallet.accounts.empty()) {
            res.status = 403;
            return;
        }
        const Account& cur = wallet.accounts[wallet.activeAccount];
        httplib::Client rpcClient(wallet.rpcHost, wallet.rpcPort);
        rpcClient.set_connection_timeout(2);

        auto balRes = rpcClient.Get("/rpc/balance?address=" + cur.address);
        auto nodeRes = rpcClient.Get("/rpc/status");

        if (!balRes || balRes->status != 200 || !nodeRes || nodeRes->status != 200) {
            res.status = 503;
            res.set_content("{\"online\":false}", "application/json");
            return;
        }

        std::string bal = getJsonValue(balRes->body, "balanceQXC");
        std::string nonce = getJsonValue(balRes->body, "nonce");
        std::string height = getJsonValue(nodeRes->body, "height");

        res.set_content("{\"online\":true,\"rpc\":\"" + escapeJson(wallet.rpcHost) + ":" + std::to_string(wallet.rpcPort) +
                        "\",\"balance\":" + (bal.empty() ? "0" : bal) +
                        ",\"nonce\":" + (nonce.empty() ? "1" : nonce) +
                        ",\"height\":" + (height.empty() ? "0" : height) + "}", "application/json");
    });

    svr.Get("/api/rpc_config", [](const httplib::Request&, httplib::Response& res) {
        res.set_content("{\"host\":\"" + escapeJson(wallet.rpcHost) + "\",\"port\":" + std::to_string(wallet.rpcPort) + "}", "application/json");
    });

    svr.Post("/api/rpc_config", [](const httplib::Request& req, httplib::Response& res) {
        std::string host = getJsonValue(req.body, "host");
        std::string portStr = getJsonValue(req.body, "port");
        if (host.empty() || portStr.empty()) {
            res.status = 400;
            res.set_content("{\"error\":\"Host and port are required.\"}", "application/json");
            return;
        }
        wallet.rpcHost = host;
        wallet.rpcPort = std::stoi(portStr);
        saveRpcConfigToDisk();
        res.set_content("{\"ok\":true}", "application/json");
    });


        // === CONTACTS, ACCOUNT RENAME, SEED BACKUP & ON-CHAIN HISTORY ===
    svr.Get("/api/contacts", [](const httplib::Request&, httplib::Response& res) {
        res.set_content(loadRawFile(CONTACTS_FILE, "[]"), "application/json");
    });

    svr.Post("/api/contacts", [](const httplib::Request& req, httplib::Response& res) {
        saveRawFile(CONTACTS_FILE, req.body);
        res.set_content("{\"ok\":true}", "application/json");
    });

    svr.Post("/api/rename_account", [](const httplib::Request& req, httplib::Response& res) {
        if (!wallet.isUnlocked || wallet.accounts.empty()) { res.status = 403; return; }
        std::string newName = getJsonValue(req.body, "name");
        if (newName.empty()) { res.status = 400; return; }
        wallet.accounts[wallet.activeAccount].name = newName;

        std::stringstream ss;
        ss << "{";
        for (size_t i = 0; i < wallet.accounts.size(); ++i) {
            ss << "\"" << wallet.accounts[i].address << "\":\"" << escapeJson(wallet.accounts[i].name) << "\""
               << (i + 1 < wallet.accounts.size() ? "," : "");
        }
        ss << "}";
        saveRawFile(ACC_NAMES_FILE, ss.str());
        res.set_content("{\"ok\":true}", "application/json");
    });

    svr.Post("/api/export_seed", [](const httplib::Request& req, httplib::Response& res) {
        if (!wallet.isUnlocked) { res.status = 403; return; }
        std::string pass = getJsonValue(req.body, "password");
        if (pass != wallet.sessionPassword) {
            res.status = 401;
            res.set_content("{\"error\":\"Invalid password!\"}", "application/json");
            return;
        }
        res.set_content("{\"ok\":true,\"mnemonic\":\"" + escapeJson(wallet.masterMnemonic) + "\"}", "application/json");
    });

    svr.Get("/api/onchain_history", [](const httplib::Request&, httplib::Response& res) {
        if (!wallet.isUnlocked || wallet.accounts.empty()) { res.status = 403; return; }
        httplib::Client rpcClient(wallet.rpcHost, wallet.rpcPort);
        rpcClient.set_connection_timeout(3);
        auto chainRes = rpcClient.Get("/p2p/chain");
        if (!chainRes || chainRes->status != 200) {
            res.status = 503;
            res.set_content("{\"error\":\"Node offline\"}", "application/json");
            return;
        }
        res.set_content(chainRes->body, "application/json");
    });

    svr.Post("/api/lock", [](const httplib::Request&, httplib::Response& res) {
        for (auto& acc : wallet.accounts) {
            if (!acc.secretKey.empty()) OQS_MEM_cleanse(acc.secretKey.data(), acc.secretKey.size());
        }
        wallet.accounts.clear();
        wallet.masterMnemonic.clear();
        wallet.sessionPassword.clear();
        wallet.isUnlocked = false;
        res.set_content("{\"ok\":true}", "application/json");
    });

    std::cout << "QuantumWallet HD-Server laeuft auf http://localhost:8080 ...\n";
    ShellExecuteA(0, 0, "http://localhost:8080", 0, 0, SW_SHOW);
    svr.listen("127.0.0.1", 8080);

    OQS_destroy();
    return 0;
}





