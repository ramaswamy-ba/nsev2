#pragma once

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <memory>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace nsev2 {

// ============================================================================
// Runtime Configuration, Verbosity & Custom Log Sink
// ============================================================================
struct NseSessionConfig {
    std::string gr_ip            = "127.0.0.1";
    uint16_t    gr_port          = 9443;
    int16_t     box_id           = 101;
    std::string broker_id        = "12345";
    int32_t     user_id          = 45678;
    std::string password         = "Nse@2026";
    int32_t     version          = 60900;        // NNF v6.9 -> 60900
    std::string ca_cert_file     = "ca.crt";     // Validates server certificate
    std::string client_cert_file = "client.pem"; // Client mTLS PEM cert
    std::string client_key_file  = "client.pem"; // Client PEM private key
    bool        verify_server    = true;
};

enum class DumpVerbosity {
    OFF,      // Silent (no wire logging)
    COMPACT,  // 1-line summary banner + wire bar + decoded struct fields (no hex rows)
    FULL      // 1-line summary banner + wire bar + decoded fields + field-annotated hex
};

using LogSinkCallback = void(*)(std::string_view formatted_msg);

inline bool& debug_enabled_flag() {
    static bool enabled = true;
    return enabled;
}

inline DumpVerbosity& dump_verbosity_level() {
    static DumpVerbosity level = DumpVerbosity::FULL;
    return level;
}

inline LogSinkCallback& custom_log_sink() {
    static LogSinkCallback cb = nullptr;
    return cb;
}

inline void set_debug_logging(bool enable) {
    debug_enabled_flag() = enable;
    dump_verbosity_level() = enable ? DumpVerbosity::FULL : DumpVerbosity::OFF;
}

inline bool is_debug_logging() {
    return debug_enabled_flag() && dump_verbosity_level() != DumpVerbosity::OFF;
}

inline void set_dump_verbosity(DumpVerbosity level) {
    dump_verbosity_level() = level;
    debug_enabled_flag() = (level != DumpVerbosity::OFF);
}

inline void set_log_sink(LogSinkCallback cb) {
    custom_log_sink() = cb;
}

// ============================================================================
// C++17 Endianness Helpers (NSE NNF uses Big-Endian / Network Byte Order)
// ============================================================================
inline int16_t host_to_be16(int16_t v) { return static_cast<int16_t>(htons(static_cast<uint16_t>(v))); }
inline int16_t be16_to_host(int16_t v) { return static_cast<int16_t>(ntohs(static_cast<uint16_t>(v))); }

inline int32_t host_to_be32(int32_t v) { return static_cast<int32_t>(htonl(static_cast<uint32_t>(v))); }
inline int32_t be32_to_host(int32_t v) { return static_cast<int32_t>(ntohl(static_cast<uint32_t>(v))); }

inline int64_t host_to_be64(int64_t v) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return static_cast<int64_t>(__builtin_bswap64(static_cast<uint64_t>(v)));
#else
    return v;
#endif
}

inline int64_t be64_to_host(int64_t v) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return static_cast<int64_t>(__builtin_bswap64(static_cast<uint64_t>(v)));
#else
    return v;
#endif
}

// ============================================================================
// Transaction Codes (NSE CM Trimmed NNF v6.9 + April 2026 Encryption)
// ============================================================================
enum TransCode : int16_t {
    SYSTEM_INFORMATION_IN                = 1600,
    SYSTEM_INFORMATION_OUT               = 1601,
    SIGN_ON_REQUEST_IN                   = 2300,
    SIGN_ON_REQUEST_OUT                  = 2301,
    ERROR_RESPONSE_OUT                   = 2302,
    SIGN_OFF_REQUEST_IN                  = 2320,
    SIGN_OFF_REQUEST_OUT                 = 2321,
    GR_REQUEST                           = 2400,
    GR_RESPONSE                          = 2401,
    BOARD_LOT_IN_TR                      = 20000,
    ORDER_CONFIRMATION_TR                = 20073,
    ORDER_ERROR_TR                       = 20231,
    BOX_SIGN_OFF                         = 20322,
    TRIMMED_BOARD_LOT_ACK_IN             = 20400,
    TXN_EXT_QUICK_ACK_OE_RESP            = 20401,
    BOX_SIGN_ON_REQUEST_IN               = 23000,
    BOX_SIGN_ON_REQUEST_OUT              = 23001,
    SECURE_BOX_REGISTRATION_REQUEST_IN   = 23008,
    SECURE_BOX_REGISTRATION_RESPONSE_OUT = 23009,
    HEARTBEAT                            = 23506
};

inline std::string_view transcode_name(int16_t code) {
    switch (code) {
        case SYSTEM_INFORMATION_IN:                return "SYSTEM_INFORMATION_IN";
        case SYSTEM_INFORMATION_OUT:               return "SYSTEM_INFORMATION_OUT";
        case SIGN_ON_REQUEST_IN:                   return "SIGN_ON_REQUEST_IN";
        case SIGN_ON_REQUEST_OUT:                  return "SIGN_ON_REQUEST_OUT";
        case ERROR_RESPONSE_OUT:                   return "ERROR_RESPONSE_OUT";
        case SIGN_OFF_REQUEST_IN:                  return "SIGN_OFF_REQUEST_IN";
        case SIGN_OFF_REQUEST_OUT:                 return "SIGN_OFF_REQUEST_OUT";
        case GR_REQUEST:                           return "MS_GR_REQUEST";
        case GR_RESPONSE:                          return "MS_GR_RESPONSE";
        case BOARD_LOT_IN_TR:                      return "BOARD_LOT_IN_TR";
        case ORDER_CONFIRMATION_TR:                return "ORDER_CONFIRMATION_TR";
        case ORDER_ERROR_TR:                       return "ORDER_ERROR_TR";
        case BOX_SIGN_OFF:                         return "BOX_SIGN_OFF";
        case TRIMMED_BOARD_LOT_ACK_IN:             return "TRIMMED_BOARD_LOT_ACK_IN";
        case TXN_EXT_QUICK_ACK_OE_RESP:            return "TXN_EXT_QUICK_ACK_OE_RESP";
        case BOX_SIGN_ON_REQUEST_IN:               return "BOX_SIGN_ON_REQUEST_IN";
        case BOX_SIGN_ON_REQUEST_OUT:              return "BOX_SIGN_ON_REQUEST_OUT";
        case SECURE_BOX_REGISTRATION_REQUEST_IN:   return "SECURE_BOX_REGISTRATION_REQUEST_IN";
        case SECURE_BOX_REGISTRATION_RESPONSE_OUT: return "SECURE_BOX_REGISTRATION_RESPONSE_OUT";
        case HEARTBEAT:                            return "HEARTBEAT";
        default:                                   return "UNKNOWN_TRANSCODE";
    }
}

// ============================================================================
// Comprehensive NSE CM NNF Error Codes (Annexure / Page 202+ & Apr 2026 Crypto)
// ============================================================================
enum ErrorCode : int16_t {
    ERR_SUCCESS                             = 0,

    // User, Password, Broker & Session Sign-On Errors (16000 - 16099)
    ERR_INVALID_USER_ID                     = 16001,
    ERR_USER_ALREADY_SIGNED_ON              = 16004,
    ERR_INVALID_PASSWORD                    = 16006,
    ERR_PASSWORD_EXPIRED                    = 16007,
    ERR_INVALID_SYMBOL                      = 16012,
    ERR_INVALID_TRADER_ID                   = 16013,
    ERR_INVALID_BRANCH_ID                   = 16014,
    ERR_BROKER_NOT_ACTIVE                   = 16041,
    ERR_USER_SUSPENDED                      = 16042,
    ERR_USER_DISABLED                       = 16043,
    ERR_INVALID_BROKER_ID                   = 16044,
    ERR_INVALID_VERSION_NUMBER              = 16056,
    ERR_INVALID_CLIENT_TYPE                 = 16065,

    // Order Entry, Price Band & Validation Errors (16200 - 16600)
    ERR_INVALID_ORDER_NUMBER                = 16201,
    ERR_ORDER_NOT_FOUND                     = 16202,
    ERR_INVALID_BOOK_TYPE                   = 16211,
    ERR_INVALID_BUY_SELL_INDICATOR          = 16212,
    ERR_INVALID_VOLUME                      = 16214,
    ERR_INVALID_DISCLOSED_VOLUME            = 16215,
    ERR_INVALID_PRICE                       = 16216,
    ERR_PRICE_NOT_MULTIPLE_OF_TICK          = 16217,
    ERR_QUANTITY_NOT_MULTIPLE_OF_LOT        = 16218,
    ERR_ORDER_PRICE_OUT_OF_BAND             = 16284,
    ERR_FREEZE_QUANTITY_EXCEEDED            = 16285,
    ERR_MARKET_CLOSED                       = 16388,
    ERR_SECURITY_SUSPENDED                  = 16389,
    ERR_SECURITY_NOT_ELIGIBLE_IN_MKT        = 16390,
    ERR_SELF_TRADE_PREVENTED                = 16410,
    ERR_INVALID_PAN                         = 16450,
    ERR_INVALID_ALGO_ID                     = 16455,
    ERR_INVALID_MSG_LENGTH                  = 16573,

    // Box, Direct Interface & Framing Errors (16300 - 17200)
    ERR_BOX_NOT_REGISTERED                  = 16301,
    ERR_INVALID_BOX_ID_LEGACY               = 16302,
    ERR_INVALID_SESSION_KEY                 = 16303,
    ERR_DECRYPTION_FAILED                   = 16305,
    ERR_INVALID_SEQUENCE_NUMBER             = 16306,
    ERR_INVALID_PACKET                      = 17101,
    ERR_HEARTBEAT_NOT_RECEIVED              = 17102,
    ERR_INVALID_BOX_ID                      = 17104,
    ERR_SEQ_NUM_MISMATCH                    = 17105,
    ERR_BOX_RATE_EXCEEDED                   = 17106,
    ERR_HB_RATE_EXCEEDED                    = 17107,
    ERR_BOX_ALREADY_SIGNED_ON               = 17108,
    ERR_BOX_NOT_SIGNED_ON                   = 17109,

    // Gateway Router (GR) & April 2026 Encryption Errors (19000 - 19050)
    ERR_GR_SERVICE_UNAVAILABLE              = 19001,
    ERR_CHECKSUM_FAILED_GR                  = 19028,
    ERR_MULTIPLE_GR_QUERY_RCV               = 19029,
    ERR_ENCRYPTION_FLAG_MISMATCH            = 19030,
    ERR_MD5_OR_GCM_AUTH_FAILURE             = 19031,
    ERR_INVALID_CRYPTO_KEY_VERSION          = 19032
};

inline std::string_view error_name(int16_t err) {
    switch (err) {
        case ERR_SUCCESS:                       return "ERR_SUCCESS";
        case ERR_INVALID_USER_ID:               return "ERR_INVALID_USER_ID";
        case ERR_USER_ALREADY_SIGNED_ON:        return "ERR_USER_ALREADY_SIGNED_ON";
        case ERR_INVALID_PASSWORD:              return "ERR_INVALID_PASSWORD";
        case ERR_PASSWORD_EXPIRED:              return "ERR_PASSWORD_EXPIRED";
        case ERR_INVALID_SYMBOL:                return "ERR_INVALID_SYMBOL";
        case ERR_INVALID_TRADER_ID:             return "ERR_INVALID_TRADER_ID";
        case ERR_INVALID_BRANCH_ID:             return "ERR_INVALID_BRANCH_ID";
        case ERR_BROKER_NOT_ACTIVE:             return "ERR_BROKER_NOT_ACTIVE";
        case ERR_USER_SUSPENDED:                return "ERR_USER_SUSPENDED";
        case ERR_USER_DISABLED:                 return "ERR_USER_DISABLED";
        case ERR_INVALID_BROKER_ID:             return "ERR_INVALID_BROKER_ID";
        case ERR_INVALID_VERSION_NUMBER:        return "ERR_INVALID_VERSION_NUMBER";
        case ERR_INVALID_CLIENT_TYPE:           return "ERR_INVALID_CLIENT_TYPE";
        case ERR_INVALID_ORDER_NUMBER:          return "ERR_INVALID_ORDER_NUMBER";
        case ERR_ORDER_NOT_FOUND:               return "ERR_ORDER_NOT_FOUND";
        case ERR_INVALID_BOOK_TYPE:             return "ERR_INVALID_BOOK_TYPE";
        case ERR_INVALID_BUY_SELL_INDICATOR:    return "ERR_INVALID_BUY_SELL_INDICATOR";
        case ERR_INVALID_VOLUME:                return "ERR_INVALID_VOLUME";
        case ERR_INVALID_DISCLOSED_VOLUME:      return "ERR_INVALID_DISCLOSED_VOLUME";
        case ERR_INVALID_PRICE:                 return "ERR_INVALID_PRICE";
        case ERR_PRICE_NOT_MULTIPLE_OF_TICK:    return "ERR_PRICE_NOT_MULTIPLE_OF_TICK";
        case ERR_QUANTITY_NOT_MULTIPLE_OF_LOT:  return "ERR_QUANTITY_NOT_MULTIPLE_OF_LOT";
        case ERR_ORDER_PRICE_OUT_OF_BAND:       return "ERR_ORDER_PRICE_OUT_OF_BAND";
        case ERR_FREEZE_QUANTITY_EXCEEDED:      return "ERR_FREEZE_QUANTITY_EXCEEDED";
        case ERR_MARKET_CLOSED:                 return "ERR_MARKET_CLOSED";
        case ERR_SECURITY_SUSPENDED:            return "ERR_SECURITY_SUSPENDED";
        case ERR_SECURITY_NOT_ELIGIBLE_IN_MKT:  return "ERR_SECURITY_NOT_ELIGIBLE_IN_MKT";
        case ERR_SELF_TRADE_PREVENTED:          return "ERR_SELF_TRADE_PREVENTED";
        case ERR_INVALID_PAN:                   return "ERR_INVALID_PAN";
        case ERR_INVALID_ALGO_ID:               return "ERR_INVALID_ALGO_ID";
        case ERR_INVALID_MSG_LENGTH:            return "ERR_INVALID_MSG_LENGTH";
        case ERR_BOX_NOT_REGISTERED:            return "ERR_BOX_NOT_REGISTERED";
        case ERR_INVALID_BOX_ID_LEGACY:         return "ERR_INVALID_BOX_ID_LEGACY";
        case ERR_INVALID_SESSION_KEY:           return "ERR_INVALID_SESSION_KEY";
        case ERR_DECRYPTION_FAILED:             return "ERR_DECRYPTION_FAILED";
        case ERR_INVALID_SEQUENCE_NUMBER:       return "ERR_INVALID_SEQUENCE_NUMBER";
        case ERR_INVALID_PACKET:                return "ERR_INVALID_PACKET";
        case ERR_HEARTBEAT_NOT_RECEIVED:        return "ERR_HEARTBEAT_NOT_RECEIVED";
        case ERR_INVALID_BOX_ID:                return "ERR_INVALID_BOX_ID";
        case ERR_SEQ_NUM_MISMATCH:              return "ERR_SEQ_NUM_MISMATCH";
        case ERR_BOX_RATE_EXCEEDED:             return "ERR_BOX_RATE_EXCEEDED";
        case ERR_HB_RATE_EXCEEDED:              return "ERR_HB_RATE_EXCEEDED";
        case ERR_BOX_ALREADY_SIGNED_ON:         return "ERR_BOX_ALREADY_SIGNED_ON";
        case ERR_BOX_NOT_SIGNED_ON:             return "ERR_BOX_NOT_SIGNED_ON";
        case ERR_GR_SERVICE_UNAVAILABLE:        return "ERR_GR_SERVICE_UNAVAILABLE";
        case ERR_CHECKSUM_FAILED_GR:            return "ERR_CHECKSUM_FAILED_GR";
        case ERR_MULTIPLE_GR_QUERY_RCV:         return "ERR_MULTIPLE_GR_QUERY_RCV";
        case ERR_ENCRYPTION_FLAG_MISMATCH:      return "ERR_ENCRYPTION_FLAG_MISMATCH";
        case ERR_MD5_OR_GCM_AUTH_FAILURE:       return "ERR_MD5_OR_GCM_AUTH_FAILURE";
        case ERR_INVALID_CRYPTO_KEY_VERSION:    return "ERR_INVALID_CRYPTO_KEY_VERSION";
        default:                                return "UNKNOWN_NSE_ERROR";
    }
}

// ============================================================================
// Wire Protocol Structures (1-Byte Packed)
// ============================================================================
#pragma pack(push, 1)

struct PacketHeader {
    int16_t length;              // Total packet length (22 + payload length), BE
    int32_t sequence_number;     // Monotonic sequence number, BE
    uint8_t checksum_or_tag[16]; // MD5 digest (plaintext) OR GCM Tag (encrypted)
};
static_assert(sizeof(PacketHeader) == 22, "PacketHeader must be 22 bytes");

struct MessageHeader {
    int16_t transaction_code;
    int32_t log_time;
    char    alpha_char[2];
    int32_t trader_id;
    int16_t error_code;
    int64_t timestamp;
    char    time_stamp_1[8];
    char    time_stamp_2[8];
    int16_t message_length;
};
static_assert(sizeof(MessageHeader) == 40, "MessageHeader must be 40 bytes");

struct MsGrRequest {
    MessageHeader hdr;
    int16_t box_id;
    char    broker_id[5];
    char    filler;
};
static_assert(sizeof(MsGrRequest) == 48, "MsGrRequest must be 48 bytes");

struct MsGrResponse {
    MessageHeader hdr;
    int16_t box_id;
    char    broker_id[5];
    char    filler;
    char    ip_address[16];
    int32_t port;
    char    session_key[8];
    uint8_t cryptographic_key[32];
    uint8_t static_iv[8];
    uint8_t dynamic_iv[8];
    uint8_t cryptographic_additional_key[12];
};
static_assert(sizeof(MsGrResponse) == 136, "MsGrResponse must be 136 bytes");

struct MsSecureBoxRegRequestIn {
    MessageHeader hdr;
    int16_t box_id;
};
static_assert(sizeof(MsSecureBoxRegRequestIn) == 42, "MsSecureBoxRegRequestIn must be 42 bytes");

struct MsSecureBoxRegResponseOut {
    MessageHeader hdr;
};
static_assert(sizeof(MsSecureBoxRegResponseOut) == 40, "MsSecureBoxRegResponseOut must be 40 bytes");

struct MsBoxSignOnRequestIn {
    MessageHeader hdr;
    int16_t box_id;
    char    broker_id[5];
    char    reserved[5];
    char    session_key[8];
};
static_assert(sizeof(MsBoxSignOnRequestIn) == 60, "MsBoxSignOnRequestIn must be 60 bytes");

struct MsBoxSignOnRequestOut {
    MessageHeader hdr;
    int16_t box_id;
    char    reserved[10];
};
static_assert(sizeof(MsBoxSignOnRequestOut) == 52, "MsBoxSignOnRequestOut must be 52 bytes");

struct MsBoxSignOff {
    MessageHeader hdr;
    int16_t box_id;
};
static_assert(sizeof(MsBoxSignOff) == 42, "MsBoxSignOff must be 42 bytes");

struct MsSignOnRequestIn {
    MessageHeader hdr;
    int32_t user_id;
    char    reserved_1[8];
    char    password[8];
    char    reserved_2[8];
    char    new_password[8];
    char    trader_name[26];
    int32_t last_password_change_date;
    char    broker_id[5];
    char    filler_1;
    int16_t branch_id;
    int32_t version_number;
    int32_t batch_2_start_time;
    char    host_switch_context;
    char    colour[50];
    char    filler_2;
    int16_t user_type;
    double  sequence_number;
    char    ws_class_name[14];
    char    broker_status;
    char    show_index;
    int16_t st_broker_eligibility_per_mkt;
    int16_t member_type;
    char    clearing_status;
    char    broker_name[25];
    char    reserved_3[16];
    char    reserved_4[16];
    char    reserved_5[16];
};
using MsSignOnRequestOut = MsSignOnRequestIn;

struct MsSystemInfoIn {
    MessageHeader hdr;
    int64_t last_update_portfolio_time;
};

struct MsSystemInfoOut {
    MessageHeader hdr;
    int16_t market_status_normal;
    int16_t market_status_oddlot;
    int16_t market_status_spot;
    int16_t market_status_auction;
    int32_t default_settlement_period;
    int32_t tick_size;
};

struct TrimmedBoardLotAckIn {
    int16_t transaction_code;
    int32_t user_id;
    int16_t reason_code;
    int32_t token_no;
    char    symbol[10];
    char    series[2];
    int16_t volume;
    int32_t price;
    int16_t buy_sell_indicator;
    char    account_number[10];
    int16_t book_type;
    int16_t branch_id;
    char    broker_id[5];
    char    pro_client_indicator;
    int64_t nnf_field;
};

struct TxnExtQuickAckOeResp {
    int16_t transaction_code;
    int32_t user_id;
    int16_t error_code;
    int64_t order_number;
    int64_t timestamp;
};

struct OrderConfirmationTr {
    int16_t transaction_code;
    int32_t user_id;
    int16_t error_code;
    int32_t token_no;
    int64_t order_number;
    int16_t buy_sell_indicator;
    int32_t volume;
    int32_t price;
    int64_t entry_date_time;
    int64_t last_modified;
};

struct MsHeartbeat {
    MessageHeader hdr;
};

struct MsSignOff {
    MessageHeader hdr;
};

#pragma pack(pop)

// ============================================================================
// String, Time & Hex Formatting Utilities
// ============================================================================
inline void init_msg_header(MessageHeader& hdr, int16_t trans_code, int16_t msg_len,
                            int32_t trader_id = 0, int16_t err = 0) {
    std::memset(&hdr, 0, sizeof(MessageHeader));
    hdr.transaction_code = host_to_be16(trans_code);
    hdr.trader_id        = host_to_be32(trader_id);
    hdr.error_code       = host_to_be16(err);
    hdr.message_length   = host_to_be16(msg_len);
}

inline void copy_padded(char* dst, size_t dst_len, std::string_view src) {
    std::memset(dst, ' ', dst_len);
    std::memcpy(dst, src.data(), std::min(dst_len, src.size()));
}

inline std::string clean_str(const char* buf, size_t len) {
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(buf[i]);
        if (c == '\0') break;
        out.push_back(std::isprint(c) ? static_cast<char>(c) : '.');
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

inline std::string current_timestamp_us() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto us = duration_cast<microseconds>(now.time_since_epoch()) % 1000000;
    std::time_t tt = system_clock::to_time_t(now);
    std::tm tm_val{};
    localtime_r(&tt, &tm_val);

    char buf[64];
    std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d.%06lld",
                  tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec,
                  static_cast<long long>(us.count()));
    return buf;
}

inline std::string hex_inline(const uint8_t* data, size_t len, size_t max_bytes = 32) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    size_t limit = std::min(len, max_bytes);
    for (size_t i = 0; i < limit; ++i) {
        if (i > 0) oss << ' ';
        oss << std::setw(2) << static_cast<unsigned>(data[i]);
    }
    if (len > max_bytes) oss << " ...(" << std::dec << len << "B)";
    return oss.str();
}

inline std::string hex_dump_block(const uint8_t* data, size_t len, std::string_view prefix = "    ") {
    std::ostringstream oss;
    for (size_t offset = 0; offset < len; offset += 16) {
        oss << prefix << std::hex << std::setw(4) << std::setfill('0') << offset << " : ";
        for (size_t i = 0; i < 16; ++i) {
            if (offset + i < len) {
                oss << std::setw(2) << static_cast<unsigned>(data[offset + i]) << ' ';
            } else {
                oss << "   ";
            }
            if (i == 7) oss << ' ';
        }
        oss << " | ";
        for (size_t i = 0; i < 16 && (offset + i) < len; ++i) {
            unsigned char c = data[offset + i];
            oss << (std::isprint(c) ? static_cast<char>(c) : '.');
        }
        oss << std::dec << '\n';
    }
    return oss.str();
}

inline void append_field_hex(std::ostringstream& oss,
                             const uint8_t* base,
                             size_t total_len,
                             size_t offset,
                             size_t field_len,
                             std::string_view field_name) {
    if (offset + field_len > total_len) return;

    oss << "    " << std::dec << std::setw(4) << std::setfill('0') << offset
        << " [" << std::setw(2) << offset << ".." << std::setw(2) << (offset + field_len - 1) << "] "
        << std::left << std::setw(22) << std::setfill(' ') << field_name << " : "
        << std::right << std::hex << std::setfill('0');

    size_t display_bytes = std::min(field_len, size_t{12});
    for (size_t i = 0; i < display_bytes; ++i) {
        oss << std::setw(2) << static_cast<unsigned>(base[offset + i]) << ' ';
    }
    if (field_len > 12) {
        oss << "...(" << std::dec << field_len << "B) ";
    } else {
        for (size_t i = display_bytes; i < 12; ++i) oss << "   ";
    }

    oss << " | ";
    for (size_t i = 0; i < std::min(field_len, size_t{16}); ++i) {
        unsigned char c = base[offset + i];
        oss << (std::isprint(c) ? static_cast<char>(c) : '.');
    }
    oss << std::dec << '\n';
}

inline std::string build_annotated_hex(const uint8_t* payload, size_t len) {
    std::ostringstream oss;
    if (len < sizeof(int16_t)) return hex_dump_block(payload, len);

    int16_t raw_tx = 0;
    std::memcpy(&raw_tx, payload, sizeof(int16_t));
    int16_t tx = be16_to_host(raw_tx);

    if (tx == TRIMMED_BOARD_LOT_ACK_IN && len >= sizeof(TrimmedBoardLotAckIn)) {
        append_field_hex(oss, payload, len, 0,  2, "TransactionCode");
        append_field_hex(oss, payload, len, 2,  4, "UserId");
        append_field_hex(oss, payload, len, 6,  2, "ReasonCode");
        append_field_hex(oss, payload, len, 8,  4, "TokenNo");
        append_field_hex(oss, payload, len, 12, 10, "Symbol");
        append_field_hex(oss, payload, len, 22, 2, "Series");
        append_field_hex(oss, payload, len, 24, 2, "Volume");
        append_field_hex(oss, payload, len, 26, 4, "Price");
        append_field_hex(oss, payload, len, 30, 2, "BuySellIndicator");
        append_field_hex(oss, payload, len, 32, 10, "AccountNumber");
        append_field_hex(oss, payload, len, 42, 2, "BookType");
        append_field_hex(oss, payload, len, 44, 2, "BranchId");
        append_field_hex(oss, payload, len, 46, 5, "BrokerId");
        append_field_hex(oss, payload, len, 51, 1, "ProClient");
        append_field_hex(oss, payload, len, 52, 8, "NNFField");
        return oss.str();
    }

    if (len >= sizeof(MessageHeader)) {
        append_field_hex(oss, payload, len, 0,  2, "TransactionCode");
        append_field_hex(oss, payload, len, 2,  4, "LogTime");
        append_field_hex(oss, payload, len, 6,  2, "AlphaChar");
        append_field_hex(oss, payload, len, 8,  4, "TraderId");
        append_field_hex(oss, payload, len, 12, 2, "ErrorCode");
        append_field_hex(oss, payload, len, 14, 8, "TimeStamp");
        append_field_hex(oss, payload, len, 22, 8, "TimeStamp1");
        append_field_hex(oss, payload, len, 30, 8, "TimeStamp2");
        append_field_hex(oss, payload, len, 38, 2, "MessageLength");
    }

    if (tx == GR_REQUEST && len >= sizeof(MsGrRequest)) {
        append_field_hex(oss, payload, len, 40, 2, "BoxId");
        append_field_hex(oss, payload, len, 42, 5, "BrokerId");
        append_field_hex(oss, payload, len, 47, 1, "Filler");
    } else if (tx == GR_RESPONSE && len >= sizeof(MsGrResponse)) {
        append_field_hex(oss, payload, len, 40, 2,  "BoxId");
        append_field_hex(oss, payload, len, 42, 5,  "BrokerId");
        append_field_hex(oss, payload, len, 48, 16, "GatewayIP");
        append_field_hex(oss, payload, len, 64, 4,  "GatewayPort");
        append_field_hex(oss, payload, len, 68, 8,  "SessionKey");
        append_field_hex(oss, payload, len, 76, 32, "CryptographicKey");
        append_field_hex(oss, payload, len, 108, 8, "StaticIV");
        append_field_hex(oss, payload, len, 116, 8, "DynamicIV");
        append_field_hex(oss, payload, len, 124, 12,"CryptoAdditionalKey");
    } else if (tx == SECURE_BOX_REGISTRATION_REQUEST_IN && len >= sizeof(MsSecureBoxRegRequestIn)) {
        append_field_hex(oss, payload, len, 40, 2, "BoxId");
    } else if (tx == BOX_SIGN_ON_REQUEST_IN && len >= sizeof(MsBoxSignOnRequestIn)) {
        append_field_hex(oss, payload, len, 40, 2, "BoxId");
        append_field_hex(oss, payload, len, 42, 5, "BrokerId");
        append_field_hex(oss, payload, len, 47, 5, "Reserved");
        append_field_hex(oss, payload, len, 52, 8, "SessionKey");
    } else if (tx == BOX_SIGN_OFF && len >= sizeof(MsBoxSignOff)) {
        append_field_hex(oss, payload, len, 40, 2, "BoxId");
    } else if (len > sizeof(MessageHeader)) {
        oss << hex_dump_block(payload + sizeof(MessageHeader), len - sizeof(MessageHeader));
    }

    return oss.str();
}

// ============================================================================
// Structured Payload Decoder
// ============================================================================
inline std::string decode_structured_message(const uint8_t* payload, size_t len) {
    if (len < sizeof(int16_t)) {
        return "    [Invalid payload: < 2 bytes]\n";
    }

    int16_t raw_tx = 0;
    std::memcpy(&raw_tx, payload, sizeof(int16_t));
    int16_t tx = be16_to_host(raw_tx);

    std::ostringstream oss;
    oss << "    TransCode      : " << tx << " (" << transcode_name(tx) << ")\n";

    if (tx == TRIMMED_BOARD_LOT_ACK_IN && len >= sizeof(TrimmedBoardLotAckIn)) {
        const auto* m = reinterpret_cast<const TrimmedBoardLotAckIn*>(payload);
        oss << "    UserID         : " << be32_to_host(m->user_id) << "\n"
            << "    TokenNo        : " << be32_to_host(m->token_no) << "\n"
            << "    Symbol/Series  : " << clean_str(m->symbol, 10) << "-" << clean_str(m->series, 2) << "\n"
            << "    Side           : " << (be16_to_host(m->buy_sell_indicator) == 1 ? "BUY (1)" : "SELL (2)") << "\n"
            << "    Volume         : " << be16_to_host(m->volume) << "\n"
            << "    Price (paise)  : " << be32_to_host(m->price) << "\n"
            << "    Account/Broker : " << clean_str(m->account_number, 10) << " / " << clean_str(m->broker_id, 5) << "\n"
            << "    Pro/Client     : '" << m->pro_client_indicator << "'\n"
            << "    NNF Field      : " << be64_to_host(m->nnf_field) << "\n";
        return oss.str();
    }

    if (tx == TXN_EXT_QUICK_ACK_OE_RESP && len >= sizeof(TxnExtQuickAckOeResp)) {
        const auto* m = reinterpret_cast<const TxnExtQuickAckOeResp*>(payload);
        int16_t err = be16_to_host(m->error_code);
        oss << "    UserID         : " << be32_to_host(m->user_id) << "\n"
            << "    ErrorCode      : " << err << " (" << error_name(err) << ")\n"
            << "    OrderNumber    : " << be64_to_host(m->order_number) << "\n"
            << "    Timestamp      : " << be64_to_host(m->timestamp) << "\n";
        return oss.str();
    }

    if (tx == ORDER_CONFIRMATION_TR && len >= sizeof(OrderConfirmationTr)) {
        const auto* m = reinterpret_cast<const OrderConfirmationTr*>(payload);
        int16_t err = be16_to_host(m->error_code);
        oss << "    UserID         : " << be32_to_host(m->user_id) << "\n"
            << "    ErrorCode      : " << err << " (" << error_name(err) << ")\n"
            << "    TokenNo        : " << be32_to_host(m->token_no) << "\n"
            << "    OrderNumber    : " << be64_to_host(m->order_number) << "\n"
            << "    Side           : " << (be16_to_host(m->buy_sell_indicator) == 1 ? "BUY (1)" : "SELL (2)") << "\n"
            << "    Volume         : " << be32_to_host(m->volume) << "\n"
            << "    Price (paise)  : " << be32_to_host(m->price) << "\n";
        return oss.str();
    }

    if (len >= sizeof(MessageHeader)) {
        const auto* hdr = reinterpret_cast<const MessageHeader*>(payload);
        int16_t err = be16_to_host(hdr->error_code);
        oss << "    TraderID       : " << be32_to_host(hdr->trader_id) << "\n"
            << "    ErrorCode      : " << err << " (" << error_name(err) << ")\n"
            << "    MessageLength  : " << be16_to_host(hdr->message_length) << " B\n";
    }

    switch (tx) {
        case GR_REQUEST:
            if (len >= sizeof(MsGrRequest)) {
                const auto* m = reinterpret_cast<const MsGrRequest*>(payload);
                oss << "    BoxID          : " << be16_to_host(m->box_id) << "\n"
                    << "    BrokerID       : '" << clean_str(m->broker_id, 5) << "'\n";
            }
            break;

        case GR_RESPONSE:
            if (len >= sizeof(MsGrResponse)) {
                const auto* m = reinterpret_cast<const MsGrResponse*>(payload);
                oss << "    BoxID          : " << be16_to_host(m->box_id) << "\n"
                    << "    BrokerID       : '" << clean_str(m->broker_id, 5) << "'\n"
                    << "    Gateway IP:Port: " << clean_str(m->ip_address, 16) << ":" << be32_to_host(m->port) << "\n"
                    << "    SessionKey     : " << hex_inline(reinterpret_cast<const uint8_t*>(m->session_key), 8) << "\n"
                    << "    AES-256 Key    : " << hex_inline(m->cryptographic_key, 32, 16) << "\n"
                    << "    StaticIV (8B)  : " << hex_inline(m->static_iv, 8) << "\n"
                    << "    DynamicIV (8B) : " << hex_inline(m->dynamic_iv, 8) << "\n"
                    << "    GCM AAD (12B)  : " << hex_inline(m->cryptographic_additional_key, 12) << "\n";
            }
            break;

        case SECURE_BOX_REGISTRATION_REQUEST_IN:
            if (len >= sizeof(MsSecureBoxRegRequestIn)) {
                const auto* m = reinterpret_cast<const MsSecureBoxRegRequestIn*>(payload);
                oss << "    BoxID          : " << be16_to_host(m->box_id) << "\n";
            }
            break;

        case BOX_SIGN_ON_REQUEST_IN:
            if (len >= sizeof(MsBoxSignOnRequestIn)) {
                const auto* m = reinterpret_cast<const MsBoxSignOnRequestIn*>(payload);
                oss << "    BoxID          : " << be16_to_host(m->box_id) << "\n"
                    << "    BrokerID       : '" << clean_str(m->broker_id, 5) << "'\n"
                    << "    SessionKey     : " << hex_inline(reinterpret_cast<const uint8_t*>(m->session_key), 8) << "\n";
            }
            break;

        case BOX_SIGN_ON_REQUEST_OUT:
            if (len >= sizeof(MsBoxSignOnRequestOut)) {
                const auto* m = reinterpret_cast<const MsBoxSignOnRequestOut*>(payload);
                oss << "    BoxID          : " << be16_to_host(m->box_id) << "\n";
            }
            break;

        case BOX_SIGN_OFF:
            if (len >= sizeof(MsBoxSignOff)) {
                const auto* m = reinterpret_cast<const MsBoxSignOff*>(payload);
                oss << "    BoxID          : " << be16_to_host(m->box_id) << "\n";
            }
            break;

        case SIGN_ON_REQUEST_IN:
        case SIGN_ON_REQUEST_OUT:
            if (len >= sizeof(MsSignOnRequestIn)) {
                const auto* m = reinterpret_cast<const MsSignOnRequestIn*>(payload);
                oss << "    UserID         : " << be32_to_host(m->user_id) << "\n"
                    << "    Password       : '" << clean_str(m->password, 8) << "'\n"
                    << "    BrokerID       : '" << clean_str(m->broker_id, 5) << "'\n"
                    << "    BranchID       : " << be16_to_host(m->branch_id) << "\n"
                    << "    VersionNumber  : " << be32_to_host(m->version_number) << "\n"
                    << "    ShowIndex      : '" << m->show_index << "'\n";
            }
            break;

        case SYSTEM_INFORMATION_OUT:
            if (len >= sizeof(MsSystemInfoOut)) {
                const auto* m = reinterpret_cast<const MsSystemInfoOut*>(payload);
                oss << "    NormalMktStatus: " << be16_to_host(m->market_status_normal) << "\n"
                    << "    SettlementPrd  : " << be32_to_host(m->default_settlement_period) << "\n"
                    << "    TickSize       : " << be32_to_host(m->tick_size) << "\n";
            }
            break;

        default:
            break;
    }
    return oss.str();
}

// ============================================================================
// Cryptographic Utilities (MD5 + Directional NSE AES-256-GCM IV State Machine)
// ============================================================================
inline void compute_md5(const void* data, size_t len, uint8_t out_md5[16]) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    unsigned int md_len = 0;
    EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, out_md5, &md_len);
    EVP_MD_CTX_free(ctx);
}

class NseGcmContext {
public:
    // is_server = false for Client (+1 enc / -1 dec), true for Server (-1 enc / +1 dec)
    void init(const uint8_t key[32],
              const uint8_t static_iv[8],
              const uint8_t dynamic_iv[8],
              const uint8_t aad[12],
              bool is_server = false) {
        std::memcpy(key_, key, 32);
        std::memcpy(aad_, aad, 12);

        std::memcpy(enc_iv_, static_iv, 8);
        std::memcpy(enc_iv_ + 8, dynamic_iv, 8);

        std::memcpy(dec_iv_, static_iv, 8);
        std::memcpy(dec_iv_ + 8, dynamic_iv, 8);

        enc_delta_ = is_server ? -1 : +1;
        dec_delta_ = is_server ? +1 : -1;
        initialized_ = true;
    }

    // Factory 1: Builds NseGcmContext from raw GR_RESPONSE wire buffer
    // (accepts 158B [22B PacketHeader + 136B MsGrResponse] OR 136B [MsGrResponse]).
    // Returns nullptr on failure.
    static std::unique_ptr<NseGcmContext> create_from_gr_response(const void* buffer,
                                                                  size_t length,
                                                                  MsGrResponse* out_resp = nullptr,
                                                                  bool is_server = false) {
        if (!buffer) return nullptr;
        const auto* bytes = static_cast<const uint8_t*>(buffer);
        const uint8_t* body_ptr = nullptr;

        if (length == sizeof(PacketHeader) + sizeof(MsGrResponse)) {
            PacketHeader pkt{};
            std::memcpy(&pkt, bytes, sizeof(PacketHeader));
            if (static_cast<size_t>(be16_to_host(pkt.length)) != length) {
                return nullptr;
            }
            body_ptr = bytes + sizeof(PacketHeader);
        } else if (length == sizeof(MsGrResponse)) {
            body_ptr = bytes;
        } else {
            return nullptr;
        }

        MsGrResponse parsed{};
        std::memcpy(&parsed, body_ptr, sizeof(MsGrResponse));

        if (be16_to_host(parsed.hdr.transaction_code) != GR_RESPONSE ||
            be16_to_host(parsed.hdr.error_code) != ERR_SUCCESS) {
            return nullptr;
        }

        auto ctx = std::make_unique<NseGcmContext>();
        ctx->init(parsed.cryptographic_key,
                  parsed.static_iv,
                  parsed.dynamic_iv,
                  parsed.cryptographic_additional_key,
                  is_server);

        if (out_resp) {
            *out_resp = parsed;
        }
        return ctx;
    }

    // Factory 2: Overload taking an already-populated MsGrResponse struct
    static std::unique_ptr<NseGcmContext> create_from_gr_response(const MsGrResponse& resp,
                                                                  bool is_server = false) {
        return create_from_gr_response(&resp, sizeof(MsGrResponse), nullptr, is_server);
    }

    bool is_initialized() const { return initialized_; }

    // Mutates enc_iv_ (+1 for client, -1 for server) and encrypts plaintext
    bool encrypt(const uint8_t* plaintext, size_t len,
                 std::vector<uint8_t>& ciphertext, uint8_t tag[16]) {
        if (!initialized_) return false;
        advance_iv(enc_iv_, enc_delta_);

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;

        int out_len = 0;
        ciphertext.resize(len);

        bool ok =
            EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, nullptr) == 1 &&
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, key_, enc_iv_) == 1 &&
            EVP_EncryptUpdate(ctx, nullptr, &out_len, aad_, 12) == 1 &&
            EVP_EncryptUpdate(ctx, ciphertext.data(), &out_len, plaintext, static_cast<int>(len)) == 1 &&
            EVP_EncryptFinal_ex(ctx, ciphertext.data() + out_len, &out_len) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;

        EVP_CIPHER_CTX_free(ctx);
        return ok;
    }

    // Mutates dec_iv_ (-1 for client, +1 for server) and decrypts ciphertext
    bool decrypt(const uint8_t* ciphertext, size_t len,
                 const uint8_t tag[16], std::vector<uint8_t>& plaintext) {
        if (!initialized_) return false;
        advance_iv(dec_iv_, dec_delta_);
        return run_gcm_decrypt(dec_iv_, ciphertext, len, tag, plaintext);
    }

    // Read-only inspection helper for SENT packets: uses current enc_iv_ WITHOUT incrementing it
    bool peek_decrypt_sent(const uint8_t* ciphertext, size_t len,
                           const uint8_t tag[16], std::vector<uint8_t>& plaintext) const {
        if (!initialized_ || !ciphertext || !tag) return false;
        return run_gcm_decrypt(enc_iv_, ciphertext, len, tag, plaintext);
    }

    // Read-only inspection helper for RECV packets: clones dec_iv_ on stack WITHOUT mutating member
    bool peek_decrypt_recv(const uint8_t* ciphertext, size_t len,
                           const uint8_t tag[16], std::vector<uint8_t>& plaintext) const {
        if (!initialized_ || !ciphertext || !tag) return false;
        uint8_t temp_iv[16];
        std::memcpy(temp_iv, dec_iv_, 16);
        advance_iv(temp_iv, dec_delta_);
        return run_gcm_decrypt(temp_iv, ciphertext, len, tag, plaintext);
    }

private:
    bool run_gcm_decrypt(const uint8_t iv[16],
                         const uint8_t* ciphertext, size_t len,
                         const uint8_t tag[16], std::vector<uint8_t>& plaintext) const {
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;

        int out_len = 0;
        int final_len = 0;
        plaintext.resize(len);

        bool ok =
            EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, nullptr) == 1 &&
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, key_, iv) == 1 &&
            EVP_DecryptUpdate(ctx, nullptr, &out_len, aad_, 12) == 1 &&
            EVP_DecryptUpdate(ctx, plaintext.data(), &out_len, ciphertext, static_cast<int>(len)) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1 &&
            EVP_DecryptFinal_ex(ctx, plaintext.data() + out_len, &final_len) == 1;

        EVP_CIPHER_CTX_free(ctx);
        if (!ok) {
            plaintext.clear();
        }
        return ok;
    }

    static void advance_iv(uint8_t iv[16], int64_t delta) {
        uint64_t dyn_raw = 0;
        std::memcpy(&dyn_raw, iv + 8, sizeof(uint64_t));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        uint64_t host_val = __builtin_bswap64(dyn_raw);
        host_val = static_cast<uint64_t>(static_cast<int64_t>(host_val) + delta);
        dyn_raw = __builtin_bswap64(host_val);
#else
        dyn_raw = static_cast<uint64_t>(static_cast<int64_t>(dyn_raw) + delta);
#endif
        std::memcpy(iv + 8, &dyn_raw, sizeof(uint64_t));
    }

    uint8_t key_[32]{};
    uint8_t aad_[12]{};
    uint8_t enc_iv_[16]{};
    uint8_t dec_iv_[16]{};
    int64_t enc_delta_ = +1;
    int64_t dec_delta_ = -1;
    bool initialized_ = false;
};

// ============================================================================
// Wire Packet Visualizer, dumpmsg(...) & Stateless peek_dumpmsg(...)
// ============================================================================
enum class MsgDir {
    SENT,
    RECV
};

inline std::string_view dir_to_str(MsgDir dir) {
    return (dir == MsgDir::SENT) ? "SENT" : "RECV";
}

inline std::unordered_map<int32_t, std::chrono::steady_clock::time_point>& seq_send_times() {
    static std::unordered_map<int32_t, std::chrono::steady_clock::time_point> map;
    return map;
}

inline void format_wire_packet(std::ostream& out,
                               std::string_view endpoint_tag,
                               std::string_view direction,
                               bool is_encrypted,
                               const PacketHeader& pkt_hdr,
                               const uint8_t* wire_body,
                               size_t wire_body_len,
                               const uint8_t* plain_body,
                               size_t plain_body_len,
                               size_t remaining_bytes_in_buffer) {
    if (!is_debug_logging()) return;

    int16_t pkt_len = be16_to_host(pkt_hdr.length);
    int32_t seq_num = be32_to_host(pkt_hdr.sequence_number);

    int16_t tx_code = 0;
    int16_t err_code = 0;
    if (plain_body && plain_body_len >= 2) {
        int16_t raw_tx = 0;
        std::memcpy(&raw_tx, plain_body, 2);
        tx_code = be16_to_host(raw_tx);
        if (plain_body_len >= sizeof(MessageHeader) &&
            tx_code != TRIMMED_BOARD_LOT_ACK_IN &&
            tx_code != TXN_EXT_QUICK_ACK_OE_RESP &&
            tx_code != ORDER_CONFIRMATION_TR) {
            int16_t raw_err = 0;
            std::memcpy(&raw_err, plain_body + 12, 2);
            err_code = be16_to_host(raw_err);
        }
    }

    bool is_send = (direction == "SEND" || direction == "SENT");
    std::string_view arrow = is_send ? "--> SENT" : "<-- RECV";

    std::ostringstream oss;
    oss << "\n[" << current_timestamp_us() << "] " << arrow
        << " | " << endpoint_tag
        << " | Seq #" << seq_num
        << " | " << tx_code << " " << transcode_name(tx_code)
        << " | ERR=" << err_code << " (" << error_name(err_code) << ")"
        << " | " << (is_encrypted ? "AES-256-GCM" : "PLAINTEXT+MD5") << "\n"
        << "  HEADER (22B) ----- | BODY (" << wire_body_len << "B) ----- | REMAIN (" << remaining_bytes_in_buffer << "B)\n"
        << "  Header Meta: Len=" << pkt_len << "B, Seq=" << seq_num
        << ", " << (is_encrypted ? "GCM_Tag" : "MD5") << "=["
        << hex_inline(pkt_hdr.checksum_or_tag, 16) << "]\n";

    if (plain_body && plain_body_len > 0) {
        oss << "  Decoded Fields:\n"
            << decode_structured_message(plain_body, plain_body_len);
    }

    if (dump_verbosity_level() == DumpVerbosity::FULL) {
        if (is_encrypted) {
            oss << "  Ciphertext Wire Preview: [" << hex_inline(wire_body, wire_body_len, 24) << "]\n";
        }
        if (plain_body && plain_body_len > 0) {
            oss << "  Annotated Plaintext Hex:\n"
                << build_annotated_hex(plain_body, plain_body_len);
        }
    }

    out << oss.str();
}

inline void log_wire_packet(std::string_view endpoint_tag,
                            std::string_view direction,
                            bool is_encrypted,
                            const PacketHeader& pkt_hdr,
                            const uint8_t* wire_body,
                            size_t wire_body_len,
                            const uint8_t* plain_body,
                            size_t plain_body_len,
                            size_t remaining_bytes_in_buffer) {
    if (!is_debug_logging()) return;
    if (auto sink = custom_log_sink()) {
        std::ostringstream oss;
        format_wire_packet(oss, endpoint_tag, direction, is_encrypted, pkt_hdr,
                           wire_body, wire_body_len, plain_body, plain_body_len,
                           remaining_bytes_in_buffer);
        std::string msg = oss.str();
        if (!msg.empty()) sink(msg);
        return;
    }
    format_wire_packet(std::cout, endpoint_tag, direction, is_encrypted, pkt_hdr,
                       wire_body, wire_body_len, plain_body, plain_body_len,
                       remaining_bytes_in_buffer);
    std::cout.flush();
}

// Primary Stream-Based dumpmsg(...)
inline void dumpmsg(std::ostream& out,
                    const uint8_t* buffer,
                    size_t length,
                    MsgDir dir,
                    bool is_encrypted = false,
                    const uint8_t* decrypted_body = nullptr,
                    size_t decrypted_len = 0,
                    std::string_view tag = "NSEV2") {
    if (!is_debug_logging() || !buffer || length == 0) return;

    if (length < sizeof(PacketHeader)) {
        out << "[" << tag << "] " << dir_to_str(dir)
            << " | Partial/Incomplete Header (" << length << "B < 22B):\n"
            << hex_dump_block(buffer, length);
        return;
    }

    size_t offset = 0;
    int frame_idx = 0;

    while (offset + sizeof(PacketHeader) <= length) {
        const auto* pkt_hdr = reinterpret_cast<const PacketHeader*>(buffer + offset);
        uint16_t frame_len = static_cast<uint16_t>(be16_to_host(pkt_hdr->length));
        int32_t seq_num = be32_to_host(pkt_hdr->sequence_number);

        if (frame_len < sizeof(PacketHeader) || offset + frame_len > length) {
            out << "[" << tag << "] " << dir_to_str(dir)
                << " | Incomplete trailing fragment (" << (length - offset)
                << "B < " << frame_len << "B expected)\n"
                << hex_dump_block(buffer + offset, length - offset);
            break;
        }

        const uint8_t* wire_body = buffer + offset + sizeof(PacketHeader);
        size_t wire_body_len = frame_len - sizeof(PacketHeader);
        size_t remaining_after_this = length - (offset + frame_len);

        std::string rtt_str;
        auto now = std::chrono::steady_clock::now();
        if (dir == MsgDir::SENT) {
            seq_send_times()[seq_num] = now;
        } else {
            auto it = seq_send_times().find(seq_num);
            if (it != seq_send_times().end()) {
                auto us = std::chrono::duration_cast<std::chrono::microseconds>(now - it->second).count();
                rtt_str = " | RTT=" + std::to_string(us) + "us";
                seq_send_times().erase(it);
            }
        }

        const uint8_t* plain_ptr = (!is_encrypted) ? wire_body : (frame_idx == 0 ? decrypted_body : nullptr);
        size_t plain_len = (!is_encrypted) ? wire_body_len : (frame_idx == 0 ? decrypted_len : 0);

        std::string frame_tag = std::string(tag);
        if (frame_idx > 0) frame_tag += "#" + std::to_string(frame_idx + 1);
        if (!rtt_str.empty()) frame_tag += rtt_str;

        if (plain_ptr && plain_len > 0) {
            format_wire_packet(out, frame_tag, dir_to_str(dir), is_encrypted, *pkt_hdr,
                               wire_body, wire_body_len,
                               plain_ptr, plain_len,
                               remaining_after_this);
        } else {
            out << "\n[" << current_timestamp_us() << "] " << dir_to_str(dir)
                << " | " << frame_tag << " | Seq #" << seq_num
                << " | Encrypted Wire Frame (" << frame_len << "B)\n"
                << "  HEADER (22B) ----- | BODY (" << wire_body_len
                << "B) ----- | REMAIN (" << remaining_after_this << "B)\n"
                << "  GCM_Tag=[" << hex_inline(pkt_hdr->checksum_or_tag, 16) << "]\n"
                << hex_dump_block(buffer + offset, frame_len);
        }

        offset += frame_len;
        ++frame_idx;
    }
}

inline std::string dumpmsg_str(const void* buffer, size_t length, MsgDir dir,
                               bool is_encrypted = false,
                               const void* decrypted_body = nullptr, size_t decrypted_len = 0,
                               std::string_view tag = "NSEV2") {
    std::ostringstream oss;
    dumpmsg(oss, static_cast<const uint8_t*>(buffer), length, dir, is_encrypted,
            static_cast<const uint8_t*>(decrypted_body), decrypted_len, tag);
    return oss.str();
}

inline void dumpmsg(const void* buffer, size_t length, MsgDir dir,
                    bool is_encrypted = false,
                    const void* decrypted_body = nullptr, size_t decrypted_len = 0,
                    std::string_view tag = "NSEV2") {
    if (auto sink = custom_log_sink()) {
        std::string msg = dumpmsg_str(buffer, length, dir, is_encrypted,
                                      decrypted_body, decrypted_len, tag);
        if (!msg.empty()) sink(msg);
        return;
    }
    dumpmsg(std::cout, static_cast<const uint8_t*>(buffer), length, dir, is_encrypted,
            static_cast<const uint8_t*>(decrypted_body), decrypted_len, tag);
    std::cout.flush();
}

inline void dumpmsg(const void* buffer, size_t length, std::string_view dir_str,
                    bool is_encrypted = false,
                    const void* decrypted_body = nullptr, size_t decrypted_len = 0,
                    std::string_view tag = "NSEV2") {
    MsgDir dir = (dir_str == "SENT" || dir_str == "SEND" ||
                  dir_str == "sent" || dir_str == "send")
                     ? MsgDir::SENT
                     : MsgDir::RECV;
    dumpmsg(buffer, length, dir, is_encrypted, decrypted_body, decrypted_len, tag);
}

// ============================================================================
// Stateless Wire & Payload Inspector: peek_dumpmsg(buf, size, dir, gcm)
// - Zero side effects on live *gcm (always clones onto stack).
// - On SENT + gcm: logs Copy 1 (Normal Plaintext) AND Copy 2 (Encrypted Wire).
// - On RECV + gcm: decrypts on stack clone and logs Decrypted Plaintext.
// ============================================================================
inline void peek_dumpmsg(std::ostream& out,
                         const void* buf,
                         size_t size,
                         MsgDir dir,
                         const NseGcmContext* gcm = nullptr,
                         std::string_view tag = "NSEV2") {
    const auto* bytes = static_cast<const uint8_t*>(buf);
    if (!is_debug_logging() || !bytes || size == 0) return;

    bool has_gcm = (gcm != nullptr && gcm->is_initialized());

    // Local stack clone of the single session NseGcmContext (never mutates *gcm)
    NseGcmContext local_gcm;
    if (has_gcm) {
        local_gcm = *gcm;
    }

    auto is_always_plaintext_tx = [](int16_t tx) -> bool {
        return tx == GR_REQUEST ||
               tx == GR_RESPONSE ||
               tx == SECURE_BOX_REGISTRATION_REQUEST_IN ||
               tx == SECURE_BOX_REGISTRATION_RESPONSE_OUT ||
               tx == BOX_SIGN_OFF;
    };

    // CASE 1: Raw unframed struct passed on SENT (no 22B PacketHeader yet)
    bool looks_like_raw_struct = false;
    if (dir == MsgDir::SENT && size >= 2) {
        int16_t raw_tx = 0;
        std::memcpy(&raw_tx, bytes, 2);
        int16_t tx = be16_to_host(raw_tx);
        if (transcode_name(tx) != "UNKNOWN_TRANSCODE") {
            looks_like_raw_struct = true;
        }
    }

    if (dir == MsgDir::SENT && looks_like_raw_struct) {
        int16_t raw_tx = 0;
        std::memcpy(&raw_tx, bytes, 2);
        int16_t tx = be16_to_host(raw_tx);

        // COPY 1: Normal (Plaintext)
        out << "\n[" << current_timestamp_us() << "] --> SENT [COPY 1: NORMAL PLAINTEXT] | "
            << tag << " | " << tx << " " << transcode_name(tx)
            << " (" << size << "B)\n"
            << decode_structured_message(bytes, size);
        if (dump_verbosity_level() == DumpVerbosity::FULL) {
            out << build_annotated_hex(bytes, size);
        }

        // COPY 2: Encrypted (Simulated on stack clone if GCM is active & not handshake)
        if (has_gcm && !is_always_plaintext_tx(tx)) {
            std::vector<uint8_t> cipher;
            uint8_t gcm_tag[16]{};
            if (local_gcm.encrypt(bytes, size, cipher, gcm_tag)) {
                out << "[" << current_timestamp_us() << "] --> SENT [COPY 2: ENCRYPTED AES-256-GCM] | "
                    << tag << " | WireLen=" << (sizeof(PacketHeader) + cipher.size()) << "B\n"
                    << "  GCM_Tag=[" << hex_inline(gcm_tag, 16) << "]\n"
                    << hex_dump_block(cipher.data(), cipher.size());
            }
        }
        return;
    }

    // CASE 2: Framed wire buffer ([22B PacketHeader + Body] x N frames)
    if (size < sizeof(PacketHeader)) {
        out << "[" << tag << "] " << dir_to_str(dir)
            << " | Partial Header (" << size << "B < 22B):\n"
            << hex_dump_block(bytes, size);
        return;
    }

    size_t offset = 0;
    int frame_idx = 0;

    while (offset + sizeof(PacketHeader) <= size) {
        const auto* pkt_hdr = reinterpret_cast<const PacketHeader*>(bytes + offset);
        uint16_t frame_len  = static_cast<uint16_t>(be16_to_host(pkt_hdr->length));
        int32_t seq_num     = be32_to_host(pkt_hdr->sequence_number);

        if (frame_len < sizeof(PacketHeader) || offset + frame_len > size) {
            out << "[" << tag << "] " << dir_to_str(dir)
                << " | Incomplete fragment (" << (size - offset)
                << "B < " << frame_len << "B)\n"
                << hex_dump_block(bytes + offset, size - offset);
            break;
        }

        const uint8_t* wire_body = bytes + offset + sizeof(PacketHeader);
        size_t wire_body_len     = frame_len - sizeof(PacketHeader);
        size_t remaining         = size - (offset + frame_len);

        std::string frame_tag = std::string(tag);
        if (frame_idx > 0) frame_tag += "#" + std::to_string(frame_idx + 1);

        bool wire_is_plain = !has_gcm;
        if (wire_body_len >= 2) {
            int16_t raw_tx = 0;
            std::memcpy(&raw_tx, wire_body, 2);
            int16_t tx = be16_to_host(raw_tx);
            if (is_always_plaintext_tx(tx) ||
                (dir == MsgDir::SENT && transcode_name(tx) != "UNKNOWN_TRANSCODE")) {
                wire_is_plain = true;
            }
        }

        if (dir == MsgDir::SENT) {
            if (wire_is_plain) {
                // COPY 1: Normal (Plaintext)
                format_wire_packet(out, frame_tag + " [NORMAL]", "SENT", false, *pkt_hdr,
                                   wire_body, wire_body_len, wire_body, wire_body_len, remaining);

                // COPY 2: Encrypted (Simulated on stack clone)
                int16_t raw_tx = 0;
                if (wire_body_len >= 2) std::memcpy(&raw_tx, wire_body, 2);
                if (has_gcm && !is_always_plaintext_tx(be16_to_host(raw_tx))) {
                    std::vector<uint8_t> cipher;
                    uint8_t gcm_tag[16]{};
                    if (local_gcm.encrypt(wire_body, wire_body_len, cipher, gcm_tag)) {
                        out << "  [ENCRYPTED COPY] WireLen=" << frame_len
                            << "B | GCM_Tag=[" << hex_inline(gcm_tag, 16) << "]\n"
                            << hex_dump_block(cipher.data(), cipher.size());
                    }
                }
            } else {
                // Frame was already encrypted before calling peek_dumpmsg
                std::vector<uint8_t> plain_copy;
                if (local_gcm.peek_decrypt_sent(wire_body, wire_body_len,
                                                pkt_hdr->checksum_or_tag, plain_copy)) {
                    format_wire_packet(out, frame_tag + " [NORMAL+ENCRYPTED]", "SENT", true, *pkt_hdr,
                                       wire_body, wire_body_len,
                                       plain_copy.data(), plain_copy.size(), remaining);
                } else {
                    out << "\n[" << current_timestamp_us() << "] --> SENT | " << frame_tag
                        << " | Seq #" << seq_num << " | Encrypted Wire (" << frame_len << "B)\n"
                        << hex_dump_block(bytes + offset, frame_len);
                }
            }
        } else {
            // RECV: Decrypt using stack clone (leaves caller's *gcm untouched)
            if (wire_is_plain) {
                format_wire_packet(out, frame_tag, "RECV", false, *pkt_hdr,
                                   wire_body, wire_body_len, wire_body, wire_body_len, remaining);
            } else {
                std::vector<uint8_t> decrypted;
                if (local_gcm.decrypt(wire_body, wire_body_len,
                                      pkt_hdr->checksum_or_tag, decrypted)) {
                    format_wire_packet(out, frame_tag + " [DECRYPTED]", "RECV", true, *pkt_hdr,
                                       wire_body, wire_body_len,
                                       decrypted.data(), decrypted.size(), remaining);
                } else {
                    out << "\n[" << current_timestamp_us() << "] <-- RECV | " << frame_tag
                        << " | Seq #" << seq_num << " | GCM Decrypt Failed / Raw Wire ("
                        << frame_len << "B)\n"
                        << "  GCM_Tag=[" << hex_inline(pkt_hdr->checksum_or_tag, 16) << "]\n"
                        << hex_dump_block(bytes + offset, frame_len);
                }
            }
        }

        offset += frame_len;
        ++frame_idx;
    }
}

inline std::string peek_dumpmsg_str(const void* buf, size_t size, MsgDir dir,
                                    const NseGcmContext* gcm = nullptr,
                                    std::string_view tag = "NSEV2") {
    std::ostringstream oss;
    peek_dumpmsg(oss, buf, size, dir, gcm, tag);
    return oss.str();
}

inline void peek_dumpmsg(const void* buf, size_t size, MsgDir dir,
                         const NseGcmContext* gcm = nullptr,
                         std::string_view tag = "NSEV2") {
    if (auto sink = custom_log_sink()) {
        std::string msg = peek_dumpmsg_str(buf, size, dir, gcm, tag);
        if (!msg.empty()) sink(msg);
        return;
    }
    peek_dumpmsg(std::cout, buf, size, dir, gcm, tag);
    std::cout.flush();
}

inline void peek_dumpmsg(const void* buf, size_t size, std::string_view dir_str,
                         const NseGcmContext* gcm = nullptr,
                         std::string_view tag = "NSEV2") {
    MsgDir dir = (dir_str == "SENT" || dir_str == "SEND" ||
                  dir_str == "sent" || dir_str == "send")
                     ? MsgDir::SENT
                     : MsgDir::RECV;
    peek_dumpmsg(buf, size, dir, gcm, tag);
}

// ============================================================================
// Socket & TLS 1.3 mTLS Context Helpers
// ============================================================================
inline bool write_exact(int fd, const void* buf, size_t len) {
    const auto* ptr = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd, ptr + sent, len - sent, 0);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

inline bool read_exact(int fd, void* buf, size_t len) {
    auto* ptr = static_cast<uint8_t*>(buf);
    size_t recvd = 0;
    while (recvd < len) {
        ssize_t n = ::recv(fd, ptr + recvd, len - recvd, 0);
        if (n <= 0) return false;
        recvd += static_cast<size_t>(n);
    }
    return true;
}

inline bool ssl_write_exact(SSL* ssl, const void* buf, size_t len) {
    const auto* ptr = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < len) {
        int n = SSL_write(ssl, ptr + sent, static_cast<int>(len - sent));
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

inline bool ssl_read_exact(SSL* ssl, void* buf, size_t len) {
    auto* ptr = static_cast<uint8_t*>(buf);
    size_t recvd = 0;
    while (recvd < len) {
        int n = SSL_read(ssl, ptr + recvd, static_cast<int>(len - recvd));
        if (n <= 0) return false;
        recvd += static_cast<size_t>(n);
    }
    return true;
}

inline SSL_CTX* create_client_tls13_ctx(const NseSessionConfig& cfg) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return nullptr;

    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    if (cfg.verify_server) {
        if (cfg.ca_cert_file.empty() ||
            SSL_CTX_load_verify_locations(ctx, cfg.ca_cert_file.c_str(), nullptr) != 1) {
            std::cerr << "[TLS] Failed to load CA cert for server verification: "
                      << cfg.ca_cert_file << "\n";
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return nullptr;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    }

    if (!cfg.client_cert_file.empty()) {
        if (SSL_CTX_use_certificate_chain_file(ctx, cfg.client_cert_file.c_str()) != 1) {
            std::cerr << "[TLS] Failed to load client PEM cert: " << cfg.client_cert_file << "\n";
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return nullptr;
        }
        const std::string& key_path = cfg.client_key_file.empty()
                                          ? cfg.client_cert_file
                                          : cfg.client_key_file;
        if (SSL_CTX_use_PrivateKey_file(ctx, key_path.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            std::cerr << "[TLS] Failed to load/match client PEM private key: " << key_path << "\n";
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }

    return ctx;
}

// ============================================================================
// Framed TCP Send & Receive (With Built-In dumpmsg & Plaintext 20322 Detection)
// ============================================================================
inline bool send_framed_tcp(int fd, int32_t& seq_num, NseGcmContext* gcm,
                            const void* payload, size_t payload_len,
                            std::string_view tag = "APP") {
    const auto* plain_ptr = static_cast<const uint8_t*>(payload);
    PacketHeader pkt{};
    pkt.length = host_to_be16(static_cast<int16_t>(sizeof(PacketHeader) + payload_len));
    pkt.sequence_number = host_to_be32(++seq_num);

    std::vector<uint8_t> wire_frame(sizeof(PacketHeader) + payload_len);
    bool encrypted = (gcm && gcm->is_initialized());

    if (encrypted) {
        std::vector<uint8_t> ciphertext;
        if (!gcm->encrypt(plain_ptr, payload_len, ciphertext, pkt.checksum_or_tag)) {
            return false;
        }
        std::memcpy(wire_frame.data(), &pkt, sizeof(pkt));
        std::memcpy(wire_frame.data() + sizeof(pkt), ciphertext.data(), ciphertext.size());
    } else {
        compute_md5(plain_ptr, payload_len, pkt.checksum_or_tag);
        std::memcpy(wire_frame.data(), &pkt, sizeof(pkt));
        std::memcpy(wire_frame.data() + sizeof(pkt), plain_ptr, payload_len);
    }

    dumpmsg(wire_frame.data(), wire_frame.size(), MsgDir::SENT,
            encrypted, plain_ptr, payload_len, tag);

    return write_exact(fd, wire_frame.data(), wire_frame.size());
}

inline bool recv_framed_tcp(int fd, NseGcmContext* gcm,
                            std::vector<uint8_t>& out_payload,
                            std::string_view tag = "APP",
                            int32_t* out_seq = nullptr) {
    PacketHeader pkt{};
    if (!read_exact(fd, &pkt, sizeof(pkt))) return false;

    int16_t total_len = be16_to_host(pkt.length);
    if (total_len < static_cast<int16_t>(sizeof(PacketHeader))) return false;
    if (out_seq) *out_seq = be32_to_host(pkt.sequence_number);

    size_t body_len = static_cast<size_t>(total_len) - sizeof(PacketHeader);
    std::vector<uint8_t> wire_frame(static_cast<size_t>(total_len));
    std::memcpy(wire_frame.data(), &pkt, sizeof(pkt));

    if (!read_exact(fd, wire_frame.data() + sizeof(pkt), body_len)) return false;

    const uint8_t* wire_body = wire_frame.data() + sizeof(pkt);
    bool encrypted = (gcm && gcm->is_initialized());

    // Catch unencrypted BOX_SIGN_OFF (20322) rejection packets sent by the Gateway
    if (encrypted && body_len == sizeof(MsBoxSignOff)) {
        int16_t raw_tx = 0;
        std::memcpy(&raw_tx, wire_body, sizeof(int16_t));
        if (be16_to_host(raw_tx) == BOX_SIGN_OFF) {
            const auto* off = reinterpret_cast<const MsBoxSignOff*>(wire_body);
            int16_t err = be16_to_host(off->hdr.error_code);
            dumpmsg(wire_frame.data(), wire_frame.size(), MsgDir::RECV,
                    false, wire_body, body_len, tag);
            std::cerr << "[" << tag << "] Server sent unencrypted BOX_SIGN_OFF (20322): "
                      << err << " (" << error_name(err) << ")\n";
            out_payload.assign(wire_body, wire_body + body_len);
            return false;
        }
    }

    if (encrypted) {
        if (!gcm->decrypt(wire_body, body_len, pkt.checksum_or_tag, out_payload)) {
            dumpmsg(wire_frame.data(), wire_frame.size(), MsgDir::RECV, true, nullptr, 0, tag);
            std::cerr << "[" << tag << "] ERROR: AES-256-GCM tag verification failed!\n";
            return false;
        }
    } else {
        uint8_t expected_md5[16];
        compute_md5(wire_body, body_len, expected_md5);
        if (std::memcmp(expected_md5, pkt.checksum_or_tag, 16) != 0) {
            dumpmsg(wire_frame.data(), wire_frame.size(), MsgDir::RECV, false, nullptr, 0, tag);
            std::cerr << "[" << tag << "] ERROR: MD5 checksum mismatch!\n";
            return false;
        }
        out_payload.assign(wire_body, wire_body + body_len);
    }

    dumpmsg(wire_frame.data(), wire_frame.size(), MsgDir::RECV,
            encrypted, out_payload.data(), out_payload.size(), tag);
    return true;
}

} // namespace nsev2