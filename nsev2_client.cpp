// nsev2_client.cpp — Part 1 of 2
#include "nsev2_common.hpp"
#include <netdb.h>
#include <openssl/x509.h>

using namespace nsev2;

namespace {

int connect_tcp(const std::string& host, uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        std::exit(1);
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) <= 0) {
        std::cerr << "[CLIENT] Invalid IP address: " << host << "\n";
        ::close(fd);
        std::exit(1);
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        perror("connect");
        ::close(fd);
        std::exit(1);
    }
    return fd;
}

void print_client_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "  --ip <gr_ip>            Gateway Router IP (default: 127.0.0.1)\n"
              << "  --port <gr_port>        Gateway Router Port (default: 9443)\n"
              << "  --box-id <id>           NSE Box ID (default: 101)\n"
              << "  --broker <id>           5-char Broker ID (default: 12345)\n"
              << "  --user-id <id>          Trader/User ID (default: 45678)\n"
              << "  --password <pwd>        Trader Password (default: Nse@2026)\n"
              << "  --version <ver>         NNF Version number (default: 60900)\n"
              << "  --client-cert <pem>     Client PEM certificate file (default: client.pem)\n"
              << "  --client-key <pem>      Client PEM private key file (default: client.pem)\n"
              << "  --ca-cert <pem>         CA PEM file to validate server cert (default: ca.crt)\n"
              << "  --no-verify-server      Skip server certificate verification\n";
}

NseSessionConfig parse_client_args(int argc, char* argv[]) {
    NseSessionConfig cfg;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") { print_client_usage(argv[0]); std::exit(0); }
        else if (arg == "--ip" && i + 1 < argc) cfg.gr_ip = argv[++i];
        else if (arg == "--port" && i + 1 < argc) cfg.gr_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        else if (arg == "--box-id" && i + 1 < argc) cfg.box_id = static_cast<int16_t>(std::stoi(argv[++i]));
        else if (arg == "--broker" && i + 1 < argc) cfg.broker_id = argv[++i];
        else if (arg == "--user-id" && i + 1 < argc) cfg.user_id = std::stoi(argv[++i]);
        else if (arg == "--password" && i + 1 < argc) cfg.password = argv[++i];
        else if (arg == "--version" && i + 1 < argc) cfg.version = std::stoi(argv[++i]);
        else if (arg == "--client-cert" && i + 1 < argc) cfg.client_cert_file = argv[++i];
        else if (arg == "--client-key" && i + 1 < argc) cfg.client_key_file = argv[++i];
        else if (arg == "--ca-cert" && i + 1 < argc) cfg.ca_cert_file = argv[++i];
        else if (arg == "--no-verify-server") cfg.verify_server = false;
    }
    return cfg;
}

bool execute_gr_phase(const NseSessionConfig& cfg, MsGrResponse& out_gr_resp) {
    SSL_CTX* ctx = create_client_tls13_ctx(cfg);
    if (!ctx) return false;

    int gr_fd = connect_tcp(cfg.gr_ip, cfg.gr_port);
    SSL* ssl = SSL_new(ctx);
    SSL_set_fd(ssl, gr_fd);

    if (SSL_connect(ssl) <= 0) {
        std::cerr << "[CLIENT-GR] TLS 1.3 handshake failed!\n";
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        ::close(gr_fd);
        SSL_CTX_free(ctx);
        return false;
    }

    if (cfg.verify_server) {
        long verify_res = SSL_get_verify_result(ssl);
        if (verify_res != X509_V_OK) {
            std::cerr << "[CLIENT-GR] Server certificate validation failed: "
                      << X509_verify_cert_error_string(verify_res) << "\n";
            SSL_free(ssl);
            ::close(gr_fd);
            SSL_CTX_free(ctx);
            return false;
        }
        X509* srv_cert = SSL_get_peer_certificate(ssl);
        if (srv_cert) {
            char subj[256]{};
            X509_NAME_oneline(X509_get_subject_name(srv_cert), subj, sizeof(subj));
            std::cout << "[CLIENT-GR] Server Certificate Validated: " << subj << "\n";
            X509_free(srv_cert);
        }
    }

    MsGrRequest gr_req{};
    init_msg_header(gr_req.hdr, GR_REQUEST, sizeof(MsGrRequest), cfg.user_id);
    gr_req.box_id = host_to_be16(cfg.box_id);
    copy_padded(gr_req.broker_id, sizeof(gr_req.broker_id), cfg.broker_id);

    PacketHeader gr_pkt{};
    gr_pkt.length = host_to_be16(sizeof(PacketHeader) + sizeof(MsGrRequest));
    gr_pkt.sequence_number = host_to_be32(1);
    compute_md5(&gr_req, sizeof(gr_req), gr_pkt.checksum_or_tag);

    ssl_write_exact(ssl, &gr_pkt, sizeof(gr_pkt));
    ssl_write_exact(ssl, &gr_req, sizeof(gr_req));
    log_wire_packet("CLIENT-GR", "SEND", false, gr_pkt,
                    reinterpret_cast<const uint8_t*>(&gr_req), sizeof(gr_req),
                    reinterpret_cast<const uint8_t*>(&gr_req), sizeof(gr_req),
                    0);

    PacketHeader gr_resp_pkt{};
    if (!ssl_read_exact(ssl, &gr_resp_pkt, sizeof(gr_resp_pkt)) ||
        !ssl_read_exact(ssl, &out_gr_resp, sizeof(out_gr_resp))) {
        std::cerr << "[CLIENT-GR] Failed reading MS_GR_RESPONSE\n";
        SSL_free(ssl);
        ::close(gr_fd);
        SSL_CTX_free(ctx);
        return false;
    }

    log_wire_packet("CLIENT-GR", "RECV", false, gr_resp_pkt,
                    reinterpret_cast<const uint8_t*>(&out_gr_resp), sizeof(out_gr_resp),
                    reinterpret_cast<const uint8_t*>(&out_gr_resp), sizeof(out_gr_resp),
                    static_cast<size_t>(SSL_pending(ssl)));

    SSL_shutdown(ssl);
    SSL_free(ssl);
    ::close(gr_fd);
    SSL_CTX_free(ctx);

    if (be16_to_host(out_gr_resp.hdr.error_code) != ERR_SUCCESS) {
        std::cerr << "[CLIENT-GR] GR rejected request with ErrorCode="
                  << be16_to_host(out_gr_resp.hdr.error_code) << "\n";
        return false;
    }
    return true;
}
} // namespace
// nsev2_client.cpp — Part 2 of 2
int main(int argc, char* argv[]) {
    set_debug_logging(true);
    NseSessionConfig cfg = parse_client_args(argc, argv);

    std::cout << "[CLIENT] Starting NSEv2 Session:\n"
              << "  GR Target   : " << cfg.gr_ip << ":" << cfg.gr_port << "\n"
              << "  Box / Broker: " << cfg.box_id << " / " << cfg.broker_id << "\n"
              << "  User / Ver  : " << cfg.user_id << " / " << cfg.version << "\n"
              << "  Client PEM  : " << cfg.client_cert_file << "\n"
              << "  Server CA   : " << cfg.ca_cert_file << "\n";

    // ========================================================================
    // Phase 1: TLS 1.3 Gateway Router Request (2400 -> 2401)
    // ========================================================================
    MsGrResponse gr_resp{};
    if (!execute_gr_phase(cfg, gr_resp)) {
        return 1;
    }

    std::string gw_ip = clean_str(gr_resp.ip_address, sizeof(gr_resp.ip_address));
    uint16_t gw_port = static_cast<uint16_t>(be32_to_host(gr_resp.port));

    // ========================================================================
    // Phase 2: Gateway TCP Connection & Secure Box Registration (23008 -> 23009)
    // ========================================================================
    int gw_fd = connect_tcp(gw_ip, gw_port);
    int32_t cli_seq = 0;
    NseGcmContext gcm; // Plaintext until 23009 succeeds

    MsSecureBoxRegRequestIn box_reg{};
    init_msg_header(box_reg.hdr, SECURE_BOX_REGISTRATION_REQUEST_IN, sizeof(box_reg), cfg.user_id);
    box_reg.box_id = host_to_be16(cfg.box_id);

    send_framed_tcp(gw_fd, cli_seq, nullptr, &box_reg, sizeof(box_reg), "CLIENT-GW");

    std::vector<uint8_t> resp_buf;
    if (!recv_framed_tcp(gw_fd, nullptr, resp_buf, "CLIENT-GW")) {
        ::close(gw_fd);
        return 1;
    }
    const auto* box_reg_resp = reinterpret_cast<const MsSecureBoxRegResponseOut*>(resp_buf.data());
    if (be16_to_host(box_reg_resp->hdr.error_code) != ERR_SUCCESS) {
        std::cerr << "[CLIENT-GW] Secure Box Registration failed: "
                  << be16_to_host(box_reg_resp->hdr.error_code) << "\n";
        ::close(gw_fd);
        return 1;
    }

    // Activate AES-256-GCM using cryptographic keys from MS_GR_RESPONSE (2401)
    gcm.init(gr_resp.cryptographic_key,
             gr_resp.static_iv,
             gr_resp.dynamic_iv,
             gr_resp.cryptographic_additional_key);
    std::cout << "[CLIENT-GW] >>> AES-256-GCM ENCRYPTION ACTIVATED <<<\n";

    // ========================================================================
    // Step 3: Encrypted BOX_SIGN_ON_REQUEST_IN (23000 -> 23001)
    // ========================================================================
    MsBoxSignOnRequestIn box_signon{};
    init_msg_header(box_signon.hdr, BOX_SIGN_ON_REQUEST_IN, sizeof(box_signon), cfg.user_id);
    box_signon.box_id = host_to_be16(cfg.box_id);
    copy_padded(box_signon.broker_id, sizeof(box_signon.broker_id), cfg.broker_id);
    std::memcpy(box_signon.session_key, gr_resp.session_key, 8);

    send_framed_tcp(gw_fd, cli_seq, &gcm, &box_signon, sizeof(box_signon), "CLIENT-GW");
    if (!recv_framed_tcp(gw_fd, &gcm, resp_buf, "CLIENT-GW")) { ::close(gw_fd); return 1; }
    const auto* box_out = reinterpret_cast<const MsBoxSignOnRequestOut*>(resp_buf.data());
    if (be16_to_host(box_out->hdr.error_code) != ERR_SUCCESS) {
        std::cerr << "[CLIENT-GW] BOX_SIGN_ON rejected: " << be16_to_host(box_out->hdr.error_code) << "\n";
        ::close(gw_fd);
        return 1;
    }

    // ========================================================================
    // Step 4: Encrypted SIGN_ON_REQUEST_IN (2300 -> 2301)
    // ========================================================================
    MsSignOnRequestIn signon{};
    init_msg_header(signon.hdr, SIGN_ON_REQUEST_IN, sizeof(signon), cfg.user_id);
    signon.user_id = host_to_be32(cfg.user_id);
    copy_padded(signon.password, sizeof(signon.password), cfg.password);
    copy_padded(signon.broker_id, sizeof(signon.broker_id), cfg.broker_id);
    signon.branch_id = host_to_be16(1);
    signon.version_number = host_to_be32(cfg.version);
    signon.show_index = 'T'; // Trimmed NNF mode

    send_framed_tcp(gw_fd, cli_seq, &gcm, &signon, sizeof(signon), "CLIENT-GW");
    if (!recv_framed_tcp(gw_fd, &gcm, resp_buf, "CLIENT-GW")) { ::close(gw_fd); return 1; }
    const auto* signon_out = reinterpret_cast<const MsSignOnRequestOut*>(resp_buf.data());
    if (be16_to_host(signon_out->hdr.error_code) != ERR_SUCCESS) {
        std::cerr << "[CLIENT-GW] SIGN_ON rejected: " << be16_to_host(signon_out->hdr.error_code) << "\n";
        ::close(gw_fd);
        return 1;
    }

    // ========================================================================
    // Step 5: Encrypted SYSTEM_INFORMATION_IN (1600 -> 1601)
    // ========================================================================
    MsSystemInfoIn sys_req{};
    init_msg_header(sys_req.hdr, SYSTEM_INFORMATION_IN, sizeof(sys_req), cfg.user_id);
    send_framed_tcp(gw_fd, cli_seq, &gcm, &sys_req, sizeof(sys_req), "CLIENT-GW");
    if (!recv_framed_tcp(gw_fd, &gcm, resp_buf, "CLIENT-GW")) { ::close(gw_fd); return 1; }

    // ========================================================================
    // Step 6: Trimmed Order Entry (20400 -> 20401 Quick Ack + 20073 Confirm)
    // ========================================================================
    TrimmedBoardLotAckIn order{};
    order.transaction_code     = host_to_be16(TRIMMED_BOARD_LOT_ACK_IN);
    order.user_id              = host_to_be32(cfg.user_id);
    order.token_no             = host_to_be32(2885);
    copy_padded(order.symbol, sizeof(order.symbol), "RELIANCE");
    copy_padded(order.series, sizeof(order.series), "EQ");
    order.volume               = host_to_be16(10);
    order.price                = host_to_be32(295000);
    order.buy_sell_indicator   = host_to_be16(1);
    copy_padded(order.account_number, sizeof(order.account_number), "CLIENT01");
    order.book_type            = host_to_be16(1);
    order.branch_id            = host_to_be16(1);
    copy_padded(order.broker_id, sizeof(order.broker_id), cfg.broker_id);
    order.pro_client_indicator = 'C';
    order.nnf_field            = host_to_be64(111111111111000LL);

    send_framed_tcp(gw_fd, cli_seq, &gcm, &order, sizeof(order), "CLIENT-GW");

    // Receive 20401 Quick Ack & 20073 Order Confirmation
    if (!recv_framed_tcp(gw_fd, &gcm, resp_buf, "CLIENT-GW")) { ::close(gw_fd); return 1; }
    if (!recv_framed_tcp(gw_fd, &gcm, resp_buf, "CLIENT-GW")) { ::close(gw_fd); return 1; }

    // ========================================================================
    // Step 7: Heartbeat (23506) & Sign-Off (2320 -> 2321)
    // ========================================================================
    MsHeartbeat hb{};
    init_msg_header(hb.hdr, HEARTBEAT, sizeof(hb), cfg.user_id);
    send_framed_tcp(gw_fd, cli_seq, &gcm, &hb, sizeof(hb), "CLIENT-GW");
    if (!recv_framed_tcp(gw_fd, &gcm, resp_buf, "CLIENT-GW")) { ::close(gw_fd); return 1; }

    MsSignOff signoff{};
    init_msg_header(signoff.hdr, SIGN_OFF_REQUEST_IN, sizeof(signoff), cfg.user_id);
    send_framed_tcp(gw_fd, cli_seq, &gcm, &signoff, sizeof(signoff), "CLIENT-GW");
    if (!recv_framed_tcp(gw_fd, &gcm, resp_buf, "CLIENT-GW")) { ::close(gw_fd); return 1; }

    ::close(gw_fd);
    return 0;
}