#include "nsev2_common.hpp"
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <thread>

using namespace nsev2;

namespace {

struct ServerConfig {
    std::string bind_ip         = "0.0.0.0";
    std::string advertise_gw_ip = "127.0.0.1";
    uint16_t    gr_port         = 9443;
    uint16_t    gw_port         = 9500;
    std::string server_cert     = "server.pem";
    std::string server_key      = "server.pem";
    std::string client_ca_cert  = "ca.crt"; // Validates incoming client PEM certificate
    bool        require_client_cert = true;

    // Expected Member Credentials
    int16_t     expected_box_id   = 101;
    std::string expected_broker   = "12345";
    int32_t     expected_user_id  = 45678;
    std::string expected_password = "Nse@2026";
    int32_t     min_version       = 60900;
};

struct SessionCryptoMaterial {
    char    session_key[8];
    uint8_t crypto_key[32];
    uint8_t static_iv[8];
    uint8_t dynamic_iv[8];
    uint8_t aad[12];
};

SessionCryptoMaterial g_active_session{};

int create_listen_socket(const std::string& bind_ip, uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (bind_ip == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else {
        ::inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr);
    }

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        perror("bind");
        std::exit(1);
    }
    ::listen(fd, 16);
    return fd;
}

// Phase 1: TLS 1.3 Gateway Router with mTLS Client Certificate Verification
void run_gateway_router(const ServerConfig& cfg) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, cfg.server_cert.c_str()) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, cfg.server_key.c_str(), SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_check_private_key(ctx) <= 0) {
        std::cerr << "[SERVER-GR] Failed to load server cert/key\n";
        ERR_print_errors_fp(stderr);
        std::exit(1);
    }

    if (cfg.require_client_cert) {
        if (SSL_CTX_load_verify_locations(ctx, cfg.client_ca_cert.c_str(), nullptr) != 1) {
            std::cerr << "[SERVER-GR] Failed to load Client CA cert: " << cfg.client_ca_cert << "\n";
            ERR_print_errors_fp(stderr);
            std::exit(1);
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }

    int listen_fd = create_listen_socket(cfg.bind_ip, cfg.gr_port);
    std::cout << "[SERVER-GR] Listening on " << cfg.bind_ip << ":" << cfg.gr_port
              << " (TLS 1.3, mTLS=" << (cfg.require_client_cert ? "ON" : "OFF") << ")...\n";

    while (true) {
        int client_fd = ::accept(listen_fd, nullptr, nullptr);
        if (client_fd < 0) continue;

        SSL* ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client_fd);
        if (SSL_accept(ssl) <= 0) {
            std::cerr << "[SERVER-GR] TLS 1.3 handshake/mTLS verification failed!\n";
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            ::close(client_fd);
            continue;
        }

        if (cfg.require_client_cert) {
            X509* peer = SSL_get_peer_certificate(ssl);
            if (peer) {
                char subj[256]{};
                X509_NAME_oneline(X509_get_subject_name(peer), subj, sizeof(subj));
                std::cout << "[SERVER-GR] Verified Client PEM Cert Subject: " << subj << "\n";
                X509_free(peer);
            }
        }

        PacketHeader req_pkt{};
        MsGrRequest gr_req{};
        if (ssl_read_exact(ssl, &req_pkt, sizeof(req_pkt)) &&
            ssl_read_exact(ssl, &gr_req, sizeof(gr_req))) {

            log_wire_packet("SERVER-GR", "RECV", false, req_pkt,
                            reinterpret_cast<const uint8_t*>(&gr_req), sizeof(gr_req),
                            reinterpret_cast<const uint8_t*>(&gr_req), sizeof(gr_req),
                            static_cast<size_t>(SSL_pending(ssl)));

            int16_t req_box = be16_to_host(gr_req.box_id);
            std::string req_broker = clean_str(gr_req.broker_id, sizeof(gr_req.broker_id));

            MsGrResponse gr_resp{};
            int16_t err = ERR_SUCCESS;
            if (req_box != cfg.expected_box_id) {
                err = ERR_INVALID_BOX_ID;
            } else if (req_broker != cfg.expected_broker) {
                err = ERR_BROKER_NOT_ACTIVE;
            }

            init_msg_header(gr_resp.hdr, GR_RESPONSE, sizeof(MsGrResponse),
                            be32_to_host(gr_req.hdr.trader_id), err);
            gr_resp.box_id = gr_req.box_id;
            std::memcpy(gr_resp.broker_id, gr_req.broker_id, 5);

            if (err == ERR_SUCCESS) {
                RAND_bytes(reinterpret_cast<uint8_t*>(g_active_session.session_key), 8);
                RAND_bytes(g_active_session.crypto_key, 32);
                RAND_bytes(g_active_session.static_iv, 8);
                RAND_bytes(g_active_session.dynamic_iv, 8);
                RAND_bytes(g_active_session.aad, 12);

                copy_padded(gr_resp.ip_address, sizeof(gr_resp.ip_address), cfg.advertise_gw_ip);
                gr_resp.port = host_to_be32(cfg.gw_port);
                std::memcpy(gr_resp.session_key, g_active_session.session_key, 8);
                std::memcpy(gr_resp.cryptographic_key, g_active_session.crypto_key, 32);
                std::memcpy(gr_resp.static_iv, g_active_session.static_iv, 8);
                std::memcpy(gr_resp.dynamic_iv, g_active_session.dynamic_iv, 8);
                std::memcpy(gr_resp.cryptographic_additional_key, g_active_session.aad, 12);
            }

            PacketHeader resp_pkt{};
            resp_pkt.length = host_to_be16(sizeof(PacketHeader) + sizeof(MsGrResponse));
            resp_pkt.sequence_number = host_to_be32(1);
            compute_md5(&gr_resp, sizeof(gr_resp), resp_pkt.checksum_or_tag);

            ssl_write_exact(ssl, &resp_pkt, sizeof(resp_pkt));
            ssl_write_exact(ssl, &gr_resp, sizeof(gr_resp));

            log_wire_packet("SERVER-GR", "SEND", false, resp_pkt,
                            reinterpret_cast<const uint8_t*>(&gr_resp), sizeof(gr_resp),
                            reinterpret_cast<const uint8_t*>(&gr_resp), sizeof(gr_resp),
                            0);
        }

        SSL_shutdown(ssl);
        SSL_free(ssl);
        ::close(client_fd);
    }
}

// Phase 2: Gateway Server (TCP + AES-256-GCM)
void handle_gateway_client(int client_fd, ServerConfig cfg) {
    int32_t srv_seq = 0;
    NseGcmContext gcm;
    int64_t next_order_num = 1000000001LL;

    while (true) {
        std::vector<uint8_t> payload;
        if (!recv_framed_tcp(client_fd, &gcm, payload, "SERVER-GW")) {
            std::cout << "[SERVER-GW] Client disconnected.\n";
            break;
        }

        if (payload.size() < 2) break;
        int16_t raw_tx = 0;
        std::memcpy(&raw_tx, payload.data(), sizeof(int16_t));
        int16_t tx_code = be16_to_host(raw_tx);

        switch (tx_code) {
            case SECURE_BOX_REGISTRATION_REQUEST_IN: {
                const auto* req = reinterpret_cast<const MsSecureBoxRegRequestIn*>(payload.data());
                int16_t err = (be16_to_host(req->box_id) == cfg.expected_box_id)
                                  ? ERR_SUCCESS
                                  : ERR_INVALID_BOX_ID;

                MsSecureBoxRegResponseOut resp{};
                init_msg_header(resp.hdr, SECURE_BOX_REGISTRATION_RESPONSE_OUT,
                                sizeof(resp), be32_to_host(req->hdr.trader_id), err);

                send_framed_tcp(client_fd, srv_seq, nullptr, &resp, sizeof(resp), "SERVER-GW");

                if (err == ERR_SUCCESS) {
                    gcm.init(g_active_session.crypto_key,
                             g_active_session.static_iv,
                             g_active_session.dynamic_iv,
                             g_active_session.aad,
                             true); // <-- Pass true on server side!
                    std::cout << "[SERVER-GW] >>> AES-256-GCM ENCRYPTION ACTIVATED <<<\n";
                }
                break;
            }

            case BOX_SIGN_ON_REQUEST_IN: {
                const auto* req = reinterpret_cast<const MsBoxSignOnRequestIn*>(payload.data());
                int16_t err = ERR_SUCCESS;
                if (be16_to_host(req->box_id) != cfg.expected_box_id) {
                    err = ERR_INVALID_BOX_ID;
                } else if (clean_str(req->broker_id, 5) != cfg.expected_broker) {
                    err = ERR_BROKER_NOT_ACTIVE;
                } else if (std::memcmp(req->session_key, g_active_session.session_key, 8) != 0) {
                    err = ERR_INVALID_SESSION_KEY;
                }

                MsBoxSignOnRequestOut resp{};
                init_msg_header(resp.hdr, BOX_SIGN_ON_REQUEST_OUT, sizeof(resp),
                                be32_to_host(req->hdr.trader_id), err);
                resp.box_id = req->box_id;
                send_framed_tcp(client_fd, srv_seq, &gcm, &resp, sizeof(resp), "SERVER-GW");
                break;
            }

            case SIGN_ON_REQUEST_IN: {
                const auto* req = reinterpret_cast<const MsSignOnRequestIn*>(payload.data());
                int32_t uid = be32_to_host(req->user_id);
                std::string pwd = clean_str(req->password, sizeof(req->password));
                std::string brk = clean_str(req->broker_id, sizeof(req->broker_id));
                int32_t ver = be32_to_host(req->version_number);

                int16_t err = ERR_SUCCESS;
                if (uid != cfg.expected_user_id) {
                    err = ERR_INVALID_USER_ID;
                } else if (pwd != cfg.expected_password) {
                    err = ERR_INVALID_PASSWORD;
                } else if (brk != cfg.expected_broker) {
                    err = ERR_BROKER_NOT_ACTIVE;
                } else if (ver < cfg.min_version) {
                    err = ERR_INVALID_SEQUENCE_NUMBER;
                }

                MsSignOnRequestOut resp = *req;
                resp.hdr.transaction_code = host_to_be16(SIGN_ON_REQUEST_OUT);
                resp.hdr.error_code = host_to_be16(err);
                send_framed_tcp(client_fd, srv_seq, &gcm, &resp, sizeof(resp), "SERVER-GW");
                break;
            }

            case SYSTEM_INFORMATION_IN: {
                const auto* req = reinterpret_cast<const MsSystemInfoIn*>(payload.data());
                MsSystemInfoOut resp{};
                init_msg_header(resp.hdr, SYSTEM_INFORMATION_OUT, sizeof(resp),
                                be32_to_host(req->hdr.trader_id), ERR_SUCCESS);
                resp.market_status_normal  = host_to_be16(1);
                resp.market_status_oddlot  = host_to_be16(1);
                resp.market_status_spot    = host_to_be16(1);
                resp.market_status_auction = host_to_be16(0);
                resp.default_settlement_period = host_to_be32(1);
                resp.tick_size = host_to_be32(5);
                send_framed_tcp(client_fd, srv_seq, &gcm, &resp, sizeof(resp), "SERVER-GW");
                break;
            }

            case TRIMMED_BOARD_LOT_ACK_IN: {
                const auto* ord = reinterpret_cast<const TrimmedBoardLotAckIn*>(payload.data());
                int64_t ord_no = next_order_num++;

                TxnExtQuickAckOeResp qack{};
                qack.transaction_code = host_to_be16(TXN_EXT_QUICK_ACK_OE_RESP);
                qack.user_id          = ord->user_id;
                qack.error_code       = host_to_be16(ERR_SUCCESS);
                qack.order_number     = host_to_be64(ord_no);
                qack.timestamp        = host_to_be64(1796916788000000000LL);
                send_framed_tcp(client_fd, srv_seq, &gcm, &qack, sizeof(qack), "SERVER-GW");

                OrderConfirmationTr conf{};
                conf.transaction_code   = host_to_be16(ORDER_CONFIRMATION_TR);
                conf.user_id            = ord->user_id;
                conf.error_code         = host_to_be16(ERR_SUCCESS);
                conf.token_no           = ord->token_no;
                conf.order_number       = host_to_be64(ord_no);
                conf.buy_sell_indicator = ord->buy_sell_indicator;
                conf.volume             = host_to_be32(be16_to_host(ord->volume));
                conf.price              = ord->price;
                conf.entry_date_time    = host_to_be64(1796916788000000000LL);
                conf.last_modified      = host_to_be64(1796916788000000000LL);
                send_framed_tcp(client_fd, srv_seq, &gcm, &conf, sizeof(conf), "SERVER-GW");
                break;
            }

            case HEARTBEAT: {
                MsHeartbeat hb{};
                init_msg_header(hb.hdr, HEARTBEAT, sizeof(hb));
                send_framed_tcp(client_fd, srv_seq, &gcm, &hb, sizeof(hb), "SERVER-GW");
                break;
            }

            case SIGN_OFF_REQUEST_IN: {
                const auto* req = reinterpret_cast<const MsSignOff*>(payload.data());
                MsSignOff resp{};
                init_msg_header(resp.hdr, SIGN_OFF_REQUEST_OUT, sizeof(resp),
                                be32_to_host(req->hdr.trader_id), ERR_SUCCESS);
                send_framed_tcp(client_fd, srv_seq, &gcm, &resp, sizeof(resp), "SERVER-GW");
                ::close(client_fd);
                return;
            }

            default:
                std::cerr << "[SERVER-GW] Unknown TransCode=" << tx_code << "\n";
                break;
        }
    }
    ::close(client_fd);
}

void print_server_usage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "  --ip <bind_ip>          Bind IP (default: 0.0.0.0)\n"
              << "  --gr-port <port>        Gateway Router TLS 1.3 port (default: 9443)\n"
              << "  --gw-port <port>        Gateway TCP port (default: 9500)\n"
              << "  --box-id <id>           Expected Box ID (default: 101)\n"
              << "  --broker <id>           Expected Broker ID (default: 12345)\n"
              << "  --user-id <id>          Expected User ID (default: 45678)\n"
              << "  --password <pwd>        Expected Password (default: Nse@2026)\n"
              << "  --version <ver>         Minimum Protocol Version (default: 60900)\n"
              << "  --server-cert <pem>     Server PEM certificate (default: server.pem)\n"
              << "  --server-key <pem>      Server PEM private key (default: server.pem)\n"
              << "  --ca-cert <pem>         CA PEM file to validate client cert (default: ca.crt)\n"
              << "  --no-client-verify      Disable mTLS client certificate check\n";
}

} // namespace

int main(int argc, char* argv[]) {
    ServerConfig cfg;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--help" || arg == "-h") { print_server_usage(argv[0]); return 0; }
        else if (arg == "--ip" && i + 1 < argc) cfg.bind_ip = argv[++i];
        else if (arg == "--gr-port" && i + 1 < argc) cfg.gr_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        else if (arg == "--gw-port" && i + 1 < argc) cfg.gw_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        else if (arg == "--box-id" && i + 1 < argc) cfg.expected_box_id = static_cast<int16_t>(std::stoi(argv[++i]));
        else if (arg == "--broker" && i + 1 < argc) cfg.expected_broker = argv[++i];
        else if (arg == "--user-id" && i + 1 < argc) cfg.expected_user_id = std::stoi(argv[++i]);
        else if (arg == "--password" && i + 1 < argc) cfg.expected_password = argv[++i];
        else if (arg == "--version" && i + 1 < argc) cfg.min_version = std::stoi(argv[++i]);
        else if (arg == "--server-cert" && i + 1 < argc) cfg.server_cert = argv[++i];
        else if (arg == "--server-key" && i + 1 < argc) cfg.server_key = argv[++i];
        else if (arg == "--ca-cert" && i + 1 < argc) cfg.client_ca_cert = argv[++i];
        else if (arg == "--no-client-verify") cfg.require_client_cert = false;
    }

    set_debug_logging(true);

    std::thread gr_thread(run_gateway_router, cfg);
    gr_thread.detach();

    int gw_listen_fd = create_listen_socket(cfg.bind_ip, cfg.gw_port);
    std::cout << "[SERVER-GW] Listening on " << cfg.bind_ip << ":" << cfg.gw_port << "...\n";

    while (true) {
        int client_fd = ::accept(gw_listen_fd, nullptr, nullptr);
        if (client_fd >= 0) {
            std::thread(handle_gateway_client, client_fd, cfg).detach();
        }
    }
    return 0;
}