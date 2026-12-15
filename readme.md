### Why It Failed

Look at what happened right after `[SERVER-GW] >>> AES-256-GCM ENCRYPTION ACTIVATED <<<`:

1. Both Client and Server start with the same `DynamicIV` (`0xc65ac17129d76f16`).
2. When the Client encrypts `BOX_SIGN_ON_REQUEST_IN (23000)`, `encrypt()` increments its `enc_iv_` by `+1`.
3. When the Server receives that message, `decrypt()` was written with `advance_iv(dec_iv_, -1)` — so the server decrypted using `DynamicIV - 1` instead of `DynamicIV + 1`! Because the IVs didn't match, OpenSSL's AES-256-GCM tag verification failed (`ERROR: AES-256-GCM tag verification failed!`).

> **Note on NSE's IV specification:** In NSE's April 2026 spec, incoming messages from client to exchange increment the dynamic IV by `+1` on both client-encrypt and server-decrypt, while outgoing messages from exchange to client decrement the dynamic IV by `-1` on both server-encrypt and client-decrypt—or both sides increment their respective send/recv stream counters monotonically.

---

### Exact Fix in `nsev2_common.hpp`

In `nsev2_common.hpp`, locate `class NseGcmContext` and change `encrypt` and `decrypt` so each side tracks `is_server`, or simply pass the direction:

* **Client $\rightarrow$ Server** (`BOX_SIGN_ON`, `SIGN_ON`, `ORDER`, etc.): Client encrypts with **`+1`**, Server decrypts with **`+1`**.
* **Server $\rightarrow$ Client** (`BOX_SIGN_ON_OUT`, `SIGN_ON_OUT`, `ORDER_CONFIRM`, etc.): Server encrypts with **`-1`**, Client decrypts with **`-1`**.

Now both sides will match IVs (`+1` for Client $\rightarrow$ Server, `-1` for Server $\rightarrow$ Client), and your full encrypted flow (`23000` $\rightarrow$ `23001` $\rightarrow$ `2300` $\rightarrow$ `2301` $\rightarrow$ `1600` $\rightarrow$ `1601` $\rightarrow$ `20400` $\rightarrow$ `20401`/`20073` $\rightarrow$ `23506` $\rightarrow$ `2320` $\rightarrow$ `2321`) will complete cleanly.

---

### Box Registration Endianness Conversions

For box registration, you need to convert 3 fields:

```cpp
box_reg.box_id = host_to_be16(cfg.box_id);
pkt.length = host_to_be16(static_cast<int16_t>(sizeof(PacketHeader) + payload_len));
pkt.sequence_number = host_to_be32(++seq_num);
```


### On gcm.decrypt failed: 
When `gcm.decrypt()` on fails on the client right after sending `BOX_SIGN_ON_REQUEST_IN (23000)`, it is almost always caused by one of two things: either the server sent back an unencrypted error/reject packet (like `BOX_SIGN_OFF (20322)`) that your client tried to decrypt, or the Dynamic IV direction/endianness drifted out of sync.

---

### 1. Most Common Cause: The Exchange Sent an Unencrypted Error Packet (`20322`)

Per the NSE NNF v6.9 specification and April 2026 Encryption FAQ:

* If your encrypted `BOX_SIGN_ON_REQUEST_IN (23000)` fails server-side decryption or validation (e.g., invalid `SessionKey`, wrong `BoxId`, or your client encrypted `23000` with the wrong IV), **the Gateway does not encrypt its rejection**.
* Instead, the Gateway responds with a **plaintext + MD5** `MS_BOX_SIGN_OFF (20322)` (42 bytes body, 64 bytes total on wire) containing the rejection `ErrorCode` (`17104`, `19030`, `19031`, etc.) and closes the socket.
* Because your client already initialized `gcm`, `recv_framed_tcp` assumes the incoming packet is AES-256-GCM encrypted and passes the MD5 checksum as a GCM Tag—causing `EVP_DecryptFinal_ex` to fail!

#### How to verify immediately:
1. Check the first 2 bytes of the incoming wire body (`wire_body[0..1]`):
2. If `be16_to_host(tx) == 20322` (`BOX_SIGN_OFF`), the packet is **plaintext + MD5**, not encrypted.
3. Read `hdr.error_code` at body offset `12..13` (`error_name(err)`) to see why the server rejected your `23000` request.

---

### 2. Second Most Common Cause: Dynamic IV Mismatch on `23000` or `23001`

If the server actually accepted `23000` and sent back an encrypted `BOX_SIGN_ON_REQUEST_OUT (23001)` (52-byte body, 74 bytes total on wire), `gcm.decrypt()` fails on the client if:

* **Client `dec_iv_` incremented (`+1`) instead of decremented (`-1`):**
  * On the **Client**, outbound `encrypt()` must add **`+1`** to the 8-byte `DynamicIV`, while inbound `decrypt()` must subtract **`-1`** from `DynamicIV`.
  * On the **Server**, it is the exact inverse (`-1` when encrypting responses to the client, `+1` when decrypting requests from the client).
* **Missing Endianness Byte-Swap (`bswap64`) on `DynamicIV`:**
  * `DynamicIV` arrives in `MS_GR_RESPONSE (2401)` in big-endian network byte order. On little-endian `x86_64` CPUs, you must byte-swap (`__builtin_bswap64`) those 8 bytes before subtracting `1`, then swap back to big-endian before passing the 16-byte `[StaticIV (8B) || DynamicIV (8B)]` to OpenSSL.
* **`peek_dump` or `dumpmsg` accidentally advanced `dec_iv_`:**
  * If any logging or inspection function called `gcm.decrypt()` instead of cloning `NseGcmContext` onto a temporary stack copy, `dec_iv_` was already decremented once before your real receive loop called `gcm.decrypt()`.
* **12-Byte GCM AAD (`CryptographicAdditionalKey`) not passed or wrong:**
  * `EVP_DecryptUpdate(ctx, nullptr, &out_len, aad_, 12)` must be called with the exact 12 bytes from `MS_GR_RESPONSE` (offset `124..135`) before decrypting the ciphertext.

---

### Quick Diagnostic Fix in `recv_framed_tcp` (`nsev2_common.hpp`)

Before calling `gcm->decrypt(...)`, inspect the first 2 bytes of `wire_body` to catch unencrypted `BOX_SIGN_OFF (20322)` rejections cleanly instead of treating them as GCM tag failures:

```cpp
// Check if the server sent an unencrypted BOX_SIGN_OFF (20322) rejection
if (body_len == sizeof(MsBoxSignOff)) {
    int16_t raw_tx = 0;
    std::memcpy(&raw_tx, wire_body, sizeof(int16_t));
    if (be16_to_host(raw_tx) == BOX_SIGN_OFF) {
        const auto* off = reinterpret_cast<const MsBoxSignOff*>(wire_body);
        int16_t err = be16_to_host(off->hdr.error_code);
        dumpmsg(wire_frame.data(), wire_frame.size(), MsgDir::RECV,
                false, wire_body, body_len, tag);
        std::cerr << "[" << tag << "] Server sent unencrypted BOX_SIGN_OFF (20322): "
                  << err << " (" << error_name(err) << ")\n";
        return false;
    }
}
```
### Refer steps.txt to build and run the client and server


### Prompt

# Prompt: NSE Capital Market Trimmed NNF v6.9 (C++20 / OpenSSL 3.5)

Act as a senior C++20 low-latency electronic trading systems engineer. Write a complete, production-grade C++20 implementation of the **NSE Capital Market Trimmed Non-NEAT Front-End (NNF) Protocol Version 6.9** login, encryption handshake, and server simulator using **OpenSSL 3.5** (compatible with NSE's OpenSSL 3.4 server).

Deliver three self-contained files:
1. `nsev2_common.hpp`
2. `nsev2_server.cpp`
3. `nsev2_client.cpp`

Followed by exact commands for self-signed `.pem` certificate generation, `g++` compilation, and execution.

---

## 1. Official NSE Reference Specifications & Documentation
Ensure strict compliance with the official NSE protocol documents, encryption circulars, and FAQs:
- **NSE Trading Protocols Portal:** https://nseindia.in
- **CM Trimmed NNF Protocol Specification:** https://nseindia.com
- **CM New Encryption & Immediate Ack Circular (NSE/CMTR/72769):** https://nseindia.com
- **F&O Trimmed NNF Protocol Specification:** https://nseindia.com
- **Encrypted Data Flow FAQ (Annexure 4):** https://nseindia.com
- **Direct Connection & Gateway Router FAQ:** https://nseindia.com
- **Trading Protocols FAQs:** https://nseindia.in
- **Non-NEAT Front-End (NNF) Registration FAQs:** https://nseindia.in
- **Extranet CA Certificate Path:** Direct-connection members retrieve the Gateway Router CA `.pem` from NSE Extranet `/common/Encryption_CA_Certificate` (or `/comtftp/comtcommon/Encryption_CA_Certificate` for Commodity).

---

## 2. End-to-End Encrypted Login & Session Flow
Implement the exact 6-stage NSE Direct Connection login sequence:
1. **TLS 1.3 Gateway Router Handshake:** Connect via TCP to the NSE Gateway Router IP and port using **TLS 1.3** (`TLS1_3_VERSION` min/max), verifying the server certificate against the provided CA `.pem` file (with an option to skip verification when `"none"` or omitted). Set `SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384")` on the client so classic key-exchange curves are negotiated cleanly with OpenSSL 3.4 servers and strict network firewalls.
2. **Gateway Allocation (`2400` -> `2401`):** Send `MS_GR_REQUEST (2400)` over TLS 1.3 and receive `MS_GR_RESPONSE (2401)` containing the allocated Gateway IP/port, `SessionKey` (8B), `CryptographicKey` (32B), `StaticIV` (8B), `DynamicIV` (8B), and `AdditionalKey` / AAD (12B), then cleanly shut down the TLS connection.
3. **Gateway TCP Connect & Box Registration (`23008` -> `23009`):** Open a plain TCP socket to the allocated Gateway IP/port and send **unencrypted** `MS_SECURE_BOX_REGISTRATION_REQUEST_IN (23008)` framed with the 22-byte outer header containing an OpenSSL `EVP_md5()` checksum; validate `MS_SECURE_BOX_REGISTRATION_RESPONSE_OUT (23009)`.
4. **Initialize Persistent AES-256-GCM Contexts:** Create persistent OpenSSL 3.x `EVP_CIPHER_CTX` instances for `EVP_aes_256_gcm()`—one for encryption (`DynamicIV + 1` per outbound message) and one for decryption (`DynamicIV - 1` per inbound message). Construct the 16-byte wire IV as `[8-byte static_iv] + [8-byte big-endian dynamic_iv]`, feed the 12-byte `AdditionalKey` as AAD on every packet, and retrieve/set the 16-byte GCM authentication tag via `OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, ...)` (`EVP_CIPHER_CTX_get_params` / `EVP_CIPHER_CTX_set_params`), placing the 16-byte tag into `OuterPacketHeader::checksum`.
5. **Encrypted Box Sign-On (`23000` -> `23001`):** Encrypt and send `MS_BOX_SIGN_ON_REQUEST_IN (23000)` carrying the 8-byte `SessionKey`; verify and decrypt `MS_BOX_SIGN_ON_REQUEST_OUT (23001)` (on tag/IV/key failure, the gateway replies with unencrypted `MS_BOX_SIGN_OFF (20322)` with error code `19031` and drops the socket).
6. **Encrypted Dealer Sign-On (`2300` -> `2301`):** Encrypt and send `SIGNON_IN (2300)` with `ShowIndex = 'T'` (offset 199) to activate Trimmed-NNF mode, and decrypt `SIGNON_OUT (2301)` to complete login.

---

## 3. Reusable Drop-In Header Design (`nsev2_common.hpp`)
- **Zero-Dependency Portability:** Design `nsev2_common.hpp` as a clean, standalone header-only protocol and diagnostics library so it can be easily `#include`d in other trading/HFT C++ projects to inspect, hex-dump, and decode any sent or received NSE NNF packets without pulling in client/server socket code.
- **Packet Hex/ASCII Dumper (`peek_dump`):** Provide an inline `peek_dump(label, data, len, max_bytes)` utility that prints formatted hex + ASCII dumps of raw or decrypted buffers.
- **Protocol Message Decoder (`decode_and_print_message`):** Provide an inline `decode_and_print_message(direction, raw_bytes, len)` utility inside `nsev2_common.hpp` that automatically inspects `MessageHeader::transaction_code` (and supports inspecting optional 22-byte `OuterPacketHeader` framing), converts all big-endian wire fields (`ntohs`, `ntohl`, `ntohll`) to host order, trims space-padded strings, and prints a human-readable field-by-field breakdown of the packet.
- **Target Decoding Output Format (Match this style for all decoded messages):**
  ```text
  --- [DECODE] SEND | TxCode: 2400 (MS_GR_REQUEST) | Len: 48B ---
    Header : UserID=10001, ErrorCode=0, MsgLen=48, AlphaChar="  "
    Body   : BoxID=101, BrokerID="12345"
  ---------------------------------------------------------------
  --- [DECODE] RECV | TxCode: 2401 (MS_GR_RESPONSE) | Len: 136B ---
    Header : UserID=10001, ErrorCode=0, MsgLen=136
    Body   : BoxID=101, BrokerID="12345", GatewayIP="127.0.0.1", GatewayPort=9002
             SessionKey=<8B hex>, CryptographicKey=<32B hex>
             StaticIV=<8B hex>, DynamicIV=1000, AAD=<12B hex>
  ---------------------------------------------------------------
  --- [DECODE] SEND | TxCode: 23008 (MS_SECURE_BOX_REG_REQUEST_IN) | Len: 42B ---
    Header : UserID=10001, ErrorCode=0, MsgLen=42
    Body   : BoxID=101
  ---------------------------------------------------------------
  --- [DECODE] SEND | TxCode: 23000 (MS_BOX_SIGN_ON_REQUEST_IN) | Len: 60B ---
    Header : UserID=10001, ErrorCode=0, MsgLen=60
    Body   : BoxID=101, BrokerID="12345", SessionKey=<8B hex>
  ---------------------------------------------------------------
  --- [DECODE] SEND | TxCode: 2300 (SIGNON_IN) | Len: 276B ---
    Header : UserID=10001, ErrorCode=0, MsgLen=276
    Body   : UserID=10001, BrokerID="12345", BranchID=1, Version=60900
             UserType=0, Workstation="1234501", ShowIndex='T' (Trimmed-NNF)
  ---------------------------------------------------------------
  --- [DECODE] RECV | TxCode: 2301 (SIGNON_OUT) | Len: 276B ---
    Header : UserID=10001, ErrorCode=0, MsgLen=276
    Body   : UserID=10001, BrokerID="12345", BranchID=1, Version=60900, BrokerStatus='A'
  ---------------------------------------------------------------

