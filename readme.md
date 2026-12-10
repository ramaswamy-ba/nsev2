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
