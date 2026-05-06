# JavaFTP — Custom Binary File Transfer Protocol

A production-grade custom FTP system built in Java from scratch using raw TCP sockets.  
No external networking libraries — pure `java.net.*`.

---

## Table of Contents

1. [Architecture](#architecture)
2. [Project Structure](#project-structure)
3. [Protocol Specification](#protocol-specification)
4. [Implementation Stages](#implementation-stages)
5. [Building the Project](#building-the-project)
6. [Running the Server](#running-the-server)
7. [Running the Client (CLI)](#running-the-client-cli)
8. [Running Tests](#running-tests)
9. [Configuration Reference](#configuration-reference)
10. [Wireshark Benchmarking Guide](#wireshark-benchmarking-guide)

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                        CLIENT                           │
│  CLI  →  TransferManager  →  FTPClient  →  TCPSocket   │
└─────────────────────┬───────────────────────────────────┘
                      │  TCP port 9000 (Binary Protocol)
┌─────────────────────▼───────────────────────────────────┐
│                        SERVER                           │
│  FTPServer (accept loop)                                │
│      └── ClientHandler (per-client thread)              │
│               ├── SessionManager   (resume state)       │
│               ├── FileStore        (disk I/O)           │
│               ├── CompressionStrategy (DEFLATE/GZIP)    │
│               └── AESGCMCipher    (encryption)          │
└─────────────────────────────────────────────────────────┘
```

### Layer Stack

| Layer | Classes | Responsibility |
|-------|---------|---------------|
| Transport | `FTPServer`, `FTPClient` | Raw `ServerSocket`/`Socket`, TCP options |
| Protocol | `Frame`, `FrameEncoder`, `FrameDecoder` | Binary frame codec (21-byte header) |
| Session | `SessionManager` | Resume tokens, disk-persisted state |
| Service | `ClientHandler`, `TransferManager` | Upload/download/list/auth |
| Integrity | `ChecksumUtil`, `ChunkVerifier` | CRC32 per-chunk, SHA-256 full-file |
| Compression | `CompressionStrategy` impls | DEFLATE / GZIP / NONE per-chunk |
| Security | `HandshakeHandler`, `AESGCMCipher`, `KeyDerivation` | ECDH + HKDF + AES-256-GCM |

---

## Project Structure

```
DS_Project/
├── pom.xml
├── src/main/java/com/javaftp/
│   ├── server/
│   │   ├── FTPServer.java          ← ServerSocket accept loop
│   │   ├── ClientHandler.java      ← Per-client thread dispatcher
│   │   ├── SessionManager.java     ← Resume tokens + disk persistence
│   │   └── FileStore.java          ← Chunked writes, atomic finalize
│   ├── client/
│   │   ├── FTPClient.java          ← TCP connection + send/receive
│   │   ├── TransferManager.java    ← Upload/download orchestration
│   │   └── CLI.java                ← Interactive REPL
│   ├── protocol/
│   │   ├── Frame.java              ← Frame POJO (immutable + Builder)
│   │   ├── Command.java            ← Command enum (all wire codes)
│   │   ├── FrameEncoder.java       ← Frame → DataOutputStream
│   │   ├── FrameDecoder.java       ← DataInputStream → Frame
│   │   ├── ProtocolConstants.java  ← Magic bytes, offsets, flag bits
│   │   └── ProtocolException.java  ← Protocol violation exception
│   ├── security/
│   │   ├── HandshakeHandler.java   ← ECDH P-256 key exchange
│   │   ├── AESGCMCipher.java       ← AES-256-GCM encrypt/decrypt
│   │   └── KeyDerivation.java      ← RFC 5869 HKDF-SHA-256
│   ├── compression/
│   │   ├── CompressionStrategy.java ← Interface + factory
│   │   ├── DeflateCompressor.java
│   │   ├── GZIPCompressor.java
│   │   └── NoOpCompressor.java
│   ├── integrity/
│   │   ├── ChecksumUtil.java       ← CRC32 + SHA-256 helpers
│   │   └── ChunkVerifier.java      ← Per-frame CRC32 check
│   └── util/
│       ├── ByteUtils.java          ← Big-endian int/short/long helpers
│       ├── MimeDetector.java       ← Extension-based compression skip
│       └── Logger.java             ← SLF4J wrapper
├── src/main/resources/
│   ├── jftp.properties             ← Runtime configuration
│   └── logback.xml                 ← Log format
└── src/test/java/com/javaftp/
    ├── protocol/FrameCodecTest.java       ← 31 codec unit tests
    ├── integrity/ChecksumTest.java        ← 11 checksum tests
    ├── security/EncryptionTest.java       ← 17 crypto tests
    └── integration/TransferIntegrationTest.java ← 12 end-to-end tests
```

---

## Protocol Specification

### Frame Layout (21-byte header)

```
 Offset  Size  Field           Description
 ──────────────────────────────────────────────────────
 0       2     MAGIC           0x4A 0x46  ("JF")
 2       1     CMD             Command code (see table below)
 3       4     SESSION_ID      Per-connection identifier
 7       4     PAYLOAD_LENGTH  Bytes in payload
 11      2     FLAGS           Bitmask (see below)
 13      4     SEQUENCE_NUM    Chunk sequence counter
 17      4     CHECKSUM        CRC32 over wire payload
 21      N     PAYLOAD         Variable-length body
```

### Command Codes

| Command | Hex | Direction | Description |
|---------|-----|-----------|-------------|
| `AUTH` | `0x01` | C→S | Send username\0password |
| `AUTH_OK` | `0x02` | S→C | Session ID in payload |
| `LIST` | `0x03` | C→S | Request directory listing |
| `UPLOAD_INIT` | `0x10` | C→S | filename\0size\0token\0compression |
| `UPLOAD_CHUNK` | `0x11` | C→S | Chunk bytes (compressed if flagged) |
| `UPLOAD_DONE` | `0x12` | C→S | SHA-256 hex of original file |
| `DOWNLOAD_INIT` | `0x20` | C→S | filename |
| `DOWNLOAD_CHUNK` | `0x21` | S→C | Chunk bytes |
| `DOWNLOAD_DONE` | `0x22` | S→C | Transfer complete signal |
| `RESUME_QUERY` | `0x30` | C→S | Token to look up offset |
| `RESUME_ACK` | `0x31` | S→C | 8-byte offset |
| `ACK` | `0x40` | Both | Positive acknowledgement |
| `NACK` | `0x41` | Both | Error — 1-byte error code in payload |
| `PING` | `0x50` | Both | Keepalive |
| `DISCONNECT` | `0xFF` | Both | Graceful close |

### Flag Bits

```
Bit 0  ENCRYPTED    payload is AES-256-GCM encrypted
Bit 1  COMPRESSED   payload is DEFLATE/GZIP compressed
Bit 2  PARTIAL      this frame is a chunk (not full file)
Bit 3  LAST_CHUNK   this is the final chunk of a transfer
Bit 4  RESUME       transfer resumed from a byte offset
```

### CRC32 Rule
CRC32 is computed over **post-compression, pre-encryption** bytes.  
SHA-256 is computed over the **original plaintext** file bytes on both ends.

---

## Implementation Stages

| Stage | Name | What it adds |
|-------|------|-------------|
| 1 | TCP Framing Foundation | Frame codec, PING/PONG, all TCP socket options |
| 2 | Core File Transfer | Chunked upload/download, CRC32, SHA-256, windowed ACK, CLI |
| 3 | Resume & Sessions | Disk-persisted `.session` files, `RESUME_QUERY`/`RESUME_ACK`, GC |
| 4 | Compression | DEFLATE/GZIP/NONE strategy, MIME-based skip, ratio logging |
| 5 | Encryption | ECDH P-256 handshake, HKDF-SHA-256 key derivation, AES-256-GCM |

---

## Building the Project

### Prerequisites

- Java 17+
- Maven 3.6+

```bash
# Verify Java
java -version

# Verify Maven
mvn -version
```

### Build

```bash
cd /media/karim/New\ Volume2/go/DS_Project

# Compile and run all 71 tests
mvn test

# Build a fat JAR (includes all dependencies)
mvn package -DskipTests
```

The fat JAR is at:
```
target/javaftp-1.0-SNAPSHOT-jar-with-dependencies.jar
```

---

## Running the Server

```bash
java -cp target/javaftp-1.0-SNAPSHOT-jar-with-dependencies.jar \
     com.javaftp.server.FTPServer
```

Expected output:
```
21:00:00.123 [main] INFO  [c.j.server.FTPServer] - JavaFTP Server listening on port 9000
21:00:00.124 [main] INFO  [c.j.server.FileStore] - FileStore initialized at: ./jftp_storage
21:00:00.125 [main] INFO  [c.j.server.SessionManager] - SessionManager started — TTL=3600s
```

Stop with `Ctrl+C` — the shutdown hook closes all connections cleanly.

---

## Running the Client (CLI) — Full Walkthrough

### Step 1 — Prepare test files

```bash
# Small text file (47 bytes)
echo "Hello from JavaFTP! This is a small text file." > /tmp/hello.txt

# 5 MB binary file
dd if=/dev/urandom of=/tmp/demo_5mb.bin bs=1M count=5

# Download destination
mkdir -p /tmp/jftp_demo_dl
```

---

### Step 2 — Quick PING test (proves TCP connection works)

```bash
java -cp target/javaftp-1.0-SNAPSHOT-jar-with-dependencies.jar \
     com.javaftp.client.FTPClient ping
```

**Expected output:**
```
21:46:10.001 [main] INFO  [c.j.client.FTPClient] - Connected to localhost:9000
21:46:10.003 [main] INFO  [c.j.client.FTPClient] - PONG received — RTT 1 ms
PONG received from server — RTT: 1 ms
21:46:10.004 [main] INFO  [c.j.client.FTPClient] - Disconnected from localhost:9000
```

---

### Step 3 — Launch the interactive CLI

```bash
java -cp target/javaftp-1.0-SNAPSHOT-jar-with-dependencies.jar \
     com.javaftp.client.CLI
```

**Expected:**
```
JavaFTP Client ready. Type 'help' for commands.
jftp>
```

---

### Step 4 — `login` — Authenticate

```
jftp> login admin secret
```

**Client output:**
```
Authenticated successfully.
```

**Server log:**
```
21:46:10.120 [pool-1-thread-1] INFO  [c.j.server.ClientHandler] - Session 1 authenticated as 'admin'
```

---

### Step 5 — `ls` — List remote files (empty at start)

```
jftp> ls
```

**Client output:**
```
(empty)
```

---

### Step 6 — `put` — Upload a small text file

```
jftp> put /tmp/hello.txt
```

**Client output:**
```
Uploading '/tmp/hello.txt' as 'hello.txt'...
Upload complete.
```

**Server log:**
```
21:46:10.200 [pool-1-thread-1] INFO  [c.j.server.ClientHandler] - Session 1 UPLOAD_INIT: file='hello.txt', size=47, compression=NONE
21:46:10.201 [pool-1-thread-1] DEBUG [c.j.server.FileStore]     - Wrote 47 bytes at offset 0 to hello.txt.part
21:46:10.202 [pool-1-thread-1] INFO  [c.j.server.FileStore]     - Upload finalized: hello.txt
21:46:10.202 [pool-1-thread-1] INFO  [c.j.server.ClientHandler] - Session 1 upload verified OK: hello.txt
```

---

### Step 7 — `put` — Upload a 5 MB binary file (10 chunks × 512 KB)

```
jftp> put /tmp/demo_5mb.bin
```

**Client output:**
```
Uploading '/tmp/demo_5mb.bin' as 'demo_5mb.bin'...
Upload complete.
```

**Client debug frames (abridged):**
```
[OUT] Frame{cmd=UPLOAD_INIT(0x10),  session=1, seq=0,  flags=0x0000, payloadLen=...}
[IN]  Frame{cmd=ACK(0x40),          session=1, seq=0,  flags=0x0000, payloadLen=...}
[OUT] Frame{cmd=UPLOAD_CHUNK(0x11), session=1, seq=0,  flags=0x0004, payloadLen=524288}
[OUT] Frame{cmd=UPLOAD_CHUNK(0x11), session=1, seq=1,  flags=0x0004, payloadLen=524288}
[OUT] Frame{cmd=UPLOAD_CHUNK(0x11), session=1, seq=2,  flags=0x0004, payloadLen=524288}
[OUT] Frame{cmd=UPLOAD_CHUNK(0x11), session=1, seq=3,  flags=0x0004, payloadLen=524288}
[IN]  Frame{cmd=ACK(0x40),          session=1, seq=3,  flags=0x0000, payloadLen=0}   ← window ACK
...
[OUT] Frame{cmd=UPLOAD_CHUNK(0x11), session=1, seq=9,  flags=0x000C, payloadLen=524288}  ← LAST_CHUNK
[IN]  Frame{cmd=ACK(0x40),          session=1, seq=9,  flags=0x0000, payloadLen=0}
[OUT] Frame{cmd=UPLOAD_DONE(0x12),  session=1, seq=0,  flags=0x0000, payloadLen=64}   ← SHA-256
[IN]  Frame{cmd=ACK(0x40),          session=1, seq=0,  flags=0x0000, payloadLen=2}    ← verified
INFO  TransferManager - Upload complete: 'demo_5mb.bin' (5242880 bytes)
      SHA-256=58343e2cab62d7110564bcb6415db56327b85881c51dac0c2b450efc1d14cfb0
```

**Server log:**
```
21:46:23.100 [pool-1-thread-1] INFO  [c.j.server.ClientHandler] - Session 1 UPLOAD_INIT: file='demo_5mb.bin', size=5242880, compression=NONE
21:46:23.249 [pool-1-thread-1] INFO  [c.j.server.FileStore]     - Upload finalized: demo_5mb.bin
21:46:23.249 [pool-1-thread-1] INFO  [c.j.server.ClientHandler] - Session 1 upload verified OK: demo_5mb.bin
```

---

### Step 8 — `ls` — List remote files (both files now visible)

```
jftp> ls
```

**Client output:**
```
demo_5mb.bin	5242880 bytes
hello.txt	47 bytes
```

---

### Step 9 — `get` — Download the text file

```
jftp> get hello.txt /tmp/jftp_demo_dl/hello_downloaded.txt
```

**Client output:**
```
Downloading 'hello.txt' to '/tmp/jftp_demo_dl/hello_downloaded.txt'...
Download complete.
```

**Client debug frames:**
```
[OUT] Frame{cmd=DOWNLOAD_INIT(0x20),  session=1, seq=0, flags=0x0000, payloadLen=9}
[IN]  Frame{cmd=ACK(0x40),            session=1, seq=0, flags=0x0000, payloadLen=72}   ← size + SHA-256
INFO  TransferManager - Download metadata: size=47, SHA-256=69e321..., compression=NONE
[IN]  Frame{cmd=DOWNLOAD_CHUNK(0x21), session=1, seq=0, flags=0x000C, payloadLen=47}   ← PARTIAL + LAST
[IN]  Frame{cmd=DOWNLOAD_DONE(0x22),  session=1, seq=0, flags=0x0000, payloadLen=0}
INFO  TransferManager - Download complete: 'hello.txt' (47 bytes) SHA-256 verified
```

---

### Step 10 — `get` — Download the 5 MB file

```
jftp> get demo_5mb.bin /tmp/jftp_demo_dl/demo_5mb_downloaded.bin
```

**Client output:**
```
Downloading 'demo_5mb.bin' to '/tmp/jftp_demo_dl/demo_5mb_downloaded.bin'...
Download complete.
```

**Client debug frames (abridged):**
```
[OUT] Frame{cmd=DOWNLOAD_INIT(0x20),  session=1, seq=0,  flags=0x0000, payloadLen=12}
[IN]  Frame{cmd=ACK(0x40),            session=1, seq=0,  flags=0x0000, payloadLen=77}
INFO  TransferManager - Download metadata: size=5242880, SHA-256=58343e..., compression=NONE
[IN]  Frame{cmd=DOWNLOAD_CHUNK(0x21), session=1, seq=0,  flags=0x0004, payloadLen=524288}
[IN]  Frame{cmd=DOWNLOAD_CHUNK(0x21), session=1, seq=1,  flags=0x0004, payloadLen=524288}
...
[IN]  Frame{cmd=DOWNLOAD_CHUNK(0x21), session=1, seq=9,  flags=0x000C, payloadLen=524288}
[IN]  Frame{cmd=DOWNLOAD_DONE(0x22),  session=1, seq=0,  flags=0x0000, payloadLen=0}
INFO  TransferManager - Download complete: 'demo_5mb.bin' (5242880 bytes) SHA-256 verified
```

---

### Step 11 — `ping` — Round-trip latency

```
jftp> ping
```

**Client output:**
```
PONG — RTT: 2 ms
```

**Client debug frames:**
```
[OUT] Frame{cmd=PING(0x50), session=1, seq=1, flags=0x0000, payloadLen=0}
[IN]  Frame{cmd=PING(0x50), session=1, seq=1, flags=0x0000, payloadLen=0}
INFO  FTPClient - PONG received — RTT 2 ms
```

---

### Step 12 — `quit` — Graceful disconnect

```
jftp> quit
```

**Client output:**
```
Disconnected. Bye.
```

**Client debug frames:**
```
[OUT] Frame{cmd=DISCONNECT(0xFF), session=1, seq=0, flags=0x0000, payloadLen=0}
[IN]  Frame{cmd=ACK(0x40),        session=1, seq=0, flags=0x0000, payloadLen=0}
INFO  FTPClient - Disconnected from localhost:9000
```

---

### Step 13 — Verify SHA-256 integrity (outside the CLI)

```bash
echo "=== SHA-256 Integrity Check ==="

echo -n "Original  hello.txt:    "; sha256sum /tmp/hello.txt | awk '{print $1}'
echo -n "Downloaded hello.txt:   "; sha256sum /tmp/jftp_demo_dl/hello_downloaded.txt | awk '{print $1}'

echo -n "Original  demo_5mb.bin: "; sha256sum /tmp/demo_5mb.bin | awk '{print $1}'
echo -n "Downloaded demo_5mb.bin:"; sha256sum /tmp/jftp_demo_dl/demo_5mb_downloaded.bin | awk '{print $1}'
```

**Expected output — hashes must match exactly:**
```
=== SHA-256 Integrity Check ===
Original  hello.txt:    69e321030502585aa5e5197f9c1b4d6fbeb14f11b4de73dac1a78ea4347ab7cd
Downloaded hello.txt:   69e321030502585aa5e5197f9c1b4d6fbeb14f11b4de73dac1a78ea4347ab7cd

Original  demo_5mb.bin: 58343e2cab62d7110564bcb6415db56327b85881c51dac0c2b450efc1d14cfb0
Downloaded demo_5mb.bin:58343e2cab62d7110564bcb6415db56327b85881c51dac0c2b450efc1d14cfb0
```

✅ **Identical SHA-256 on both files — zero corruption across all 10 chunks.**

---

## Running Tests

### Run all 71 tests

```bash
mvn test
```

### Run a specific test class

```bash
# Stage 1 — frame codec
mvn test -Dtest=FrameCodecTest

# Stage 2 — checksums
mvn test -Dtest=ChecksumTest

# Stage 2 — full end-to-end transfer
mvn test -Dtest=TransferIntegrationTest

# Stage 5 — encryption
mvn test -Dtest=EncryptionTest
```

### Expected output

```
[INFO] Tests run: 12, Failures: 0, Errors: 0  -- TransferIntegrationTest
[INFO] Tests run: 11, Failures: 0, Errors: 0  -- ChecksumTest
[INFO] Tests run: 31, Failures: 0, Errors: 0  -- FrameCodecTest
[INFO] Tests run: 17, Failures: 0, Errors: 0  -- EncryptionTest
[INFO] Tests run: 71, Failures: 0, Errors: 0
[INFO] BUILD SUCCESS
```

---

## Configuration Reference

Edit `src/main/resources/jftp.properties`:

```properties
# Server
server.port=9000
server.threads=50
server.chunk.size.bytes=524288      # 512 KB per chunk
server.session.ttl.seconds=3600     # 1 hour resume window
server.storage.path=./jftp_storage
server.session.path=./.jftp_sessions
server.auth.username=admin
server.auth.password=secret

# Transfer
transfer.compression=DEFLATE        # NONE | DEFLATE | GZIP
transfer.compression.level=6
transfer.encryption=NONE            # NONE | AES_GCM
transfer.window.size=4              # ACK every N chunks

# TCP
tcp.send.buffer.bytes=262144        # 256 KB
tcp.recv.buffer.bytes=262144
tcp.read.timeout.ms=30000           # 30 sec stall timeout
```

---


## TCP Socket Options Applied

All options are set at connection time (PRD §7):

| Option | Value | Why |
|--------|-------|-----|
| `SO_REUSEADDR` | `true` | Fast server restart (no TIME_WAIT block) |
| `TCP_NODELAY` | `true` | Disable Nagle — reduces latency per chunk ACK |
| `SO_KEEPALIVE` | `true` | Detect dead connections |
| `SO_LINGER` | `false` | Non-blocking close |
| `SO_SNDBUF` | 256 KB | Large send buffer for throughput |
| `SO_RCVBUF` | 256 KB | Large receive buffer |
| Read timeout | 30 sec | Abort stalled transfers |

---

## Integrity Verification

Every transfer is verified at two levels:

| Level | Algorithm | When | Scope |
|-------|-----------|------|-------|
| Per-chunk | CRC32 (4 bytes) | Every `UPLOAD_CHUNK` / `DOWNLOAD_CHUNK` | Wire bytes (post-compress) |
| Full-file | SHA-256 (32 bytes) | `UPLOAD_DONE` / `DOWNLOAD_DONE` | Original plaintext file |

On CRC32 failure → server sends `NACK(seq)` → client retransmits that chunk.  
On SHA-256 mismatch → partial file deleted → client notified via `NACK`.

---

## Resume Behaviour

Session state is persisted to `.jftp_sessions/<token>.session`:

```properties
filename=largefile.bin
totalSize=1073741824
bytesReceived=268435456
createdAt=2026-04-30T18:00:00Z
token=abc123...
```

To test resume manually:
1. Start uploading a large file via CLI
2. Press `Ctrl+C` to kill the client mid-upload
3. Restart the client and upload the same file again
4. Observe the server log: `Resuming from byte offset: 268435456`

---

*JavaFTP v1.0 — built stage by stage, tested at every step.*
