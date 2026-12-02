package top.jast.miracastreceiver.lelink

import android.content.Context
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import top.jast.miracastreceiver.airplay.handshake.PlistCodec
import timber.log.Timber
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

internal class LelinkControlServer(
    private val appContext: Context,
    private val port: Int,
    private val pairing: LelinkHapPairing,
    private val mirror: LelinkMirrorStream,
    private val mirrorWidth: Int,
    private val mirrorHeight: Int,
    private val onMirrorSetup: () -> Unit
) {
    private val executor = Executors.newCachedThreadPool()
    private var server: ServerSocket? = null
    private val running = AtomicBoolean(false)
    @Volatile private var sessionId = UUID.randomUUID().toString()
    /** 官方每 TCP 独立 session；勿用全局 ECDH（126/127/125 会连做 setup+verify×2）。 */
    private val tcpSessions = ConcurrentHashMap<String, LelinkBinarySession>()
    private fun sessionFor(connTag: String): LelinkBinarySession =
        tcpSessions.getOrPut(connTag) { LelinkBinarySession() }
    /** verify 后主连接会发 RTSP SETUP/RECORD，应答须回同协议行并回显 CSeq。 */
    private val currentReq = ThreadLocal<HttpRequest?>()

    fun start() {
        if (running.getAndSet(true)) return
        mirror.start()
        val ss = try {
            ServerSocket(port)
        } catch (e: Exception) {
            running.set(false)
            mirror.stop()
            throw e
        }
        server = ss
        executor.execute {
            Timber.i("Lelink control HTTP on %d (mirror data-port=%d)", port, mirror.localPort)
            while (running.get()) {
                try {
                    val client = ss.accept()
                    executor.execute { handleClient(client) }
                } catch (e: Exception) {
                    if (running.get()) Timber.w(e, "Lelink control accept failed")
                }
            }
        }
    }

    fun stop() {
        running.set(false)
        runCatching { server?.close() }
        server = null
        mirror.stop()
        pairing.resetSessionFlags()
    }

    private fun handleClient(socket: Socket) {
        socket.use { client ->
            val connTag = Integer.toHexString(System.identityHashCode(client))
            try {
                client.soTimeout = 120_000
                val input = BufferedInputStream(client.getInputStream())
                val output = client.getOutputStream()
                while (running.get()) {
                    val req = readRequest(input)
                    if (req == null) {
                        // New TCP may carry raw 0x80 frames (no HTTP).
                        if (maybeDemuxAfterVerify(input)) return
                        break
                    }
                    if (!dispatch(req, input, output, connTag)) break
                }
            } catch (e: Exception) {
                Timber.d(e, "Lelink control client closed")
            } finally {
                tcpSessions.remove(connTag)
            }
        }
    }

    private fun dispatch(req: HttpRequest, input: InputStream, output: OutputStream, connTag: String): Boolean {
        val path = req.path.substringBefore('?').lowercase()
        val ua = req.headers["user-agent"] ?: "-"
        val ct = req.headers["content-type"] ?: "-"
        Timber.i("Lelink HTTP conn=%s %s %s (%dB) ua=%s", connTag, req.method, path, req.body.size, ua)
        if (req.body.isNotEmpty() && (path.contains("connect") || path.contains("setup") ||
                path.contains("pair") || path.contains("verify"))
        ) {
            Timber.i("Lelink body hex=%s", req.body.toHex(max = 256))
            if (ct.contains("json", ignoreCase = true) || req.body.firstOrNull()?.toInt()?.toChar() == '{') {
                Timber.i("Lelink body text=%s", req.body.toString(Charsets.UTF_8).take(800))
            }
        }
        currentReq.set(req)
        when {
            req.method == "SETUP" ->
                handleSetup(req, output, connTag)
            req.method == "RECORD" ->
                write(
                    output, 200, "text/plain", ByteArray(0),
                    extraHeaders = listOf(
                        "Audio-Latency" to "11025",
                        "Audio-Jack-Status" to "connected; type=analog"
                    )
                )
            req.method == "POST" && path in ACK_PATHS ->
                write(output, 200, "text/plain", ByteArray(0))
            req.method == "GET" && path == "/ping" ->
                write(output, 200, "text/plain", "pong".toByteArray())
            req.method == "POST" && path in PAIR_SETUP_PATHS ->
                write(output, 200, "application/octet-stream", pairing.handlePairSetup(req.body))
            req.method == "POST" && path in PAIR_VERIFY_PATHS ->
                handleVerify(req, output, connTag)
            req.method == "POST" && path in CONNECT_PATHS ->
                handleConnect(req, output)
            req.method == "POST" && path in SETUP_PATHS ->
                handleSetup(req, output, connTag)
            req.method == "POST" && path in STOP_PATHS -> {
                pairing.resetSessionFlags()
                write(output, 200, "text/plain", ByteArray(0))
            }
            req.method == "GET" && (path == "/info" || path == "/server-info") ->
                write(output, 200, "text/plain", "ok".toByteArray())
            req.method == "GET" && path in PLAYER_INFO_PATHS ->
                handlePlayerInfo(output)
            // HappyCast5 may start phase0 on the control socket instead of data-port.
            req.method == "GET" && (path == "/stream.xml" || path.startsWith("/stream")) -> {
                Timber.i("Lelink control-socket stream GET %s", path)
                val body = LelinkStreamXml.bytes(mirrorWidth, mirrorHeight)
                write(output, 200, "text/x-apple-plist+xml", body)
            }
            req.method == "POST" && (path == "/stream" || path == "/cast-streaming") -> {
                Timber.i("Lelink control-socket stream POST %s — hijacking to demux", path)
                write(output, 200, "text/plain", ByteArray(0))
                onMirrorSetup()
                mirror.demuxFrom(input, "control")
                return false
            }
            else -> {
                Timber.w("Lelink unhandled %s %s", req.method, path)
                write(output, 404, "text/plain", ByteArray(0))
            }
        }
        return true
    }

    private fun handleConnect(req: HttpRequest, output: OutputStream) {
        sessionId = UUID.randomUUID().toString()
        // ColorOS system cast often skips HAP pair-setup/verify for free sinks.
        pairing.allowFreeSession()
        val ct = req.headers["content-type"] ?: ""
        if (ct.contains("json", ignoreCase = true) || req.body.firstOrNull()?.toInt()?.toChar() == '{') {
            val reqJson = runCatching { org.json.JSONObject(req.body.toString(Charsets.UTF_8)) }
                .getOrElse { org.json.JSONObject() }
            val theirSession = reqJson.optString("sourceSessionID")
                .ifEmpty { reqJson.optString("sourceSessionId") }
            if (theirSession.isNotBlank()) sessionId = theirSession
            // Sink capability reply (do not echo source device fields).
            val dataPort = mirror.localPort
            val resp = org.json.JSONObject()
                .put("code", 200)
                .put("msg", "ok")
                .put("sourceSessionID", sessionId)
                .put("mirror", 1)
                .put("dataPort", dataPort)
                .put("port", dataPort)
                .put("lelinkport", port)
                .put("lelinkVer", "HappyCast5,0/500.0")
                .put("sdkVer", "3.28.129")
                .put("platform", "100")
                .put("name", "MiracastReceiver")
            Timber.i("Lelink connect JSON session=%s dataPort=%d keys=%s", sessionId, dataPort, reqJson.keys().asSequence().toList())
            write(
                output, 200, "application/json; charset=utf-8", resp.toString().toByteArray(Charsets.UTF_8),
                extraHeaders = listOf(
                    "X-LeLink-Session-ID" to sessionId,
                    "LeLink-Session-ID" to sessionId
                )
            )
            return
        }
        val body = runCatching {
            if (req.body.isEmpty()) emptyMap()
            else if (looksBinaryPlist(req.body) || looksXmlPlist(req.body)) PlistCodec.decode(req.body)
            else emptyMap()
        }.getOrDefault(emptyMap())
        Timber.i("Lelink connect session=%s keys=%s", sessionId, body.keys)
        writePlist(output, req, mapOf("sourceSessionID" to sessionId))
    }

    private fun handlePlayerInfo(output: OutputStream) {
        val body = org.json.JSONObject()
            .put("code", 200)
            .put("width", mirrorWidth)
            .put("height", mirrorHeight)
            .toString()
            .toByteArray(Charsets.UTF_8)
        Timber.i("Lelink player-info %dx%d", mirrorWidth, mirrorHeight)
        write(output, 200, "application/json; charset=utf-8", body)
    }

    private fun handleSetup(req: HttpRequest, output: OutputStream, connTag: String) {
        if (!pairing.verified) {
            // Free cast: authorize on first setup if connect was skipped.
            pairing.allowFreeSession()
        }
        if (req.headers["user-agent"].isNullOrBlank()) {
            Timber.w("Lelink setup rejected: missing User-Agent")
            write(output, 400, "text/plain", ByteArray(0))
            return
        }
        val ct = req.headers["content-type"] ?: ""
        if (ct.contains("octet-stream", ignoreCase = true) || LelinkBinaryTlv.looksLike(req.body)) {
            handleBinarySetup(req, output, connTag)
            return
        }
        val plist = runCatching {
            if (req.body.isEmpty()) emptyMap()
            else PlistCodec.decode(req.body)
        }.getOrElse {
            Timber.w(it, "Lelink setup plist parse failed")
            emptyMap()
        }
        val encryptMode = (plist["encrypt-mode"] as? Number)?.toInt()
            ?: (plist["encryptMode"] as? Number)?.toInt()
            ?: 0
        if (encryptMode == 1) {
            Timber.w("Lelink setup encrypt-mode=1 (plist) not fully keyed yet; continuing")
        }
        val streams = (plist["streams"] as? List<*>)?.filterIsInstance<Map<*, *>>() ?: emptyList()
        val type = streams.firstOrNull()?.get("type")?.let { (it as? Number)?.toInt() } ?: 97
        writeSetupPlist(req, output, type)
    }

    private fun handleVerify(req: HttpRequest, output: OutputStream, connTag: String) {
        if (LelinkBinaryTlv.looksLike(req.body) ||
            (req.headers["content-type"]?.contains("octet-stream", ignoreCase = true) == true &&
                !looksLikeHapTlv(req.body))
        ) {
            handleBinaryVerify(req, output, connTag)
            return
        }
        write(output, 200, "application/octet-stream", pairing.handlePairVerify(req.body))
    }

    private fun looksLikeHapTlv(body: ByteArray): Boolean {
        // HAP TLV8 starts with small type/len; HappyCast5 TLV32 uses u32 type with high bytes 0.
        if (body.size < 8) return true
        val typeHi = body[1].toInt() and 0xff
        val typeMid = body[2].toInt() and 0xff
        return !(typeHi == 0 && typeMid == 0 && body[3].toInt() == 0)
    }

    private fun handleBinarySetup(req: HttpRequest, output: OutputStream, connTag: String) {
        val fields = runCatching { LelinkBinaryTlv.parse(req.body) }.getOrElse {
            Timber.w(it, "Lelink binary setup parse failed")
            emptyMap()
        }
        val crypto = fields[LelinkBinaryTlv.TYPE_CRYPTO]
        val version = fields[LelinkBinaryTlv.TYPE_VERSION] ?: byteArrayOf(0, 1, 0, 1)
        val dataPort = mirror.localPort
        val handshake = sessionFor(connTag)
        val cryptoResp = synchronized(handshake.lock) {
            handshake.verifyCount = 0
            buildCryptoResponse(crypto, handshake)
        }
        // 应答 body 只回 type3/2/1/0（与请求同构）；端口走 HTTP 头，避免 type4 被误当成 verify proof 语义。
        val tlvBody = LelinkBinaryTlv.encode(
            LelinkBinaryTlv.TYPE_CRYPTO to cryptoResp,
            LelinkBinaryTlv.TYPE_STAGE to LelinkBinaryTlv.u8(LelinkBinaryTlv.STAGE_SETUP_RESP),
            LelinkBinaryTlv.TYPE_FLAG to LelinkBinaryTlv.u8(1),
            LelinkBinaryTlv.TYPE_VERSION to version
        )
        Timber.i(
            "Lelink binary setup conn=%s data-port=%d types=%s resp=%dB crypto=%s",
            connTag, dataPort, fields.keys, tlvBody.size, cryptoResp.toHex(8)
        )
        write(
            output, 200, "application/octet-stream", tlvBody,
            extraHeaders = listOf(
                "Event-Port" to port.toString(),
                "Timing-Port" to "0",
                "Data-Port" to dataPort.toString()
            )
        )
    }

    private fun handleBinaryVerify(req: HttpRequest, output: OutputStream, connTag: String) {
        val fields = runCatching { LelinkBinaryTlv.parse(req.body) }.getOrElse {
            Timber.w(it, "Lelink binary verify parse failed")
            emptyMap()
        }
        val stage = fields[LelinkBinaryTlv.TYPE_STAGE]?.firstOrNull()?.toInt()?.and(0xff)
        val proof = fields[LelinkBinaryTlv.TYPE_DATA_PORT_OR_VERIFY]
        val handshake = sessionFor(connTag)
        val verifyIdx = synchronized(handshake.lock) { handshake.verifyCount + 1 }
        Timber.i(
            "Lelink binary verify conn=%s n=%d stage=%s proof=%d types=%s",
            connTag, verifyIdx, stage, proof?.size ?: 0, fields.keys
        )
        pairing.allowFreeSession()
        if (stage == LelinkBinaryTlv.STAGE_VERIFY_M3_REQ) {
            handleVerifyM3(output, handshake, verifyIdx)
            return
        }
        var verifyBlob: ByteArray
        val dataPort = mirror.localPort
        val body: ByteArray
        synchronized(handshake.lock) {
            handshake.verifyCount = verifyIdx
            var shared = handshake.shared
            if (shared == null && handshake.altShared != null) {
                shared = handshake.altShared
                handshake.peerPub = handshake.altPeerPub
                handshake.peerSalt = handshake.altPeerSalt
                handshake.shared = shared
            }
            val ourPub = handshake.ourPub ?: ByteArray(32)
            val ourSalt = handshake.ourSalt ?: ByteArray(32)
            if (shared != null && proof != null && proof.size >= 64) {
                val peerSig = proof.copyOfRange(0, 32)
                val peerClearPub = proof.copyOfRange(32, 64)
                // 用 proof 内明文 peerPub 打分，避免 A/B 布局误判
                shared = selectVerifyShared(handshake, shared, peerSig, peerClearPub)
                val peerPub = handshake.peerPub ?: peerClearPub
                val peerSalt = handshake.peerSalt ?: ByteArray(32)
                val salt = peerSalt + ourSalt
                val idKey = LelinkAesCtr.deriveAes128(shared!!, "LELINK-VERIFY_IDENTITY-KEY")
                val idCtr = LelinkAesCtr.deriveAes128(shared, "LEINK-VERIFY-IDENTITY-NONCE")
                val idPlain = LelinkAesCtr.cryptDecrypt(idKey, idCtr.copyOf(), peerSig)
                val idOk = idPlain.contentEquals(peerClearPub) || idPlain.contentEquals(ourPub)
                Timber.i(
                    "Lelink verify identity idOk=%s proofPubMatch=%s ourPubHit=%s head=%s",
                    idOk, peerClearPub.contentEquals(peerPub), idPlain.contentEquals(ourPub), idPlain.toHex(8)
                )
                val ourPriv = handshake.ourPriv
                val sigCtr = LelinkAesCtr.deriveAes128(shared, "LELINK-VERIFY-SIGNATURE-NONCE")
                val material = LelinkHpplaySessionLayout.from(handshake, peerPub, proof)
                val session128 = material?.layout128
                    ?: LelinkHpplaySessionLayout.layout128(peerSalt, peerPub, ourSalt, ourPub)
                var sigSource = "mix"
                val nativeEnc64 = material?.let {
                    LelinkNativeVerify.verifyType4Enc64(
                        appContext,
                        it.ourPriv,
                        it.shared,
                        it.peerProof,
                        it.peerSalt,
                        it.peerPub,
                        it.ourSalt,
                        it.ourPub,
                    )
                }
                val sigPlain64: ByteArray
                verifyBlob = if (nativeEnc64 != null && nativeEnc64.size >= 64) {
                    sigSource = "native-178d4"
                    sigPlain64 = ByteArray(64)
                    // JNI 成功时直接给 shake_m2 的 96B（307884‖enc64）；旧 64B 则前面补 session 盐头。
                    if (nativeEnc64.size >= 96) nativeEnc64.copyOf(96)
                    else ByteArray(32) + nativeEnc64.copyOf(64)
                } else {
                    sigPlain64 = when {
                        material != null -> {
                            LelinkHpplayVerifyPlain.signaturePlain64(appContext, material)?.let {
                                sigSource = if (LelinkNativeVerify.isNativeActive()) "native-314f5c" else "hpplay-314f5c"
                                it
                            }
                                ?: run {
                                    Timber.w("Lelink verify: awaiting curve 314f5c port; kotlin-x25519 fallback")
                                    LelinkVerifySignature.signaturePlain64(
                                        material.ourPriv, session128, material.peerPubAt40,
                                    ).also { sigSource = "kotlin-x25519" }
                                }
                        }
                        else -> {
                            Timber.w("Lelink verify: incomplete session, mix fallback")
                            LelinkHandshakeMix.signaturePlain(peerPub, peerSalt, ourPub, ourSalt)
                                .also { sigSource = "mix" }
                        }
                    }
                    // 回退路径无 307884 前缀时用 peerSalt 占位（与 setup 后 +0xc0 初值同源）
                    (peerSalt.copyOf(32) +
                        LelinkAesCtr.cryptEncryptVerify(session128, sigCtr.copyOf(), sigPlain64))
                }
                mirror.setEncryptKeys(
                    LelinkCrypto.hkdfSha512(
                        shared, salt, "LELINK-MIRROR-VIDEO-KEY".toByteArray(Charsets.US_ASCII), 32
                    ),
                    LelinkCrypto.hkdfSha512(
                        shared, salt, "LELINK-MIRROR-VIDEO-IV".toByteArray(Charsets.US_ASCII), 32
                    )
                )
                if (sigSource == "native-178d4") {
                    Timber.i(
                        "Lelink verify response enc64 head=%s plainSrc=%s",
                        verifyBlob.toHex(8), sigSource
                    )
                } else {
                    Timber.i(
                        "Lelink verify response enc64 head=%s plainSrc=%s plainHead=%s",
                        verifyBlob.toHex(8), sigSource, sigPlain64.toHex(8)
                    )
                }
                handshake.setupComplete = true
                if (sigSource == "hpplay-314f5c" || sigSource == "native-314f5c" || sigSource == "native-178d4") {
                    if (verifyIdx >= 2) onMirrorSetup()
                } else {
                    Timber.w(
                        "Lelink verify: plainSrc=%s n=%d (phone may reject until 314f5c lands)",
                        sigSource, verifyIdx
                    )
                }
            } else {
                Timber.w("Lelink verify conn=%s n=%d incomplete session — random proof", connTag, verifyIdx)
                verifyBlob = ByteArray(64).also { SecureRandom().nextBytes(it) }
            }
            // 官方 shake_m2 type4 = 96B（307884 的 32B ‖ 3078D4 的 64B）。
            body = LelinkBinaryTlv.encode(
                LelinkBinaryTlv.TYPE_FLAG to LelinkBinaryTlv.u8(1),
                LelinkBinaryTlv.TYPE_STAGE to LelinkBinaryTlv.u8(LelinkBinaryTlv.STAGE_VERIFY_RESP),
                LelinkBinaryTlv.TYPE_DATA_PORT_OR_VERIFY to verifyBlob
            )
        }
        writeVerify(output, body, dataPort)
    }

    /**
     * 第二阶段 verify（stage 5→6）。官方 sub_307BA0 会校验发端 64B 签名，
     * 这里先不校验；应答 type5 = session+0x80 = setup 时发给手机的 ourSalt。
     */
    private fun handleVerifyM3(output: OutputStream, handshake: LelinkBinarySession, verifyIdx: Int) {
        val ourSalt = synchronized(handshake.lock) {
            handshake.verifyCount = verifyIdx
            handshake.ourSalt ?: ByteArray(32)
        }
        val body = LelinkBinaryTlv.encode(
            LelinkBinaryTlv.TYPE_FLAG to LelinkBinaryTlv.u8(1),
            LelinkBinaryTlv.TYPE_STAGE to LelinkBinaryTlv.u8(LelinkBinaryTlv.STAGE_VERIFY_M3_RESP),
            LelinkBinaryTlv.TYPE_UDP_PORT to ourSalt
        )
        Timber.i("Lelink verify M3 (stage 5->6) resp=%dB", body.size)
        writeVerify(output, body, mirror.localPort)
        onMirrorSetup()
    }

    private fun writeVerify(output: OutputStream, body: ByteArray, dataPort: Int) = write(
        output, 200, "application/octet-stream", body,
        extraHeaders = listOf(
            "Event-Port" to port.toString(),
            "Data-Port" to dataPort.toString()
        )
    )

    /** After binary verify, ColorOS may push 0x80 frames or phase0 HTTP on this socket. */
    private fun maybeDemuxAfterVerify(input: InputStream): Boolean {
        if (input is BufferedInputStream) input.mark(8)
        val b0 = try {
            input.read()
        } catch (_: java.net.SocketTimeoutException) {
            Timber.i("Lelink post-verify: no immediate payload (timeout)")
            return false
        }
        if (b0 < 0) return false
        // HTTP methods start with letter; lelink length prefix is little-endian int (often small).
        val looksHttp = b0 == 'G'.code || b0 == 'P'.code || b0 == 'H'.code || b0 == 'O'.code
        if (looksHttp) {
            runCatching { if (input is BufferedInputStream) input.reset() }
            Timber.i("Lelink post-verify next is HTTP (0x%02x)", b0)
            return false
        }
        // Push back first byte via a tiny prepend stream.
        val prepended = object : InputStream() {
            private var first = b0
            override fun read(): Int {
                if (first >= 0) {
                    val v = first
                    first = -1
                    return v
                }
                return input.read()
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len <= 0) return 0
                if (first >= 0) {
                    b[off] = first.toByte()
                    first = -1
                    if (len == 1) return 1
                    val n = input.read(b, off + 1, len - 1)
                    return if (n < 0) 1 else n + 1
                }
                return input.read(b, off, len)
            }
        }
        Timber.i("Lelink post-verify non-HTTP byte=0x%02x — demux on control socket", b0)
        onMirrorSetup()
        mirror.demuxFrom(prepended, "control-after-verify")
        return true
    }

  /**
     * 穷举 IKM×加密方式×明文，找能复现 phone identity_enc 的组合。
     * matchPhone=true 时写回 binary.shared，供后续 native seal 使用。
     */
    private fun selectVerifyShared(
        binary: LelinkBinarySession,
        primary: ByteArray,
        peerSig: ByteArray,
        peerPubExpected: ByteArray
    ): ByteArray {
        val plains = buildList {
            add("proofPub" to peerPubExpected)
            binary.ourPub?.let { add("ourPub" to it) }
            binary.ourSalt?.let { add("ourSalt" to it) }
            binary.peerSalt?.let { add("peerSalt" to it) }
            binary.altPeerSalt?.let { add("altSalt" to it) }
            binary.altPeerPub?.let { add("altPub" to it) }
        }
        fun ikmVariants(raw: ByteArray, tag: String): List<Pair<String, ByteArray>> = listOf(
            tag to raw,
            "${tag}-rev" to raw.reversedArray(),
            "${tag}-s64" to LelinkCrypto.sha512(raw).copyOf(32),
        )
        val sharedCandidates = buildList {
            addAll(ikmVariants(primary, "A"))
            binary.altShared?.let { addAll(ikmVariants(it, "B")) }
        }
        data class Hit(val ikmTag: String, val mode: String, val plain: String, val shared: ByteArray)
        var hit: Hit? = null
        fun trySeal(shared: ByteArray, plain: ByteArray, mode: String): Boolean {
            val key = LelinkAesCtr.deriveAes128(shared, "LELINK-VERIFY_IDENTITY-KEY")
            val ctr = LelinkAesCtr.deriveAes128(shared, "LEINK-VERIFY-IDENTITY-NONCE")
            val enc = when (mode) {
                "cfb" -> LelinkAesCtr.cryptEncrypt(key, ctr.copyOf(), plain)
                "cfb-fwd" -> LelinkAesCtr.cryptDecrypt(key, ctr.copyOf(), plain) // 误用 open 当 seal
                "ctr" -> LelinkAesCtr.standardCtr(key, ctr.copyOf(), plain)
                else -> return false
            }
            return enc.contentEquals(peerSig)
        }
        outer@ for ((ikmTag, shared) in sharedCandidates) {
            for (mode in listOf("cfb", "cfb-fwd", "ctr")) {
                for ((pname, plain) in plains) {
                    if (trySeal(shared, plain, mode)) {
                        hit = Hit(ikmTag, mode, pname, shared)
                        break@outer
                    }
                }
            }
        }
        val roundKey = LelinkAesCtr.deriveAes128(primary, "LELINK-VERIFY_IDENTITY-KEY")
        val roundCtr = LelinkAesCtr.deriveAes128(primary, "LEINK-VERIFY-IDENTITY-NONCE")
        val roundtrip = LelinkAesCtr.cryptDecrypt(
            roundKey, roundCtr.copyOf(),
            LelinkAesCtr.cryptEncrypt(roundKey, roundCtr.copyOf(), peerPubExpected)
        ).contentEquals(peerPubExpected)
        if (hit != null) {
            binary.shared = hit.shared
            when {
                hit.ikmTag.startsWith("B") -> {
                    binary.peerPub = binary.altPeerPub ?: peerPubExpected
                    binary.peerSalt = binary.altPeerSalt
                }
                else -> binary.peerPub = binary.peerPub ?: peerPubExpected
            }
            Timber.i(
                "Lelink verify MATCH ikm=%s mode=%s plain=%s roundtrip=%s",
                hit.ikmTag, hit.mode, hit.plain, roundtrip
            )
            return hit.shared
        }
        binary.peerPub = binary.peerPub ?: peerPubExpected
        val idPlain = LelinkAesCtr.cryptDecrypt(roundKey, roundCtr.copyOf(), peerSig)
        Timber.i(
            "Lelink verify NO_MATCH roundtrip=%s idHead=%s sharedA=%s tried=%d",
            roundtrip, idPlain.toHex(8), primary.toHex(8), sharedCandidates.size * 3 * plains.size
        )
        return primary
    }

    /**
     * type3: peer X25519 pub(32)+salt(32) → our x_pk(32)+salt(32)。
     * 密钥同源：seed → 2FF4B0(edPub,edPriv) → xSk=edPriv[0:32] → x_pk=305394(xSk)；
     * verify 仍用同一 seed 做 2FF4B0 签名，避免 Ed/X 两套无关密钥。
     */
    private fun buildCryptoResponse(peer: ByteArray?, binary: LelinkBinarySession): ByteArray {
        val out = ByteArray(64)
        val seed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val ed = LelinkNativeVerify.ed25519Keygen(appContext, seed)
        val xSk: ByteArray
        val ourPub: ByteArray
        val edPub: ByteArray?
        if (ed != null && ed.size >= 96) {
            edPub = ed.copyOfRange(0, 32)
            xSk = ed.copyOfRange(32, 64)
            ourPub = LelinkNativeVerify.curveScalarmult(appContext, xSk, null)
                ?: ByteArray(32).also {
                    org.bouncycastle.math.ec.rfc7748.X25519.scalarMultBase(xSk, 0, it, 0)
                }
        } else {
            // native 不可用时退回独立 X25519（verify 侧仍会 2FF4B0(seed)）
            edPub = null
            val priv = X25519PrivateKeyParameters(seed, 0)
            xSk = ByteArray(32).also { priv.encode(it, 0) }
            ourPub = ByteArray(32).also { priv.generatePublicKey().encode(it, 0) }
        }
        val ourSalt = ByteArray(32).also { SecureRandom().nextBytes(it) }
        System.arraycopy(ourPub, 0, out, 0, 32)
        System.arraycopy(ourSalt, 0, out, 32, 32)
        // ourPriv 存 Ed seed，供 verify JNI 2FF4B0；ECDH 用 xSk
        binary.ourPriv = seed
        binary.ourPub = ourPub
        binary.ourSalt = ourSalt
        if (peer != null && peer.size >= 64) {
            val aPub = peer.copyOfRange(0, 32)
            val aSalt = peer.copyOfRange(32, 64)
            val bPub = peer.copyOfRange(32, 64)
            val bSalt = peer.copyOfRange(0, 32)
            val privParam = X25519PrivateKeyParameters(xSk, 0)
            fun ecdh(theirPub: ByteArray): ByteArray? = runCatching {
                val shared = ByteArray(32)
                X25519Agreement().apply { init(privParam) }
                    .calculateAgreement(X25519PublicKeyParameters(theirPub, 0), shared, 0)
                shared
            }.getOrNull()
            val sharedA = ecdh(aPub)
            val sharedB = ecdh(bPub)
            val nativePub = LelinkNativeVerify.curveScalarmult(appContext, xSk, null)
            val nativeShared = LelinkNativeVerify.curveScalarmult(appContext, xSk, aPub)
            val pubNativeOk = nativePub != null && nativePub.contentEquals(ourPub)
            val sharedNativeOk = nativeShared != null && sharedA != null && nativeShared.contentEquals(sharedA)
            binary.shared = when {
                nativeShared != null && (sharedA == null || !sharedNativeOk) -> {
                    Timber.w(
                        "Lelink setup curve mismatch bc=%s native=%s — prefer native 305394",
                        sharedA?.toHex(8), nativeShared.toHex(8)
                    )
                    nativeShared
                }
                else -> sharedA ?: nativeShared
            }
            binary.peerPub = aPub
            binary.peerSalt = aSalt
            binary.altPeerPub = bPub
            binary.altPeerSalt = bSalt
            binary.altShared = sharedB
            val shared = binary.shared
            if (shared != null) {
                binary.setupComplete = true
                val salt = aSalt + ourSalt
                mirror.setEncryptKeys(
                    LelinkCrypto.hkdfSha512(shared, salt, "LELINK-MIRROR-VIDEO-KEY".toByteArray(Charsets.US_ASCII), 32),
                    LelinkCrypto.hkdfSha512(shared, salt, "LELINK-MIRROR-VIDEO-IV".toByteArray(Charsets.US_ASCII), 32)
                )
                Timber.i(
                    "Lelink setup ECDH ok pubNative=%s sharedNative=%s altB=%s xPub=%s edPub=%s shared=%s",
                    pubNativeOk, sharedNativeOk, sharedB != null,
                    ourPub.toHex(8), edPub?.toHex(8), shared.toHex(8)
                )
            } else {
                Timber.w("Lelink setup ECDH failed layout A")
            }
        }
        return out
    }

    private fun writeSetupPlist(req: HttpRequest, output: OutputStream, type: Int) {
        val dataPort = mirror.localPort
        val response: Map<String, Any?> = when (type) {
            96 -> mapOf(
                "event-port" to port,
                "timing-port" to 0,
                "streams" to listOf(
                    mapOf(
                        "type" to 96,
                        "ast" to 1,
                        "control-port" to 0,
                        "data-port" to dataPort
                    )
                )
            )
            else -> mapOf(
                "event-port" to port,
                "timing-port" to 0,
                "streams" to listOf(
                    mapOf(
                        "type" to 97,
                        "data-port" to dataPort,
                        "udp-port" to dataPort,
                        "max-seq-num" to 0xFFFF,
                        "mouse-port" to dataPort
                    )
                )
            )
        }
        Timber.i("Lelink setup plist type=%d data-port=%d", type, dataPort)
        onMirrorSetup()
        writePlist(output, req, response)
    }

    private fun writePlist(output: OutputStream, req: HttpRequest, map: Map<String, Any?>) {
        val wantXml = looksXmlPlist(req.body) ||
            (req.headers["content-type"]?.contains("xml", ignoreCase = true) == true)
        if (wantXml) {
            write(output, 200, "text/x-apple-plist+xml", PlistCodec.encodeXml(map))
        } else {
            write(output, 200, "application/x-apple-binary-plist", PlistCodec.encode(map))
        }
    }

    private fun looksBinaryPlist(body: ByteArray) =
        body.size >= 8 && String(body, 0, 8, Charsets.US_ASCII) == "bplist00"

    private fun looksXmlPlist(body: ByteArray): Boolean {
        if (body.isEmpty()) return false
        val head = body.copyOfRange(0, minOf(body.size, 64)).toString(Charsets.UTF_8)
        return head.contains("plist", ignoreCase = true) || head.trimStart().startsWith("<")
    }

    private fun write(
        output: OutputStream,
        code: Int,
        contentType: String,
        body: ByteArray,
        extraHeaders: List<Pair<String, String>> = emptyList()
    ) {
        val reason = when (code) {
            200 -> "OK"
            403 -> "Forbidden"
            400 -> "Bad Request"
            else -> "Error"
        }
        val req = currentReq.get()
        val proto = if (req?.protocol?.startsWith("RTSP") == true) req.protocol else "HTTP/1.1"
        val cseq = req?.headers?.get("cseq")?.let { "CSeq: $it\r\n" } ?: ""
        val extras = extraHeaders.joinToString("") { (k, v) -> "$k: $v\r\n" }
        val head = "$proto $code $reason\r\n" + cseq +
            "Content-Type: $contentType\r\n" +
            "Content-Length: ${body.size}\r\n" +
            "Server: HappyCast5,0/500.0\r\n" +
            extras +
            "Connection: keep-alive\r\n\r\n"
        output.write(head.toByteArray(Charsets.US_ASCII))
        if (body.isNotEmpty()) output.write(body)
        output.flush()
    }

    private fun readRequest(input: InputStream): HttpRequest? {
        val headerBuf = ByteArrayOutputStream()
        var prev = -1
        while (true) {
            val b = input.read()
            if (b < 0) return null
            headerBuf.write(b)
            if (prev == '\r'.code && b == '\n'.code) {
                val bytes = headerBuf.toByteArray()
                if (bytes.size >= 4 &&
                    bytes[bytes.size - 4] == '\r'.code.toByte() &&
                    bytes[bytes.size - 3] == '\n'.code.toByte() &&
                    bytes[bytes.size - 2] == '\r'.code.toByte() &&
                    bytes[bytes.size - 1] == '\n'.code.toByte()
                ) break
            }
            prev = b
            if (headerBuf.size() > 64 * 1024) return null
        }
        val text = headerBuf.toString(Charsets.ISO_8859_1.name())
        val lines = text.split("\r\n")
        val requestLine = lines.firstOrNull() ?: return null
        val parts = requestLine.split(' ')
        if (parts.size < 2) return null
        val headers = mutableMapOf<String, String>()
        var contentLength = 0
        for (line in lines.drop(1)) {
            if (line.isEmpty()) continue
            val idx = line.indexOf(':')
            if (idx <= 0) continue
            val key = line.substring(0, idx).trim().lowercase()
            val value = line.substring(idx + 1).trim()
            headers[key] = value
            if (key == "content-length") contentLength = value.toIntOrNull() ?: 0
        }
        val body = if (contentLength > 0) {
            val b = ByteArray(contentLength)
            var off = 0
            while (off < contentLength) {
                val n = input.read(b, off, contentLength - off)
                if (n < 0) break
                off += n
            }
            b.copyOf(off)
        } else ByteArray(0)
        return HttpRequest(parts[0].uppercase(), parts[1], headers, body, parts.getOrElse(2) { "HTTP/1.1" })
    }

    private data class HttpRequest(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val body: ByteArray,
        val protocol: String
    )

    private fun ByteArray.toHex(max: Int = size): String {
        val n = minOf(size, max)
        val sb = StringBuilder(n * 2)
        for (i in 0 until n) sb.append("%02x".format(this[i]))
        if (size > max) sb.append("…(+").append(size - max).append(')')
        return sb.toString()
    }

    companion object {
        private val PAIR_SETUP_PATHS = setOf("/pair-setup", "/pair-setup-pin")
        private val PAIR_VERIFY_PATHS = setOf("/pair-verify", "/lelink-verify", "/cast-verify")
        private val CONNECT_PATHS = setOf("/lelink-connect", "/cast-connect")
        private val SETUP_PATHS = setOf("/lelink-setup", "/cast-setup", "/setup")
        private val STOP_PATHS = setOf("/lelink-stop", "/cast-stop", "/stop")
        private val ACK_PATHS = setOf("/lelink-feedback", "/passth-reverse", "/lelink-streaming")
        private val PLAYER_INFO_PATHS = setOf(
            "/lelink-player-info", "/cast-player-info", "/playback-info", "/lelink-playinfo"
        )
    }
}
