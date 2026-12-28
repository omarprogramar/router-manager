package com.routermanager.core.http

import com.routermanager.core.model.RouterError
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.ProtocolException
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets

data class HttpResponse(
    val code: Int,
    val bodyBytes: ByteArray,
    val headers: Map<String, List<String>>,
    val locationHeader: String? = null,
    val truncated: Boolean = false,
    val transport: String = "urlconn"
) {
    val bodyText: String
        get() = String(bodyBytes, StandardCharsets.UTF_8)

    fun headerFirst(name: String): String? =
        headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value?.firstOrNull()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is HttpResponse) return false
        return code == other.code && bodyBytes.contentEquals(other.bodyBytes) && truncated == other.truncated
    }

    override fun hashCode(): Int {
        var r = 31 * code + bodyBytes.contentHashCode()
        r = 31 * r + truncated.hashCode()
        return r
    }
}

sealed class HttpResult {
    data class Ok(val response: HttpResponse) : HttpResult()
    data class Err(val error: RouterError) : HttpResult()
}

/**
 * Lightweight local-only HTTP client built without external dependencies.
 *
 * Designed specifically to survive quirky embedded router web servers such as
 * D-Link DSL-124 ME_1.00 ("Server: Virtual Web 0.9") that:
 * - Return close-delimited responses with no Content-Length and trailing semicolons in headers
 * - Expect literal raw form keys like `submit.htm?saveconf.htm=Back+Settings` (not `%3F`)
 * - Trigger `unexpected end of stream` on Android's built-in HttpURLConnection (OkHttp)
 *
 * Automatic retry and tolerant raw TCP Socket fallback are enabled strictly for idempotent
 * reads (GET) and backup downloads (POST /form2saveConf.cgi). Mutating POST requests NEVER
 * auto-retry after a connection drop or timeout unless explicitly verified as not applied.
 */
class LocalHttpClient(
    private val connectTimeoutMs: Int = 5000,
    private val readTimeoutMs: Int = 10000,
    private val allowLoopbackForTests: Boolean = false,
    val diagnostics: HttpDiagnosticsLog = HttpDiagnosticsLog(),
    private val maxRawSocketRetries: Int = 2,
    private val retryDelayMs: Long = 200L
) {
    private val cookies = LinkedHashMap<String, String>()
    private var basicAuthHeader: String? = null

    fun clearSession() {
        cookies.clear()
        basicAuthHeader = null
    }

    fun setBasicAuth(username: String, password: String) {
        val raw = "$username:$password".toByteArray(StandardCharsets.ISO_8859_1)
        basicAuthHeader = "Basic ${base64Encode(raw)}"
    }

    fun recordDiagnosticNote(method: String, path: String, note: String) {
        diagnostics.record(
            HttpDiagnosticEntry(
                timestampMs = System.currentTimeMillis(),
                method = method,
                path = path,
                transport = "validator",
                attempt = 0,
                statusCode = null,
                responseBytes = 0,
                outcome = "NOTE",
                note = note
            )
        )
    }

    fun get(baseUrl: String, path: String, refererPath: String? = null): HttpResult =
        executeWithFallback(
            baseUrl = baseUrl,
            path = path,
            method = "GET",
            contentType = null,
            body = null,
            refererPath = refererPath,
            preferRawSocket = false,
            allowRetry = true
        )

    fun postForm(
        baseUrl: String,
        path: String,
        form: Map<String, String>,
        refererPath: String? = null,
        preferRawSocket: Boolean = false,
        allowRetry: Boolean = false
    ): HttpResult {
        val encoded = form.entries.joinToString("&") { (k, v) ->
            "${URLEncoder.encode(k, "UTF-8")}=${URLEncoder.encode(v, "UTF-8")}"
        }.toByteArray(StandardCharsets.UTF_8)
        return executeWithFallback(
            baseUrl = baseUrl,
            path = path,
            method = "POST",
            contentType = "application/x-www-form-urlencoded",
            body = encoded,
            refererPath = refererPath,
            preferRawSocket = preferRawSocket,
            allowRetry = allowRetry
        )
    }

    /**
     * Sends a literal raw `application/x-www-form-urlencoded` body without percent-encoding keys.
     * Required for D-Link DSL-124 ME_1.00 endpoints expecting `submit.htm?saveconf.htm=Back+Settings`
     * instead of `submit.htm%3Fsaveconf.htm=Back+Settings`.
     */
    fun postRawForm(
        baseUrl: String,
        path: String,
        rawFormBody: String,
        refererPath: String? = null,
        preferRawSocket: Boolean = false,
        allowRetry: Boolean = false
    ): HttpResult = executeWithFallback(
        baseUrl = baseUrl,
        path = path,
        method = "POST",
        contentType = "application/x-www-form-urlencoded",
        body = rawFormBody.toByteArray(StandardCharsets.UTF_8),
        refererPath = refererPath,
        preferRawSocket = preferRawSocket,
        allowRetry = allowRetry
    )

    fun postRaw(
        baseUrl: String,
        path: String,
        contentType: String,
        body: ByteArray,
        refererPath: String? = null,
        allowRetry: Boolean = false
    ): HttpResult = executeWithFallback(
        baseUrl = baseUrl,
        path = path,
        method = "POST",
        contentType = contentType,
        body = body,
        refererPath = refererPath,
        preferRawSocket = false,
        allowRetry = allowRetry
    )

    fun postMultipartFile(
        baseUrl: String,
        path: String,
        fieldName: String,
        fileName: String,
        fileBytes: ByteArray,
        extraFields: Map<String, String> = emptyMap(),
        refererPath: String? = null,
        allowRetry: Boolean = false
    ): HttpResult {
        val boundary = "----RouterManagerBoundary7e2a"
        val out = ByteArrayOutputStream()
        for ((key, value) in extraFields) {
            out.write("--$boundary\r\n".toByteArray(StandardCharsets.UTF_8))
            out.write("Content-Disposition: form-data; name=\"$key\"\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
            out.write("$value\r\n".toByteArray(StandardCharsets.UTF_8))
        }
        out.write("--$boundary\r\n".toByteArray(StandardCharsets.UTF_8))
        out.write(
            "Content-Disposition: form-data; name=\"$fieldName\"; filename=\"$fileName\"\r\n".toByteArray(StandardCharsets.UTF_8)
        )
        out.write("Content-Type: application/octet-stream\r\n\r\n".toByteArray(StandardCharsets.UTF_8))
        out.write(fileBytes)
        out.write("\r\n--$boundary--\r\n".toByteArray(StandardCharsets.UTF_8))

        return executeWithFallback(
            baseUrl = baseUrl,
            path = path,
            method = "POST",
            contentType = "multipart/form-data; boundary=$boundary",
            body = out.toByteArray(),
            refererPath = refererPath,
            preferRawSocket = false,
            allowRetry = allowRetry
        )
    }

    private fun executeWithFallback(
        baseUrl: String,
        path: String,
        method: String,
        contentType: String?,
        body: ByteArray?,
        refererPath: String?,
        preferRawSocket: Boolean,
        allowRetry: Boolean
    ): HttpResult {
        val normalizedBase = baseUrl.trimEnd('/')
        val normalizedPath = if (path.startsWith("/")) path else "/$path"
        val fullUrl = "$normalizedBase$normalizedPath"

        val url = try {
            URI(fullUrl).toURL()
        } catch (_: Exception) {
            return HttpResult.Err(RouterError.InvalidInput("عنوان المودم غير صالح: $baseUrl"))
        }

        if (!isAllowedLocalHost(url.host)) {
            return HttpResult.Err(RouterError.NonLocalAddressRejected(url.host))
        }
        if (url.protocol != "http" && url.protocol != "https") {
            return HttpResult.Err(RouterError.InvalidInput("بروتوكول الاتصال بالمودم غير مدعوم."))
        }

        val referer = refererPath?.let {
            val rp = if (it.startsWith("/")) it else "/$it"
            "$normalizedBase$rp"
        }

        // Strict single-attempt execution for mutating POST commands: NEVER auto-retry writes.
        if (!allowRetry) {
            return if (preferRawSocket && url.protocol == "http") {
                val res = executeRawSocket(url, normalizedPath, method, contentType, body, referer, attempt = 1)
                if (res is HttpResult.Err) {
                    recordDiagnosticNote(method, normalizedPath, "no-retry on mutating request")
                }
                res
            } else {
                val res = executeUrlConnection(url, normalizedPath, method, contentType, body, referer, attempt = 1)
                if (res is HttpResult.Err) {
                    recordDiagnosticNote(method, normalizedPath, "no-retry on mutating request")
                }
                res
            }
        }

        var attempt = 0
        if (!preferRawSocket) {
            attempt++
            val primary = executeUrlConnection(url, normalizedPath, method, contentType, body, referer, attempt)
            if (primary is HttpResult.Ok) return primary
            val err = (primary as HttpResult.Err).error
            if (err !is RouterError.StreamDropped && err !is RouterError.TruncatedResponse) {
                return primary
            }
        }

        // Fallback & retry using tolerant raw TCP Socket HTTP client (HTTP only — LAN modems like DSL-124).
        if (url.protocol == "http") {
            var lastErr: RouterError = RouterError.StreamDropped()
            var lastTruncatedOk: HttpResponse? = null
            for (i in 1..maxRawSocketRetries.coerceAtLeast(1)) {
                if (attempt > 0 && retryDelayMs > 0) {
                    try {
                        Thread.sleep(retryDelayMs)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        break
                    }
                }
                attempt++
                val res = executeRawSocket(url, normalizedPath, method, contentType, body, referer, attempt)
                when (res) {
                    is HttpResult.Ok -> {
                        if (!res.response.truncated) return res
                        lastTruncatedOk = res.response
                    }
                    is HttpResult.Err -> {
                        lastErr = res.error
                        if (lastErr !is RouterError.StreamDropped &&
                            lastErr !is RouterError.TruncatedResponse &&
                            lastErr !is RouterError.ConnectionTimeout
                        ) {
                            return res
                        }
                    }
                }
            }
            if (lastTruncatedOk != null) {
                return HttpResult.Ok(lastTruncatedOk)
            }
            return HttpResult.Err(lastErr)
        }

        return HttpResult.Err(RouterError.StreamDropped())
    }

    private fun executeUrlConnection(
        url: URL,
        path: String,
        method: String,
        contentType: String?,
        body: ByteArray?,
        referer: String?,
        attempt: Int
    ): HttpResult {
        val start = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        return try {
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Accept", "text/html,application/xhtml+xml,application/octet-stream,*/*")
                setRequestProperty("Accept-Encoding", "identity")
                setRequestProperty("Connection", "close")
                setRequestProperty("User-Agent", USER_AGENT)
                referer?.let { setRequestProperty("Referer", it) }
                if (cookies.isNotEmpty()) {
                    setRequestProperty("Cookie", cookieHeader())
                }
                basicAuthHeader?.let { setRequestProperty("Authorization", it) }
                if (body != null) {
                    doOutput = true
                    if (contentType != null) setRequestProperty("Content-Type", contentType)
                    setFixedLengthStreamingMode(body.size)
                    outputStream.use { it.write(body) }
                }
            }

            val code = conn.responseCode
            val cleanHeaders = conn.headerFields.filterKeys { it != null }.mapKeys { it.key!! }
            captureCookies(cleanHeaders)
            val stream = if (code >= 400) conn.errorStream else conn.inputStream
            val read = readTolerantly(stream, MAX_RESPONSE_BYTES)
            val duration = System.currentTimeMillis() - start

            diagnostics.record(
                HttpDiagnosticEntry(
                    timestampMs = System.currentTimeMillis(),
                    method = method,
                    path = path,
                    transport = "urlconn",
                    attempt = attempt,
                    statusCode = code,
                    responseBytes = read.bytes.size,
                    contentType = conn.contentType.orEmpty().take(50),
                    contentLengthHeader = conn.getHeaderField("Content-Length").orEmpty(),
                    serverHeader = conn.getHeaderField("Server").orEmpty().take(40),
                    truncated = read.truncated,
                    durationMs = duration,
                    outcome = if (read.truncated) "Truncated" else "OK"
                )
            )

            HttpResult.Ok(
                HttpResponse(
                    code = code,
                    bodyBytes = read.bytes,
                    headers = cleanHeaders,
                    locationHeader = conn.getHeaderField("Location"),
                    truncated = read.truncated,
                    transport = "urlconn"
                )
            )
        } catch (e: Exception) {
            val mapped = mapExceptionToArabic(url.host, e)
            diagnostics.record(
                HttpDiagnosticEntry(
                    timestampMs = System.currentTimeMillis(),
                    method = method,
                    path = path,
                    transport = "urlconn",
                    attempt = attempt,
                    statusCode = null,
                    responseBytes = 0,
                    durationMs = System.currentTimeMillis() - start,
                    outcome = classifyException(e),
                    note = e.message.orEmpty().take(80)
                )
            )
            HttpResult.Err(mapped)
        } finally {
            conn?.disconnect()
        }
    }

    /**
     * Tolerant raw TCP HTTP/1.1 client built specifically for embedded router servers like
     * D-Link DSL-124 ("Server: Virtual Web 0.9") whose headers/stream termination break strict parsers.
     */
    private fun executeRawSocket(
        url: URL,
        path: String,
        method: String,
        contentType: String?,
        body: ByteArray?,
        referer: String?,
        attempt: Int
    ): HttpResult {
        val start = System.currentTimeMillis()
        val port = if (url.port > 0) url.port else 80
        val targetPath = if (url.query.isNullOrEmpty()) path else "$path?${url.query}"
        val hostHeader = if (port == 80) url.host else "${url.host}:$port"

        val socket = Socket()
        return try {
            socket.connect(InetSocketAddress(url.host, port), connectTimeoutMs)
            socket.soTimeout = readTimeoutMs

            val req = StringBuilder()
            req.append("$method $targetPath HTTP/1.1\r\n")
            req.append("Host: $hostHeader\r\n")
            req.append("User-Agent: $USER_AGENT\r\n")
            req.append("Accept: text/html,application/xhtml+xml,application/octet-stream,*/*\r\n")
            req.append("Accept-Encoding: identity\r\n")
            req.append("Connection: close\r\n")
            referer?.let { req.append("Referer: $it\r\n") }
            if (cookies.isNotEmpty()) req.append("Cookie: ${cookieHeader()}\r\n")
            basicAuthHeader?.let { req.append("Authorization: $it\r\n") }
            if (body != null) {
                if (contentType != null) req.append("Content-Type: $contentType\r\n")
                req.append("Content-Length: ${body.size}\r\n")
            }
            req.append("\r\n")

            val out = socket.getOutputStream()
            out.write(req.toString().toByteArray(StandardCharsets.ISO_8859_1))
            if (body != null && body.isNotEmpty()) {
                out.write(body)
            }
            out.flush()

            val input = socket.getInputStream()
            val headerBytes = readUntilHeaderEnd(input)
            if (headerBytes.isEmpty()) {
                diagnostics.record(
                    HttpDiagnosticEntry(
                        timestampMs = System.currentTimeMillis(),
                        method = method,
                        path = path,
                        transport = "raw-socket",
                        attempt = attempt,
                        statusCode = null,
                        responseBytes = 0,
                        durationMs = System.currentTimeMillis() - start,
                        outcome = "EmptyHeaderEOF",
                        note = "server closed before HTTP status line"
                    )
                )
                return HttpResult.Err(RouterError.StreamDropped())
            }

            val headerText = String(headerBytes, StandardCharsets.ISO_8859_1)
            val lines = headerText.split(Regex("\\r?\\n")).filter { it.isNotBlank() }
            if (lines.isEmpty()) {
                return HttpResult.Err(RouterError.StreamDropped())
            }
            val statusCode = Regex("HTTP/\\d\\.\\d\\s+(\\d{3})").find(lines[0])?.groupValues?.get(1)?.toIntOrNull()
                ?: return HttpResult.Err(RouterError.StreamDropped())

            val headers = LinkedHashMap<String, MutableList<String>>()
            for (line in lines.drop(1)) {
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val k = line.substring(0, colon).trim()
                    val v = line.substring(colon + 1).trim()
                    headers.getOrPut(k) { mutableListOf() }.add(v)
                }
            }
            val immutableHeaders: Map<String, List<String>> = headers
            captureCookies(immutableHeaders)

            val transferEnc = headers.entries.firstOrNull { it.key.equals("Transfer-Encoding", true) }?.value?.firstOrNull().orEmpty()
            val contentLenStr = headers.entries.firstOrNull { it.key.equals("Content-Length", true) }?.value?.firstOrNull().orEmpty()
            val expectedLen = contentLenStr.trim().toIntOrNull()

            val bodyRead = when {
                transferEnc.contains("chunked", ignoreCase = true) -> readChunkedTolerantly(input, MAX_RESPONSE_BYTES)
                expectedLen != null && expectedLen >= 0 -> readFixedLengthTolerantly(input, expectedLen, MAX_RESPONSE_BYTES)
                else -> readTolerantly(input, MAX_RESPONSE_BYTES)
            }

            val ct = headers.entries.firstOrNull { it.key.equals("Content-Type", true) }?.value?.firstOrNull().orEmpty()
            val srv = headers.entries.firstOrNull { it.key.equals("Server", true) }?.value?.firstOrNull().orEmpty()
            val loc = headers.entries.firstOrNull { it.key.equals("Location", true) }?.value?.firstOrNull()

            diagnostics.record(
                HttpDiagnosticEntry(
                    timestampMs = System.currentTimeMillis(),
                    method = method,
                    path = path,
                    transport = "raw-socket",
                    attempt = attempt,
                    statusCode = statusCode,
                    responseBytes = bodyRead.bytes.size,
                    contentType = ct.take(50),
                    contentLengthHeader = contentLenStr,
                    serverHeader = srv.take(40),
                    truncated = bodyRead.truncated,
                    durationMs = System.currentTimeMillis() - start,
                    outcome = if (bodyRead.truncated) "Truncated" else "OK"
                )
            )

            HttpResult.Ok(
                HttpResponse(
                    code = statusCode,
                    bodyBytes = bodyRead.bytes,
                    headers = immutableHeaders,
                    locationHeader = loc,
                    truncated = bodyRead.truncated,
                    transport = "raw-socket"
                )
            )
        } catch (e: Exception) {
            val mapped = mapExceptionToArabic(url.host, e)
            diagnostics.record(
                HttpDiagnosticEntry(
                    timestampMs = System.currentTimeMillis(),
                    method = method,
                    path = path,
                    transport = "raw-socket",
                    attempt = attempt,
                    statusCode = null,
                    responseBytes = 0,
                    durationMs = System.currentTimeMillis() - start,
                    outcome = classifyException(e),
                    note = e.message.orEmpty().take(80)
                )
            )
            HttpResult.Err(mapped)
        } finally {
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private data class ReadResult(val bytes: ByteArray, val truncated: Boolean)

    private fun readUntilHeaderEnd(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        var state = 0
        var count = 0
        while (count < MAX_HEADER_BYTES) {
            val b = input.read()
            if (b == -1) break
            out.write(b)
            count++
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else if (b == '\n'.code) 4 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else if (b == '\n'.code) return out.toByteArray() else 0
                3 -> if (b == '\n'.code) return out.toByteArray() else 0
                4 -> if (b == '\n'.code) return out.toByteArray() else if (b == '\r'.code) 3 else 0
                else -> 0
            }
        }
        return if (state == 0 && count > 0) out.toByteArray() else out.toByteArray()
    }

    private fun readTolerantly(stream: InputStream?, maxBytes: Int): ReadResult {
        if (stream == null) return ReadResult(ByteArray(0), truncated = false)
        val buffer = ByteArray(4096)
        val out = ByteArrayOutputStream()
        var truncated = false
        try {
            stream.use { input ->
                var total = 0
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) {
                        truncated = true
                        break
                    }
                    out.write(buffer, 0, read)
                }
            }
        } catch (e: IOException) {
            // Preserve partial bytes for diagnostics & validator check; never leak raw English error!
            if (out.size() == 0) throw e
            truncated = true
        }
        return ReadResult(out.toByteArray(), truncated = truncated)
    }

    private fun readFixedLengthTolerantly(input: InputStream, expectedLen: Int, maxBytes: Int): ReadResult {
        val target = expectedLen.coerceAtMost(maxBytes)
        val buffer = ByteArray(4096)
        val out = ByteArrayOutputStream()
        var remaining = target
        var truncated = false
        try {
            while (remaining > 0) {
                val read = input.read(buffer, 0, buffer.size.coerceAtMost(remaining))
                if (read <= 0) {
                    truncated = true
                    break
                }
                out.write(buffer, 0, read)
                remaining -= read
            }
        } catch (_: IOException) {
            truncated = true
        }
        return ReadResult(out.toByteArray(), truncated = truncated || out.size() < expectedLen)
    }

    private fun readChunkedTolerantly(input: InputStream, maxBytes: Int): ReadResult {
        val out = ByteArrayOutputStream()
        var truncated = false
        try {
            while (out.size() < maxBytes) {
                val sizeLine = readLineAscii(input)
                if (sizeLine == null) {
                    truncated = true
                    break
                }
                val sizeHex = sizeLine.substringBefore(';').trim()
                if (sizeHex.isEmpty()) continue
                val chunkSize = sizeHex.toIntOrNull(16)
                if (chunkSize == null) {
                    truncated = true
                    break
                }
                if (chunkSize == 0) break
                val buffer = ByteArray(4096)
                var remaining = chunkSize
                while (remaining > 0) {
                    val read = input.read(buffer, 0, buffer.size.coerceAtMost(remaining))
                    if (read <= 0) {
                        truncated = true
                        break
                    }
                    out.write(buffer, 0, read)
                    remaining -= read
                }
                if (truncated) break
                readLineAscii(input) // consume trailing CRLF after chunk
            }
        } catch (_: IOException) {
            truncated = true
        }
        return ReadResult(out.toByteArray(), truncated = truncated)
    }

    private fun readLineAscii(input: InputStream): String? {
        val sb = StringBuilder()
        var readAny = false
        while (sb.length < 1024) {
            val b = input.read()
            if (b == -1) return if (readAny) sb.toString() else null
            readAny = true
            if (b == '\n'.code) break
            if (b != '\r'.code) sb.append(b.toChar())
        }
        return sb.toString()
    }

    private fun classifyException(e: Exception): String {
        val msg = e.message.orEmpty().lowercase()
        return when {
            e is SocketTimeoutException -> "Timeout"
            e is NoRouteToHostException -> "NoRoute"
            e is ConnectException -> "ConnectRefused"
            e is UnknownHostException -> "UnknownHost"
            msg.contains("unexpected end of stream") || e is EOFException -> "UnexpectedEndOfStream"
            e is ProtocolException -> "ProtocolError"
            e is SocketException -> "SocketClosed"
            else -> e.javaClass.simpleName
        }
    }

    private fun mapExceptionToArabic(host: String, e: Exception): RouterError {
        val msg = e.message.orEmpty().lowercase()
        return when {
            e is SocketTimeoutException -> RouterError.ConnectionTimeout(host)
            e is NoRouteToHostException -> RouterError.NotOnSameNetwork()
            e is ConnectException || e is UnknownHostException -> RouterError.RouterNotFound(host)
            msg.contains("unexpected end of stream") ||
                e is EOFException ||
                e is ProtocolException ||
                e is SocketException ||
                msg.contains("connection reset") ||
                msg.contains("broken pipe") -> RouterError.StreamDropped()
            else -> RouterError.Unexpected()
        }
    }

    private fun cookieHeader(): String = cookies.entries.joinToString("; ") { "${it.key}=${it.value}" }

    private fun captureCookies(headers: Map<String, List<String>>) {
        val setCookies = headers.entries
            .firstOrNull { it.key.equals("Set-Cookie", ignoreCase = true) }
            ?.value ?: return
        for (raw in setCookies) {
            val pair = raw.substringBefore(";").trim()
            val eq = pair.indexOf('=')
            if (eq > 0) {
                val name = pair.substring(0, eq).trim()
                val value = pair.substring(eq + 1).trim()
                if (value.isEmpty() || value.equals("deleted", ignoreCase = true)) {
                    cookies.remove(name)
                } else {
                    cookies[name] = value
                }
            }
        }
    }

    fun isAllowedLocalHost(host: String): Boolean {
        val cleaned = host.trim().removePrefix("[").removeSuffix("]")
        if (cleaned.isEmpty()) return false
        if (cleaned.equals("localhost", ignoreCase = true)) return allowLoopbackForTests
        val ipMatch = IPV4_REGEX.matchEntire(cleaned) ?: return false
        val octets = ipMatch.groupValues.drop(1).map { it.toIntOrNull() ?: return false }
        if (octets.any { it !in 0..255 }) return false
        val a = octets[0]
        val b = octets[1]
        if (a == 127) return allowLoopbackForTests
        if (a == 10) return true
        if (a == 172 && b in 16..31) return true
        if (a == 192 && b == 168) return true
        if (a == 169 && b == 254) return true
        return false
    }

    companion object {
        private const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024
        private const val MAX_HEADER_BYTES = 64 * 1024
        private const val USER_AGENT = "RouterManager/0.2.2 (Android; LocalOnly)"
        private val IPV4_REGEX = Regex("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$")
        private const val BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        internal fun base64Encode(input: ByteArray): String {
            val sb = StringBuilder(((input.size + 2) / 3) * 4)
            var i = 0
            while (i < input.size) {
                val b0 = input[i].toInt() and 0xFF
                val b1 = if (i + 1 < input.size) input[i + 1].toInt() and 0xFF else 0
                val b2 = if (i + 2 < input.size) input[i + 2].toInt() and 0xFF else 0
                sb.append(BASE64_CHARS[b0 shr 2])
                sb.append(BASE64_CHARS[((b0 and 0x03) shl 4) or (b1 shr 4)])
                if (i + 1 < input.size) sb.append(BASE64_CHARS[((b1 and 0x0F) shl 2) or (b2 shr 6)]) else sb.append('=')
                if (i + 2 < input.size) sb.append(BASE64_CHARS[b2 and 0x3F]) else sb.append('=')
                i += 3
            }
            return sb.toString()
        }
    }
}
